package sys11s3

import (
	"context"
	"fmt"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

type account struct {
	OrgID          string        `json:"org_id"`
	ProjectID      string        `json:"project_id"`
	S3UserID       string        `json:"s3_user_id"`
	Description    string        `json:"description"`
	TTL            time.Duration `json:"ttl"`
	MaxTTL         time.Duration `json:"max_ttl"`
	RotationPeriod time.Duration `json:"rotation_period"`
}

type staticKey struct {
	AccessKey   string    `json:"access_key"`
	SecretKey   string    `json:"secret_key"`
	LastRotated time.Time `json:"last_rotated"`
}

func (b *backend) getAccount(ctx context.Context, s logical.Storage, name string) (*account, error) {
	e, err := s.Get(ctx, "accounts/"+name)
	if err != nil || e == nil {
		return nil, err
	}
	var a account
	if err := e.DecodeJSON(&a); err != nil {
		return nil, err
	}
	return &a, nil
}

func (b *backend) getStatic(ctx context.Context, s logical.Storage, name string) (*staticKey, error) {
	e, err := s.Get(ctx, "static/"+name)
	if err != nil || e == nil {
		return nil, err
	}
	var k staticKey
	if err := e.DecodeJSON(&k); err != nil {
		return nil, err
	}
	return &k, nil
}

func putJSON(ctx context.Context, s logical.Storage, key string, v any) error {
	e, err := logical.StorageEntryJSON(key, v)
	if err != nil {
		return err
	}
	return s.Put(ctx, e)
}

func (b *backend) pathAccountsList() *framework.Path {
	return &framework.Path{
		Pattern: "accounts/?$",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
				names, err := req.Storage.List(ctx, "accounts/")
				if err != nil {
					return nil, err
				}
				return logical.ListResponse(names), nil
			}},
		},
	}
}

func (b *backend) pathAccounts() *framework.Path {
	return &framework.Path{
		Pattern: "accounts/(?P<name>" + nameRegex + ")",
		Fields: map[string]*framework.FieldSchema{
			"name":        {Type: framework.TypeString, Description: "Account name; also the IAM S3 user name (3-62 chars)"},
			"org_id":      {Type: framework.TypeString, Description: "IAM organization ID (required on create, immutable)"},
			"project_id":  {Type: framework.TypeString, Description: "IAM project ID (required on create, immutable)"},
			"description": {Type: framework.TypeString, Description: "S3 user description (max 1000 chars)"},
			"ttl":         {Type: framework.TypeDurationSecond, Description: "Lease TTL for dynamic credentials (0 = mount default)"},
			"max_ttl":     {Type: framework.TypeDurationSecond, Description: "Lease max TTL for dynamic credentials (0 = mount default)"},
			"rotation_period": {Type: framework.TypeDurationSecond,
				Description: "Automatic rotation period of the static key (0 = no automatic rotation)"},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.accountRead},
			logical.CreateOperation: &framework.PathOperation{Callback: b.accountCreate},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.accountUpdate},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.accountDelete},
		},
		ExistenceCheck: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
			e, err := req.Storage.Get(ctx, "accounts/"+d.Get("name").(string))
			return e != nil, err
		},
	}
}

// applyTimes copies ttl, max_ttl and rotation_period from the request if present and validates them.
func applyTimes(a *account, d *framework.FieldData) string {
	if v, ok := d.GetOk("ttl"); ok {
		a.TTL = time.Duration(v.(int)) * time.Second
	}
	if v, ok := d.GetOk("max_ttl"); ok {
		a.MaxTTL = time.Duration(v.(int)) * time.Second
	}
	if v, ok := d.GetOk("rotation_period"); ok {
		a.RotationPeriod = time.Duration(v.(int)) * time.Second
	}
	if a.TTL < 0 || a.MaxTTL < 0 || a.RotationPeriod < 0 {
		return "ttl, max_ttl and rotation_period must not be negative"
	}
	if a.MaxTTL > 0 && a.TTL > a.MaxTTL {
		return "ttl must not exceed max_ttl"
	}
	return ""
}

func (b *backend) accountCreate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	if len(name) < 3 || len(name) > 62 {
		return logical.ErrorResponse("name must be 3-62 characters"), nil
	}
	a := &account{
		OrgID:       d.Get("org_id").(string),
		ProjectID:   d.Get("project_id").(string),
		Description: d.Get("description").(string),
	}
	if a.OrgID == "" || a.ProjectID == "" {
		return logical.ErrorResponse("org_id and project_id are required"), nil
	}
	if len(a.Description) > 1000 {
		return logical.ErrorResponse("description must be at most 1000 characters"), nil
	}
	if msg := applyTimes(a, d); msg != "" {
		return logical.ErrorResponse(msg), nil
	}
	c, err := b.client(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	user, err := c.createUser(ctx, a.OrgID, a.ProjectID, name, a.Description)
	if err != nil {
		return nil, err
	}
	a.S3UserID = user.ID
	rollback := func(err error) (*logical.Response, error) {
		if derr := c.deleteUser(ctx, a.OrgID, a.ProjectID, user.ID); derr != nil {
			err = fmt.Errorf("%w; rollback of S3 user %q also failed: %v", err, user.ID, derr)
		}
		_ = req.Storage.Delete(ctx, "static/"+name)
		return nil, err
	}
	// IAM creates a user with one key (and forbids deleting the last one): adopt the
	// first key as the static key and delete any extras.
	var resp *logical.Response
	if len(user.Keys) > 0 {
		k := &staticKey{AccessKey: user.Keys[0].AccessKey, SecretKey: user.Keys[0].SecretKey, LastRotated: time.Now().UTC()}
		if err := putJSON(ctx, req.Storage, "static/"+name, k); err != nil {
			return rollback(err)
		}
		for _, extra := range user.Keys[1:] {
			if err := c.deleteKey(ctx, a.OrgID, a.ProjectID, user.ID, extra.AccessKey); err != nil {
				msg := fmt.Sprintf("deleting extra key %q created with S3 user failed: %v", extra.AccessKey, err)
				b.Logger().Warn(msg, "account", name)
				if resp == nil {
					resp = &logical.Response{}
				}
				resp.AddWarning(msg)
			}
		}
	}
	if err := putJSON(ctx, req.Storage, "accounts/"+name, a); err != nil {
		return rollback(err)
	}
	return resp, nil
}

func (b *backend) accountUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	a, err := b.getAccount(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return logical.ErrorResponse("account %q not found", name), nil
	}
	if v, ok := d.GetOk("org_id"); ok && v.(string) != a.OrgID {
		return logical.ErrorResponse("org_id is immutable"), nil
	}
	if v, ok := d.GetOk("project_id"); ok && v.(string) != a.ProjectID {
		return logical.ErrorResponse("project_id is immutable"), nil
	}
	if msg := applyTimes(a, d); msg != "" {
		return logical.ErrorResponse(msg), nil
	}
	if v, ok := d.GetOk("description"); ok && v.(string) != a.Description {
		if len(v.(string)) > 1000 {
			return logical.ErrorResponse("description must be at most 1000 characters"), nil
		}
		c, err := b.client(ctx, req.Storage)
		if err != nil {
			return nil, err
		}
		if err := c.updateUser(ctx, a.OrgID, a.ProjectID, a.S3UserID, name, v.(string)); err != nil {
			return nil, err
		}
		a.Description = v.(string)
	}
	return nil, putJSON(ctx, req.Storage, "accounts/"+name, a)
}

func (b *backend) accountRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	a, err := b.getAccount(ctx, req.Storage, name)
	if err != nil || a == nil {
		return nil, err
	}
	data := map[string]any{
		"org_id":          a.OrgID,
		"project_id":      a.ProjectID,
		"s3_user_id":      a.S3UserID,
		"description":     a.Description,
		"ttl":             int64(a.TTL.Seconds()),
		"max_ttl":         int64(a.MaxTTL.Seconds()),
		"rotation_period": int64(a.RotationPeriod.Seconds()),
	}
	k, err := b.getStatic(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if k != nil {
		data["access_key"] = k.AccessKey
		data["last_rotated"] = k.LastRotated.Format(time.RFC3339)
	}
	return &logical.Response{Data: data}, nil
}

func (b *backend) accountDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	b.mu.Lock()
	defer b.mu.Unlock()
	a, err := b.getAccount(ctx, req.Storage, name)
	if err != nil || a == nil {
		return nil, err
	}
	c, err := b.client(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	// Local entries are only removed if IAM deletion succeeded (or the user was already gone).
	if err := c.deleteUser(ctx, a.OrgID, a.ProjectID, a.S3UserID); err != nil {
		return nil, err
	}
	if err := req.Storage.Delete(ctx, "static/"+name); err != nil {
		return nil, err
	}
	return nil, req.Storage.Delete(ctx, "accounts/"+name)
}
