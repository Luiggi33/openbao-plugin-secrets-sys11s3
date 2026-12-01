package sys11s3

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

var nameField = map[string]*framework.FieldSchema{
	"name": {Type: framework.TypeString, Description: "Account name"},
}

func (b *backend) pathCreds() *framework.Path {
	return &framework.Path{
		Pattern: "creds/(?P<name>" + nameRegex + ")",
		Fields:  nameField,
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.credsRead},
		},
	}
}

func (b *backend) pathStaticCreds() *framework.Path {
	return &framework.Path{
		Pattern: "static-creds/(?P<name>" + nameRegex + ")",
		Fields:  nameField,
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.staticCredsRead},
		},
	}
}

func (b *backend) pathRotate() *framework.Path {
	return &framework.Path{
		Pattern: "rotate/(?P<name>" + nameRegex + ")",
		Fields:  nameField,
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.rotateWrite},
		},
	}
}

func (b *backend) secretS3Key() *framework.Secret {
	return &framework.Secret{
		Type: "s3_key",
		Fields: map[string]*framework.FieldSchema{
			"access_key": {Type: framework.TypeString, Description: "S3 access key"},
			"secret_key": {Type: framework.TypeString, Description: "S3 secret key"},
		},
		Renew:  b.secretRenew,
		Revoke: b.secretRevoke,
	}
}

func (b *backend) credsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	a, err := b.getAccount(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return logical.ErrorResponse("account %q not found", name), nil
	}
	if b.readOnly() {
		return nil, logical.ErrReadOnly
	}
	c, err := b.client(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	k, err := c.createKey(ctx, a.OrgID, a.ProjectID, a.S3UserID)
	if err != nil {
		return nil, err
	}
	resp := b.Secret("s3_key").Response(
		map[string]any{"access_key": k.AccessKey, "secret_key": k.SecretKey},
		map[string]any{
			"account":    name,
			"org_id":     a.OrgID,
			"project_id": a.ProjectID,
			"s3_user_id": a.S3UserID,
			"access_key": k.AccessKey,
		})
	resp.Secret.TTL = a.TTL
	resp.Secret.MaxTTL = a.MaxTTL
	return resp, nil
}

func (b *backend) secretRenew(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name, _ := req.Secret.InternalData["account"].(string)
	a, err := b.getAccount(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, fmt.Errorf("account %q no longer exists, cannot renew", name)
	}
	return framework.LeaseExtend(a.TTL, a.MaxTTL, b.System())(ctx, req, d)
}

func (b *backend) secretRevoke(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	var v [4]string
	for i, key := range []string{"org_id", "project_id", "s3_user_id", "access_key"} {
		s, _ := req.Secret.InternalData[key].(string)
		if s == "" {
			return nil, errors.New(key + " is missing on the lease")
		}
		v[i] = s
	}
	c, err := b.client(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	return nil, c.deleteKey(ctx, v[0], v[1], v[2], v[3])
}

func (b *backend) staticCredsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	k, warn, err := b.rotateStatic(ctx, req.Storage, name, func(_ *account, k *staticKey) bool { return k == nil })
	if err != nil {
		return nil, err
	}
	a, err := b.getAccount(ctx, req.Storage, name)
	if err != nil || a == nil {
		return nil, err
	}
	resp := &logical.Response{Data: map[string]any{
		"access_key":      k.AccessKey,
		"secret_key":      k.SecretKey,
		"last_rotated":    k.LastRotated.Format(time.RFC3339),
		"rotation_period": int64(a.RotationPeriod.Seconds()),
	}}
	if warn != "" {
		resp.AddWarning(warn)
	}
	return resp, nil
}

func (b *backend) rotateWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	_, warn, err := b.rotateStatic(ctx, req.Storage, d.Get("name").(string), nil)
	if err != nil {
		return nil, err
	}
	if warn != "" {
		resp := &logical.Response{}
		resp.AddWarning(warn)
		return resp, nil
	}
	return nil, nil
}

// rotateStatic creates a new static key for the account and removes the old one, if need
// (nil = always) returns true for the current state. Otherwise the stored key is returned
// unchanged. A failure to delete the old key is reported as a warning; the new key is kept.
func (b *backend) rotateStatic(ctx context.Context, s logical.Storage, name string, need func(*account, *staticKey) bool) (*staticKey, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	a, err := b.getAccount(ctx, s, name)
	if err != nil {
		return nil, "", err
	}
	if a == nil {
		return nil, "", fmt.Errorf("account %q not found", name)
	}
	old, err := b.getStatic(ctx, s, name)
	if err != nil {
		return nil, "", err
	}
	if need != nil && !need(a, old) {
		return old, "", nil
	}
	if b.readOnly() {
		return nil, "", logical.ErrReadOnly
	}
	c, err := b.client(ctx, s)
	if err != nil {
		return nil, "", err
	}
	nk, err := c.createKey(ctx, a.OrgID, a.ProjectID, a.S3UserID)
	if err != nil {
		return nil, "", err
	}
	k := &staticKey{AccessKey: nk.AccessKey, SecretKey: nk.SecretKey, LastRotated: time.Now().UTC()}
	if err := putJSON(ctx, s, "static/"+name, k); err != nil {
		if derr := c.deleteKey(ctx, a.OrgID, a.ProjectID, a.S3UserID, k.AccessKey); derr != nil {
			err = fmt.Errorf("%w; removing the new key %q also failed: %v", err, k.AccessKey, derr)
		}
		return nil, "", err
	}
	if old != nil {
		if err := c.deleteKey(ctx, a.OrgID, a.ProjectID, a.S3UserID, old.AccessKey); err != nil {
			return k, fmt.Sprintf("new key stored, but deleting old key %q failed: %v", old.AccessKey, err), nil
		}
	}
	return k, "", nil
}
