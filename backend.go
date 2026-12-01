package sys11s3

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	defaultIAMURL = "https://iam.apis.syseleven.de"
	// nameRegex is the IAM S3 user name rule; length 3-62 is checked in the account handler.
	nameRegex = `[a-z0-9]+(?:-[a-z0-9]+)*`
)

var pluginVersion string

type backend struct {
	*framework.Backend

	// ponytail: global lock, per-account locks if rotation volume matters
	mu sync.Mutex
}

type config struct {
	ServiceAccountSecret string `json:"serviceaccount_secret"`
	IAMURL               string `json:"iam_url"`
}

func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := &backend{}
	b.Backend = &framework.Backend{
		PathsSpecial: &logical.Paths{SealWrapStorage: []string{"config", "static/"}},
		Paths: []*framework.Path{
			b.pathConfig(),
			b.pathAccountsList(),
			b.pathAccounts(),
			b.pathCreds(),
			b.pathStaticCreds(),
			b.pathRotate(),
		},
		Secrets:        []*framework.Secret{b.secretS3Key()},
		PeriodicFunc:   b.periodic,
		BackendType:    logical.TypeLogical,
		RunningVersion: pluginVersion,
	}
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"serviceaccount_secret": {
				Type:         framework.TypeString,
				Description:  "SysEleven IAM service account secret (required on first write, never returned)",
				DisplayAttrs: &framework.DisplayAttributes{Sensitive: true},
			},
			"iam_url": {
				Type:        framework.TypeString,
				Description: "IAM API base URL",
				Default:     defaultIAMURL,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.configRead},
			logical.CreateOperation: &framework.PathOperation{Callback: b.configWrite},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.configWrite},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.configDelete},
		},
		ExistenceCheck: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
			e, err := req.Storage.Get(ctx, "config")
			return e != nil, err
		},
	}
}

func (b *backend) getConfig(ctx context.Context, s logical.Storage) (*config, error) {
	e, err := s.Get(ctx, "config")
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, nil
	}
	var c config
	if err := e.DecodeJSON(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (b *backend) client(ctx context.Context, s logical.Storage) (*iamClient, error) {
	c, err := b.getConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("plugin is not configured: write serviceaccount_secret to the config path first")
	}
	return newIAMClient(c), nil
}

func (b *backend) configRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, err := b.getConfig(ctx, req.Storage)
	if err != nil || c == nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]any{"iam_url": c.IAMURL}}, nil
}

func (b *backend) configWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, err := b.getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if c == nil {
		c = &config{IAMURL: defaultIAMURL}
	}
	if v, ok := d.GetOk("serviceaccount_secret"); ok {
		c.ServiceAccountSecret = v.(string)
	}
	if v, ok := d.GetOk("iam_url"); ok {
		c.IAMURL = strings.TrimRight(v.(string), "/")
	}
	if c.ServiceAccountSecret == "" {
		return logical.ErrorResponse("serviceaccount_secret is required"), nil
	}
	if u, err := url.Parse(c.IAMURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return logical.ErrorResponse("iam_url must be an http(s) URL"), nil
	}
	e, err := logical.StorageEntryJSON("config", c)
	if err != nil {
		return nil, err
	}
	return nil, req.Storage.Put(ctx, e)
}

func (b *backend) configDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, "config")
}

// readOnly reports whether this node must not write (performance standby).
func (b *backend) readOnly() bool {
	return b.System().ReplicationState().HasState(consts.ReplicationPerformanceStandby)
}

// periodic rotates static keys whose rotation_period has elapsed.
func (b *backend) periodic(ctx context.Context, req *logical.Request) error {
	sys := b.System()
	if !sys.LocalMount() && sys.ReplicationState().HasState(
		consts.ReplicationPerformanceSecondary|consts.ReplicationPerformanceStandby|consts.ReplicationDRSecondary) {
		return nil
	}
	names, err := req.Storage.List(ctx, "accounts/")
	if err != nil {
		return err
	}
	due := func(a *account, k *staticKey) bool {
		return a.RotationPeriod > 0 && k != nil && !k.LastRotated.Add(a.RotationPeriod).After(time.Now())
	}
	for _, name := range names {
		_, warn, err := b.rotateStatic(ctx, req.Storage, name, due)
		if err != nil {
			b.Logger().Error("periodic rotation failed", "account", name, "error", err)
		} else if warn != "" {
			b.Logger().Warn("periodic rotation", "account", name, "warning", warn)
		}
	}
	return nil
}
