package sys11s3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// iamClient talks to the SysEleven IAM API. It is built per request from config.
type iamClient struct {
	url    string
	secret string
	http   *http.Client
}

type iamError struct {
	Status int
	msg    string
}

func (e *iamError) Error() string { return e.msg }

type s3Key struct {
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

type s3User struct {
	ID   string  `json:"id"`
	Keys []s3Key `json:"keys"`
}

func newIAMClient(c *config) *iamClient {
	return &iamClient{url: c.IAMURL, secret: c.ServiceAccountSecret, http: &http.Client{Timeout: 30 * time.Second}}
}

func (c *iamClient) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		buf, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-S11-CREDENTIAL", c.secret)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("IAM %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("IAM %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &iamError{resp.StatusCode, fmt.Sprintf("IAM %s %s: status %d: %s", method, path, resp.StatusCode, data)}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("IAM %s %s: decoding response: %w", method, path, err)
		}
	}
	return nil
}

// del issues a DELETE; 404 counts as success (already gone).
func (c *iamClient) del(ctx context.Context, path string) error {
	err := c.do(ctx, http.MethodDelete, path, nil, nil)
	var ie *iamError
	if errors.As(err, &ie) && ie.Status == http.StatusNotFound {
		return nil
	}
	return err
}

func usersPath(org, project string) string {
	return "/v3/orgs/" + url.PathEscape(org) + "/projects/" + url.PathEscape(project) + "/s3-users"
}

func (c *iamClient) createUser(ctx context.Context, org, project, name, description string) (*s3User, error) {
	var u s3User
	err := c.do(ctx, http.MethodPost, usersPath(org, project),
		map[string]string{"name": name, "description": description}, &u)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (c *iamClient) updateUser(ctx context.Context, org, project, id, name, description string) error {
	return c.do(ctx, http.MethodPut, usersPath(org, project)+"/"+url.PathEscape(id),
		map[string]string{"name": name, "description": description}, nil)
}

func (c *iamClient) deleteUser(ctx context.Context, org, project, id string) error {
	return c.del(ctx, usersPath(org, project)+"/"+url.PathEscape(id))
}

func (c *iamClient) createKey(ctx context.Context, org, project, id string) (*s3Key, error) {
	var k s3Key
	err := c.do(ctx, http.MethodPost, usersPath(org, project)+"/"+url.PathEscape(id)+"/ec2-credentials", nil, &k)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func (c *iamClient) deleteKey(ctx context.Context, org, project, id, accessKey string) error {
	return c.del(ctx, usersPath(org, project)+"/"+url.PathEscape(id)+"/ec2-credentials/"+url.PathEscape(accessKey))
}
