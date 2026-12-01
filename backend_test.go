package sys11s3

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const testSecret = "sa-secret"

type mockUser struct {
	name, description string
	keys              map[string]string // access_key -> secret_key
}

// mockIAM is an in-memory IAM API. Deleting a user's last key is rejected with 400.
type mockIAM struct {
	mu         sync.Mutex
	users      map[string]*mockUser
	n          int
	extraKeys  int // additional keys returned on user creation
	keyPosts   int // number of POST ec2-credentials calls
	badHeader  bool
	srv        *httptest.Server
	pathPrefix string
}

func newMock(t *testing.T) *mockIAM {
	m := &mockIAM{users: map[string]*mockUser{}, pathPrefix: "/v3/orgs/org1/projects/proj1/s3-users"}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIAM) newKey(u *mockUser) map[string]string {
	m.n++
	k := map[string]string{"access_key": fmt.Sprintf("AK%d", m.n), "secret_key": fmt.Sprintf("SK%d", m.n)}
	u.keys[k["access_key"]] = k["secret_key"]
	return k
}

func (m *mockIAM) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Header.Get("X-S11-CREDENTIAL") != testSecret {
		m.badHeader = true
		http.Error(w, `{"error":"unauthorized"}`, 401)
		return
	}
	reply := func(code int, v any) {
		w.WriteHeader(code)
		if v != nil {
			json.NewEncoder(w).Encode(v)
		}
	}
	if r.URL.Path == m.pathPrefix && r.Method == "POST" {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		m.n++
		id := fmt.Sprintf("u%d", m.n)
		u := &mockUser{name: in["name"], description: in["description"], keys: map[string]string{}}
		m.users[id] = u
		keys := []map[string]string{m.newKey(u)}
		for i := 0; i < m.extraKeys; i++ {
			keys = append(keys, m.newKey(u))
		}
		reply(201, map[string]any{"id": id, "name": u.name, "description": u.description, "keys": keys})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, m.pathPrefix+"/"), "/")
	u := m.users[parts[0]]
	if !strings.HasPrefix(r.URL.Path, m.pathPrefix+"/") || u == nil {
		reply(404, map[string]string{"error": "not found"})
		return
	}
	switch {
	case len(parts) == 1 && r.Method == "PUT":
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		u.name, u.description = in["name"], in["description"]
		reply(200, map[string]any{"id": parts[0]})
	case len(parts) == 1 && r.Method == "DELETE":
		delete(m.users, parts[0])
		reply(204, nil)
	case len(parts) == 2 && r.Method == "POST":
		m.keyPosts++
		reply(201, m.newKey(u))
	case len(parts) == 3 && r.Method == "DELETE":
		if _, ok := u.keys[parts[2]]; !ok {
			reply(404, map[string]string{"error": "no such key"})
		} else if len(u.keys) == 1 {
			reply(400, map[string]string{"error": "cannot delete the last key"})
		} else {
			delete(u.keys, parts[2])
			reply(204, nil)
		}
	default:
		reply(405, nil)
	}
}

type env struct {
	t *testing.T
	b *backend
	s logical.Storage
	m *mockIAM
}

func (e *env) do(op logical.Operation, path string, data map[string]any) (*logical.Response, error) {
	resp, err := e.b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Data: data, Storage: e.s})
	return resp, err
}

// ok runs a request and fails the test on any error or error response.
func (e *env) ok(op logical.Operation, path string, data map[string]any) *logical.Response {
	e.t.Helper()
	resp, err := e.do(op, path, data)
	if err != nil || (resp != nil && resp.IsError()) {
		e.t.Fatalf("%s %s: resp=%v err=%v", op, path, resp, err)
	}
	return resp
}

// fails runs a request and fails the test unless it errors.
func (e *env) fails(op logical.Operation, path string, data map[string]any) {
	e.t.Helper()
	resp, err := e.do(op, path, data)
	if err == nil && (resp == nil || !resp.IsError()) {
		e.t.Fatalf("%s %s: expected failure, got %v", op, path, resp)
	}
}

func setup(t *testing.T) *env {
	t.Helper()
	m := newMock(t)
	s := &logical.InmemStorage{}
	bc := logical.TestBackendConfig()
	bc.StorageView = s
	lb, err := Factory(context.Background(), bc)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, b: lb.(*backend), s: s, m: m}
	e.ok(logical.UpdateOperation, "config", map[string]any{"serviceaccount_secret": testSecret, "iam_url": m.srv.URL + "/"})
	return e
}

func (e *env) createAccount(name string, extra map[string]any) {
	e.t.Helper()
	data := map[string]any{"org_id": "org1", "project_id": "proj1", "description": "d"}
	for k, v := range extra {
		data[k] = v
	}
	e.ok(logical.CreateOperation, "accounts/"+name, data)
}

func (e *env) userKeys() map[string]string {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	for _, u := range e.m.users {
		out := map[string]string{}
		for k, v := range u.keys {
			out[k] = v
		}
		return out
	}
	return nil
}

func TestConfig(t *testing.T) {
	e := setup(t)
	resp := e.ok(logical.ReadOperation, "config", nil)
	if resp.Data["iam_url"] != e.m.srv.URL {
		t.Fatalf("iam_url = %v", resp.Data["iam_url"])
	}
	if _, ok := resp.Data["serviceaccount_secret"]; ok || len(resp.Data) != 1 {
		t.Fatalf("config read leaked data: %v", resp.Data)
	}
	// update without the secret keeps it
	e.ok(logical.UpdateOperation, "config", map[string]any{"iam_url": e.m.srv.URL})
	e.createAccount("acc-one", nil)
	e.ok(logical.DeleteOperation, "config", nil)
	e.fails(logical.ReadOperation, "creds/acc-one", nil)
}

func TestAccountLifecycle(t *testing.T) {
	e := setup(t)
	e.m.extraKeys = 1
	e.createAccount("acc-one", map[string]any{"ttl": 60, "max_ttl": 120, "rotation_period": 3600})

	// first key adopted as static key, extra key deleted
	keys := e.userKeys()
	if len(keys) != 1 {
		t.Fatalf("expected exactly one key left, got %v", keys)
	}
	resp := e.ok(logical.ReadOperation, "accounts/acc-one", nil)
	if resp.Data["org_id"] != "org1" || resp.Data["ttl"] != int64(60) || resp.Data["rotation_period"] != int64(3600) {
		t.Fatalf("unexpected read: %v", resp.Data)
	}
	ak, _ := resp.Data["access_key"].(string)
	if _, ok := keys[ak]; !ok || resp.Data["last_rotated"] == nil {
		t.Fatalf("static key not adopted: %v keys=%v", resp.Data, keys)
	}
	if _, ok := resp.Data["secret_key"]; ok {
		t.Fatal("secret_key must not be returned by account read")
	}

	// static-creds right after create returns that exact key, no extra POST
	posts := e.m.keyPosts
	resp = e.ok(logical.ReadOperation, "static-creds/acc-one", nil)
	if resp.Data["access_key"] != ak || resp.Data["secret_key"] != keys[ak] || e.m.keyPosts != posts {
		t.Fatalf("static-creds: %v (posts %d->%d)", resp.Data, posts, e.m.keyPosts)
	}

	// update description
	e.ok(logical.UpdateOperation, "accounts/acc-one", map[string]any{"description": "new"})
	for _, u := range e.m.users {
		if u.description != "new" || u.name != "acc-one" {
			t.Fatalf("IAM user not updated: %+v", u)
		}
	}
	// immutable org_id / project_id
	e.fails(logical.UpdateOperation, "accounts/acc-one", map[string]any{"org_id": "other"})
	e.fails(logical.UpdateOperation, "accounts/acc-one", map[string]any{"project_id": "other"})
	// name length
	e.fails(logical.CreateOperation, "accounts/ab", map[string]any{"org_id": "org1", "project_id": "proj1"})

	resp = e.ok(logical.ListOperation, "accounts/", nil)
	if k := resp.Data["keys"].([]string); len(k) != 1 || k[0] != "acc-one" {
		t.Fatalf("list: %v", k)
	}

	// delete removes the IAM user and local entries
	e.ok(logical.DeleteOperation, "accounts/acc-one", nil)
	if len(e.m.users) != 0 {
		t.Fatal("IAM user not deleted")
	}
	if r, _ := e.do(logical.ReadOperation, "accounts/acc-one", nil); r != nil {
		t.Fatalf("account still readable: %v", r)
	}
	if k, _ := e.b.getStatic(context.Background(), e.s, "acc-one"); k != nil {
		t.Fatal("static key not removed")
	}
	if e.m.badHeader {
		t.Fatal("request without valid X-S11-CREDENTIAL header")
	}
}

func TestDynamicCreds(t *testing.T) {
	e := setup(t)
	e.createAccount("acc-one", map[string]any{"ttl": 60})
	resp := e.ok(logical.ReadOperation, "creds/acc-one", nil)
	ak := resp.Data["access_key"].(string)
	if resp.Secret == nil || resp.Secret.TTL != 60*time.Second || resp.Data["secret_key"] == "" {
		t.Fatalf("bad creds response: %+v", resp)
	}
	if len(e.userKeys()) != 2 {
		t.Fatal("expected static + dynamic key")
	}
	rv := func(sec *logical.Secret) error {
		_, err := e.b.HandleRequest(context.Background(), &logical.Request{Operation: logical.RevokeOperation, Secret: sec, Storage: e.s})
		return err
	}
	if err := rv(resp.Secret); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.userKeys()[ak]; ok {
		t.Fatal("key not revoked")
	}
	// already gone: still succeeds
	if err := rv(resp.Secret); err != nil {
		t.Fatalf("revoking a deleted key: %v", err)
	}
	// revoke works after the account was deleted
	resp = e.ok(logical.ReadOperation, "creds/acc-one", nil)
	e.ok(logical.DeleteOperation, "accounts/acc-one", nil)
	if err := rv(resp.Secret); err != nil {
		t.Fatalf("revoke after account delete: %v", err)
	}
	// renew with the account gone fails
	if _, err := e.b.HandleRequest(context.Background(), &logical.Request{Operation: logical.RenewOperation, Secret: resp.Secret, Storage: e.s}); err == nil {
		t.Fatal("renew should fail when the account is gone")
	}
}

func TestStaticAndRotate(t *testing.T) {
	e := setup(t)
	e.createAccount("acc-one", nil)
	first := e.ok(logical.ReadOperation, "static-creds/acc-one", nil)
	e.ok(logical.UpdateOperation, "rotate/acc-one", nil)
	second := e.ok(logical.ReadOperation, "static-creds/acc-one", nil)
	if first.Data["access_key"] == second.Data["access_key"] {
		t.Fatal("rotate did not change the key")
	}
	keys := e.userKeys()
	if _, ok := keys[first.Data["access_key"].(string)]; ok || len(keys) != 1 {
		t.Fatalf("old key not deleted: %v", keys)
	}
}

func TestStaticCreatedLazily(t *testing.T) {
	e := setup(t)
	e.createAccount("acc-one", nil)
	// drop the adopted key locally to simulate a create response without keys
	e.s.Delete(context.Background(), "static/acc-one")
	a := e.ok(logical.ReadOperation, "static-creds/acc-one", nil)
	b := e.ok(logical.ReadOperation, "static-creds/acc-one", nil)
	if a.Data["access_key"] == "" || a.Data["access_key"] != b.Data["access_key"] {
		t.Fatalf("static key not stable: %v %v", a.Data, b.Data)
	}
}

func TestPeriodicRotation(t *testing.T) {
	e := setup(t)
	e.createAccount("acc-one", map[string]any{"rotation_period": 3600})
	e.createAccount("acc-two", nil) // no rotation_period: never rotated
	ctx := context.Background()
	old, _ := e.b.getStatic(ctx, e.s, "acc-one")
	other, _ := e.b.getStatic(ctx, e.s, "acc-two")
	run := func() {
		if err := e.b.PeriodicFunc(ctx, &logical.Request{Storage: e.s}); err != nil {
			t.Fatal(err)
		}
	}

	run() // not yet due
	if k, _ := e.b.getStatic(ctx, e.s, "acc-one"); k.AccessKey != old.AccessKey {
		t.Fatal("rotated before due")
	}

	staleAge := *old
	staleAge.LastRotated = time.Now().Add(-2 * time.Hour)
	putJSON(ctx, e.s, "static/acc-one", &staleAge)
	staleAge2 := *other
	staleAge2.LastRotated = time.Now().Add(-2 * time.Hour)
	putJSON(ctx, e.s, "static/acc-two", &staleAge2)
	run()
	k, _ := e.b.getStatic(ctx, e.s, "acc-one")
	if k.AccessKey == old.AccessKey || time.Since(k.LastRotated) > time.Minute {
		t.Fatalf("expired key not rotated: %+v", k)
	}
	if k2, _ := e.b.getStatic(ctx, e.s, "acc-two"); k2.AccessKey != other.AccessKey {
		t.Fatal("account without rotation_period was rotated")
	}
}
