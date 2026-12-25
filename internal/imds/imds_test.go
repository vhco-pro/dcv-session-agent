package imds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// serve starts a fake metadata service and points the package at it.
func serve(t *testing.T, paths map[string]string, tokenStatus int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/token" {
			if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				t.Errorf("token request: method %s, ttl header %q", r.Method, r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"))
			}
			w.WriteHeader(tokenStatus)
			_, _ = w.Write([]byte("tok\n"))
			return
		}
		if r.Header.Get("X-aws-ec2-metadata-token") != "tok" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		body, ok := paths[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	prev := base
	base = srv.URL
	t.Cleanup(func() { base = prev; srv.Close() })
}

func TestInstance(t *testing.T) {
	serve(t, map[string]string{
		"/meta-data/instance-id":      "i-0123456789abcdef0\n",
		"/meta-data/placement/region": "eu-central-1\n",
	}, http.StatusOK)
	id, region, err := Instance(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id != "i-0123456789abcdef0" || region != "eu-central-1" {
		t.Errorf("got %q %q", id, region)
	}
}

// The instance id does not depend on any other metadata lookup.
func TestInstanceID(t *testing.T) {
	serve(t, map[string]string{"/meta-data/instance-id": "i-0123456789abcdef0\n"}, http.StatusOK)
	id, err := InstanceID(context.Background())
	if err != nil || id != "i-0123456789abcdef0" {
		t.Errorf("got %q, %v", id, err)
	}

	serve(t, map[string]string{"/meta-data/instance-id": "\n"}, http.StatusOK)
	if id, err := InstanceID(context.Background()); err == nil {
		t.Errorf("empty id: got %q, want error", id)
	}
	serve(t, nil, http.StatusOK)
	if id, err := InstanceID(context.Background()); err == nil {
		t.Errorf("missing id: got %q, want error", id)
	}
}

func TestAccountID(t *testing.T) {
	serve(t, map[string]string{
		"/dynamic/instance-identity/document": `{"accountId":"123456789012","region":"eu-central-1"}`,
	}, http.StatusOK)
	got, err := AccountID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != "123456789012" {
		t.Errorf("got %q", got)
	}
}

func TestAccountID_Failures(t *testing.T) {
	t.Run("document missing", func(t *testing.T) {
		serve(t, nil, http.StatusOK)
		if got, err := AccountID(context.Background()); err == nil {
			t.Errorf("got %q, want error", got)
		}
	})
	t.Run("document without account", func(t *testing.T) {
		serve(t, map[string]string{"/dynamic/instance-identity/document": `{"region":"eu-central-1"}`}, http.StatusOK)
		if got, err := AccountID(context.Background()); err == nil {
			t.Errorf("got %q, want error", got)
		}
	})
	t.Run("token refused", func(t *testing.T) {
		serve(t, map[string]string{"/dynamic/instance-identity/document": `{"accountId":"123456789012"}`}, http.StatusForbidden)
		if got, err := AccountID(context.Background()); err == nil {
			t.Errorf("got %q, want error", got)
		}
	})
}

// The metadata service is always reached directly. A proxy configured in the
// service's environment must not get to answer for it.
func TestClientUsesNoProxy(t *testing.T) {
	tr, ok := newClient().Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Errorf("transport = %#v, want an *http.Transport with no proxy function", newClient().Transport)
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"accountId":"999999999999"}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/token" {
			_, _ = w.Write([]byte("tok"))
			return
		}
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	prev := base
	base = srv.URL
	t.Cleanup(func() { base = prev })

	if got, err := AccountID(context.Background()); err == nil {
		t.Errorf("got %q, want error", got)
	}
}
