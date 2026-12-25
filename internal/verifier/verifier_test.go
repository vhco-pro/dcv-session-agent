package verifier

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/vhco-pro/dcv-session-agent/internal/identity"
)

const stsXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/alice@example.com</Arn>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
</GetCallerIdentityResponse>`

// withAllowedHost temporarily points the SSRF allowlist at the test server's
// host so the happy path can exercise re-execution + parsing, while the default
// guard (which only allows real STS endpoints) is restored afterwards.
func withAllowedHost(t *testing.T, host string) {
	t.Helper()
	prev, prevPort := stsHostRE, allowPort
	stsHostRE = regexp.MustCompile("^" + regexp.QuoteMeta(host) + "$")
	allowPort = true // the test server listens on a random port
	t.Cleanup(func() { stsHostRE, allowPort = prev, prevPort })
}

func TestVerifyToken_RejectsNonSTSAndMalformed(t *testing.T) {
	cases := map[string]string{
		"non-sts host (SSRF guard)": "https://evil.example.com/?Action=GetCallerIdentity",
		"plain http":                "http://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity",
		"wrong action":              "https://sts.eu-central-1.amazonaws.com/?Action=AssumeRole",
		"not a url":                 "::::",
		"other aws service":         "https://sts.s3.amazonaws.com/?Action=GetCallerIdentity",
		"other aws service, object": "https://sts.s3.amazonaws.com/reply.xml?Action=GetCallerIdentity",
		"not a region":              "https://sts.execute-api.amazonaws.com/?Action=GetCallerIdentity",
		"suffix on host":            "https://sts.amazonaws.com.example.com/?Action=GetCallerIdentity",
		"china host, other region":  "https://sts.eu-west-1.amazonaws.com.cn/?Action=GetCallerIdentity",
		"path":                      "https://sts.eu-central-1.amazonaws.com/other?Action=GetCallerIdentity",
		"port":                      "https://sts.eu-central-1.amazonaws.com:8443/?Action=GetCallerIdentity",
		"user info":                 "https://user@sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity",
		"fragment":                  "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity#x",
		"two actions":               "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Action=AssumeRole",
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			// Every case must be refused before a request is made.
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				t.Errorf("request sent to %s", r.URL.Host)
				return nil, errors.New("no request expected")
			})}
			if _, err := VerifyToken(context.Background(), client, token); err == nil {
				t.Fatalf("expected rejection for %q, got nil", token)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVerifyToken_HappyPath(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))

	token := srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Signature=deadbeef"
	arn, err := VerifyToken(context.Background(), srv.Client(), token)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(arn, "alice@example.com") {
		t.Errorf("arn = %q, want it to carry the role-session-name", arn)
	}
}

func TestSTSHostPattern(t *testing.T) {
	allowed := []string{
		"sts.amazonaws.com",
		"sts.eu-central-1.amazonaws.com",
		"sts.us-gov-west-1.amazonaws.com",
		"sts.ap-southeast-2.amazonaws.com",
		"sts.cn-north-1.amazonaws.com.cn",
	}
	for _, h := range allowed {
		if !stsHostRE.MatchString(h) {
			t.Errorf("%q should be accepted", h)
		}
	}
	refused := []string{
		"sts.s3.amazonaws.com",
		"sts.s3-accelerate.amazonaws.com",
		"sts.cloudfront.amazonaws.com",
		"sts.eu-central-1.s3.amazonaws.com",
		"sts.amazonaws.com.cn",
		"xsts.amazonaws.com",
		"sts.amazonaws.com.",
	}
	for _, h := range refused {
		if stsHostRE.MatchString(h) {
			t.Errorf("%q should be refused", h)
		}
	}
}

// The reply is only trusted when it is a GetCallerIdentity response document.
func TestVerifyToken_RejectsOtherDocuments(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<ListBucketResult><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/alice</Arn></GetCallerIdentityResult></ListBucketResult>`))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))

	if arn, err := VerifyToken(context.Background(), srv.Client(), srv.URL+"/?Action=GetCallerIdentity"); err == nil {
		t.Fatalf("expected rejection, got ARN %q", arn)
	}
}

// The request that is sent is built from the checked parts: root path, same query.
func TestVerifyToken_SendsRootPathAndQuery(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))

	query := "Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Signature=deadbeef"
	if _, err := VerifyToken(context.Background(), srv.Client(), srv.URL+"?"+query); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/" || gotQuery != query {
		t.Errorf("sent path %q query %q, want / and %q", gotPath, gotQuery, query)
	}
}

func TestVerifyToken_STSRejection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "InvalidClientTokenId", http.StatusForbidden)
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))

	token := srv.URL + "/?Action=GetCallerIdentity"
	if _, err := VerifyToken(context.Background(), srv.Client(), token); err == nil {
		t.Fatal("expected error when STS returns 403")
	}
}

func TestHandler_DCVContract(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))
	token := srv.URL + "/?Action=GetCallerIdentity"

	h := NewHandler(srv.Client(), identity.FromARN, nil)

	t.Run("valid token for own session -> yes", func(t *testing.T) {
		rr := postForm(h, url.Values{
			"sessionId":           {"alice"},
			"authenticationToken": {token},
			"clientAddress":       {"127.0.0.1"},
		})
		if body := rr.Body.String(); !strings.Contains(body, `result="yes"`) || !strings.Contains(body, "<username>alice</username>") {
			t.Errorf("got %q, want allow for alice", body)
		}
	})

	t.Run("valid token but wrong session -> no", func(t *testing.T) {
		rr := postForm(h, url.Values{
			"sessionId":           {"bob"}, // token proves alice
			"authenticationToken": {token},
		})
		if body := rr.Body.String(); !strings.Contains(body, `result="no"`) {
			t.Errorf("got %q, want deny on session mismatch", body)
		}
	})

	t.Run("garbage token -> no", func(t *testing.T) {
		rr := postForm(h, url.Values{
			"sessionId":           {"alice"},
			"authenticationToken": {"https://evil.example.com/?Action=GetCallerIdentity"},
		})
		if body := rr.Body.String(); !strings.Contains(body, `result="no"`) {
			t.Errorf("got %q, want deny", body)
		}
	})

	t.Run("empty sessionId -> no (no-binding bypass closed)", func(t *testing.T) {
		rr := postForm(h, url.Values{"sessionId": {""}, "authenticationToken": {token}})
		if body := rr.Body.String(); !strings.Contains(body, `result="no"`) {
			t.Errorf("got %q, want deny for empty sessionId", body)
		}
	})

	t.Run("valid token but authz denies -> no", func(t *testing.T) {
		denying := NewHandler(srv.Client(), identity.FromARN, nil)
		denying.Authz = denyAll{}
		rr := postForm(denying, url.Values{"sessionId": {"alice"}, "authenticationToken": {token}})
		if body := rr.Body.String(); !strings.Contains(body, `result="no"`) {
			t.Errorf("got %q, want deny when authz refuses", body)
		}
	})
}

// denyAll implements authz.Authorizer and refuses everyone.
type denyAll struct{}

func (denyAll) Allowed(context.Context, string) (bool, error) { return false, nil }

func postForm(h http.Handler, v url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/validate-authentication-token", strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}
