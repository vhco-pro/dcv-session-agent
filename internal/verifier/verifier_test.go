package verifier

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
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
		"non-sts host (SSRF guard)": "https://evil.example.com/?Action=GetCallerIdentity&Version=2011-06-15",
		"plain http":                "http://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
		"wrong action":              "https://sts.eu-central-1.amazonaws.com/?Action=AssumeRole&Version=2011-06-15",
		"not a url":                 "::::",
		"other aws service":         "https://sts.s3.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
		"other aws service, object": "https://sts.s3.amazonaws.com/reply.xml?Action=GetCallerIdentity&Version=2011-06-15",
		"not a region":              "https://sts.execute-api.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
		"suffix on host":            "https://sts.amazonaws.com.example.com/?Action=GetCallerIdentity&Version=2011-06-15",
		"china host, other region":  "https://sts.eu-west-1.amazonaws.com.cn/?Action=GetCallerIdentity&Version=2011-06-15",
		"path":                      "https://sts.eu-central-1.amazonaws.com/other?Action=GetCallerIdentity&Version=2011-06-15",
		"port":                      "https://sts.eu-central-1.amazonaws.com:8443/?Action=GetCallerIdentity&Version=2011-06-15",
		"user info":                 "https://user@sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
		"fragment":                  "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15#x",
		"two actions":               "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Action=AssumeRole&Version=2011-06-15",
		"no version":                "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Expires=60",
		"other version":             "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2099-01-01",
		"two versions":              "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&Version=2011-06-15",
		"semicolon in query":        "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&x=1;Action=AssumeRole",
		"bad escape in query":       "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&x=%zz",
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

	if arn, err := VerifyToken(context.Background(), srv.Client(), srv.URL+"/?Action=GetCallerIdentity&Version=2011-06-15"); err == nil {
		t.Fatalf("expected rejection, got ARN %q", arn)
	}
}

// The request that is sent is built from the checked parts: root path, same query.
func TestVerifyToken_SendsRootPathAndQuery(t *testing.T) {
	var gotMethod, gotHost, gotPath, gotQuery string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotHost = r.Method, r.Host
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))

	query := "Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Signature=deadbeef"
	if _, err := VerifyToken(context.Background(), srv.Client(), srv.URL+"?"+query); err != nil {
		t.Fatal(err)
	}
	want, _ := url.Parse(srv.URL)
	if gotMethod != http.MethodGet || gotHost != want.Host || gotPath != "/" || gotQuery != query {
		t.Errorf("sent %s %s path %q query %q, want GET %s / %q", gotMethod, gotHost, gotPath, gotQuery, want.Host, query)
	}
}

func TestVerifyToken_STSRejection(t *testing.T) {
	// A well-formed identity document with a non-200 status must still be refused.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))

	token := srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15"
	if arn, err := VerifyToken(context.Background(), srv.Client(), token); err == nil {
		t.Fatalf("expected error when STS returns 403, got ARN %q", arn)
	}
}

func TestHandler_DCVContract(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))
	token := srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15"

	h := NewHandler(srv.Client(), testPolicy(t).Map, nil)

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
			"authenticationToken": {"https://evil.example.com/?Action=GetCallerIdentity&Version=2011-06-15"},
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
		denying := NewHandler(srv.Client(), testPolicy(t).Map, nil)
		denying.Authz = denyAll{}
		rr := postForm(denying, url.Values{"sessionId": {"alice"}, "authenticationToken": {token}})
		if body := rr.Body.String(); !strings.Contains(body, `result="no"`) {
			t.Errorf("got %q, want deny when authz refuses", body)
		}
	})
}

func testPolicy(t *testing.T) identity.Policy {
	t.Helper()
	p, err := identity.NewPolicy("123456789012", "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A valid token for the caller's own session name is still refused when the
// backend does not accept the local account of that name.
func TestHandler_ChecksLocalAccount(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))
	form := url.Values{"sessionId": {"alice"}, "authenticationToken": {srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15"}}

	var asked []string
	h := NewHandler(srv.Client(), testPolicy(t).Map, nil)
	h.Account = func(_ context.Context, user string) error {
		asked = append(asked, user)
		return errors.New("not an account of this agent")
	}
	if body := postForm(h, form).Body.String(); !strings.Contains(body, `result="no"`) {
		t.Errorf("got %q, want deny when the account check fails", body)
	}
	if !slices.Equal(asked, []string{"alice"}) {
		t.Errorf("account check asked for %v, want [alice]", asked)
	}

	h.Account = func(context.Context, string) error { return nil }
	if body := postForm(h, form).Body.String(); !strings.Contains(body, `result="yes"`) {
		t.Errorf("got %q, want allow when the account check passes", body)
	}
}

// A valid token for the caller's own session name is refused when the session
// of that name is not the caller's own.
func TestHandler_ChecksSession(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))
	form := url.Values{"sessionId": {"alice"}, "authenticationToken": {srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15"}}

	var asked []string
	h := NewHandler(srv.Client(), testPolicy(t).Map, nil)
	h.Session = func(_ context.Context, user string) error {
		asked = append(asked, user)
		return errors.New("not this user's session")
	}
	if body := postForm(h, form).Body.String(); !strings.Contains(body, `result="no"`) {
		t.Errorf("got %q, want deny when the session check fails", body)
	}
	if !slices.Equal(asked, []string{"alice"}) {
		t.Errorf("session check asked for %v, want [alice]", asked)
	}

	// Not asked for a session the caller may not reach anyway.
	asked = nil
	other := url.Values{"sessionId": {"bob"}, "authenticationToken": form["authenticationToken"]}
	if body := postForm(h, other).Body.String(); !strings.Contains(body, `result="no"`) || len(asked) != 0 {
		t.Errorf("got %q, asked %v; want deny without a session check", body, asked)
	}

	h.Session = func(context.Context, string) error { return nil }
	if body := postForm(h, form).Body.String(); !strings.Contains(body, `result="yes"`) {
		t.Errorf("got %q, want allow when the session check passes", body)
	}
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
