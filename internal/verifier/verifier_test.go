package verifier

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vhco-pro/dcv-session-agent/internal/identity"
)

const stsXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_x/alice@example.com</Arn>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
</GetCallerIdentityResponse>`

// testWorkstation is the id of the workstation the verifier under test runs on.
const testWorkstation = "i-0123456789abcdef0"

// testNow is the clock every test runs on; the tokens above are signed at it.
var testNow = time.Date(2026, 12, 25, 6, 0, 30, 0, time.UTC)

func init() { now = func() time.Time { return testNow } }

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
		"non-sts host (SSRF guard)": "https://evil.example.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"plain http":                "http://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"wrong action":              "https://sts.eu-central-1.amazonaws.com/?Action=AssumeRole&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"not a url":                 "::::",
		"other aws service":         "https://sts.s3.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"other aws service, object": "https://sts.s3.amazonaws.com/reply.xml?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"not a region":              "https://sts.execute-api.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"suffix on host":            "https://sts.amazonaws.com.example.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"china host, other region":  "https://sts.eu-west-1.amazonaws.com.cn/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"path":                      "https://sts.eu-central-1.amazonaws.com/other?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"port":                      "https://sts.eu-central-1.amazonaws.com:8443/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"user info":                 "https://user@sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"fragment":                  "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation#x",
		"two actions":               "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Action=AssumeRole&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"no version":                "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"other version":             "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2099-01-01&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"two versions":              "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"semicolon in query":        "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&x=1;Action=AssumeRole",
		"bad escape in query":       "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&x=%zz",
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			// Every case must be refused before a request is made.
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				t.Errorf("request sent to %s", r.URL.Host)
				return nil, errors.New("no request expected")
			})}
			if _, err := VerifyToken(context.Background(), client, testWorkstation, token); err == nil {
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

	token := srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&X-Amz-Signature=deadbeef"
	arn, err := VerifyToken(context.Background(), srv.Client(), testWorkstation, token)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(arn, "alice@example.com") {
		t.Errorf("arn = %q, want it to carry the role-session-name", arn)
	}
}

// A token is a short-lived proof: it states its own lifetime, and the verifier
// accepts only a short one that has not run out.
func TestVerifyToken_Lifetime(t *testing.T) {
	const base = "https://sts.eu-central-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
	refused := map[string]string{
		"no expiry":                     base + "&X-Amz-Date=20261225T060000Z&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"no date":                       base + "&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"expiry too long":               base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=301&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"a week":                        base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=604800&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"zero expiry":                   base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=0&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"negative expiry":               base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=-5&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"expiry not a number":           base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=2m&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"two expiries":                  base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"two dates":                     base + "&X-Amz-Date=20261225T060000Z&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"date in another format":        base + "&X-Amz-Date=2026-12-25T06:00:00Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"already expired":               base + "&X-Amz-Date=20261225T055800Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"expired a second ago":          base + "&X-Amz-Date=20261225T055929Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"signed yesterday":              base + "&X-Amz-Date=20261224T060000Z&X-Amz-Expires=300&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"signed far in the future":      base + "&X-Amz-Date=20261225T061000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"at the exact expiry instant":   base + "&X-Amz-Date=20261225T055930Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"a second past the skew":        base + "&X-Amz-Date=20261225T060231Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"expiry that overflows":         base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=9223372036854775807&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"expiry that wraps when scaled": base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=18446744133&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"expiry with a plus sign":       base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=%2B120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"expiry with a leading zero":    base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=0120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"date with fractional seconds":  base + "&X-Amz-Date=20261225T060000.5Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"date in lower case":            base + "&X-Amz-Date=20261225t060000z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"second expiry in another case": base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&x-amz-expires=604800&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"second date in another case":   base + "&X-Amz-Date=20261225T060000Z&x-amz-date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"second action in another case": base + "&action=AssumeRole&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"signature in another case":     base + "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&x-amz-signature=00",
	}
	noRequest := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("request sent to %s", r.URL.Host)
		return nil, errors.New("no request expected")
	})}
	for name, token := range refused {
		t.Run(name+" -> refused before any request", func(t *testing.T) {
			if _, err := VerifyToken(context.Background(), noRequest, testWorkstation, token); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}

	accepted := map[string]string{
		"client default":              "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"longest allowed":             "&X-Amz-Date=20261225T060000Z&X-Amz-Expires=300&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"one second before expiry":    "&X-Amz-Date=20261225T055931Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"one second of lifetime":      "&X-Amz-Date=20261225T060030Z&X-Amz-Expires=1&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"exactly at the allowed skew": "&X-Amz-Date=20261225T060230Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
		"client clock slightly ahead": "&X-Amz-Date=20261225T060100Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation",
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))
	for name, q := range accepted {
		t.Run(name+" -> accepted", func(t *testing.T) {
			if _, err := VerifyToken(context.Background(), srv.Client(), testWorkstation, srv.URL+"/?Action=GetCallerIdentity&Version=2011-06-15"+q); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The token is a credential until it expires. No error the verifier returns,
// and so nothing it logs, may contain it.
func TestVerifyToken_ErrorsDoNotCarryTheToken(t *testing.T) {
	const secret = "SIGNATUREdeadbeefcafef00d"
	good := "Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&X-Amz-Credential=AKIAEXAMPLE&X-Amz-Signature=" + secret
	failing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial tcp: connection refused")
	})}
	tokens := map[string]string{
		"transport failure":  "https://sts.eu-central-1.amazonaws.com/?" + good,
		"unparseable url":    "https://sts.eu-central-1.amazonaws.com/?" + good + "\x7f",
		"bad escape in host": "https://sts.eu-central-1.amazonaws.com%zz/?" + good,
		"wrong host":         "https://example.com/?" + good,
		"wrong scheme":       "http://sts.eu-central-1.amazonaws.com/?" + good,
		"bad query":          "https://sts.eu-central-1.amazonaws.com/?" + good + "&x=%zz",
		"path":               "https://sts.eu-central-1.amazonaws.com/" + secret + "?" + good,
		"user info":          "https://" + secret + "@sts.eu-central-1.amazonaws.com/?" + good,
	}
	for name, token := range tokens {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyToken(context.Background(), failing, testWorkstation, token)
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, part := range []string{secret, "AKIAEXAMPLE", "X-Amz-Signature"} {
				if strings.Contains(err.Error(), part) {
					t.Errorf("error carries %q: %v", part, err)
				}
			}
		})
	}

	// The cause of a transport failure is text this code does not control (a
	// redirect target, a proxy's answer), so it can repeat the token. Only a
	// fixed category may come back, and only that may be logged.
	leaky := map[string]error{
		"cause repeats the token":    errors.New("proxyconnect: bad response for https://sts/?" + good),
		"dial failure":               &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused " + secret)},
		"wrapped deadline":           fmt.Errorf("after %s: %w", secret, context.DeadlineExceeded),
		"wrapped cancellation":       fmt.Errorf("after %s: %w", secret, context.Canceled),
		"timeout that is no context": timeoutErr{secret},
	}
	category := map[string]string{
		"cause repeats the token":    "request failed",
		"dial failure":               "connection failed",
		"wrapped deadline":           "timed out",
		"wrapped cancellation":       "cancelled",
		"timeout that is no context": "timed out",
	}
	for name, cause := range leaky {
		t.Run("cause: "+name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause })}
			token := tokens["transport failure"]

			_, err := VerifyToken(context.Background(), client, testWorkstation, token)
			if err == nil || !strings.Contains(err.Error(), category[name]) {
				t.Fatalf("error = %v, want category %q", err, category[name])
			}
			var logged bytes.Buffer
			h := NewHandler(client, testWorkstation, testPolicy(t).Map, slog.New(slog.NewTextHandler(&logged, nil)))
			body := postForm(h, url.Values{"sessionId": {"alice"}, "authenticationToken": {token}}).Body.String()

			for _, text := range []string{err.Error(), logged.String(), body} {
				for _, part := range []string{secret, "AKIAEXAMPLE", "X-Amz-Signature"} {
					if strings.Contains(text, part) {
						t.Errorf("%q appears in %q", part, text)
					}
				}
			}
			if !strings.Contains(logged.String(), category[name]) {
				t.Errorf("the rejection must be logged with its category, log: %q", logged.String())
			}
			// Callers can still tell a timeout or a cancelled request apart.
			for _, sentinel := range []error{context.DeadlineExceeded, context.Canceled} {
				if errors.Is(cause, sentinel) != errors.Is(err, sentinel) {
					t.Errorf("errors.Is(err, %v) = %v, want %v", sentinel, errors.Is(err, sentinel), errors.Is(cause, sentinel))
				}
			}
		})
	}
}

// timeoutErr is a net.Error that reports a timeout and is not a context error.
type timeoutErr struct{ detail string }

func (e timeoutErr) Error() string   { return "i/o timeout " + e.detail }
func (e timeoutErr) Timeout() bool   { return true }
func (e timeoutErr) Temporary() bool { return false }

// A token is made for one workstation. The client signs a header that names it,
// and the verifier sends that header with its own id, so STS itself refuses a
// token that was made for another workstation.
func TestVerifyToken_BoundToWorkstation(t *testing.T) {
	const signed = "Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120"

	t.Run("sends its own id in the signed header", func(t *testing.T) {
		var got []string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Values("X-Dcv-Workstation")
			_, _ = w.Write([]byte(stsXML))
		}))
		defer srv.Close()
		withAllowedHost(t, mustHost(t, srv.URL))
		token := srv.URL + "/?" + signed + "&X-Amz-SignedHeaders=host%3Bx-dcv-workstation"
		if _, err := VerifyToken(context.Background(), srv.Client(), testWorkstation, token); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, []string{testWorkstation}) {
			t.Errorf("header sent = %v, want [%s]", got, testWorkstation)
		}
	})

	noRequest := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("request sent to %s", r.URL.Host)
		return nil, errors.New("no request expected")
	})}
	const base = "https://sts.eu-central-1.amazonaws.com/?" + signed
	refused := map[string]string{
		"header not signed":                   base + "&X-Amz-SignedHeaders=host",
		"no signed header list":               base,
		"two signed header lists":             base + "&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&X-Amz-SignedHeaders=host",
		"name is only a prefix":               base + "&X-Amz-SignedHeaders=host%3Bx-dcv-workstation-2",
		"name is only a suffix":               base + "&X-Amz-SignedHeaders=host%3Bnot-x-dcv-workstation",
		"name in another case":                base + "&X-Amz-SignedHeaders=host%3BX-Dcv-Workstation",
		"list in the other order":             base + "&X-Amz-SignedHeaders=x-dcv-workstation%3Bhost",
		"second list in another case":         base + "&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&x-amz-signedheaders=host",
		"host not signed":                     base + "&X-Amz-SignedHeaders=x-dcv-workstation",
		"a header the verifier does not send": base + "&X-Amz-SignedHeaders=host%3Bx-dcv-workstation%3Bx-other",
	}
	for name, token := range refused {
		t.Run(name+" -> refused before any request", func(t *testing.T) {
			if _, err := VerifyToken(context.Background(), noRequest, testWorkstation, token); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}

	t.Run("verifier without an id refuses everything", func(t *testing.T) {
		token := base + "&X-Amz-SignedHeaders=host%3Bx-dcv-workstation"
		if _, err := VerifyToken(context.Background(), noRequest, "", token); err == nil {
			t.Fatal("expected rejection")
		}
	})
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

	if arn, err := VerifyToken(context.Background(), srv.Client(), testWorkstation, srv.URL+"/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation"); err == nil {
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

	query := "Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation&X-Amz-Signature=deadbeef"
	if _, err := VerifyToken(context.Background(), srv.Client(), testWorkstation, srv.URL+"?"+query); err != nil {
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

	token := srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation"
	if arn, err := VerifyToken(context.Background(), srv.Client(), testWorkstation, token); err == nil {
		t.Fatalf("expected error when STS returns 403, got ARN %q", arn)
	}
}

func TestHandler_DCVContract(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stsXML))
	}))
	defer srv.Close()
	withAllowedHost(t, mustHost(t, srv.URL))
	token := srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation"

	h := NewHandler(srv.Client(), testWorkstation, testPolicy(t).Map, nil)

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
			"authenticationToken": {"https://evil.example.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation"},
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
		denying := NewHandler(srv.Client(), testWorkstation, testPolicy(t).Map, nil)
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
	form := url.Values{"sessionId": {"alice"}, "authenticationToken": {srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20261225T060000Z&X-Amz-Expires=120&X-Amz-SignedHeaders=host%3Bx-dcv-workstation"}}

	var asked []string
	h := NewHandler(srv.Client(), testWorkstation, testPolicy(t).Map, nil)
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
