// Package verifier implements the Amazon DCV external auth-token-verifier
// contract for the DIY (no-broker) path.
//
// The connection token handed over by the client is a presigned
// sts:GetCallerIdentity request (the Vault / aws-iam-authenticator pattern).
// The verifier proves the caller's identity by re-executing that request against
// AWS STS and reading back the verified ARN — there is no shared secret, and the
// proof is the same AWS credential the SSM tunnel already required.
//
// DCV contract (https://docs.aws.amazon.com/dcv/latest/adminguide/external-authentication.html):
//
//	request  : HTTP POST, form-encoded: sessionId, authenticationToken, clientAddress
//	response : 200, XML  <auth result="yes"><username>NAME</username></auth>
//	                  or <auth result="no"><message>WHY</message></auth>
package verifier

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vhco-pro/dcv-session-agent/internal/authz"
)

// stsHostRE matches the STS endpoints and nothing else: the global endpoint, a
// regional one (sts.<region>.amazonaws.com) and the China regional form. The
// verifier must never run an arbitrary URL supplied as a "token"; that would be
// an SSRF primitive against anything the host can reach, and any other host
// under amazonaws.com is a different service. This is the gate that makes
// "execute the token" safe.
var stsHostRE = regexp.MustCompile(
	`^sts(\.[a-z]{2}(-[a-z]+)+-[0-9]+)?\.amazonaws\.com$|^sts\.cn-[a-z]+-[0-9]+\.amazonaws\.com\.cn$`)

// now is the clock; tests replace it.
var now = time.Now

// allowPort lets tests point the verifier at a local server on a random port.
var allowPort = false

// maxBody caps how much of the STS response we read.
const maxBody = 64 << 10

type getCallerIdentityResponse struct {
	XMLName xml.Name `xml:"GetCallerIdentityResponse"`
	Arn     string   `xml:"GetCallerIdentityResult>Arn"`
}

// MapIdentity turns a verified caller ARN into the Linux username that owns the
// session. It mirrors the client's rule (see package identity).
type MapIdentity func(arn string) (string, error)

// WorkstationHeader is the request header that names the workstation a token
// was made for. The client includes it in the signature; the verifier sends it
// with its own id. STS checks the signature over the header as sent, so a token
// made for another workstation fails there.
const WorkstationHeader = "x-dcv-workstation"

// MaxTokenLifetime is the longest validity a token may state for itself.
const MaxTokenLifetime = 5 * time.Minute

// clockSkew is how far ahead of this host's clock a signing time may be.
const clockSkew = 2 * time.Minute

// VerifyToken validates a presigned-GetCallerIdentity token and returns the
// verified caller ARN. workstation is the id of the host the verifier runs on.
//
// Before making any request it enforces that the token is an HTTPS URL for the
// root path of an STS endpoint with the single action GetCallerIdentity, that
// it states a lifetime of at most MaxTokenLifetime that has not run out, and
// that its signature covers the host and WorkstationHeader and nothing else.
// The request it sends is built from those checked parts.
//
// The token is a credential until it expires, so no error returned here
// contains it or any part of it.
func VerifyToken(ctx context.Context, client *http.Client, workstation, token string) (string, error) {
	if workstation == "" {
		return "", fmt.Errorf("the verifier does not know its workstation id")
	}
	u, err := url.Parse(token)
	if err != nil {
		return "", fmt.Errorf("token is not a URL")
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("token must be https")
	}
	// Host is case-insensitive (DNS); lowercase before matching the STS allowlist.
	host := strings.ToLower(u.Hostname())
	if !stsHostRE.MatchString(host) {
		return "", fmt.Errorf("token endpoint is not an STS host")
	}
	if u.User != nil || u.Opaque != "" || u.Fragment != "" || (u.Port() != "" && !allowPort) {
		return "", fmt.Errorf("token URL has parts an STS request does not have")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("token path is not the STS root")
	}
	// Parse strictly: the query is sent as given, so a part this check cannot
	// read must not be there.
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("token query cannot be parsed")
	}
	// The parameters this check reads are matched by exact name. STS may read
	// names without regard to case, so the same name in another spelling would
	// be a second value this check never saw.
	for name := range q {
		if canonical, ok := checkedParams[strings.ToLower(name)]; ok && name != canonical {
			return "", fmt.Errorf("token carries a checked parameter under another spelling")
		}
	}
	if a := q["Action"]; len(a) != 1 || a[0] != "GetCallerIdentity" {
		return "", fmt.Errorf("token action is not GetCallerIdentity")
	}
	if v := q["Version"]; len(v) != 1 || v[0] != "2011-06-15" {
		return "", fmt.Errorf("token version is not 2011-06-15")
	}

	if err := checkLifetime(q); err != nil {
		return "", err
	}
	// The signature must cover exactly the two headers the request will carry.
	if h := q["X-Amz-SignedHeaders"]; len(h) != 1 || h[0] != "host;"+WorkstationHeader {
		return "", fmt.Errorf("token is not signed for a workstation")
	}

	target := url.URL{Scheme: "https", Host: host, Path: "/", RawQuery: u.RawQuery}
	if p := u.Port(); p != "" {
		target.Host = host + ":" + p
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return "", fmt.Errorf("token cannot be sent as a request")
	}
	req.Header.Set(WorkstationHeader, workstation)
	resp, err := client.Do(req)
	if err != nil {
		return "", requestError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("STS rejected the token (status %d)", resp.StatusCode)
	}
	var out getCallerIdentityResponse
	if err := xml.Unmarshal(body, &out); err != nil || out.Arn == "" {
		return "", fmt.Errorf("could not parse a caller ARN from the STS response")
	}
	return out.Arn, nil
}

// checkedParams are the query parameters VerifyToken reads or that carry the
// signature, by lowercase name, with the one spelling that is accepted.
var checkedParams = map[string]string{
	"action":               "Action",
	"version":              "Version",
	"x-amz-algorithm":      "X-Amz-Algorithm",
	"x-amz-credential":     "X-Amz-Credential",
	"x-amz-date":           "X-Amz-Date",
	"x-amz-expires":        "X-Amz-Expires",
	"x-amz-security-token": "X-Amz-Security-Token",
	"x-amz-signature":      "X-Amz-Signature",
	"x-amz-signedheaders":  "X-Amz-SignedHeaders",
}

// requestError turns a failed request into an error that names a fixed category
// and nothing else. The cause is not included: an *url.Error prints the request
// URL, which is the token, and the text under it (a redirect target, a proxy's
// answer) is not ours to vouch for. A timeout or cancellation still matches
// errors.Is against the context errors.
func requestError(err error) error {
	var netErr net.Error
	var opErr *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("re-executing token was cancelled: %w", context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("re-executing token timed out: %w", context.DeadlineExceeded)
	case errors.As(err, &netErr) && netErr.Timeout():
		return errors.New("re-executing token timed out")
	case errors.As(err, &opErr):
		return errors.New("re-executing token: connection failed")
	default:
		return errors.New("re-executing token: request failed")
	}
}

var (
	digits    = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)
	timestamp = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
)

// checkLifetime requires one X-Amz-Date and one X-Amz-Expires in the exact form
// a SigV4 presigner writes them, a lifetime from one second to
// MaxTokenLifetime, and a signing time that is not more than clockSkew ahead of
// this host's clock. The token is refused from the instant its lifetime ends.
func checkLifetime(q url.Values) error {
	dates, expires := q["X-Amz-Date"], q["X-Amz-Expires"]
	if len(dates) != 1 || len(expires) != 1 {
		return fmt.Errorf("token does not state one signing time and one lifetime")
	}
	// At most three digits, so the number is small before it is multiplied.
	maxSeconds := int(MaxTokenLifetime / time.Second)
	seconds, err := strconv.Atoi(expires[0])
	if !digits.MatchString(expires[0]) || err != nil || seconds < 1 || seconds > maxSeconds {
		return fmt.Errorf("token lifetime is not between 1 and %d seconds", maxSeconds)
	}
	if !timestamp.MatchString(dates[0]) {
		return fmt.Errorf("token signing time cannot be read")
	}
	signed, err := time.Parse("20060102T150405Z", dates[0])
	if err != nil {
		return fmt.Errorf("token signing time cannot be read")
	}
	t := now()
	if signed.After(t.Add(clockSkew)) {
		return fmt.Errorf("token signing time is in the future")
	}
	if !t.Before(signed.Add(time.Duration(seconds) * time.Second)) {
		return fmt.Errorf("token has expired")
	}
	return nil
}

// Handler implements the DCV auth-token-verifier HTTP endpoint.
type Handler struct {
	Client *http.Client
	// Workstation is the id of this host, which tokens must be made for.
	Workstation string
	Map         MapIdentity
	Authz       authz.Authorizer // nil => allow any validated identity
	// Account reports whether the provisioning backend accepts the local account
	// of a mapped user as it is (session.Provisioner.CheckUser). nil => not asked.
	Account func(ctx context.Context, username string) error
	Log     *slog.Logger
}

// NoRedirectClient returns an http.Client that NEVER follows redirects — the
// token verifier re-executes a client-supplied URL, so following a 30x to an
// unvalidated host would be an SSRF primitive. The STS host allowlist is only
// checked on the first hop, so redirects must be refused outright.
func NoRedirectClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// NewHandler builds a verifier Handler. A nil client uses a no-redirect client
// and a nil logger discards logs.
func NewHandler(client *http.Client, workstation string, m MapIdentity, log *slog.Logger) *Handler {
	if client == nil {
		client = NoRedirectClient(10 * time.Second)
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Handler{Client: client, Workstation: workstation, Map: m, Log: log}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeDeny(w, "malformed request")
		return
	}
	sessionID := r.PostForm.Get("sessionId")
	token := r.PostForm.Get("authenticationToken")

	arn, err := VerifyToken(r.Context(), h.Client, h.Workstation, token)
	if err != nil {
		h.Log.Warn("token rejected", "sessionId", sessionID, "err", err)
		writeDeny(w, "invalid token")
		return
	}
	user, err := h.Map(arn)
	if err != nil {
		h.Log.Warn("identity mapping failed", "arn", arn, "err", err)
		writeDeny(w, "identity not mappable")
		return
	}
	if h.Authz != nil {
		if ok, err := h.Authz.Allowed(r.Context(), user); err != nil || !ok {
			h.Log.Warn("authorization denied", "user", user, "err", err)
			writeDeny(w, "not authorized for this workstation")
			return
		}
	}
	if h.Account != nil {
		if err := h.Account(r.Context(), user); err != nil {
			h.Log.Warn("local account refused", "user", user, "err", err)
			writeDeny(w, "not authorized for this workstation")
			return
		}
	}
	// The session is named after its owner, so a verified identity may only reach
	// its own session. Require an exact match — an empty sessionId (which the DCV
	// contract always supplies) is therefore denied, closing the catch-all path to
	// a no-session-binding bypass.
	if sessionID != user {
		h.Log.Warn("identity/session mismatch", "user", user, "sessionId", sessionID)
		writeDeny(w, "not authorized for this session")
		return
	}
	h.Log.Info("token accepted", "user", user, "sessionId", sessionID)
	writeAllow(w, user)
}

func writeAllow(w http.ResponseWriter, username string) {
	writeXML(w, getCallerIdentityAuth{Result: "yes", Username: username})
}

func writeDeny(w http.ResponseWriter, message string) {
	writeXML(w, getCallerIdentityAuth{Result: "no", Message: message})
}

type getCallerIdentityAuth struct {
	XMLName  xml.Name `xml:"auth"`
	Result   string   `xml:"result,attr"`
	Username string   `xml:"username,omitempty"`
	Message  string   `xml:"message,omitempty"`
}

func writeXML(w http.ResponseWriter, a getCallerIdentityAuth) {
	w.Header().Set("Content-Type", "text/xml")
	_ = xml.NewEncoder(w).Encode(a)
}
