// Package imds reads facts about the EC2 instance the agent runs on from the
// instance metadata service (IMDSv2).
package imds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// base is the metadata endpoint; tests point it at a local server.
var base = "http://169.254.169.254/latest"

const maxBody = 64 << 10

// Instance returns the id and region of this instance.
func Instance(ctx context.Context) (instanceID, region string, err error) {
	client, token, err := session(ctx)
	if err != nil {
		return "", "", err
	}
	if instanceID, err = get(ctx, client, token, "/meta-data/instance-id"); err != nil {
		return "", "", err
	}
	if region, err = get(ctx, client, token, "/meta-data/placement/region"); err != nil {
		return "", "", err
	}
	return instanceID, region, nil
}

// AccountID returns the AWS account this instance belongs to, from the instance
// identity document.
func AccountID(ctx context.Context) (string, error) {
	client, token, err := session(ctx)
	if err != nil {
		return "", err
	}
	doc, err := get(ctx, client, token, "/dynamic/instance-identity/document")
	if err != nil {
		return "", err
	}
	var out struct {
		AccountID string `json:"accountId"`
	}
	if err := json.Unmarshal([]byte(doc), &out); err != nil || out.AccountID == "" {
		return "", fmt.Errorf("imds: no accountId in the instance identity document")
	}
	return out.AccountID, nil
}

func session(ctx context.Context) (*http.Client, string, error) {
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/api/token", nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("imds token request returned %d", resp.StatusCode)
	}
	return client, strings.TrimSpace(string(b)), nil
}

func get(ctx context.Context, client *http.Client, token, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-aws-ec2-metadata-token", token)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("imds %s returned %d", path, resp.StatusCode)
	}
	return strings.TrimSpace(string(b)), nil
}
