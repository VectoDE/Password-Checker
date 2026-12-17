package pwned

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client interacts with the Have I Been Pwned password API using the k-anonymity model.
type Client struct {
	baseURL    string
	httpClient *http.Client
	userAgent  string
	name       string
}

// NewClient constructs a Client with the supplied configuration.
func NewClient(baseURL, userAgent string, timeout time.Duration) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("baseURL cannot be empty")
	}
	if timeout <= 0 {
		return nil, errors.New("timeout must be greater than zero")
	}
	if userAgent == "" {
		return nil, errors.New("userAgent cannot be empty")
	}

	trimmedBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if err := validateBaseURL(trimmedBase); err != nil {
		return nil, err
	}

	return &Client{
		baseURL: trimmedBase,
		httpClient: &http.Client{
			Timeout: timeout,
		},
		userAgent: userAgent,
		name:      "Have I Been Pwned",
	}, nil
}

// IsBreached determines if the password has been exposed in known data breaches.
func (c *Client) IsBreached(ctx context.Context, password string) (bool, error) {
	if password == "" {
		return false, errors.New("password must not be empty")
	}

	hash := sha1.Sum([]byte(password))
	hexHash := strings.ToUpper(hex.EncodeToString(hash[:]))
	prefix := hexHash[:5]
	suffix := hexHash[5:]

	url := fmt.Sprintf("%s/%s", c.baseURL, prefix)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return false, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to query hibp api: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return false, fmt.Errorf("hibp rate limit exceeded: %s", resp.Status)
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("unexpected hibp response: %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return false, fmt.Errorf("failed to read hibp response: %w", err)
	}
	if int64(len(body)) > maxResponseBytes {
		return false, fmt.Errorf("hibp response exceeds %d bytes", maxResponseBytes)
	}

	for _, line := range strings.Split(string(body), "\n") {
		candidate, _, _ := strings.Cut(strings.TrimSpace(line), ":")
		if strings.EqualFold(candidate, suffix) {
			return true, nil
		}
	}

	return false, nil
}

// Name returns the human-friendly identifier of the breach provider.
func (c *Client) Name() string {
	return c.name
}

// maxResponseBytes bounds the HIBP range response (including padding) so a
// malicious or broken endpoint cannot exhaust memory. It is a variable so
// tests can lower it.
var maxResponseBytes int64 = 8 << 20

// validateBaseURL requires HTTPS so the hash prefix is never sent in plain
// text. Plain HTTP is only allowed for loopback endpoints (local testing).
// URLs with credentials, query strings or fragments are rejected.
func validateBaseURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid baseURL: %w", err)
	}
	if parsed.Host == "" {
		return errors.New("baseURL must contain a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("baseURL must not contain credentials, query or fragment")
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(parsed.Hostname()) {
			return nil
		}
		return errors.New("baseURL must use https (http is only allowed for loopback)")
	default:
		return fmt.Errorf("baseURL scheme %q is not allowed, use https", parsed.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
