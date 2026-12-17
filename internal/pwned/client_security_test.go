package pwned

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewClientRejectsInsecureBaseURL(t *testing.T) {
	for _, raw := range []string{
		"http://api.pwnedpasswords.com/range",
		"ftp://example.com/range",
		"https://user:pass@example.com/range",
		"https://example.com/range?x=1",
		"example.com/range",
	} {
		if _, err := NewClient(raw, "agent", time.Second); err == nil {
			t.Fatalf("expected error for base URL %q", raw)
		}
	}
	for _, raw := range []string{
		"https://api.pwnedpasswords.com/range",
		"http://127.0.0.1:8080/range",
		"http://localhost:8080/range",
	} {
		if _, err := NewClient(raw, "agent", time.Second); err != nil {
			t.Fatalf("unexpected error for base URL %q: %v", raw, err)
		}
	}
}

func TestClientRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("A", 4096)))
	}))
	defer server.Close()

	old := maxResponseBytes
	maxResponseBytes = 1024
	defer func() { maxResponseBytes = old }()

	client, err := NewClient(server.URL, "test-agent", time.Second)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := client.IsBreached(context.Background(), "Password123!"); err == nil {
		t.Fatalf("expected error for oversized response")
	}
}
