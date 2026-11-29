package investigate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPublicOnlyTransportRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("request reached the local server") }))
	defer srv.Close()
	c := &http.Client{Transport: PublicOnlyTransport()}
	_, err := c.Get(srv.URL)
	if err == nil || !errors.Is(err, ErrNotPublic) {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckPublicHost(t *testing.T) {
	for _, h := range []string{"localhost", "127.0.0.1", "10.0.0.5", "169.254.169.254", "[::1]", "metadata.google.internal", "printer.local", "intranet"} {
		if CheckPublicHost(context.Background(), h) == nil {
			t.Errorf("%s allowed", h)
		}
	}
	if err := CheckPublicHost(context.Background(), "8.8.8.8"); err != nil {
		t.Errorf("public IP refused: %v", err)
	}
}
