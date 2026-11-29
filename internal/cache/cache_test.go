package cache

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestMemoryFallback(t *testing.T) {
	c := New("")
	ctx := context.Background()
	c.Set(ctx, "k", "v", time.Minute)
	if v, ok := c.Get(ctx, "k"); !ok || v != "v" {
		t.Fatal("memory get failed")
	}
	for i := 0; i < 3; i++ {
		if !c.Allow(ctx, "x", 3, time.Minute) {
			t.Fatal("blocked too early")
		}
	}
	if c.Allow(ctx, "x", 3, time.Minute) {
		t.Fatal("limit not enforced")
	}
}

func TestUnreachableFallsBack(t *testing.T) {
	c := New("redis://127.0.0.1:1")
	ctx := context.Background()
	c.Set(ctx, "k", "v", time.Minute)
	if v, ok := c.Get(ctx, "k"); !ok || v != "v" {
		t.Fatal("did not fall back to memory")
	}
	if c.Healthy(ctx) {
		t.Fatal("reported healthy")
	}
}

// Runs against a real Redis/Dragonfly when WATCHPOST_TEST_REDIS is set.
func TestRemote(t *testing.T) {
	url := os.Getenv("WATCHPOST_TEST_REDIS")
	if url == "" {
		t.Skip("WATCHPOST_TEST_REDIS not set")
	}
	c := New(url)
	ctx := context.Background()
	if !c.Healthy(ctx) {
		t.Fatal("not healthy")
	}
	key := "wp-test-" + time.Now().Format("150405.000")
	c.Set(ctx, key, "hello world", time.Minute)
	if v, ok := c.Get(ctx, key); !ok || v != "hello world" {
		t.Fatalf("get %q %v", v, ok)
	}
	if _, ok := c.Get(ctx, key+"-missing"); ok {
		t.Fatal("missing key found")
	}
	n := 0
	for i := 0; i < 5; i++ {
		if c.Allow(ctx, key, 3, time.Minute) {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("allowed %d", n)
	}
	// A second client sees the same counter (shared across replicas).
	if New(url).Allow(ctx, key, 3, time.Minute) {
		t.Fatal("second client not limited")
	}
}
