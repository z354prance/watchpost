// Package cache is a tiny, dependency-free client for the Vibe Dragonfly
// (Redis-compatible) add-on. Watchpost treats the cache as disposable: every
// call is best-effort and falls back to process memory when REDIS_URL is unset
// or the cache is unreachable. Nothing durable is kept here.
package cache

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Cache struct {
	addr     string
	password string
	user     string
	db       int
	useTLS   bool

	mu   sync.Mutex
	conn net.Conn
	rd   *bufio.Reader
	down time.Time

	memMu sync.Mutex
	mem   map[string]memItem
}

type memItem struct {
	val     string
	expires time.Time
}

// New parses redis:// or rediss:// URLs. An empty URL gives a memory-only cache.
func New(raw string) *Cache {
	c := &Cache{mem: map[string]memItem{}}
	if raw == "" {
		return c
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") {
		return c
	}
	c.addr = u.Host
	if u.Port() == "" {
		c.addr = net.JoinHostPort(u.Hostname(), "6379")
	}
	c.useTLS = u.Scheme == "rediss"
	if u.User != nil {
		c.user = u.User.Username()
		c.password, _ = u.User.Password()
	}
	if p := strings.Trim(u.Path, "/"); p != "" {
		c.db, _ = strconv.Atoi(p)
	}
	return c
}

func (c *Cache) Remote() bool { return c.addr != "" }

// Healthy reports whether the remote cache answered recently.
func (c *Cache) Healthy(ctx context.Context) bool {
	if !c.Remote() {
		return false
	}
	_, err := c.do(ctx, "PING")
	return err == nil
}

func (c *Cache) Get(ctx context.Context, key string) (string, bool) {
	if v, err := c.do(ctx, "GET", key); err == nil {
		if s, ok := v.(string); ok {
			return s, true
		}
		return "", false
	} else if !errors.Is(err, errUnavailable) {
		return "", false
	}
	c.memMu.Lock()
	defer c.memMu.Unlock()
	it, ok := c.mem[key]
	if !ok || time.Now().After(it.expires) {
		delete(c.mem, key)
		return "", false
	}
	return it.val, true
}

func (c *Cache) Set(ctx context.Context, key, val string, ttl time.Duration) {
	if _, err := c.do(ctx, "SET", key, val, "EX", strconv.Itoa(int(ttl.Seconds()))); err == nil {
		return
	}
	c.memMu.Lock()
	defer c.memMu.Unlock()
	if len(c.mem) > 5000 {
		c.mem = map[string]memItem{}
	}
	c.mem[key] = memItem{val: val, expires: time.Now().Add(ttl)}
}

// Allow is a fixed-window rate limit: at most limit calls per window for key.
// When neither the cache nor memory can decide, it allows the call.
func (c *Cache) Allow(ctx context.Context, key string, limit int, window time.Duration) bool {
	k := fmt.Sprintf("rl:%s:%d", key, time.Now().Unix()/int64(window.Seconds()))
	if v, err := c.do(ctx, "INCR", k); err == nil {
		n, _ := v.(int64)
		if n == 1 {
			c.do(ctx, "EXPIRE", k, strconv.Itoa(int(window.Seconds())+1))
		}
		return n <= int64(limit)
	}
	c.memMu.Lock()
	defer c.memMu.Unlock()
	it := c.mem[k]
	n, _ := strconv.Atoi(it.val)
	n++
	c.mem[k] = memItem{val: strconv.Itoa(n), expires: time.Now().Add(window + time.Second)}
	return n <= limit
}

var errUnavailable = errors.New("cache unavailable")

func (c *Cache) do(ctx context.Context, args ...string) (any, error) {
	if !c.Remote() {
		return nil, errUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.down.IsZero() && time.Since(c.down) < 15*time.Second {
		return nil, errUnavailable
	}
	if c.conn == nil {
		if err := c.connect(ctx); err != nil {
			c.down = time.Now()
			return nil, errUnavailable
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.conn.SetDeadline(deadline)
	v, err := c.roundTrip(args)
	if err != nil {
		var re respError
		if errors.As(err, &re) {
			return nil, err
		}
		c.conn.Close()
		c.conn = nil
		c.down = time.Now()
		return nil, errUnavailable
	}
	c.down = time.Time{}
	return v, nil
}

func (c *Cache) connect(ctx context.Context) error {
	d := net.Dialer{Timeout: 2 * time.Second}
	var conn net.Conn
	var err error
	if c.useTLS {
		host, _, _ := net.SplitHostPort(c.addr)
		conn, err = (&tls.Dialer{NetDialer: &d, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", c.addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", c.addr)
	}
	if err != nil {
		return err
	}
	c.conn, c.rd = conn, bufio.NewReader(conn)
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if c.password != "" {
		args := []string{"AUTH", c.password}
		if c.user != "" && c.user != "default" {
			args = []string{"AUTH", c.user, c.password}
		}
		if _, err := c.roundTrip(args); err != nil {
			conn.Close()
			c.conn = nil
			return err
		}
	}
	if c.db != 0 {
		if _, err := c.roundTrip([]string{"SELECT", strconv.Itoa(c.db)}); err != nil {
			conn.Close()
			c.conn = nil
			return err
		}
	}
	return nil
}

type respError string

func (e respError) Error() string { return "cache: " + string(e) }

func (c *Cache) roundTrip(args []string) (any, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := c.conn.Write([]byte(b.String())); err != nil {
		return nil, err
	}
	return c.read()
}

func (c *Cache) read() (any, error) {
	line, err := c.rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, errors.New("empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, respError(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		if n > 8<<20 {
			return nil, errors.New("reply too large")
		}
		buf := make([]byte, n+2)
		if _, err := ioReadFull(c.rd, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n > 1000 {
			return nil, errors.New("bad array")
		}
		out := make([]any, 0, max(n, 0))
		for i := 0; i < n; i++ {
			v, err := c.read()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	return nil, errors.New("unknown reply type")
}

func ioReadFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
