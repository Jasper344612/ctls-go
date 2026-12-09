package tls

import (
	"bytes"
	"ctls/profile/chrome"
	"io"
	"net"
	"sync"
	"testing"
)

type writeCounterConn struct {
	net.Conn
	mu     sync.Mutex
	active bool
	writes int
}

func (c *writeCounterConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.active {
		c.writes++
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *writeCounterConn) startCounting() {
	c.mu.Lock()
	c.writes = 0
	c.active = true
	c.mu.Unlock()
}

func (c *writeCounterConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes
}

func connectKeyUpdatePair(t *testing.T, clientCfg *Config) (*Conn, *Conn, *writeCounterConn) {
	t.Helper()
	cert, pool := testCertificate(t)
	if clientCfg.RootCAs == nil {
		clientCfg.RootCAs = pool
	}
	if clientCfg.ServerName == "" {
		clientCfg.ServerName = testServerName
	}

	cWire, sWire := net.Pipe()
	counter := &writeCounterConn{Conn: cWire}
	client := Client(counter, clientCfg)
	server := Server(sWire, &Config{
		Certificates: []Certificate{cert},
		MinVersion:   VersionTLS13,
		MaxVersion:   VersionTLS13,
	})
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	errCh := make(chan error, 1)
	go func() { errCh <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	counter.startCounting()
	return client, server, counter
}

func TestKeyUpdateDeferredUntilWrite(t *testing.T) {
	client, server, counter := connectKeyUpdatePair(t, &Config{
		ClientProfile: chrome.V133(),
	})

	srvErr := make(chan error, 1)
	go func() {
		if err := server.SendKeyUpdate(true); err != nil {
			srvErr <- err
			return
		}
		_, err := server.Write([]byte("hello"))
		srvErr <- err
	}()

	buf := make([]byte, 5)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("client read hello: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("got %q, want hello", buf)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server send: %v", err)
	}
	if got := counter.count(); got != 0 {
		t.Fatalf("expected 0 writes before client Write (deferred KeyUpdate), got %d", got)
	}

	readErr := make(chan error, 1)
	gotWorld := make([]byte, 5)
	go func() {
		_, err := io.ReadFull(server, gotWorld)
		readErr <- err
	}()

	if _, err := client.Write([]byte("world")); err != nil {
		t.Fatalf("client write world: %v", err)
	}
	if err := <-readErr; err != nil {
		t.Fatalf("server read world: %v", err)
	}
	if string(gotWorld) != "world" {
		t.Fatalf("server got %q, want world", gotWorld)
	}
	// Deferred KeyUpdate(0) record + "world" application data record = 2 writes.
	if got := counter.count(); got != 2 {
		t.Fatalf("expected 2 writes (KeyUpdate + app data), got %d", got)
	}
}

func TestKeyUpdateDeferredCoalescesMultipleRequests(t *testing.T) {
	client, server, counter := connectKeyUpdatePair(t, &Config{
		ClientProfile: chrome.V133(),
	})

	srvErr := make(chan error, 1)
	go func() {
		if err := server.SendKeyUpdate(true); err != nil {
			srvErr <- err
			return
		}
		if err := server.SendKeyUpdate(true); err != nil {
			srvErr <- err
			return
		}
		_, err := server.Write([]byte("ping"))
		srvErr <- err
	}()

	buf := make([]byte, 4)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("client read ping: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server send: %v", err)
	}
	if got := counter.count(); got != 0 {
		t.Fatalf("expected 0 writes before client Write, got %d", got)
	}

	readErr := make(chan error, 1)
	gotReply := make([]byte, 4)
	go func() {
		_, err := io.ReadFull(server, gotReply)
		readErr <- err
	}()

	if _, err := client.Write([]byte("pong")); err != nil {
		t.Fatalf("client write pong: %v", err)
	}
	if err := <-readErr; err != nil {
		t.Fatalf("server read pong: %v", err)
	}
	if !bytes.Equal(gotReply, []byte("pong")) {
		t.Fatalf("server got %q, want pong", gotReply)
	}
	// Multiple KeyUpdate(1) requests coalesce into one KeyUpdate(0) + app data = 2 writes.
	if got := counter.count(); got != 2 {
		t.Fatalf("expected 2 writes (coalesced KeyUpdate + app data), got %d", got)
	}
}

func TestKeyUpdateImmediateByDefault(t *testing.T) {
	client, server, counter := connectKeyUpdatePair(t, &Config{})

	srvErr := make(chan error, 1)
	go func() {
		if err := server.SendKeyUpdate(true); err != nil {
			srvErr <- err
			return
		}
		_, err := server.Write([]byte("ok"))
		srvErr <- err
	}()

	// Drain client's immediate KeyUpdate(0) on the server side so the unbuffered
	// net.Pipe does not block while server.Write waits for client.Read.
	srvReadErr := make(chan error, 1)
	go func() {
		b := make([]byte, 4)
		_, err := io.ReadFull(server, b)
		srvReadErr <- err
	}()

	buf := make([]byte, 2)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("client read ok: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server send: %v", err)
	}
	// Without DeferResponseUntilWrite, Read immediately writes KeyUpdate(0).
	if got := counter.count(); got != 1 {
		t.Fatalf("expected 1 immediate KeyUpdate write during Read, got %d", got)
	}
	if _, err := client.Write([]byte("done")); err != nil {
		t.Fatalf("client write done: %v", err)
	}
	if err := <-srvReadErr; err != nil {
		t.Fatalf("server read done: %v", err)
	}
}
