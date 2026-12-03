package main

// Tests for the socket-proxy allowlist and both transport paths.
// NO DOCKER, NO NETWORK TO A REAL DAEMON.
//
// The forward path is exercised against a fake upstream served from a temporary
// unix socket, so "does it forward the allowlisted call correctly" is proven
// without a real daemon. The attach path is exercised against a fake upstream
// that performs a real 101 handshake and then writes frames.
//
// What is NOT proven here: that the real daemon answers these endpoints as
// documented. That remains unmeasured, exactly as STATUS.md says for the whole
// Docker surface.
//
// WHY THE ALLOWLIST TESTS MATTER MORE THAN THE FORWARD TESTS
// A proxy that forwards correctly but permits one extra endpoint is a
// vulnerability; a proxy that refuses one extra endpoint is a bug report. So the
// deny cases are enumerated individually, including the ones that look like
// near-misses of an allowed path.

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// ── allowlist ─────────────────────────────────────────────────────────────

func TestAllowedEndpoints(t *testing.T) {
	id := strings.Repeat("a", 64)
	cases := []struct{ method, path string }{
		{"GET", "/containers/json"},
		{"POST", "/containers/create"},
		{"POST", "/containers/" + id + "/start"},
		{"POST", "/containers/" + id + "/attach"},
		{"POST", "/containers/" + id + "/wait"},
		{"DELETE", "/containers/" + id},
		{"GET", "/images/pi-harness-task%3A1dfb0fd/json"},
	}
	for _, c := range cases {
		if !permitted(c.method, c.path) {
			t.Errorf("expected %s %s to be allowed", c.method, c.path)
		}
	}
}

func TestDeniedEndpoints(t *testing.T) {
	id := strings.Repeat("a", 64)
	cases := []struct{ method, path, why string }{
		// The capabilities D-08 exists to withhold. Each is listed separately so
		// a future allowlist edit that accidentally widens to one of them fails
		// with a name rather than a generic mismatch.
		{"POST", "/containers/" + id + "/exec", "exec is arbitrary command execution in a container"},
		{"POST", "/containers/" + id + "/kill", "kill could abort another task"},
		{"POST", "/containers/prune", "prune deletes containers the gateway does not own"},
		{"POST", "/containers/" + id + "/restart", "restart is not part of the task lifecycle"},
		{"POST", "/volumes/create", "the gateway never creates volumes"},
		{"GET", "/volumes", "volume listing leaks host layout"},
		{"POST", "/networks/create", "the gateway must not create networks"},
		{"POST", "/build", "no image builds through this path"},
		{"GET", "/secrets", "swarm secrets are readable through the daemon"},
		{"GET", "/swarm", "swarm endpoints are out of scope"},
		{"GET", "/info", "reveals host configuration"},
		{"GET", "/version", "not needed; ping uses /containers/json"},
		{"GET", "/_ping", "not needed; ping uses /containers/json"},
		{"GET", "/events", "event stream is not part of this contract"},
		{"POST", "/commit", "would turn a container into an image"},

		// Near-misses of an allowed path. These are the ones a sloppy pattern
		// admits: a prefix match, an unanchored match, or a shortened id.
		{"GET", "/containers/json/extra", "trailing segment must not be ignored"},
		{"GET", "/containers/json/../../_ping", "traversal must not re-address another endpoint"},
		{"POST", "/containers/create/", "trailing slash is not the same path"},
		{"POST", "/containers/" + id + "/start/extra", "trailing segment"},
		{"DELETE", "/containers/" + id + "/exec", "DELETE on a subresource is not the remove endpoint"},
		{"POST", "/containers/" + id, "POST on the bare id is not a permitted method+path"},
		{"DELETE", "/containers/create", "method and path must match the SAME rule"},
		{"GET", "/containers/create", "a create is not readable"},
		{"POST", "/containers/json", "json is not a permitted POST target"},
		{"GET", "/images/../../secrets/json", "traversal out of the images prefix"},
		{"GET", "/images//json", "empty image name"},
		{"GET", "/images/../json", "relative image name"},
	}

	for _, c := range cases {
		if permitted(c.method, c.path) {
			t.Errorf("MUST be refused: %s %s (%s)", c.method, c.path, c.why)
		}
	}
}

func TestNewlineSuffixIsRefused(t *testing.T) {
	// The project has been bitten twice by `$` matching before a trailing
	// newline. `\z` is the Go spelling that does not. If someone "simplifies"
	// these patterns to `$`, this test fails.
	base := "/containers/json"
	if permitted("GET", base) != true {
		t.Fatal("the clean path must be allowed")
	}
	for _, suffix := range []string{"\n", "\r", "\x00"} {
		if permitted("GET", base+suffix) {
			t.Errorf("a path with a trailing %q must be refused", suffix)
		}
	}
}

func TestMethodCaseSensitive(t *testing.T) {
	// "get" is not "GET". A case-insensitive compare would be a bug, not a
	// convenience: the daemon treats them differently.
	if permitted("get", "/containers/json") {
		t.Error("lowercase method must not be permitted")
	}
}

func TestShortAndLongIDs(t *testing.T) {
	// Only a full 64-hex id is allowed. A truncated id works with the daemon and
	// would let a caller address a container the gateway never created if the
	// pattern were loosened.
	if permitted("POST", "/containers/"+strings.Repeat("a", 63)+"/start") {
		t.Error("63-hex id must be refused")
	}
	if permitted("POST", "/containers/"+strings.Repeat("a", 65)+"/start") {
		t.Error("65-hex id must be refused")
	}
	if permitted("POST", "/containers/"+strings.Repeat("A", 64)+"/start") {
		t.Error("uppercase hex must be refused (ids are canonical lowercase)")
	}
}

// ── dispatch: exactly one endpoint is spliced ─────────────────────────────

func TestOnlyAttachIsSpliced(t *testing.T) {
	// The splice is a different transport, not a second door. If attachPath ever
	// widened to a prefix or to another endpoint, this names it.
	id := strings.Repeat("c", 64)
	if !attachPath.MatchString("/containers/" + id + "/attach") {
		t.Error("attach must be spliced")
	}
	for _, p := range []string{
		"/containers/json",
		"/containers/create",
		"/containers/" + id + "/start",
		"/containers/" + id + "/wait",
		"/containers/" + id,
		"/containers/" + id + "/exec",
		"/containers/" + id + "/attach/extra",
		"/containers/" + id + "/attachx",
	} {
		if attachPath.MatchString(p) {
			t.Errorf("%s must NOT be spliced", p)
		}
	}
}

func TestAttachWithoutUpgradeHeaderUsesTheOrdinaryPath(t *testing.T) {
	// A caller who forgot to send Upgrade should get the ordinary forward path
	// and its ordinary behaviour, not a splice attempt that then fails oddly.
	// The fake upstream answers 200, which the forward path returns verbatim.
	sockPath, stop := fakeUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer stop()

	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(string, ...any) {}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/containers/"+strings.Repeat("d", 64)+"/attach", nil)
	// deliberately NO Upgrade header
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected the ordinary path (200), got %d: %s", rec.Code, rec.Body.String())
	}
}

// ── forwarding against a fake upstream ────────────────────────────────────

// fakeUpstream serves a unix socket and records what reached it.
func fakeUpstream(t *testing.T, handler http.Handler) (string, func()) {
	t.Helper()
	dir := t.TempDir()
	sockPath := dir + "/upstream.sock"
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	return sockPath, func() {
		_ = srv.Shutdown(context.Background())
	}
}

func TestForwardPreservesMethodBodyAndQuery(t *testing.T) {
	var got struct {
		method, path, query, ctype, body string
	}
	sockPath, stop := fakeUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method = r.Method
		got.path = r.URL.Path
		got.query = r.URL.RawQuery
		got.ctype = r.Header.Get("Content-Type")
		got.body = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"abc"}`))
	}))
	defer stop()

	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(string, ...any) {}

	req := httptest.NewRequest("POST", "/containers/create?name=pi-task", strings.NewReader(`{"Image":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if got.method != "POST" || got.path != "/containers/create" {
		t.Errorf("method/path not preserved: %s %s", got.method, got.path)
	}
	if got.query != "name=pi-task" {
		t.Errorf("query not preserved: %q", got.query)
	}
	if got.ctype != "application/json" {
		t.Errorf("Content-Type not forwarded: %q", got.ctype)
	}
	// The body must arrive unchanged: the allowlist filters endpoints, and
	// editing the body would be a different (unclaimed) guarantee.
	if got.body != `{"Image":"x"}` {
		t.Errorf("body altered: %q", got.body)
	}
}

func TestDeniedCallNeverReachesUpstream(t *testing.T) {
	reached := false
	sockPath, stop := fakeUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(200)
	}))
	defer stop()

	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(string, ...any) {}

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("POST", "/containers/"+strings.Repeat("a", 64)+"/exec", nil))

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", rec.Code)
	}
	// The important assertion: a refusal is decided BEFORE any upstream contact.
	if reached {
		t.Error("a denied request reached the upstream daemon")
	}
}

func TestRefusalBodyEchoesNothing(t *testing.T) {
	sockPath, stop := fakeUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer stop()

	var logged strings.Builder
	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(format string, args ...any) { logged.WriteString(format) }

	rec := httptest.NewRecorder()
	// A path carrying something that looks like a secret must not come back in
	// the body, and must not be written to the log.
	p.ServeHTTP(rec, httptest.NewRequest("GET", "/secrets/CANARY-VALUE-123", nil))

	if strings.Contains(rec.Body.String(), "CANARY-VALUE-123") {
		t.Error("the refusal body echoed the requested path")
	}
	if strings.Contains(logged.String(), "CANARY-VALUE-123") {
		t.Error("the refusal log echoed the requested path")
	}
}

func TestUpstreamFailureIsNotLeaked(t *testing.T) {
	// Point at a socket that does not exist: every dial fails.
	p := newProxy(t.TempDir()+"/nope.sock", 2*time.Second)
	p.logf = func(string, ...any) {}

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("GET", "/containers/json", nil))

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rec.Code)
	}
	// A transport error can embed the upstream path; the body must be the fixed
	// string only.
	body := rec.Body.String()
	if strings.Contains(body, "nope.sock") {
		t.Errorf("the error body leaked the upstream path: %q", body)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	// Following a redirect would move the request off the allowlisted path AFTER
	// the check, which would make the allowlist advisory.
	forwarded := false
	sockPath, stop := fakeUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			http.Redirect(w, r, "/secrets", http.StatusTemporaryRedirect)
			return
		}
		forwarded = true
		w.WriteHeader(200)
	}))
	defer stop()

	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(string, ...any) {}

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("GET", "/containers/json", nil))

	if forwarded {
		t.Error("a redirect was followed onto a non-allowlisted path")
	}
	if rec.Code != http.StatusTemporaryRedirect {
		t.Errorf("the 3xx should be returned to the caller, got %d", rec.Code)
	}
}

func TestErrKindDoesNotEchoTheError(t *testing.T) {
	// The log line is read by humans and pasted into chats; it must be a category.
	if got := errKind(context.DeadlineExceeded); got != "timeout" {
		t.Errorf("expected timeout, got %q", got)
	}
}

// ── attach splicing ───────────────────────────────────────────────────────

// dupConn is a net.Conn wrapping another, where Close does nothing. It lets a
// test hold a connection open while both splice directions are still reading.
type dupConn struct{ net.Conn }

func (d dupConn) Close() error { return nil }

// fakeAttachUpstream performs a REAL 101 handshake on a unix socket, then runs
// script. It records the request line it saw.
func fakeAttachUpstream(t *testing.T, script func(c net.Conn)) (string, *string, func()) {
	t.Helper()
	dir := t.TempDir()
	sockPath := dir + "/attach.sock"
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	seen := ""
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				mu.Lock()
				seen = strings.TrimRight(line, "\r\n")
				mu.Unlock()
				// consume headers
				for {
					h, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if h == "\r\n" || h == "\n" {
						break
					}
				}
				if _, err := c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")); err != nil {
					return
				}
				script(c)
			}(c)
		}
	}()
	return sockPath, &seen, func() { _ = ln.Close() }
}

// realServer starts a real httptest server whose handler is the proxy, because
// hijacking is impossible through httptest.NewRecorder.
func realServer(t *testing.T, p *proxy) (*httptest.Server, func()) {
	t.Helper()
	srv := httptest.NewServer(p)
	return srv, srv.Close
}

// rawAttach dials the test server as a raw TCP client, sends an Upgrade request,
// and returns the connection positioned just after the 101 headers.
func rawAttach(t *testing.T, serverURL, path string) (net.Conn, *bufio.Reader) {
	t.Helper()
	addr := strings.TrimPrefix(serverURL, "http://")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	req := "POST " + path + " HTTP/1.1\r\n" +
		"Host: docker\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: tcp\r\n" +
		"Content-Length: 0\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.Contains(line, "101") {
		t.Fatalf("expected 101, got %q", line)
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if h == "\r\n" || h == "\n" {
			break
		}
	}
	return c, br
}

func TestAttachSplicesUpstreamToClient(t *testing.T) {
	// The daemon writes a frame immediately after the 101. The client must
	// receive those exact bytes, in order, with nothing swallowed or reordered.
	// This is the assertion that the header reader did not eat the first frame.
	const frame = "\x01\x00\x00\x00\x00\x00\x00\x07PAYLOAD"
	wrote := make(chan struct{})
	sockPath, seen, stop := fakeAttachUpstream(t, func(c net.Conn) {
		_, _ = c.Write([]byte(frame))
		<-wrote
	})
	defer stop()

	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(string, ...any) {}
	ts, tsStop := realServer(t, p)
	defer tsStop()

	id := strings.Repeat("e", 64)
	client, br := rawAttach(t, ts.URL, "/containers/"+id+"/attach")
	defer func() { _ = client.Close() }()

	// The attach endpoint must have reached upstream with the right request line.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if seen != nil && *seen != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("upstream never saw a request")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if want := "POST /containers/" + id + "/attach HTTP/1.1"; *seen != want {
		t.Errorf("upstream saw %q, want %q", *seen, want)
	}

	// And the frame must arrive byte-for-byte.
	got := make([]byte, len(frame))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("reading the frame: %v", err)
	}
	if string(got) != frame {
		t.Errorf("frame altered in transit:\n got %q\nwant %q", got, frame)
	}
	close(wrote)
}

func TestAttachForwardsClientBytesUpstream(t *testing.T) {
	// The other direction: what the gateway writes must reach the daemon raw,
	// with no framing added by us (Docker stdin frames are already framed by the
	// caller).
	const sent = "\x00\x00\x00\x00\x00\x00\x00\x03abc"
	gotUp := make(chan string, 1)
	sockPath, _, stop := fakeAttachUpstream(t, func(c net.Conn) {
		buf := make([]byte, len(sent))
		if _, err := io.ReadFull(c, buf); err != nil {
			gotUp <- "READ-ERROR: " + err.Error()
			return
		}
		gotUp <- string(buf)
	})
	defer stop()

	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(string, ...any) {}
	ts, tsStop := realServer(t, p)
	defer tsStop()

	client, _ := rawAttach(t, ts.URL, "/containers/"+strings.Repeat("f", 64)+"/attach")
	defer func() { _ = client.Close() }()

	if _, err := client.Write([]byte(sent)); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case got := <-gotUp:
		if got != sent {
			t.Errorf("upstream got %q, want %q", got, sent)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream never received the client bytes")
	}
}

func TestAttachUpstreamRefusalIsARealHTTPError(t *testing.T) {
	// If the daemon refuses the upgrade, the client must get a proper HTTP error
	// and NOT a 101. Sending 101 first and then dying is the failure mode this
	// guards: it looks like a network blip instead of a refusal.
	dir := t.TempDir()
	sockPath := dir + "/refuse.sock"
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		br := bufio.NewReader(c)
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if h == "\r\n" || h == "\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"))
	}()

	p := newProxy(sockPath, 5*time.Second)
	p.logf = func(string, ...any) {}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/containers/"+strings.Repeat("a", 64)+"/attach", nil)
	req.Header.Set("Upgrade", "tcp")
	req.Header.Set("Connection", "Upgrade")
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected the upstream status (500), got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "Internal Server Error") {
		t.Error("the upstream body was forwarded; it can name host paths")
	}
}

func TestAttachDialFailureIs502(t *testing.T) {
	p := newProxy(t.TempDir()+"/absent.sock", 2*time.Second)
	p.logf = func(string, ...any) {}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/containers/"+strings.Repeat("a", 64)+"/attach", nil)
	req.Header.Set("Upgrade", "tcp")
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("expected 502, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "absent.sock") {
		t.Error("the error body leaked the upstream path")
	}
}

func TestReadUpgradeHead(t *testing.T) {
	// Direct unit coverage of the header reader, including the bound.
	code, err := readUpgradeHead(bufio.NewReader(strings.NewReader(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tcp\r\n\r\nREST")))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != 101 {
		t.Errorf("expected 101, got %d", code)
	}

	// A status line with no code is malformed, not a zero.
	if _, err := readUpgradeHead(bufio.NewReader(strings.NewReader("garbage\r\n\r\n"))); err == nil {
		t.Error("a malformed status line must be an error")
	}

	// An endless header block must be refused rather than buffered forever.
	endless := "HTTP/1.1 101 OK\r\n" + strings.Repeat("X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", 4000)
	if _, err := readUpgradeHead(bufio.NewReader(strings.NewReader(endless))); err == nil {
		t.Error("an oversized header block must be refused")
	}
}
