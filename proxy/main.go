// Command socket-proxy is the gateway's Docker access path (D-08).
//
// WHY THIS EXISTS AT ALL
// ----------------------
// The gateway needs to create, start, attach to, wait on and remove containers,
// and to inspect an image. It must NOT be able to do anything else: no exec, no
// kill, no prune, no volume deletion, no network creation. Mounting the real
// /var/run/docker.sock into it would grant all of that plus the ability to create
// a privileged container. This proxy is the boundary.
//
// WHY HAND-WRITTEN RATHER THAN A THIRD-PARTY IMAGE
// ------------------------------------------------
// Two maintained proxies were evaluated:
//
//   - wollomatic/socket-proxy - Go, scratch base, non-root, regex method+path
//     allowlist. The best functional fit. Rejected on supply chain: one
//     maintainer, and this sits directly in front of the Docker daemon.
//   - linuxserver/socket-proxy - a Tecnativa fork, org-maintained. Rejected on
//     capability: its flags are coarse groups, so enabling container creation
//     means `POST=1`, which also enables `/containers/{id}/exec`. Handing over
//     exec is precisely the capability D-08 exists to withhold.
//
// "Nobody has exec" is the whole point, and neither off-the-shelf option gives
// both that and a maintainer you do not have to trust. So this is ~350 lines
// whose entire behaviour is the table below.
//
// THE COMPLETE ALLOWLIST - THERE IS NO FALLTHROUGH
// -----------------------------------------------
//
//	GET    /containers/json
//	POST   /containers/create
//	POST   /containers/{64-hex}/start
//	POST   /containers/{64-hex}/attach
//	POST   /containers/{64-hex}/wait
//	DELETE /containers/{64-hex}
//	GET    /images/{name}/json
//
// Anything else is refused. `_ping`, `/version`, `/exec`, `/kill`, `/prune`,
// `/volumes`, `/networks`, `/build`, `/secrets`, `/swarm` are all absent, and
// absence is what enforces it - there is no "deny list" to drift out of date.
//
// TWO TRANSPORT PATHS, ONE ALLOWLIST
// ----------------------------------
// Six of the seven endpoints are ordinary request/response and go through
// `forward()`. `/containers/{id}/attach` is an HTTP Upgrade: the daemon replies
// 101 and the connection becomes a raw duplex byte stream. `http.Client` cannot
// hand a hijacked connection back to the caller, so that one endpoint is spliced
// by `serveAttach()` instead.
//
// The allowlist is still checked FIRST, in `ServeHTTP`, before either path is
// chosen. The splice is a different transport for one already-permitted endpoint,
// not a second door.
//
// WHAT THIS DOES NOT DEFEND AGAINST, STATED PLAINLY
// -------------------------------------------------
// A proxy filters ENDPOINTS, NEVER REQUEST BODIES (D-08's honest limitation, and
// it is still true here). Any process that can reach this socket can
// `POST /containers/create` with `"Privileged": true`, or with the host root
// filesystem mounted. The body is forwarded untouched.
//
// Therefore this proxy is DEFENCE IN DEPTH, not the primary control. The primary
// control is D-07: gateway/template.py builds the create request from constants,
// so no model input can reach a Docker field. This proxy's job is to bound the
// damage if that ever stops being true - it removes exec, prune, volumes and the
// rest, but it cannot make /containers/create safe on its own.
//
// With rootless dockerd unavailable (confirmed for this host), a full gateway
// compromise therefore remains a full daemon compromise via a crafted create
// body. That residual is recorded in DECISIONS/SYS, not hidden.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// containerID is a full 64-character lowercase hex id.
//
// `\z` (not `$`) is the Go equivalent of the project's repeated `\Z`-not-`$`
// correction: `$` can match before a trailing newline, which would let a
// newline into a path that is then forwarded upstream. Anchored both ends, and
// the character class is explicit rather than `\w` so nothing unicode slips in.
var containerID = `[0-9a-f]{64}`

// imageName is URL-escaped by the gateway before it is sent (docker_client
// quotes with safe=""), so a name arrives as one path segment with `%` escapes.
//
// Restricted to the characters a registry reference can contain plus percent
// escapes. Deliberately does NOT allow free text such as spaces, `..`, or a raw
// `/`: an unescaped slash would turn one segment into a path and could address a
// different endpoint entirely.
var imageName = `[A-Za-z0-9][A-Za-z0-9._%:@-]*`

// attachPath matches the ONE endpoint that must be spliced rather than
// forwarded. Kept as its own pattern so the dispatch test can assert it names
// exactly the attach endpoint and nothing else.
var attachPath = regexp.MustCompile(`^/containers/` + containerID + `/attach\z`)

// rule is one permitted method+path pair.
type rule struct {
	method  string
	pattern *regexp.Regexp
}

// allowlist is the ENTIRE routing table. Order is irrelevant: every rule is
// checked and the request passes only if one matches exactly.
//
// Compiled once at start-up so a malformed pattern is a crash rather than a
// runtime surprise that silently stops matching.
var allowlist = []rule{
	{"GET", regexp.MustCompile(`^/containers/json\z`)},
	{"POST", regexp.MustCompile(`^/containers/create\z`)},
	{"POST", regexp.MustCompile(`^/containers/` + containerID + `/start\z`)},
	{"POST", regexp.MustCompile(`^/containers/` + containerID + `/attach\z`)},
	{"POST", regexp.MustCompile(`^/containers/` + containerID + `/wait\z`)},
	{"DELETE", regexp.MustCompile(`^/containers/` + containerID + `\z`)},
	{"GET", regexp.MustCompile(`^/images/` + imageName + `/json\z`)},
}

// permitted reports whether this method+path is on the allowlist.
//
// Both the METHOD and the PATH must match one rule. Checking them separately
// would allow e.g. `DELETE /containers/create`, which is not a thing the Docker
// API defines but is exactly the kind of pair a split check gets wrong.
func permitted(method, path string) bool {
	for _, r := range allowlist {
		if r.method == method && r.pattern.MatchString(path) {
			return true
		}
	}
	return false
}

// proxy forwards permitted requests to the Docker socket.
type proxy struct {
	upstream string
	client   *http.Client
	// logf is injected so tests can assert nothing sensitive is logged.
	logf func(string, ...any)
	// dial is injected so tests can substitute a connection whose timing they
	// control. Production leaves it nil and net.DialTimeout is used.
	dial func(network, addr string, timeout time.Duration) (net.Conn, error)
}

func newProxy(upstream string, timeout time.Duration) *proxy {
	return &proxy{
		upstream: upstream,
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", upstream)
				},
				// No proxy-from-environment, no TLS: this is a unix socket.
				Proxy: nil,
			},
			// Do NOT follow redirects. A redirect would move the request off the
			// allowlisted path after the check, which would make the allowlist
			// advisory. Returning the 3xx to the caller is honest.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logf: log.Printf,
	}
}

func (p *proxy) dialUpstream(timeout time.Duration) (net.Conn, error) {
	if p.dial != nil {
		return p.dial("unix", p.upstream, timeout)
	}
	return net.DialTimeout("unix", p.upstream, timeout)
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// THE ALLOWLIST IS CHECKED FIRST, FOR BOTH TRANSPORT PATHS. Dispatching on
	// attach before this would be a second door with its own rules.
	if !permitted(r.Method, path) {
		// 403 with a fixed body. The requested path is NOT echoed: it originates
		// upstream of the gateway, and a log line is where it would live forever.
		p.logf("refused %s (endpoint not allowlisted)", r.Method)
		http.Error(w, "forbidden: endpoint not allowlisted", http.StatusForbidden)
		return
	}

	// attach is an HTTP Upgrade and cannot go through http.Client. Requiring the
	// Upgrade header as well as the path means a plain POST to /attach (which is
	// what a caller who forgot to upgrade would send) still gets the ordinary
	// forward path and its ordinary error, rather than a splice attempt.
	if attachPath.MatchString(path) && strings.EqualFold(r.Header.Get("Upgrade"), "tcp") {
		p.serveAttach(w, r)
		return
	}

	p.forward(w, r, path)
}

func (p *proxy) forward(w http.ResponseWriter, r *http.Request, path string) {
	// The query string is forwarded because /containers/json needs `filters`
	// and /containers/create needs `name`. It is NOT validated: a query cannot
	// select a different endpoint, and the gateway builds these itself.
	target := "http://docker" + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	outbound, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		// The error text is not returned: it can embed the URL.
		p.logf("could not build upstream request")
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	// Content-Type carries the JSON body's shape; without it Docker rejects the
	// create. Host is irrelevant over a unix socket.
	outbound.Header.Set("Content-Type", r.Header.Get("Content-Type"))

	resp, err := p.client.Do(outbound)
	if err != nil {
		// Docker's own error is not forwarded: it can contain host paths.
		p.logf("upstream request failed: %s", errKind(err))
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// A 101 on this path would mean an endpoint upgraded that this proxy does
	// not splice. That should be unreachable given the dispatch above, so it is
	// treated as a refusal rather than guessed at.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		p.logf("unexpected upgrade on a non-attach endpoint")
		http.Error(w, "upgrade not supported on this endpoint", http.StatusNotImplemented)
		return
	}

	for _, key := range []string{"Content-Type", "Content-Length"} {
		if v := resp.Header.Get(key); v != "" {
			w.Header().Set(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// serveAttach splices an HTTP Upgrade (Docker attach) to the upstream socket.
//
// WHY THIS EXISTS: Docker attach is a 101 followed by a raw duplex byte stream
// carrying framed stdout/stderr. http.Client cannot hand a hijacked connection
// back to the caller, so the ordinary forward path is structurally unable to
// carry it - it would return a 101 with a body the gateway cannot read and the
// task would hang with no error. Refusing with 501 was the honest stopgap; this
// is the real implementation.
//
// THE SEQUENCE, AND WHY EACH STEP IS WHERE IT IS:
//  1. Dial the upstream unix socket DIRECTLY, not through http.Transport,
//     because the point is to own the connection after the 101.
//  2. Send the request by hand including Connection/Upgrade, so the daemon sees
//     exactly what the gateway sent.
//  3. Read the response HEADERS ONLY. The daemon's reply is followed immediately
//     by stdout/stderr frames, so any buffer that read past the header
//     terminator would swallow the start of the stream.
//  4. Hijack our client connection only AFTER the upstream accepted. Hijacking
//     first would leave us holding a hijacked connection we might still have to
//     refuse, with no way to send a proper error.
//  5. Write the 101, then copy both directions.
//
// NO DEADLINE IS SET ON THE UPSTREAM. attach stays open for the container's
// lifetime, which the gateway bounds with its own task deadline. A proxy-level
// deadline here would abort a long-running task mid-stream and look like a Pi
// crash. Only the DIAL is bounded.
func (p *proxy) serveAttach(w http.ResponseWriter, r *http.Request) {
	up, err := p.dialUpstream(10 * time.Second)
	if err != nil {
		p.logf("attach: dial failed: %s", errKind(err))
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = up.Close() }()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		p.logf("attach: could not read request body")
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	// Written by hand rather than via req.Write so the Upgrade headers are
	// preserved verbatim and no Host or User-Agent of ours is invented.
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(&reqBuf, "Host: docker\r\n")
	for _, h := range []string{"Connection", "Upgrade", "Content-Type", "Content-Length"} {
		if v := r.Header.Get(h); v != "" {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", h, v)
		}
	}
	fmt.Fprintf(&reqBuf, "\r\n")
	if _, err := up.Write(reqBuf.Bytes()); err != nil {
		p.logf("attach: write failed: %s", errKind(err))
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	if len(body) > 0 {
		if _, err := up.Write(body); err != nil {
			p.logf("attach: body write failed: %s", errKind(err))
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
	}

	upR := bufio.NewReader(up)
	status, err := readUpgradeHead(upR)
	if err != nil {
		p.logf("attach: bad upstream handshake: %s", errKind(err))
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	if status != http.StatusSwitchingProtocols {
		// The daemon refused. Its status is returned without its body, which can
		// name host paths.
		p.logf("attach: upstream refused with %d", status)
		http.Error(w, "attach refused by upstream", status)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		p.logf("attach: response writer is not a hijacker")
		http.Error(w, "attach unsupported", http.StatusInternalServerError)
		return
	}
	client, clientBuf, err := hj.Hijack()
	if err != nil {
		p.logf("attach: hijack failed: %s", errKind(err))
		return
	}
	defer func() { _ = client.Close() }()

	// The 101 goes to the client only after the upstream accepted, so a refusal
	// is an ordinary HTTP error rather than an upgrade that immediately dies.
	if _, err := clientBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"); err != nil {
		p.logf("attach: could not write 101")
		return
	}
	if err := clientBuf.Flush(); err != nil {
		p.logf("attach: could not flush 101")
		return
	}

	// Two directions, and the function returns when EITHER finishes: a task ends
	// when the container exits (upstream closes), and we must not linger waiting
	// for a client that may never send another byte.
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upR); done <- struct{}{} }()
	<-done
	p.logf("attach: stream closed")
}

// readUpgradeHead consumes response headers through the blank line and returns
// the status code. It never reads past the terminator, so the first frame stays
// buffered for the splice.
func readUpgradeHead(r *bufio.Reader) (int, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return 0, err
	}
	parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	if len(parts) < 2 {
		return 0, fmt.Errorf("malformed status line")
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, fmt.Errorf("malformed status code")
	}
	// Bounded so a hostile upstream cannot make us buffer without limit. 64 KiB
	// is far beyond what a 101 reply needs.
	for total := 0; total < 64*1024; {
		h, err := r.ReadString('\n')
		if err != nil {
			return 0, err
		}
		total += len(h)
		if h == "\r\n" || h == "\n" {
			return code, nil
		}
	}
	return 0, fmt.Errorf("response headers too large")
}

// errKind names the failure without echoing it. A transport error can contain
// the upstream path, and this log is read by humans who paste it into chats.
func errKind(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	default:
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return "timeout"
		}
		return "transport error"
	}
}

func main() {
	var (
		listen   = flag.String("listen", "/run/pi-harness/docker.sock", "unix socket to serve on")
		upstream = flag.String("upstream", "/var/run/docker.sock", "docker socket to forward to")
		timeout  = flag.Duration("timeout", 120*time.Second, "per-request upstream timeout")
	)
	flag.Parse()

	// A stale socket file from a previous run makes Listen fail with
	// "address already in use". Removing it is safe here because the path is
	// ours by configuration, and the alternative - refusing to start after a
	// crash - turns one restart into a manual intervention.
	if err := os.Remove(*listen); err != nil && !os.IsNotExist(err) {
		log.Fatalf("cannot remove stale socket %s: %v", *listen, err)
	}
	if err := os.MkdirAll(filepathDir(*listen), 0o755); err != nil {
		log.Fatalf("cannot create socket directory: %v", err)
	}

	ln, err := net.Listen("unix", *listen)
	if err != nil {
		log.Fatalf("cannot listen on %s: %v", *listen, err)
	}
	// 0660: the gateway runs as uid 1000 in its own container and reaches this
	// through a shared volume. World-writable would let anything in this
	// container use it; this is as tight as a uid mismatch allows.
	if err := os.Chmod(*listen, 0o660); err != nil {
		log.Fatalf("cannot set socket permissions: %v", err)
	}

	srv := &http.Server{
		Handler:           newProxy(*upstream, *timeout),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Graceful shutdown so a restart does not leave the socket file behind and
	// so in-flight waits are not cut with a half-written response.
	idle := make(chan struct{})
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		close(idle)
	}()

	log.Printf("socket-proxy listening on %s -> %s", *listen, *upstream)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve failed: %v", err)
	}
	<-idle
}

// filepathDir is path.Dir, inlined to keep the import list honest about how
// little this program needs. It deliberately handles only '/' (unix sockets).
func filepathDir(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}
