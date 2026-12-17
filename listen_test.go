// Tests for pqcheck: --listen client checks with Go clients that do and do not offer ML-KEM.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

// startListen runs "pqcheck --listen 127.0.0.1:0 [args]" in the background
// and returns the URL it serves and its output. The server stops when the
// test ends.
func startListen(t *testing.T, args ...string) (string, *syncBuffer, *syncBuffer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	old := listenContext
	listenContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	stdout, stderr := &syncBuffer{}, &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(append([]string{"--listen", "127.0.0.1:0", "--timeout", "5s"}, args...), stdout, stderr)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				t.Errorf("--listen exited %d, stderr %q", code, stderr.String())
			}
		case <-time.After(10 * time.Second):
			t.Error("--listen did not stop")
		}
		listenContext = old
	})

	re := regexp.MustCompile(`checking TLS clients on (https://127\.0\.0\.1:\d+/)`)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m := re.FindStringSubmatch(stdout.String() + stderr.String()); m != nil {
			return m[1], stdout, stderr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no banner; stdout %q, stderr %q", stdout.String(), stderr.String())
	return "", nil, nil
}

// waitFor polls buf until it contains want.
func waitFor(t *testing.T, buf *syncBuffer, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := buf.String(); strings.Contains(s, want) {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("output never contained %q:\n%s", want, buf.String())
	return ""
}

// get fetches url with a client using cfg, as "curl -k" would: the
// listener's certificate is a throwaway self-signed one.
func get(t *testing.T, url string, cfg *tls.Config) string {
	t.Helper()
	cfg.InsecureSkipVerify = true
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("status %d, content type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	return string(body)
}

// A current Go client offers X25519MLKEM768 with a key share: READY, both
// in the listener's output and in the HTTP reply.
//
//	pqcheck --listen 127.0.0.1:8443
//	curl -k https://127.0.0.1:8443/
func TestListenReadyClient(t *testing.T) {
	url, stdout, _ := startListen(t)
	body := get(t, url, &tls.Config{ServerName: "client.test"})
	assertFlat(t, body, "pqcheck v0.1.0: your TLS client", "Verdict            READY", "X25519MLKEM768")

	out := waitFor(t, stdout, "Verdict")
	assertFlat(t, out,
		"Connect a client, e.g.: curl -k "+url,
		"SNI client.test",
		"Offered versions   TLS 1.3, TLS 1.2",
		"Offered groups     X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1, secp521r1",
		"Negotiated         TLS 1.3, TLS_",
		"HelloRetryRequest  no",
		"Verdict            READY: the client offered X25519MLKEM768,",
	)
}

// A client limited to classical groups: NOT READY, with what to use instead.
func TestListenClassicalClient(t *testing.T) {
	url, stdout, _ := startListen(t)
	get(t, url, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	out := waitFor(t, stdout, "Verdict")
	assertFlat(t, out,
		"Offered groups     X25519, secp256r1",
		"Verdict            NOT READY: the client offers TLS 1.3 but no ML-KEM group",
		"Recommendation     Use a TLS library with X25519MLKEM768: OpenSSL 3.5 or later",
	)
}

// A TLS 1.2-only client cannot do ML-KEM at all.
func TestListenTLS12Client(t *testing.T) {
	url, stdout, _ := startListen(t)
	get(t, url, &tls.Config{MaxVersion: tls.VersionTLS12})
	out := waitFor(t, stdout, "Verdict")
	assertFlat(t, out, "Negotiated         TLS 1.2", "Verdict            NOT READY: the client does not offer TLS 1.3")
}

// A client that only supports SecP384r1MLKEM1024 is also post-quantum.
func TestListenOtherHybridGroup(t *testing.T) {
	url, stdout, _ := startListen(t)
	get(t, url, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}})
	out := waitFor(t, stdout, "Verdict")
	assertMatch(t, out, `Negotiated +TLS 1\.3, TLS_\w+, SecP384r1MLKEM1024\n`)
	assertFlat(t, out, "Verdict            READY")
}

// pqcheck --listen --json prints one JSON object per client on stdout and
// the banner on stderr.
func TestListenJSON(t *testing.T) {
	url, stdout, stderr := startListen(t, "--json")
	get(t, url, &tls.Config{})
	get(t, url, &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}})
	waitFor(t, stdout, `"verdict":"NOT_READY"`)
	assertContains(t, stderr.String(), "checking TLS clients on")

	sc := bufio.NewScanner(strings.NewReader(stdout.String()))
	var verdicts []string
	for sc.Scan() {
		var rep clientReport
		if err := json.Unmarshal(sc.Bytes(), &rep); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		if rep.Client == "" || rep.Time.IsZero() || len(rep.OfferedGroups) == 0 {
			t.Errorf("incomplete report %+v", rep)
		}
		verdicts = append(verdicts, rep.Verdict)
	}
	if strings.Join(verdicts, ",") != "READY,NOT_READY" {
		t.Errorf("verdicts %v", verdicts)
	}
}

// A client that verifies certificates rejects the self-signed one; the
// report still shows what it negotiated and how to get past it.
func TestListenClientRejectsCertificate(t *testing.T) {
	url, stdout, _ := startListen(t)
	host := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), "/")
	_, err := tls.Dial("tcp", host, &tls.Config{ServerName: "localhost"})
	if err == nil {
		t.Fatal("handshake with an untrusted certificate succeeded")
	}
	out := waitFor(t, stdout, "Verdict")
	assertFlat(t, out, "Verdict            READY", "the handshake then failed", "use curl -k")
}

// Something that is not TLS: ERROR, no crash.
func TestListenNotTLS(t *testing.T) {
	url, stdout, _ := startListen(t)
	host := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), "/")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
	_, _ = io.ReadAll(conn)
	conn.Close()
	out := waitFor(t, stdout, "Verdict")
	assertFlat(t, out, "Verdict            ERROR: no TLS ClientHello received")
}

// A client that connects and says nothing is dropped after --timeout.
func TestListenIdleClientTimesOut(t *testing.T) {
	url, stdout, _ := startListen(t, "--timeout", "200ms")
	host := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), "/")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	var netErr net.Error
	if err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		t.Fatalf("server did not close the idle connection: %v", err)
	}
	waitFor(t, stdout, "Verdict            ERROR")
}

// The client's server name is escaped before it is printed.
func TestListenEscapesServerName(t *testing.T) {
	rep := judgeClient("192.0.2.1:5000", &helloInfo{serverName: "evil\x1b]0;title\x07", versions: []uint16{tls.VersionTLS13}, groups: []uint16{groupX25519}},
		tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, nil, time.Now())
	var b strings.Builder
	writeClientReport(&b, rep, false)
	if strings.ContainsAny(b.String(), "\x1b\x07") {
		t.Errorf("control characters printed: %q", b.String())
	}
	assertContains(t, b.String(), `SNI evil\x1b]0;title\x07`)
}

// judgeClient covers cases a Go client cannot produce: an ML-KEM group
// reached only through a HelloRetryRequest, and the withdrawn Kyber draft.
func TestJudgeClientCases(t *testing.T) {
	hrr := judgeClient("c", &helloInfo{versions: []uint16{tls.VersionTLS13}, groups: []uint16{groupX25519, groupX25519MLKEM768}},
		tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, HelloRetryRequest: true}, nil, time.Now())
	if hrr.Verdict != verdictPartial || !strings.Contains(hrr.Reason, "needed a HelloRetryRequest") {
		t.Errorf("retry: %s %q", hrr.Verdict, hrr.Reason)
	}
	draft := judgeClient("c", &helloInfo{versions: []uint16{tls.VersionTLS13}, groups: []uint16{groupX25519Kyber768, groupX25519}},
		tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, nil, time.Now())
	if draft.Verdict != verdictNotReady || !strings.Contains(draft.Reason, "withdrawn pre-standard Kyber draft") {
		t.Errorf("draft: %s %q", draft.Verdict, draft.Reason)
	}
	if !strings.Contains(strings.Join(draft.OfferedGroups, ","), "X25519Kyber768Draft00 (deprecated draft, not PQ-ready)") {
		t.Errorf("draft groups %v", draft.OfferedGroups)
	}
	failed := judgeClient("c", &helloInfo{versions: []uint16{tls.VersionTLS13}, groups: []uint16{groupX25519MLKEM768}},
		tls.ConnectionState{}, errors.New("tls: no cipher suite supported by both client and server"), time.Now())
	if failed.Verdict != verdictError || failed.Error == "" {
		t.Errorf("failed: %+v", failed)
	}
}

// --listen addresses: loopback by default, all interfaces only when asked.
func TestParseListenAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string
		all  bool
	}{
		{"", "127.0.0.1:8443", false},
		{"9443", "127.0.0.1:9443", false},
		{"127.0.0.1:9443", "127.0.0.1:9443", false},
		{"[::1]:9443", "[::1]:9443", false},
		{"::1", "[::1]:8443", false},
		{"localhost", "localhost:8443", false},
		{":9443", ":9443", true},
		{"0.0.0.0:9443", "0.0.0.0:9443", true},
		{"[::]:9443", "[::]:9443", true},
	}
	for _, tc := range cases {
		got, all, err := parseListenAddr(tc.in)
		if err != nil || got != tc.want || all != tc.all {
			t.Errorf("parseListenAddr(%q) = %q, %v, %v; want %q, %v", tc.in, got, all, err, tc.want, tc.all)
		}
	}
	for _, bad := range []string{"127.0.0.1:99999", "host:port", "a b"} {
		if _, _, err := parseListenAddr(bad); err == nil {
			t.Errorf("parseListenAddr(%q) accepted", bad)
		}
	}
}

// --listen on all interfaces warns on stderr and suggests a local URL.
//
//	pqcheck --listen :8443
func TestListenAllInterfacesWarns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	old := listenContext
	listenContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	defer func() { listenContext = old }()
	cancel() // stop as soon as it starts
	code, out, errOut := runCLI(t, "--listen", "0.0.0.0:0")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	assertContains(t, errOut, "warning: listening on all interfaces")
	assertContains(t, out, "checking TLS clients on https://0.0.0.0:", "curl -k https://localhost:")
}

// --listen on a port that is taken exits 2.
func TestListenPortInUse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	code, _, errOut := runCLI(t, "--listen="+ln.Addr().String())
	if code != 2 || !strings.Contains(errOut, "cannot listen on") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// The throwaway certificate is ECDSA P-256 and short-lived.
func TestSelfSignedCert(t *testing.T) {
	now := time.Now()
	cert, err := selfSignedCert("192.0.2.7", now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := parseLeaf(cert)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.PublicKeyAlgorithm.String() != "ECDSA" || leaf.NotAfter.Sub(now) > 25*time.Hour {
		t.Errorf("key %s, valid until %s", leaf.PublicKeyAlgorithm, leaf.NotAfter)
	}
	if err := leaf.VerifyHostname("192.0.2.7"); err != nil {
		t.Errorf("listen address missing from the certificate: %v", err)
	}
	if err := leaf.VerifyHostname("localhost"); err != nil {
		t.Errorf("localhost missing from the certificate: %v", err)
	}
}
