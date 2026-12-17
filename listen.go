// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// maxClients caps the connections handled at once; more are closed.
	maxClients = 64
	// maxRequestHead caps the HTTP request line and headers read from a
	// client.
	maxRequestHead = 16 << 10
)

type listenConfig struct {
	addr    string
	timeout time.Duration
	json    bool
	color   bool
}

// listenContext returns the context whose end stops --listen. Tests
// replace it.
var listenContext = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func runListen(cfg listenConfig, stdout, stderr io.Writer) int {
	addr, allInterfaces, err := parseListenAddr(cfg.addr)
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	host, _, _ := net.SplitHostPort(addr)
	cert, err := selfSignedCert(host, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "%s: cannot create a certificate: %v\n", toolName, err)
		return exitError
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(stderr, "%s: cannot listen on %s: %v\n", toolName, addr, err)
		return exitError
	}

	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	shownHost, connectHost := host, host
	ip := net.ParseIP(host)
	switch {
	case allInterfaces:
		connectHost = "localhost"
		if host == "" {
			shownHost = "*"
		}
		fmt.Fprintf(stderr, "%s: warning: listening on all interfaces; any host that can reach this one can connect\n", toolName)
	case (ip != nil && !ip.IsLoopback()) || (ip == nil && host != "localhost"):
		fmt.Fprintf(stderr, "%s: warning: %s is not a loopback address; other hosts may be able to connect\n", toolName, host)
	}
	banner := stdout
	if cfg.json {
		banner = stderr // keep stdout to one JSON object per line
	}
	url := "https://" + net.JoinHostPort(connectHost, port) + "/"
	fmt.Fprintf(banner, "%s: checking TLS clients on %s\n", toolName, "https://"+net.JoinHostPort(shownHost, port)+"/")
	fmt.Fprintf(banner, "Connect a client, e.g.: curl -k %s\n", url)
	fmt.Fprintln(banner, "The certificate is a throwaway self-signed one. Press Ctrl+C to stop.")

	ctx, stop := listenContext()
	defer stop()
	checker := newClientChecker(cfg, cert, stdout)
	checker.serve(ctx, ln)
	return exitReady
}

// parseListenAddr accepts host:port, :port (all interfaces), a bare port
// (loopback) or a bare host (port 8443).
func parseListenAddr(s string) (string, bool, error) {
	if s == "" {
		s = defaultListenAddr
	}
	_, defaultPort, _ := net.SplitHostPort(defaultListenAddr)
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		bare := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		switch {
		case isDigits(s):
			host, port = "127.0.0.1", s
		case net.ParseIP(bare) != nil:
			host, port = bare, defaultPort
		case checkServerName(s) == nil:
			host, port = s, defaultPort
		default:
			return "", false, fmt.Errorf("invalid listen address %q: want host:port, :port or a port number", s)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "", false, fmt.Errorf("invalid listen address %q: port must be 0-65535", s)
	}
	all := host == ""
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		all = true
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), all, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// selfSignedCert makes a short-lived ECDSA P-256 certificate that exists
// only in memory.
func selfSignedCert(host string, now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "pqcheck client check"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsUnspecified() && !ip.IsLoopback() {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	} else if host != "" && host != "localhost" {
		tmpl.DNSNames = append(tmpl.DNSNames, host)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// clientChecker accepts TLS clients and reports what each one offered.
type clientChecker struct {
	cfg  listenConfig
	base *tls.Config
	out  io.Writer

	outMu sync.Mutex // serialises reports so they do not interleave

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
}

func newClientChecker(cfg listenConfig, cert tls.Certificate, out io.Writer) *clientChecker {
	return &clientChecker{
		cfg: cfg,
		out: out,
		base: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			// Every group this program supports, ML-KEM first. crypto/tls
			// picks an ML-KEM group whenever the client offers one, with a
			// HelloRetryRequest if the client sent no key share for it.
			CurvePreferences: allGroups,
			NextProtos:       []string{"http/1.1"},
		},
		conns: map[net.Conn]struct{}{},
	}
}

// serve accepts clients until ctx ends, then closes open connections and
// waits for their handlers.
func (s *clientChecker) serve(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		s.connMu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.conns = nil // refuse to track connections accepted from now on
		s.connMu.Unlock()
	}()

	slots := make(chan struct{}, maxClients)
	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			time.Sleep(50 * time.Millisecond) // e.g. out of file descriptors
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			s.notice("too many clients at once; closed a connection from " + conn.RemoteAddr().String())
			continue
		}
		if !s.track(conn) {
			_ = conn.Close()
			<-slots
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer s.untrack(conn)
			s.handle(ctx, conn)
		}()
	}
	wg.Wait()
}

func (s *clientChecker) track(c net.Conn) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.conns == nil {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *clientChecker) untrack(c net.Conn) {
	s.connMu.Lock()
	if s.conns != nil {
		delete(s.conns, c)
	}
	s.connMu.Unlock()
}

func (s *clientChecker) notice(msg string) {
	if s.cfg.json {
		return
	}
	s.outMu.Lock()
	fmt.Fprintf(s.out, "%s: %s\n", toolName, cleanText(msg))
	s.outMu.Unlock()
}

// helloInfo is the part of a ClientHello that pqcheck reports.
type helloInfo struct {
	serverName string
	versions   []uint16
	groups     []uint16
}

func (s *clientChecker) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(s.cfg.timeout))

	// GetConfigForClient runs inside the handshake, on this goroutine.
	var hello *helloInfo
	cfg := s.base.Clone()
	cfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello == nil {
			h := &helloInfo{serverName: chi.ServerName, versions: slices.Clone(chi.SupportedVersions)}
			for _, g := range chi.SupportedCurves {
				h.groups = append(h.groups, uint16(g))
			}
			hello = h
		}
		return nil, nil
	}
	conn := tls.Server(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, s.cfg.timeout)
	err := conn.HandshakeContext(hctx)
	cancel()
	rep := judgeClient(raw.RemoteAddr().String(), hello, conn.ConnectionState(), err, time.Now())
	s.report(rep)
	if err == nil {
		answerHTTP(conn, rep)
	}
	_ = conn.Close()
}

// clientReport is what pqcheck learnt about one client.
type clientReport struct {
	Time              time.Time `json:"time"`
	Client            string    `json:"client"`
	ServerName        string    `json:"server_name"`
	OfferedVersions   []string  `json:"offered_versions"`
	OfferedGroups     []string  `json:"offered_groups"`
	OfferedPQGroups   []string  `json:"offered_pq_groups"`
	Version           string    `json:"version,omitempty"`
	CipherSuite       string    `json:"cipher_suite,omitempty"`
	Group             string    `json:"group,omitempty"`
	HelloRetryRequest bool      `json:"hello_retry_request"`
	Verdict           string    `json:"verdict"`
	Reason            string    `json:"reason"`
	Recommendation    string    `json:"recommendation,omitempty"`
	Error             string    `json:"error,omitempty"`
}

const clientUpgrade = "Use a TLS library with X25519MLKEM768: OpenSSL 3.5 or later, Go 1.24 or later, BoringSSL or AWS-LC (for curl, a build linked against one of them)."

// judgeClient decides a client's verdict from its ClientHello and the
// handshake this server completed with it.
func judgeClient(remote string, hello *helloInfo, st tls.ConnectionState, hsErr error, now time.Time) clientReport {
	rep := clientReport{
		Time:            now.UTC(),
		Client:          remote,
		OfferedVersions: []string{},
		OfferedGroups:   []string{},
		OfferedPQGroups: []string{},
	}
	if hsErr != nil {
		rep.Error = hsErr.Error()
	}
	if hello == nil {
		rep.Verdict = verdictError
		rep.Reason = "no TLS ClientHello received"
		return rep
	}
	rep.ServerName = hello.serverName
	rep.OfferedVersions = versionList(hello.versions)
	rep.OfferedGroups = groupList(hello.groups)
	rep.OfferedPQGroups = pqGroups(hello.groups)
	if st.Version != 0 {
		rep.Version = versionName(st.Version)
		rep.CipherSuite = cipherSuiteName(st.CipherSuite)
		if st.CurveID != 0 {
			rep.Group = groupName(uint16(st.CurveID))
		}
	}
	rep.HelloRetryRequest = st.HelloRetryRequest
	negotiatedPQ := st.Version == tls.VersionTLS13 && isPQGroup(uint16(st.CurveID))

	switch {
	case negotiatedPQ && !st.HelloRetryRequest:
		rep.Verdict = verdictReady
		rep.Reason = fmt.Sprintf("the client offered %s and sent a key share for %s, which was negotiated", joinOrNone(rep.OfferedPQGroups), rep.Group)
	case negotiatedPQ:
		rep.Verdict = verdictPartial
		rep.Reason = fmt.Sprintf("the client supports %s but sent no key share for it in its first ClientHello, so it needed a HelloRetryRequest; servers that avoid the extra round trip will pick a classical group with this client", rep.Group)
		rep.Recommendation = "Configure the client to send an X25519MLKEM768 key share in its first ClientHello."
	case !slices.Contains(hello.versions, tls.VersionTLS13):
		rep.Verdict = verdictNotReady
		rep.Reason = "the client does not offer TLS 1.3, which hybrid ML-KEM key exchange needs"
		rep.Recommendation = "Enable TLS 1.3 in the client. " + clientUpgrade
	case len(rep.OfferedPQGroups) == 0:
		rep.Verdict = verdictNotReady
		rep.Reason = "the client offers TLS 1.3 but no ML-KEM group, so its key exchange is classical"
		if hasGroupKind(hello.groups, kindDraft) {
			rep.Reason += "; it offers only a withdrawn pre-standard Kyber draft, which is not PQ-ready"
		}
		rep.Recommendation = clientUpgrade
	default:
		rep.Verdict = verdictError
		rep.Reason = fmt.Sprintf("the client offered %s but the handshake failed before key exchange", joinOrNone(rep.OfferedPQGroups))
	}
	if hsErr != nil && rep.Verdict != verdictError {
		rep.Reason += "; the handshake then failed: " + hsErr.Error()
		if strings.Contains(hsErr.Error(), "certificate") {
			rep.Reason += " (the certificate is self-signed: use curl -k or the client's equivalent)"
		}
	}
	return rep
}

func (s *clientChecker) report(rep clientReport) {
	var b strings.Builder
	if s.cfg.json {
		data, err := json.Marshal(rep)
		if err != nil {
			return
		}
		b.Write(data)
		b.WriteByte('\n')
	} else {
		writeClientReport(&b, rep, s.cfg.color)
	}
	s.outMu.Lock()
	_, _ = io.WriteString(s.out, b.String())
	s.outMu.Unlock()
}

func writeClientReport(w io.Writer, rep clientReport, color bool) {
	head := fmt.Sprintf("[%s] %s", rep.Time.Local().Format(time.DateTime), rep.Client)
	if rep.ServerName != "" {
		head += "  SNI " + cleanText(rep.ServerName)
	}
	fmt.Fprintln(w, paint(color, colorBold, head))
	row := func(label, value string) { writeRow(w, 2, 18, label, "", value) }
	row("Offered versions", joinOrNone(rep.OfferedVersions))
	row("Offered groups", joinOrNone(rep.OfferedGroups))
	if rep.Version != "" {
		negotiated := rep.Version + ", " + rep.CipherSuite
		if rep.Group != "" {
			negotiated += ", " + rep.Group
		}
		row("Negotiated", negotiated)
		hrr := "no"
		if rep.HelloRetryRequest {
			hrr = "yes"
		}
		row("HelloRetryRequest", hrr)
	}
	if rep.Error != "" {
		row("Error", cleanText(rep.Error))
	}
	row("Verdict", paintVerdict(color, rep.Verdict)+": "+cleanText(rep.Reason))
	if rep.Recommendation != "" {
		row("Recommendation", rep.Recommendation)
	}
}

// answerHTTP replies to an HTTP request on a finished handshake with the
// client's report as plain text. Anything that is not HTTP is left alone.
func answerHTTP(conn *tls.Conn, rep clientReport) {
	br := bufio.NewReaderSize(io.LimitReader(conn, maxRequestHead), 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, "%s %s: your TLS client\n\n", toolName, Version)
	writeClientReport(&body, rep, false)

	var resp strings.Builder
	resp.WriteString("HTTP/1.1 200 OK\r\n")
	resp.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	resp.WriteString("X-Content-Type-Options: nosniff\r\n")
	resp.WriteString("Cache-Control: no-store\r\n")
	resp.WriteString("Connection: close\r\n")
	fmt.Fprintf(&resp, "Content-Length: %d\r\n\r\n", body.Len())
	if req.Method != http.MethodHead {
		resp.WriteString(body.String())
	}
	_, _ = io.WriteString(conn, resp.String())
}
