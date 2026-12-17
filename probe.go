// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

package main

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// The hybrid groups pqcheck tests one by one, in the order clients prefer
// them, and the classical groups it offers when no ML-KEM group is offered.
var (
	hybridGroups    = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	allGroups       = append(append([]tls.CurveID{}, hybridGroups...), classicalGroups...)
)

// Verdicts for servers and clients.
const (
	verdictReady    = "READY"
	verdictPartial  = "PARTIAL"
	verdictNotReady = "NOT_READY"
	verdictError    = "ERROR"
)

type probeOptions struct {
	sni       string
	timeout   time.Duration
	roots     *x509.CertPool // nil means the system roots
	rootsName string
	now       func() time.Time // for tests; nil means time.Now
}

// handshakeResult is what one handshake showed.
type handshakeResult struct {
	OK                bool   `json:"ok"`
	Version           string `json:"version,omitempty"`
	CipherSuite       string `json:"cipher_suite,omitempty"`
	Group             string `json:"group,omitempty"`
	PostQuantum       bool   `json:"post_quantum"`
	HelloRetryRequest bool   `json:"hello_retry_request"`
	Error             string `json:"error,omitempty"`

	version uint16
	group   uint16
	certs   []*x509.Certificate
}

// groupResult says whether the server accepted one hybrid group offered on
// its own.
type groupResult struct {
	Group    string `json:"group"`
	Accepted bool   `json:"accepted"`
	Error    string `json:"error,omitempty"`

	id uint16
}

// targetReport is everything pqcheck learnt about one server.
type targetReport struct {
	Target          string           `json:"target"`
	Address         string           `json:"address,omitempty"`
	ServerName      string           `json:"server_name,omitempty"`
	Verdict         string           `json:"verdict"`
	Reason          string           `json:"reason"`
	DefaultOffer    *handshakeResult `json:"default_offer,omitempty"`
	HybridGroups    []groupResult    `json:"hybrid_groups"`
	WithoutMLKEM    *handshakeResult `json:"without_mlkem,omitempty"`
	TLS13           bool             `json:"tls13"`
	Certificate     *certReport      `json:"certificate,omitempty"`
	Recommendations []string         `json:"recommendations"`
	HowToEnable     []string         `json:"how_to_enable_mlkem"`
	Notes           []string         `json:"notes"`
	Error           string           `json:"error,omitempty"`
}

type probeDocument struct {
	Tool    string          `json:"tool"`
	Version string          `json:"version"`
	Mode    string          `json:"mode"`
	Targets []*targetReport `json:"targets"`
	Summary verdictCounts   `json:"summary"`
}

type verdictCounts struct {
	Ready    int `json:"ready"`
	Partial  int `json:"partial"`
	NotReady int `json:"not_ready"`
	Error    int `json:"error"`
}

func (c *verdictCounts) add(verdict string) {
	switch verdict {
	case verdictReady:
		c.Ready++
	case verdictPartial:
		c.Partial++
	case verdictNotReady:
		c.NotReady++
	default:
		c.Error++
	}
}

// exitCode is 2 if anything could not be checked, else 1 if anything is
// not READY, else 0.
func (c verdictCounts) exitCode() int {
	switch {
	case c.Error > 0:
		return exitError
	case c.Partial > 0 || c.NotReady > 0:
		return exitNotReady
	case c.Ready > 0:
		return exitReady
	default:
		return exitError
	}
}

func runProbe(targets []target, opts probeOptions, jsonOut, color bool, stdout, stderr io.Writer) int {
	if fips140.Enabled() {
		fmt.Fprintf(stderr, "%s: note: FIPS 140-3 mode limits the groups this program can offer (no X25519)\n", toolName)
	}
	doc := probeDocument{Tool: toolName, Version: Version, Mode: "probe"}
	for i, t := range targets {
		r := probeTarget(context.Background(), t, opts)
		doc.Targets = append(doc.Targets, r)
		doc.Summary.add(r.Verdict)
		if !jsonOut {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			writeTargetReport(stdout, r, color)
		}
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
			return exitError
		}
	} else if len(targets) > 1 {
		s := doc.Summary
		fmt.Fprintf(stdout, "\nSummary: %d READY, %d PARTIAL, %d NOT READY, %d ERROR\n", s.Ready, s.Partial, s.NotReady, s.Error)
	}
	return doc.Summary.exitCode()
}

// prober runs the handshakes for one target against one address.
type prober struct {
	opts       probeOptions
	serverName string // sent as SNI; empty for an IP target without --sni
	addr       string // where to connect: host:port first, then the pinned IP
}

func probeTarget(ctx context.Context, t target, opts probeOptions) *targetReport {
	r := &targetReport{
		Target:          t.raw,
		HybridGroups:    []groupResult{},
		Recommendations: []string{},
		HowToEnable:     []string{},
		Notes:           []string{},
	}
	p := &prober{opts: opts, addr: t.addr()}
	switch {
	case opts.sni != "":
		p.serverName = opts.sni
	case net.ParseIP(t.host) == nil:
		p.serverName = t.host
	}
	r.ServerName = p.serverName

	// 1. What a current client gets: every hybrid group first, then the
	// classical ones. Go sends key shares for X25519MLKEM768 and X25519.
	def, remote, connected := p.handshake(ctx, allGroups, tls.VersionTLS10, tls.VersionTLS13)
	if !connected {
		r.Verdict = verdictError
		r.Error = def.Error
		r.Reason = "could not connect: " + def.Error
		return r
	}
	// Later handshakes go to the same address, so a name that resolves to
	// several servers is judged on one of them.
	p.addr = remote
	r.Address = remote
	r.DefaultOffer = &def

	// 2. Each hybrid group on its own, over TLS 1.3 (the only version that
	// can carry them).
	for _, g := range hybridGroups {
		res, _, _ := p.handshake(ctx, []tls.CurveID{g}, tls.VersionTLS13, tls.VersionTLS13)
		gr := groupResult{Group: groupName(uint16(g)), id: uint16(g), Accepted: res.OK && res.group == uint16(g)}
		if !gr.Accepted {
			gr.Error = res.Error
		}
		r.HybridGroups = append(r.HybridGroups, gr)
	}

	// 3. Classical groups only, any version: shows TLS 1.3 support and the
	// fallback group.
	classic, _, _ := p.handshake(ctx, classicalGroups, tls.VersionTLS10, tls.VersionTLS13)
	r.WithoutMLKEM = &classic

	r.TLS13 = (def.OK && def.version == tls.VersionTLS13) || (classic.OK && classic.version == tls.VersionTLS13)
	for _, g := range r.HybridGroups {
		r.TLS13 = r.TLS13 || g.Accepted
	}

	certs := def.certs
	if len(certs) == 0 {
		certs = classic.certs
	}
	if len(certs) > 0 {
		now := time.Now()
		if opts.now != nil {
			now = opts.now()
		}
		name := p.serverName
		if name == "" {
			name = t.host
		}
		cr := analyseCertificates(certs, name, opts.roots, opts.rootsName, now)
		r.Certificate = &cr
	}

	judgeServer(r)
	return r
}

// handshake connects to p.addr and runs one TLS handshake offering groups.
// It reports whether the TCP connection was made and the address used.
func (p *prober) handshake(ctx context.Context, groups []tls.CurveID, minVersion, maxVersion uint16) (handshakeResult, string, bool) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.timeout)
	defer cancel()

	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return handshakeResult{Error: describeErr(err, p.opts.timeout)}, "", false
	}
	defer raw.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}

	cfg := &tls.Config{
		ServerName: p.serverName,
		// The handshake only observes what the server negotiates and is
		// closed straight after it: no application data is ever sent. The
		// certificate chain is verified separately (analyseCertificates) and
		// the result is reported, so a self-signed or expired certificate
		// does not hide the key exchange findings.
		InsecureSkipVerify: true,
		CurvePreferences:   groups,
		MinVersion:         minVersion,
		MaxVersion:         maxVersion,
	}
	conn := tls.Client(raw, cfg)
	err = conn.HandshakeContext(ctx)
	st := conn.ConnectionState()
	_ = conn.Close()
	res := handshakeResult{}
	if err != nil {
		res.Error = describeErr(err, p.opts.timeout)
		return res, raw.RemoteAddr().String(), true
	}
	res.OK = true
	res.version = st.Version
	res.group = uint16(st.CurveID)
	res.certs = st.PeerCertificates
	res.Version = versionName(st.Version)
	res.CipherSuite = cipherSuiteName(st.CipherSuite)
	if st.CurveID != 0 {
		res.Group = groupName(uint16(st.CurveID))
	} else {
		res.Group = "none (RSA key transport)"
	}
	res.PostQuantum = isPQGroup(uint16(st.CurveID))
	res.HelloRetryRequest = st.HelloRetryRequest
	return res, raw.RemoteAddr().String(), true
}

func describeErr(err error, timeout time.Duration) string {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return fmt.Sprintf("timed out after %s", timeout)
	}
	return err.Error()
}

// How to turn on hybrid ML-KEM, for the recommendations.
var enableMLKEM = []string{
	"OpenSSL 3.5 or later (nginx, Apache httpd, HAProxy and others): list X25519MLKEM768 first in the groups setting, e.g. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
	"Go 1.24 or later: on by default, unless tls.Config.CurvePreferences leaves it out or GODEBUG=tlsmlkem=0 is set",
	"BoringSSL and AWS-LC based servers support X25519MLKEM768",
	"If a CDN or load balancer terminates TLS in front of this host, its setting is the one that counts",
}

// judgeServer sets the verdict, reason and recommendations from the
// handshakes. It only claims what the handshakes showed.
func judgeServer(r *targetReport) {
	def := r.DefaultOffer
	classic := r.WithoutMLKEM
	var accepted []string
	x25519Accepted := false
	for _, g := range r.HybridGroups {
		if g.Accepted {
			accepted = append(accepted, g.Group)
			x25519Accepted = x25519Accepted || g.id == groupX25519MLKEM768
		}
	}
	anyOK := def.OK || classic.OK || len(accepted) > 0
	defPQ := def.OK && def.version == tls.VersionTLS13 && isPQGroup(def.group)

	switch {
	case !anyOK:
		r.Verdict = verdictError
		r.Error = def.Error
		r.Reason = "no TLS handshake succeeded: " + def.Error

	case defPQ && !def.HelloRetryRequest:
		r.Verdict = verdictReady
		r.Reason = fmt.Sprintf("hybrid post-quantum key exchange (%s) is negotiated by default, so recorded traffic is protected against harvest-now-decrypt-later", def.Group)
		r.Recommendations = append(r.Recommendations, "Nothing to change for key exchange.")

	case defPQ:
		r.Verdict = verdictPartial
		r.Reason = fmt.Sprintf("%s is negotiated only after a HelloRetryRequest: the server did not use the X25519MLKEM768 key share the client sent", def.Group)
		if x25519Accepted {
			r.Recommendations = append(r.Recommendations,
				"Put X25519MLKEM768 first in the server's group preference order, so the key share clients already send is used without an extra round trip.")
		} else {
			r.Recommendations = append(r.Recommendations,
				fmt.Sprintf("Enable X25519MLKEM768 and list it first: most clients send a key share for it, not for %s. Clients that do not offer %s get classical key exchange from this server today.", def.Group, def.Group))
			r.HowToEnable = enableMLKEM
		}

	case len(accepted) > 0:
		r.Verdict = verdictPartial
		if def.OK {
			r.Reason = fmt.Sprintf("the server accepts %s only when it is the sole offer; a client offering both gets %s", strings.Join(accepted, ", "), def.Group)
		} else {
			r.Reason = fmt.Sprintf("the server accepts %s only when it is the sole offer; the full offer failed (%s)", strings.Join(accepted, ", "), def.Error)
		}
		if x25519Accepted {
			r.Recommendations = append(r.Recommendations,
				"Put X25519MLKEM768 first in the server's group preference order (e.g. nginx with OpenSSL 3.5+: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;).")
		} else {
			r.Recommendations = append(r.Recommendations,
				"Enable X25519MLKEM768 and put it first in the server's group preference order: it is the hybrid group clients send a key share for.")
			r.HowToEnable = enableMLKEM
		}

	case !r.TLS13:
		r.Verdict = verdictNotReady
		best := def
		if !best.OK {
			best = classic
		}
		r.Reason = fmt.Sprintf("the server does not support TLS 1.3 (it negotiated %s); hybrid ML-KEM key exchange needs TLS 1.3", best.Version)
		r.Recommendations = append(r.Recommendations, "Enable TLS 1.3 first, then enable X25519MLKEM768 and list it first.")
		r.HowToEnable = enableMLKEM

	default:
		r.Verdict = verdictNotReady
		r.Reason = "the server supports TLS 1.3 but accepted none of X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, so its key exchange is classical"
		r.Recommendations = append(r.Recommendations, "Enable X25519MLKEM768 and list it first.")
		r.HowToEnable = enableMLKEM
	}

	if r.Verdict != verdictError {
		best := def
		if !best.OK {
			best = classic
		}
		if best.OK && best.version < tls.VersionTLS12 {
			r.Notes = append(r.Notes, fmt.Sprintf("The server's highest version is %s, which is obsolete: enable TLS 1.2 and 1.3.", best.Version))
		}
		if !def.OK && classic.OK {
			r.Notes = append(r.Notes, fmt.Sprintf("A handshake offering ML-KEM failed (%s) while a classical one succeeded: the server or a middlebox may mishandle the larger ClientHello, which no longer fits in one packet.", def.Error))
		}
		if def.OK && def.HelloRetryRequest && !defPQ {
			r.Notes = append(r.Notes, "The default offer needed a HelloRetryRequest (an extra round trip).")
		}
	}
}

func writeTargetReport(w io.Writer, r *targetReport, color bool) {
	header := cleanText(r.Target)
	if r.Address != "" && r.Address != r.Target {
		header += "  (" + r.Address + ")"
	}
	if r.ServerName != "" {
		header += "  SNI " + r.ServerName
	}
	fmt.Fprintln(w, paint(color, colorBold, header))
	writeRow(w, 2, 7, "Verdict", "", paintVerdict(color, r.Verdict)+": "+cleanText(r.Reason))
	if r.Verdict == verdictError && r.DefaultOffer == nil {
		return
	}

	const indent, width = 4, 19
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Key exchange")
	writeRow(w, indent, width, "Default offer", "", describeHandshake(r.DefaultOffer))
	for _, g := range r.HybridGroups {
		status := "accepted on its own"
		if !g.Accepted {
			status = "not accepted"
			if g.Error != "" {
				status += " (" + cleanText(g.Error) + ")"
			}
		}
		writeRow(w, indent, width, g.Group, "", status)
	}
	writeRow(w, indent, width, "Without ML-KEM", "", describeHandshake(r.WithoutMLKEM))

	if c := r.Certificate; c != nil {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "  Authentication")
		trust := "trusted (" + cleanText(c.Roots) + ")"
		if !c.Verified {
			trust = paint(color, colorRed, "NOT trusted") + " (" + cleanText(c.Roots) + ")"
		}
		writeRow(w, indent, width, "Chain", "", trust)
		for i, cert := range c.Chain {
			writeRow(w, indent, width, fmt.Sprintf("  %d", i), "", describeCert(cert))
		}
		writeRow(w, indent, width, "Post-quantum", "", cleanText(c.Summary))
		writeRow(w, indent, width, "", "", c.Note)
		for _, p := range c.Problems {
			labelColor := ""
			if color {
				labelColor = colorRed
			}
			writeRow(w, indent, width, "Problem", labelColor, cleanText(p))
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Recommendations")
	for _, rec := range r.Recommendations {
		writeBullet(w, 4, "-", cleanText(rec))
	}
	for _, how := range r.HowToEnable {
		writeBullet(w, 6, "*", how)
	}
	for _, n := range r.Notes {
		writeBullet(w, 4, "-", cleanText(n))
	}
}

func describeHandshake(h *handshakeResult) string {
	if h == nil {
		return "not tried"
	}
	if !h.OK {
		return "failed (" + cleanText(h.Error) + ")"
	}
	s := h.Version + ", " + h.CipherSuite + ", " + h.Group
	if h.HelloRetryRequest {
		s += ", after HelloRetryRequest"
	}
	return s
}

func paintVerdict(color bool, verdict string) string {
	label := strings.ReplaceAll(verdict, "_", " ")
	switch verdict {
	case verdictReady:
		return paint(color, colorGreen, label)
	case verdictPartial:
		return paint(color, colorYellow, label)
	default:
		return paint(color, colorRed, label)
	}
}
