// Tests for pqcheck: probing local TLS servers configured for every verdict, certificate checks and JSON output.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// probe runs pqcheck against a local server, trusting the test CA.
func probe(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runCLI(t, append([]string{"--ca-file", caFile(t), "--sni", "localhost", "--timeout", "5s"}, args...)...)
}

// probeJSON runs pqcheck --json and decodes the document.
func probeJSON(t *testing.T, args ...string) (int, probeDocument) {
	t.Helper()
	code, out, errOut := probe(t, append([]string{"--json"}, args...)...)
	var doc probeDocument
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode JSON: %v\nstdout:\n%s\nstderr:\n%s", err, out, errOut)
	}
	return code, doc
}

// A current server negotiates X25519MLKEM768 straight away: READY, exit 0.
//
//	pqcheck example.com
func TestProbeReadyServer(t *testing.T) {
	addr := startTLSServer(t, serverConfig(t))
	code, out, errOut := probe(t, addr)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s%s", code, out, errOut)
	}
	assertFlat(t, out,
		addr+"  SNI localhost",
		"Verdict READY: hybrid post-quantum key exchange (X25519MLKEM768) is negotiated",
		"X25519MLKEM768      accepted on its own",
		"SecP256r1MLKEM768   accepted on its own",
		"SecP384r1MLKEM1024  accepted on its own",
		"Without ML-KEM      TLS 1.3",
		"Chain               trusted (",
		"CN=localhost, ECDSA P-256, signed with ECDSA-SHA256",
		"Post-quantum        no: classical signatures (ECDSA P-256)",
		"ML-DSA certificates are not yet part of the Web PKI",
		"- Nothing to change for key exchange.",
	)
	assertMatch(t, out, `\n    Default offer +TLS 1\.3, TLS_\w+, X25519MLKEM768\n`)
	assertNotContains(t, out, "Problem", "HelloRetryRequest", "\033[")
}

// A server that supports only SecP256r1MLKEM768 gets there via a
// HelloRetryRequest, because clients send an X25519MLKEM768 key share:
// PARTIAL, exit 1.
func TestProbePartialViaHelloRetryRequest(t *testing.T) {
	cfg := serverConfig(t)
	cfg.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256}
	addr := startTLSServer(t, cfg)
	code, out, _ := probe(t, addr)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	assertFlat(t, out,
		"Verdict PARTIAL: SecP256r1MLKEM768 is negotiated only after a",
		"HelloRetryRequest",
		", SecP256r1MLKEM768, after HelloRetryRequest",
		"X25519MLKEM768      not accepted",
		"SecP256r1MLKEM768   accepted on its own",
		"- Enable X25519MLKEM768 and list it first",
		"* OpenSSL 3.5 or later",
		"ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
	)
}

// A server that prefers classical groups when the client offers them, and
// accepts ML-KEM only when it is the sole offer: PARTIAL, exit 1.
func TestProbePartialServerPrefersClassical(t *testing.T) {
	cfg := serverConfig(t)
	classicalFirst := serverConfig(t)
	classicalFirst.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(hello.SupportedCurves, tls.X25519) {
			return classicalFirst, nil
		}
		return nil, nil
	}
	addr := startTLSServer(t, cfg)
	code, doc := probeJSON(t, addr)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	r := doc.Targets[0]
	if r.Verdict != verdictPartial || r.DefaultOffer.Group != "X25519" || r.DefaultOffer.PostQuantum {
		t.Errorf("verdict %s, default group %q", r.Verdict, r.DefaultOffer.Group)
	}
	if !strings.Contains(r.Reason, "only when it is the sole offer; a client offering both gets X25519") {
		t.Errorf("reason %q", r.Reason)
	}
	if len(r.Recommendations) != 1 || !strings.Contains(r.Recommendations[0], "Put X25519MLKEM768 first") {
		t.Errorf("recommendations %q", r.Recommendations)
	}
	if len(r.HowToEnable) != 0 {
		t.Errorf("how-to list should be empty when X25519MLKEM768 already works: %q", r.HowToEnable)
	}
}

// TLS 1.3 without ML-KEM: NOT READY, with concrete ways to enable it.
func TestProbeNotReadyClassicalTLS13(t *testing.T) {
	cfg := serverConfig(t)
	cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	addr := startTLSServer(t, cfg)
	code, out, _ := probe(t, addr)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	assertFlat(t, out,
		"Verdict NOT READY: the server supports TLS 1.3 but accepted none of",
		"X25519MLKEM768      not accepted",
		"- Enable X25519MLKEM768 and list it first.",
		"* Go 1.24 or later: on by default",
		"* BoringSSL and AWS-LC",
		"* If a CDN or load balancer terminates TLS",
	)
	assertMatch(t, out, `\n    Default offer +TLS 1\.3, TLS_\w+, X25519\n`)
}

// A TLS 1.2-only server needs TLS 1.3 first: NOT READY.
func TestProbeNotReadyTLS12(t *testing.T) {
	cfg := serverConfig(t)
	cfg.MaxVersion = tls.VersionTLS12
	addr := startTLSServer(t, cfg)
	code, doc := probeJSON(t, addr)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	r := doc.Targets[0]
	if r.Verdict != verdictNotReady || r.TLS13 {
		t.Errorf("verdict %s, tls13 %v", r.Verdict, r.TLS13)
	}
	if !strings.Contains(r.Reason, "does not support TLS 1.3 (it negotiated TLS 1.2)") {
		t.Errorf("reason %q", r.Reason)
	}
	if r.DefaultOffer.Version != "TLS 1.2" || r.DefaultOffer.Group != "X25519" {
		t.Errorf("default offer %+v", r.DefaultOffer)
	}
	if len(r.HowToEnable) == 0 || !strings.HasPrefix(r.Recommendations[0], "Enable TLS 1.3 first") {
		t.Errorf("recommendations %q / %q", r.Recommendations, r.HowToEnable)
	}
	for _, g := range r.HybridGroups {
		if g.Accepted || g.Error == "" {
			t.Errorf("hybrid group %+v should be refused with an error", g)
		}
	}
}

// A server (or middlebox) that breaks on a ClientHello offering ML-KEM but
// works without it: NOT READY, with a note about the larger ClientHello.
func TestProbeMLKEMOfferBreaksHandshake(t *testing.T) {
	cfg := serverConfig(t)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		for _, g := range hello.SupportedCurves {
			if isPQGroup(uint16(g)) {
				return nil, errors.New("simulated failure")
			}
		}
		return nil, nil
	}
	addr := startTLSServer(t, cfg)
	code, out, _ := probe(t, addr)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	assertFlat(t, out, "Verdict NOT READY", "Default offer       failed (", "A handshake offering ML-KEM failed", "larger ClientHello")
}

// Nothing listening: ERROR, exit 2.
func TestProbeConnectionError(t *testing.T) {
	addr := closedPort(t)
	code, out, _ := probe(t, addr)
	if code != 2 {
		t.Fatalf("exit %d, want 2\n%s", code, out)
	}
	assertFlat(t, out, "Verdict ERROR: could not connect:")
	assertNotContains(t, out, "Key exchange")
}

// Several targets: one line each, a summary, and the worst exit code.
//
//	pqcheck --file targets.txt --json
func TestProbeSeveralTargets(t *testing.T) {
	ready := startTLSServer(t, serverConfig(t))
	classic := serverConfig(t)
	classic.CurvePreferences = []tls.CurveID{tls.X25519}
	notReady := startTLSServer(t, classic)

	code, out, _ := probe(t, ready, notReady)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	assertFlat(t, out, "Summary: 1 READY, 0 PARTIAL, 1 NOT READY, 0 ERROR")

	targets := mustWriteFile(t, "targets.txt", []byte("# local servers\n"+ready+"\n"+closedPort(t)+"  # down\n"))
	code, doc := probeJSON(t, "--file", targets)
	if code != 2 {
		t.Fatalf("exit %d, want 2 when a target cannot be checked", code)
	}
	if doc.Tool != "pqcheck" || doc.Version != Version || doc.Mode != "probe" || len(doc.Targets) != 2 {
		t.Fatalf("document header %+v", doc)
	}
	if doc.Summary != (verdictCounts{Ready: 1, Error: 1}) {
		t.Errorf("summary %+v", doc.Summary)
	}
	if doc.Targets[0].Certificate == nil || !doc.Targets[0].Certificate.Verified {
		t.Errorf("certificate not verified against --ca-file: %+v", doc.Targets[0].Certificate)
	}
}

// The JSON document keeps its field names: scripts depend on them.
func TestProbeJSONFieldNames(t *testing.T) {
	addr := startTLSServer(t, serverConfig(t))
	_, out, _ := probe(t, "-j", addr)
	for _, field := range []string{
		`"tool": "pqcheck"`, `"version": "v0.1.0"`, `"mode": "probe"`, `"targets"`,
		`"target"`, `"address"`, `"server_name": "localhost"`, `"verdict": "READY"`, `"reason"`,
		`"default_offer"`, `"ok": true`, `"cipher_suite"`, `"group": "X25519MLKEM768"`,
		`"post_quantum": true`, `"hello_retry_request": false`, `"hybrid_groups"`, `"accepted": true`,
		`"without_mlkem"`, `"tls13": true`, `"certificate"`, `"verified": true`, `"verified_against"`,
		`"chain"`, `"subject"`, `"issuer"`, `"key"`, `"signature"`, `"not_after"`, `"problems": []`,
		`"recommendations"`, `"how_to_enable_mlkem": []`, `"notes": []`,
		`"summary"`, `"ready": 1`, `"partial": 0`, `"not_ready": 0`, `"error": 0`,
	} {
		if !strings.Contains(out, field) {
			t.Errorf("JSON lacks %s:\n%s", field, out)
		}
	}
}

// Without --ca-file the test certificate is not trusted: the problem is
// reported but the key exchange verdict stands.
func TestProbeUntrustedCertificateIsReportedNotFatal(t *testing.T) {
	addr := startTLSServer(t, serverConfig(t))
	code, out, _ := runCLI(t, "-s", "localhost", "-t", "5", addr)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	assertFlat(t, out, "Verdict READY", "Chain               NOT trusted (system roots)", "Problem             certificate not trusted:")
}

// Without --sni an IP target sends no server name and is verified against
// the certificate's IP addresses.
func TestProbeIPTargetWithoutSNI(t *testing.T) {
	addr := startTLSServer(t, serverConfig(t))
	code, doc := func() (int, probeDocument) {
		code, out, _ := runCLI(t, "--json", "--ca-file", caFile(t), addr)
		var doc probeDocument
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		return code, doc
	}()
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	r := doc.Targets[0]
	if r.ServerName != "" || !r.Certificate.Verified {
		t.Errorf("server name %q, verified %v (%s)", r.ServerName, r.Certificate.Verified, r.Certificate.VerifyError)
	}
}

// A 1024-bit RSA key is a present-day weakness and is flagged.
func TestProbeWeakRSAKey(t *testing.T) {
	cfg := serverConfig(t)
	cfg.Certificates = []tls.Certificate{rsaLeaf(t, 1024)}
	addr := startTLSServer(t, cfg)
	code, out, _ := probe(t, addr)
	if code != 0 {
		t.Fatalf("exit %d, want 0 (key exchange is still post-quantum)\n%s", code, out)
	}
	assertFlat(t, out, "RSA 1024", "Problem             certificate 0 has a 1024-bit RSA key: use at least 2048 bits")
}

// SHA-1 signatures and expired certificates are flagged.
func TestAnalyseCertificatesProblems(t *testing.T) {
	p := testCerts(t)
	leaf, _ := x509.ParseCertificate(p.leaf.Certificate[0])
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)

	ok := analyseCertificates([]*x509.Certificate{leaf, p.caCert}, "localhost", pool, "test CA", time.Now())
	if !ok.Verified || len(ok.Problems) != 0 || ok.PostQuantum {
		t.Errorf("good chain: %+v", ok)
	}
	if len(ok.Chain) != 2 || ok.Chain[0].Key != "ECDSA P-256" || ok.Chain[0].Signature != "ECDSA-SHA256" {
		t.Errorf("chain %+v", ok.Chain)
	}

	expired := analyseCertificates([]*x509.Certificate{leaf}, "localhost", pool, "test CA", time.Now().Add(72*time.Hour))
	if expired.Verified || !containsPrefix(expired.Problems, "certificate 0 expired on") {
		t.Errorf("expired chain: %+v", expired.Problems)
	}
	early := analyseCertificates([]*x509.Certificate{leaf}, "localhost", pool, "test CA", time.Now().Add(-72*time.Hour))
	if !containsPrefix(early.Problems, "certificate 0 is not valid until") {
		t.Errorf("not yet valid chain: %+v", early.Problems)
	}
	wrongName := analyseCertificates([]*x509.Certificate{leaf}, "example.com", pool, "test CA", time.Now())
	if wrongName.Verified || !containsPrefix(wrongName.Problems, "certificate not trusted: x509: certificate is valid for localhost") {
		t.Errorf("wrong name: %+v", wrongName.Problems)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sha1Leaf, err := parseLeaf(p.issue(key, x509.ECDSAWithSHA1, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	weak := analyseCertificates([]*x509.Certificate{sha1Leaf}, "localhost", pool, "test CA", time.Now())
	if !containsPrefix(weak.Problems, "certificate 0 is signed with ECDSA-SHA1, which is broken") {
		t.Errorf("SHA-1 chain: %+v", weak.Problems)
	}
}

func containsPrefix(list []string, prefix string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// judgeServer decides from the handshakes alone; a few combinations that
// local servers cannot easily produce.
func TestJudgeServerCases(t *testing.T) {
	ok13 := func(group uint16, hrr bool) *handshakeResult {
		return &handshakeResult{OK: true, version: tls.VersionTLS13, Version: "TLS 1.3", group: group, Group: groupName(group), HelloRetryRequest: hrr}
	}
	hybrids := func(accepted ...uint16) []groupResult {
		var out []groupResult
		for _, g := range []uint16{groupX25519MLKEM768, groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024} {
			out = append(out, groupResult{Group: groupName(g), id: g, Accepted: slices.Contains(accepted, g)})
		}
		return out
	}
	cases := []struct {
		name     string
		r        targetReport
		verdict  string
		inReason string
		firstRec string
	}{
		{
			name:     "server prefers another PQ group over the X25519MLKEM768 share",
			r:        targetReport{DefaultOffer: ok13(groupSecP384r1MLKEM1024, true), WithoutMLKEM: ok13(groupX25519, false), HybridGroups: hybrids(groupX25519MLKEM768, groupSecP384r1MLKEM1024), TLS13: true},
			verdict:  verdictPartial,
			inReason: "only after a HelloRetryRequest",
			firstRec: "Put X25519MLKEM768 first",
		},
		{
			name:     "full offer fails but a hybrid group alone works",
			r:        targetReport{DefaultOffer: &handshakeResult{Error: "EOF"}, WithoutMLKEM: ok13(groupX25519, false), HybridGroups: hybrids(groupSecP256r1MLKEM768), TLS13: true},
			verdict:  verdictPartial,
			inReason: "the full offer failed (EOF)",
			firstRec: "Enable X25519MLKEM768",
		},
		{
			name:     "classical with a retry",
			r:        targetReport{DefaultOffer: ok13(groupSecp256r1, true), WithoutMLKEM: ok13(groupSecp256r1, true), HybridGroups: hybrids(), TLS13: true},
			verdict:  verdictNotReady,
			inReason: "accepted none of",
			firstRec: "Enable X25519MLKEM768",
		},
		{
			name:     "nothing worked",
			r:        targetReport{DefaultOffer: &handshakeResult{Error: "remote error: tls: protocol version not supported"}, WithoutMLKEM: &handshakeResult{Error: "x"}, HybridGroups: hybrids()},
			verdict:  verdictError,
			inReason: "no TLS handshake succeeded",
		},
	}
	for _, tc := range cases {
		r := tc.r
		r.Recommendations, r.HowToEnable, r.Notes = []string{}, []string{}, []string{}
		judgeServer(&r)
		if r.Verdict != tc.verdict || !strings.Contains(r.Reason, tc.inReason) {
			t.Errorf("%s: %s %q", tc.name, r.Verdict, r.Reason)
		}
		if tc.firstRec != "" && (len(r.Recommendations) == 0 || !strings.HasPrefix(r.Recommendations[0], tc.firstRec)) {
			t.Errorf("%s: recommendations %q", tc.name, r.Recommendations)
		}
	}
	old := targetReport{DefaultOffer: &handshakeResult{OK: true, version: tls.VersionTLS11, Version: "TLS 1.1", Group: "X25519"}, WithoutMLKEM: &handshakeResult{OK: true, version: tls.VersionTLS11, Version: "TLS 1.1"}, HybridGroups: hybrids()}
	judgeServer(&old)
	if old.Verdict != verdictNotReady || !containsPrefix(old.Notes, "The server's highest version is TLS 1.1, which is obsolete") {
		t.Errorf("TLS 1.1 server: %s %q", old.Verdict, old.Notes)
	}
}
