// Tests for pqcheck: shared helpers (test certificates, local TLS servers, recorded handshakes and capture builders).
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer that is safe to share with goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// runCLI runs pqcheck with args and returns the exit code and output.
func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func assertContains(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("output does not contain %q:\n%s", want, got)
		}
	}
}

// flat collapses runs of white space, so checks do not depend on where a
// report line wraps or how a column is padded.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// assertFlat checks that got contains each want, ignoring line wrapping
// and column padding.
func assertFlat(t *testing.T, got string, wants ...string) {
	t.Helper()
	f := flat(got)
	for _, want := range wants {
		if !strings.Contains(f, flat(want)) {
			t.Errorf("output does not contain %q:\n%s", want, got)
		}
	}
}

func assertMatch(t *testing.T, got, pattern string) {
	t.Helper()
	if !regexp.MustCompile(pattern).MatchString(got) {
		t.Errorf("output does not match %s:\n%s", pattern, got)
	}
}

func assertNotContains(t *testing.T, got string, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(got, u) {
			t.Errorf("output unexpectedly contains %q:\n%s", u, got)
		}
	}
}

// testPKI is a private CA and a server certificate it issued for
// localhost, 127.0.0.1 and ::1.
type testPKI struct {
	caCert *x509.Certificate
	caKey  crypto.Signer
	caPEM  []byte
	leaf   tls.Certificate
}

var (
	pkiOnce sync.Once
	pki     testPKI
)

func testCerts(t testing.TB) *testPKI {
	t.Helper()
	pkiOnce.Do(func() {
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "pqcheck test CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			panic(err)
		}
		caCert, _ := x509.ParseCertificate(caDER)
		pki = testPKI{
			caCert: caCert,
			caKey:  caKey,
			caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		}
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		pki.leaf = pki.issue(leafKey, x509.ECDSAWithSHA256, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	})
	return &pki
}

// issue makes a server certificate for key, signed by the test CA.
func (p *testPKI) issue(key crypto.Signer, sigAlg x509.SignatureAlgorithm, notBefore, notAfter time.Time) tls.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(time.Now().UnixNano()),
		Subject:            pkix.Name{CommonName: "localhost"},
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		DNSNames:           []string{"localhost"},
		IPAddresses:        []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, key.Public(), p.caKey)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: key}
}

// caFile writes the test CA to a PEM file for --ca-file.
func caFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, testCerts(t).caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// serverConfig returns a TLS server configuration with the test
// certificate. Without CurvePreferences it is a current Go server, which
// negotiates X25519MLKEM768.
func serverConfig(t testing.TB) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{testCerts(t).leaf}}
}

// startTLSServer runs a TLS server on a loopback port that completes a
// handshake with each client and then closes the connection.
func startTLSServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_ = tls.Server(conn, cfg).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// closedPort returns a loopback address with nothing listening on it.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// recordingConn keeps a copy of everything written to and read from a
// connection.
type recordingConn struct {
	net.Conn
	sent, received bytes.Buffer
}

func (r *recordingConn) Write(p []byte) (int, error) {
	n, err := r.Conn.Write(p)
	r.sent.Write(p[:n])
	return n, err
}

func (r *recordingConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.received.Write(p[:n])
	return n, err
}

// handshakeBytes is a real TLS handshake as it crossed the wire.
type handshakeBytes struct {
	client []byte // client to server
	server []byte // server to client
}

// wireHandshake runs a crypto/tls client against a crypto/tls server on
// a loopback socket and returns the bytes each side sent. The handshake
// may fail; whatever was sent is still returned.
func wireHandshake(t testing.TB, clientCfg, serverCfg *tls.Config) handshakeBytes {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_ = tls.Server(conn, serverCfg).Handshake()
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	rec := &recordingConn{Conn: raw}
	_ = tls.Client(rec, clientCfg).Handshake()
	raw.Close()
	<-done
	return handshakeBytes{client: rec.sent.Bytes(), server: rec.received.Bytes()}
}

// testClientConfig is a Go client that trusts the test CA.
func testClientConfig(t testing.TB) *tls.Config {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(testCerts(t).caPEM)
	return &tls.Config{ServerName: "localhost", RootCAs: pool}
}

// --- Capture building ---------------------------------------------------

// packetSpec is one TCP segment to put in a capture.
type packetSpec struct {
	src, dst netip.AddrPort
	seq      uint32
	flags    byte
	data     []byte
}

// flowOptions shapes how a handshake is cut into TCP segments.
type flowOptions struct {
	client, server netip.AddrPort
	segment        int  // bytes per segment
	noSYN          bool // start the capture after the TCP handshake
	reorder        bool // deliver segments out of order, with retransmissions
	clientOnly     bool // capture only the client's direction
}

// tcpFlow turns a recorded handshake into TCP segments: SYN, SYN-ACK,
// then each direction cut into opts.segment-byte pieces.
func tcpFlow(h handshakeBytes, opts flowOptions) []packetSpec {
	const clientISN, serverISN = 0xFFFFFF00, 1000 // the client's sequence numbers wrap
	var pkts []packetSpec
	if !opts.noSYN {
		pkts = append(pkts,
			packetSpec{src: opts.client, dst: opts.server, seq: clientISN, flags: tcpSYN},
			packetSpec{src: opts.server, dst: opts.client, seq: serverISN, flags: tcpSYN | tcpACK})
	}
	pkts = append(pkts, segments(opts.client, opts.server, clientISN+1, h.client, opts)...)
	if !opts.clientOnly {
		pkts = append(pkts, segments(opts.server, opts.client, serverISN+1, h.server, opts)...)
	}
	return pkts
}

func segments(src, dst netip.AddrPort, seq uint32, data []byte, opts flowOptions) []packetSpec {
	size := opts.segment
	if size <= 0 {
		size = 1400
	}
	var segs []packetSpec
	for off := 0; off < len(data); off += size {
		end := min(off+size, len(data))
		segs = append(segs, packetSpec{src: src, dst: dst, seq: seq + uint32(off), flags: tcpACK, data: data[off:end]})
	}
	if !opts.reorder || len(segs) < 3 {
		return segs
	}
	// Swap neighbouring pairs, retransmit the first segment at the end and
	// add one segment that overlaps the first two.
	out := make([]packetSpec, 0, len(segs)+2)
	for i := 0; i+1 < len(segs); i += 2 {
		out = append(out, segs[i+1], segs[i])
	}
	if len(segs)%2 == 1 {
		out = append(out, segs[len(segs)-1])
	}
	half := size / 2
	overlap := packetSpec{src: src, dst: dst, seq: seq + uint32(half), flags: tcpACK, data: data[half : size+half]}
	return append(out, overlap, segs[0])
}

func tcpHeader(p packetSpec) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:2], p.src.Port())
	binary.BigEndian.PutUint16(h[2:4], p.dst.Port())
	binary.BigEndian.PutUint32(h[4:8], p.seq)
	h[12] = 5 << 4
	h[13] = p.flags
	binary.BigEndian.PutUint16(h[14:16], 65535)
	return append(h, p.data...)
}

// ipv4 wraps a transport payload in an IPv4 header, with 4 bytes of
// options when withOptions is set.
func ipv4(src, dst netip.Addr, proto byte, payload []byte, withOptions bool) []byte {
	ihl := 20
	if withOptions {
		ihl = 24
	}
	h := make([]byte, ihl)
	h[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(h[2:4], uint16(ihl+len(payload)))
	h[8] = 64
	h[9] = proto
	s4, d4 := src.As4(), dst.As4()
	copy(h[12:16], s4[:])
	copy(h[16:20], d4[:])
	if withOptions {
		copy(h[20:24], []byte{1, 1, 1, 0}) // NOP, NOP, NOP, end of options
	}
	return append(h, payload...)
}

// ipv6 wraps a transport payload in an IPv6 header, with a hop-by-hop
// options extension header when withExt is set.
func ipv6(src, dst netip.Addr, proto byte, payload []byte, withExt bool) []byte {
	h := make([]byte, 40)
	h[0] = 0x60
	next := proto
	if withExt {
		ext := []byte{proto, 0, 1, 4, 0, 0, 0, 0} // PadN option fills the 8 bytes
		payload = append(ext, payload...)
		next = 0
	}
	binary.BigEndian.PutUint16(h[4:6], uint16(len(payload)))
	h[6] = next
	h[7] = 64
	s16, d16 := src.As16(), dst.As16()
	copy(h[8:24], s16[:])
	copy(h[24:40], d16[:])
	return append(h, payload...)
}

func ipPacketFor(p packetSpec, variant frameVariant) []byte {
	seg := tcpHeader(p)
	if p.src.Addr().Is4() {
		return ipv4(p.src.Addr(), p.dst.Addr(), protoTCP, seg, variant.ipOptions)
	}
	return ipv6(p.src.Addr(), p.dst.Addr(), protoTCP, seg, variant.ipOptions)
}

// frameVariant picks the link layer and header options for a capture.
type frameVariant struct {
	linkType  uint32
	vlan      bool // 802.1Q tag on Ethernet
	ipOptions bool // IPv4 options or an IPv6 extension header
}

func etherTypeOf(ip []byte) uint16 {
	if ip[0]>>4 == 6 {
		return etherIPv6
	}
	return etherIPv4
}

// frame wraps an IP packet in the variant's link-layer header.
func frame(ip []byte, v frameVariant) []byte {
	et := etherTypeOf(ip)
	switch v.linkType {
	case linkEthernet:
		h := make([]byte, 12, 18)
		copy(h[0:6], []byte{2, 0, 0, 0, 0, 2})
		copy(h[6:12], []byte{2, 0, 0, 0, 0, 1})
		if v.vlan {
			h = binary.BigEndian.AppendUint16(h, 0x8100)
			h = binary.BigEndian.AppendUint16(h, 42) // VLAN 42
		}
		h = binary.BigEndian.AppendUint16(h, et)
		return append(h, ip...)
	case linkSLL:
		h := make([]byte, 16)
		binary.BigEndian.PutUint16(h[2:4], 1) // ARPHRD_ETHER
		binary.BigEndian.PutUint16(h[4:6], 6)
		binary.BigEndian.PutUint16(h[14:16], et)
		return append(h, ip...)
	case linkSLL2:
		h := make([]byte, 20)
		binary.BigEndian.PutUint16(h[0:2], et)
		binary.BigEndian.PutUint32(h[4:8], 2) // interface index
		binary.BigEndian.PutUint16(h[8:10], 1)
		h[11] = 6
		return append(h, ip...)
	case linkNull:
		h := make([]byte, 4)
		family := uint32(2)
		if et == etherIPv6 {
			family = 30
		}
		binary.LittleEndian.PutUint32(h, family)
		return append(h, ip...)
	default: // raw IP
		return slicesClone(ip)
	}
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

func framesFor(pkts []packetSpec, v frameVariant) [][]byte {
	var frames [][]byte
	for _, p := range pkts {
		frames = append(frames, frame(ipPacketFor(p, v), v))
	}
	return frames
}

// writePcap writes frames as a classic pcap file.
func writePcap(order binary.ByteOrder, nano bool, linkType uint32, frames [][]byte) []byte {
	var b bytes.Buffer
	magic := uint32(0xA1B2C3D4)
	if nano {
		magic = 0xA1B23C4D
	}
	hdr := make([]byte, 24)
	order.PutUint32(hdr[0:4], magic)
	order.PutUint16(hdr[4:6], 2)
	order.PutUint16(hdr[6:8], 4)
	order.PutUint32(hdr[16:20], 262144)
	order.PutUint32(hdr[20:24], linkType)
	b.Write(hdr)
	for i, f := range frames {
		rec := make([]byte, 16)
		order.PutUint32(rec[0:4], uint32(1_700_000_000+i))
		order.PutUint32(rec[8:12], uint32(len(f)))
		order.PutUint32(rec[12:16], uint32(len(f)))
		b.Write(rec)
		b.Write(f)
	}
	return b.Bytes()
}

// pcapngBlock encodes one pcapng block, padding the body to 32 bits.
func pcapngBlock(order binary.ByteOrder, typ uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	length := uint32(12 + len(body))
	b := make([]byte, 8, length)
	order.PutUint32(b[0:4], typ)
	order.PutUint32(b[4:8], length)
	b = append(b, body...)
	tail := make([]byte, 4)
	order.PutUint32(tail, length)
	return append(b, tail...)
}

// writePcapng writes frames as a pcapng file with one interface, as
// Wireshark and dumpcap do, plus a block a reader must skip.
func writePcapng(order binary.ByteOrder, linkType uint32, frames [][]byte) []byte {
	var b bytes.Buffer
	shb := make([]byte, 16)
	order.PutUint32(shb[0:4], 0x1A2B3C4D)
	order.PutUint16(shb[4:6], 1)
	binary.LittleEndian.PutUint64(shb[8:16], ^uint64(0)) // section length unknown
	b.Write(pcapngBlock(order, pcapngSHB, shb))
	idb := make([]byte, 8)
	order.PutUint16(idb[0:2], uint16(linkType))
	order.PutUint32(idb[4:8], 262144)
	b.Write(pcapngBlock(order, pcapngIDB, idb))
	// A name resolution block with no records: readers skip it.
	b.Write(pcapngBlock(order, 0x00000004, []byte{0, 0, 0, 0}))
	for i, f := range frames {
		epb := make([]byte, 20)
		order.PutUint32(epb[4:8], 0)
		order.PutUint32(epb[8:12], uint32(i))
		order.PutUint32(epb[12:16], uint32(len(f)))
		order.PutUint32(epb[16:20], uint32(len(f)))
		b.Write(pcapngBlock(order, pcapngEPB, append(epb, f...)))
	}
	return b.Bytes()
}

// --- Hand-built TLS messages ---------------------------------------------

func u16(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }

func vec8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }
func vec16(b []byte) []byte { return append(u16(uint16(len(b))), b...) }

func handshakeMsg(typ byte, body []byte) []byte {
	n := len(body)
	return append([]byte{typ, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

func tlsRecord(typ byte, payload []byte) []byte {
	return append([]byte{typ, 3, 1, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

// buildClientHello returns a ClientHello handshake message.
func buildClientHello(sni string, versions, groups, shares []uint16) []byte {
	body := u16(tls.VersionTLS12)
	body = append(body, make([]byte, 32)...)       // random
	body = append(body, vec8(make([]byte, 32))...) // session id
	body = append(body, vec16(u16(tls.TLS_AES_128_GCM_SHA256))...)
	body = append(body, vec8([]byte{0})...) // null compression
	var exts []byte
	if sni != "" {
		entry := append([]byte{0}, vec16([]byte(sni))...)
		exts = append(exts, u16(extServerName)...)
		exts = append(exts, vec16(vec16(entry))...)
	}
	if len(versions) > 0 {
		var v []byte
		for _, x := range versions {
			v = append(v, u16(x)...)
		}
		exts = append(exts, u16(extSupportedVersions)...)
		exts = append(exts, vec16(vec8(v))...)
	}
	var g []byte
	for _, x := range groups {
		g = append(g, u16(x)...)
	}
	exts = append(exts, u16(extSupportedGroups)...)
	exts = append(exts, vec16(vec16(g))...)
	var ks []byte
	for _, x := range shares {
		ks = append(ks, u16(x)...)
		ks = append(ks, vec16(bytes.Repeat([]byte{0x42}, 32))...)
	}
	exts = append(exts, u16(extKeyShare)...)
	exts = append(exts, vec16(vec16(ks))...)
	body = append(body, vec16(exts)...)
	return handshakeMsg(msgClientHello, body)
}

// buildServerHello returns a ServerHello (or, with hrr, a
// HelloRetryRequest) handshake message.
func buildServerHello(version, group uint16, hrr bool) []byte {
	body := u16(tls.VersionTLS12)
	if hrr {
		body = append(body, helloRetryRandom...)
	} else {
		body = append(body, bytes.Repeat([]byte{1}, 32)...)
	}
	body = append(body, vec8(nil)...)
	body = append(body, u16(tls.TLS_AES_128_GCM_SHA256)...)
	body = append(body, 0)
	var exts []byte
	if version >= tls.VersionTLS13 {
		exts = append(exts, u16(extSupportedVersions)...)
		exts = append(exts, vec16(u16(version))...)
	}
	if group != 0 {
		ks := u16(group)
		if !hrr {
			ks = append(ks, vec16(bytes.Repeat([]byte{0x24}, 32))...)
		}
		exts = append(exts, u16(extKeyShare)...)
		exts = append(exts, vec16(ks)...)
	}
	body = append(body, vec16(exts)...)
	return handshakeMsg(msgServerHello, body)
}

// mustWriteFile writes data to a file in a temporary directory.
func mustWriteFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func parseLeaf(cert tls.Certificate) (*x509.Certificate, error) {
	return x509.ParseCertificate(cert.Certificate[0])
}

// rsaLeaf issues a test certificate with an RSA key of the given size.
func rsaLeaf(t *testing.T, bits int) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return testCerts(t).issue(key, x509.ECDSAWithSHA256, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}
