// Tests for pqcheck: --pcap analysis of pcap and pcapng files built from real handshakes, packet decoding and limits.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
)

var (
	client4 = netip.MustParseAddrPort("192.0.2.10:51234")
	server4 = netip.MustParseAddrPort("198.51.100.20:443")
	client6 = netip.MustParseAddrPort("[2001:db8::10]:51234")
	server6 = netip.MustParseAddrPort("[2001:db8::20]:443")
)

// recordedSet holds real crypto/tls handshakes, recorded once.
type recordedSet struct {
	ready         handshakeBytes // current client and server: X25519MLKEM768
	retry         handshakeBytes // server only has SecP256r1MLKEM768: HelloRetryRequest
	classicClient handshakeBytes // client offers no ML-KEM
	classicServer handshakeBytes // server has no ML-KEM
	tls12         handshakeBytes // server stops at TLS 1.2
	refused       handshakeBytes // no group in common: the server sends an alert
}

var (
	recordedOnce sync.Once
	recorded     recordedSet
)

func recordedHandshakes(t testing.TB) *recordedSet {
	t.Helper()
	recordedOnce.Do(func() {
		withGroups := func(cfg *tls.Config, groups ...tls.CurveID) *tls.Config {
			cfg.CurvePreferences = groups
			return cfg
		}
		recorded.ready = wireHandshake(t, testClientConfig(t), serverConfig(t))
		recorded.retry = wireHandshake(t, testClientConfig(t), withGroups(serverConfig(t), tls.SecP256r1MLKEM768, tls.CurveP256))
		recorded.classicClient = wireHandshake(t, withGroups(testClientConfig(t), tls.X25519, tls.CurveP256), serverConfig(t))
		recorded.classicServer = wireHandshake(t, testClientConfig(t), withGroups(serverConfig(t), tls.X25519, tls.CurveP256))
		old := serverConfig(t)
		old.MaxVersion = tls.VersionTLS12
		recorded.tls12 = wireHandshake(t, testClientConfig(t), old)
		recorded.refused = wireHandshake(t, withGroups(testClientConfig(t), tls.SecP384r1MLKEM1024), withGroups(serverConfig(t), tls.X25519))
	})
	return &recorded
}

func defaultFlow() flowOptions {
	return flowOptions{client: client4, server: server4, segment: 300, reorder: true}
}

// pcapOf builds a little-endian microsecond pcap of the handshakes.
func pcapOf(v frameVariant, flows ...[]packetSpec) []byte {
	var frames [][]byte
	for _, f := range flows {
		frames = append(frames, framesFor(f, v)...)
	}
	return writePcap(binary.LittleEndian, false, v.linkType, frames)
}

func analyse(t *testing.T, data []byte) *captureReport {
	t.Helper()
	rep, err := analyseCapture(bytes.NewReader(data), "test.pcap")
	if err != nil {
		t.Fatalf("analyseCapture: %v", err)
	}
	return rep
}

// onlyConn returns the single connection in a report.
func onlyConn(t *testing.T, rep *captureReport) connReport {
	t.Helper()
	if len(rep.Connections) != 1 {
		t.Fatalf("%d connections, want 1: %+v", len(rep.Connections), rep.Connections)
	}
	return rep.Connections[0]
}

// A capture of a post-quantum handshake, delivered out of order with
// retransmissions over Ethernet and IPv4 with options: READY, exit 0.
//
//	pqcheck --pcap capture.pcapng
func TestCaptureReady(t *testing.T) {
	h := recordedHandshakes(t)
	path := mustWriteFile(t, "ready.pcap", pcapOf(frameVariant{linkType: linkEthernet, ipOptions: true}, tcpFlow(h.ready, defaultFlow())))
	code, out, errOut := runCLI(t, "--pcap", path)
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s%s", code, out, errOut)
	}
	assertFlat(t, out,
		"Capture  "+path+": pcap, Ethernet",
		"192.0.2.10:51234 -> 198.51.100.20:443  SNI localhost",
		"Client versions    TLS 1.3, TLS 1.2",
		"Client groups      X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1, secp521r1",
		"Key shares sent    X25519MLKEM768, X25519",
		"Verdict            READY: X25519MLKEM768 was negotiated",
		"Summary: 1 TLS connection: 1 READY, 0 client did not offer PQ, 0 server declined PQ, 0 TLS 1.2 or older",
	)
	assertMatch(t, out, `Server selected +TLS 1\.3, TLS_\w+, X25519MLKEM768\n`)
	assertNotContains(t, out, "HelloRetryRequest")
}

// A HelloRetryRequest, over IPv6 with an extension header and an 802.1Q
// tag, in a big-endian nanosecond pcap: still READY, with the retry shown.
func TestCaptureHelloRetryRequest(t *testing.T) {
	h := recordedHandshakes(t)
	flow := defaultFlow()
	flow.client, flow.server = client6, server6
	v := frameVariant{linkType: linkEthernet, vlan: true, ipOptions: true}
	data := writePcap(binary.BigEndian, true, linkEthernet, framesFor(tcpFlow(h.retry, flow), v))
	rep := analyse(t, data)
	c := onlyConn(t, rep)
	if rep.Capture.Format != "pcap (nanosecond timestamps)" {
		t.Errorf("format %q", rep.Capture.Format)
	}
	if c.Verdict != capReady || !c.HelloRetryRequest || c.RetryGroup != "SecP256r1MLKEM768" || c.Group != "SecP256r1MLKEM768" {
		t.Errorf("connection %+v", c)
	}
	if c.Client != "[2001:db8::10]:51234" || strings.Join(c.KeyShares, ",") != "X25519MLKEM768,X25519" {
		t.Errorf("client %s, key shares %v", c.Client, c.KeyShares)
	}
	var b bytes.Buffer
	writeCaptureReport(&b, rep, false)
	assertFlat(t, b.String(), "HelloRetryRequest yes, for SecP256r1MLKEM768", "after a HelloRetryRequest")
}

// A client that offers no ML-KEM group, captured on Linux "any" (SLL).
func TestCaptureClientDidNotOfferPQ(t *testing.T) {
	h := recordedHandshakes(t)
	c := onlyConn(t, analyse(t, pcapOf(frameVariant{linkType: linkSLL}, tcpFlow(h.classicClient, defaultFlow()))))
	if c.Verdict != capClientNoPQ || c.Group != "X25519" || len(c.OfferedPQGroups) != 0 {
		t.Errorf("connection %+v", c)
	}
}

// A server that declines ML-KEM, in a pcapng file with SLL2 framing.
func TestCaptureServerDeclinedPQ(t *testing.T) {
	h := recordedHandshakes(t)
	v := frameVariant{linkType: linkSLL2}
	data := writePcapng(binary.LittleEndian, linkSLL2, framesFor(tcpFlow(h.classicServer, defaultFlow()), v))
	rep := analyse(t, data)
	c := onlyConn(t, rep)
	if rep.Capture.Format != "pcapng" || strings.Join(rep.Capture.LinkTypes, ",") != "Linux cooked v2 (SLL2)" {
		t.Errorf("capture %+v", rep.Capture)
	}
	if c.Verdict != capServerDeclinedPQ || c.Group != "X25519" {
		t.Errorf("connection %+v", c)
	}
	if !strings.Contains(c.Reason, "the client offered X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 but the server chose X25519") {
		t.Errorf("reason %q", c.Reason)
	}
}

// TLS 1.2, raw IP in a big-endian pcapng: the group comes from the
// ServerKeyExchange.
func TestCaptureTLS12(t *testing.T) {
	h := recordedHandshakes(t)
	v := frameVariant{linkType: linkRaw}
	c := onlyConn(t, analyse(t, writePcapng(binary.BigEndian, linkRaw, framesFor(tcpFlow(h.tls12, defaultFlow()), v))))
	if c.Verdict != capOldTLS || c.Version != "TLS 1.2" || c.Group != "X25519" {
		t.Errorf("connection %+v", c)
	}
	if !strings.Contains(c.Reason, "the client offered TLS 1.3, so the server needs upgrading") {
		t.Errorf("reason %q", c.Reason)
	}
}

// A refused handshake (BSD loopback capture) is INCOMPLETE, with the alert.
func TestCaptureRefusedHandshake(t *testing.T) {
	h := recordedHandshakes(t)
	c := onlyConn(t, analyse(t, pcapOf(frameVariant{linkType: linkNull}, tcpFlow(h.refused, flowOptions{client: client4, server: server4}))))
	if c.Verdict != capIncomplete || !strings.Contains(c.Reason, "refused with a handshake_failure alert; the client offered SecP384r1MLKEM1024") {
		t.Errorf("connection %+v", c)
	}
}

// Only the client's direction was captured.
func TestCaptureClientDirectionOnly(t *testing.T) {
	h := recordedHandshakes(t)
	flow := defaultFlow()
	flow.clientOnly = true
	path := mustWriteFile(t, "half.pcap", pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(h.ready, flow)))
	code, out, errOut := runCLI(t, "--pcap", path)
	if code != 2 || !strings.Contains(errOut, "no complete TLS handshake found") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	assertFlat(t, out, "INCOMPLETE: no ServerHello was captured; the client offered X25519MLKEM768", "1 incomplete")
}

// A capture started after the TCP handshake (no SYN), out of order.
func TestCaptureWithoutSYN(t *testing.T) {
	h := recordedHandshakes(t)
	flow := defaultFlow()
	flow.noSYN = true
	c := onlyConn(t, analyse(t, pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(h.ready, flow))))
	if c.Verdict != capReady {
		t.Errorf("connection %+v", c)
	}
}

// Tiny segments: the ClientHello spans many TCP segments.
func TestCaptureTinySegments(t *testing.T) {
	h := recordedHandshakes(t)
	flow := defaultFlow()
	flow.segment = 7
	c := onlyConn(t, analyse(t, pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(h.ready, flow))))
	if c.Verdict != capReady {
		t.Errorf("connection %+v", c)
	}
}

// Several connections, one reusing an address pair, in one capture: the
// report lists them in order and the exit code is 1.
func TestCaptureSeveralConnections(t *testing.T) {
	h := recordedHandshakes(t)
	v := frameVariant{linkType: linkRaw}
	second := defaultFlow()
	second.client, second.server = client6, server6
	path := mustWriteFile(t, "many.pcap", pcapOf(v,
		tcpFlow(h.ready, defaultFlow()),
		tcpFlow(h.classicServer, defaultFlow()), // same addresses and ports
		tcpFlow(h.classicClient, second),
	))
	code, out, _ := runCLI(t, "-p", path)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	assertFlat(t, out, "Summary: 3 TLS connections: 1 READY, 1 client did not offer PQ, 1 server declined PQ, 0 TLS 1.2 or older")
	ready := strings.Index(out, "READY: X25519MLKEM768")
	declined := strings.Index(out, "SERVER DECLINED PQ")
	noPQ := strings.Index(out, "CLIENT DID NOT OFFER PQ")
	if !(ready < declined && declined < noPQ) {
		t.Errorf("connections out of order:\n%s", out)
	}
}

// Other traffic is counted, not analysed: QUIC on UDP/443, IP fragments,
// non-IP frames, plain TCP and malformed frames.
func TestCaptureOtherTraffic(t *testing.T) {
	h := recordedHandshakes(t)
	v := frameVariant{linkType: linkEthernet}
	frames := framesFor(tcpFlow(h.ready, defaultFlow()), v)
	udp := func(src, dst netip.AddrPort) []byte {
		u := make([]byte, 8, 40)
		binary.BigEndian.PutUint16(u[0:2], src.Port())
		binary.BigEndian.PutUint16(u[2:4], dst.Port())
		u = append(u, bytes.Repeat([]byte{0xC0}, 32)...)
		return frame(ipv4(src.Addr(), dst.Addr(), protoUDP, u, false), v)
	}
	frames = append(frames,
		udp(client4, server4), udp(server4, client4), // one QUIC flow, both directions
		udp(netip.MustParseAddrPort("192.0.2.11:4000"), server4),  // a second one
		udp(client4, netip.MustParseAddrPort("198.51.100.53:53")), // DNS, ignored
	)
	frag := ipv4(client4.Addr(), server4.Addr(), protoTCP, make([]byte, 40), false)
	frag[6] = 0x20 // more fragments
	frames = append(frames, frame(frag, v))
	arp := append(make([]byte, 12), 0x08, 0x06)
	frames = append(frames, append(arp, make([]byte, 28)...), []byte{1, 2, 3})
	http := packetSpec{src: netip.MustParseAddrPort("192.0.2.10:40000"), dst: netip.MustParseAddrPort("198.51.100.20:80"), seq: 1, flags: tcpSYN}
	frames = append(frames, frame(ipPacketFor(http, v), v))
	http.seq, http.flags, http.data = 2, tcpACK, []byte("GET / HTTP/1.1\r\nHost: example\r\n\r\n")
	frames = append(frames, frame(ipPacketFor(http, v), v))

	rep := analyse(t, writePcap(binary.LittleEndian, false, linkEthernet, frames))
	st := rep.Capture
	if st.UDP443Flows != 2 || st.UDP443Packets != 3 || st.Fragments != 1 || st.Unsupported != 1 || st.Malformed != 1 {
		t.Errorf("stats %+v", st)
	}
	if len(rep.Connections) != 1 || rep.Connections[0].Verdict != capReady {
		t.Errorf("connections %+v", rep.Connections)
	}
	var b bytes.Buffer
	writeCaptureReport(&b, rep, false)
	assertFlat(t, b.String(), "1 IP fragments were skipped", "2 UDP/443 flows (QUIC, HTTP/3) were counted but not analysed")
}

// A capture cut off part way through a packet still reports what it holds.
func TestCaptureTruncatedFile(t *testing.T) {
	h := recordedHandshakes(t)
	data := pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(h.ready, flowOptions{client: client4, server: server4}))
	data = append(data, data[24:24+16+30]...) // a record header and part of a packet
	rep := analyse(t, data)
	if len(rep.Connections) != 1 || rep.Connections[0].Verdict != capReady {
		t.Errorf("connections %+v", rep.Connections)
	}
	if strings.Join(rep.Capture.Notes, " ") != "Stopped reading: the file ends part way through a packet." {
		t.Errorf("notes %q", rep.Capture.Notes)
	}
}

// Files that are not captures, or hold no handshake, exit 2.
func TestCaptureUnusableFiles(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"text.pcap", []byte("this is not a capture file at all"), "not a pcap or pcapng capture file"},
		{"short.pcap", []byte{0xD4, 0xC3}, "not a pcap or pcapng capture file"},
		{"empty.pcap", writePcap(binary.LittleEndian, false, linkEthernet, nil), "no complete TLS handshake found"},
		{"empty.pcapng", writePcapng(binary.LittleEndian, linkEthernet, nil), "no complete TLS handshake found"},
		{"badversion.pcap", func() []byte {
			d := writePcap(binary.LittleEndian, false, linkEthernet, nil)
			d[4] = 9
			return d
		}(), "unsupported pcap version 9"},
		{"badbom.pcapng", func() []byte {
			d := writePcapng(binary.LittleEndian, linkEthernet, nil)
			d[8] = 0
			return d
		}(), "bad byte-order magic"},
	}
	for _, tc := range cases {
		path := mustWriteFile(t, tc.name, tc.data)
		code, _, errOut := runCLI(t, "--pcap", path)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d, stderr %q", tc.name, code, errOut)
		}
	}
	code, _, errOut := runCLI(t, "--pcap", "/nonexistent/capture.pcap")
	if code != 2 || !strings.Contains(errOut, "cannot open capture") {
		t.Errorf("missing file: exit %d, stderr %q", code, errOut)
	}
}

// pqcheck --pcap - reads the capture from standard input, e.g.
// tcpdump -w - | pqcheck --pcap -
func TestCaptureFromStdin(t *testing.T) {
	h := recordedHandshakes(t)
	path := mustWriteFile(t, "in.pcap", pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(h.ready, defaultFlow())))
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	code, out, _ := runCLI(t, "--pcap", "-")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	assertFlat(t, out, "Capture standard input: pcap, Ethernet")
}

// pqcheck --pcap capture.pcapng --json prints one stable document.
func TestCaptureJSON(t *testing.T) {
	h := recordedHandshakes(t)
	path := mustWriteFile(t, "c.pcapng", writePcapng(binary.LittleEndian, linkEthernet, framesFor(tcpFlow(h.retry, defaultFlow()), frameVariant{linkType: linkEthernet})))
	code, out, _ := runCLI(t, "--pcap", path, "--json")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var rep captureReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Tool != "pqcheck" || rep.Mode != "pcap" || rep.Summary.Ready != 1 || rep.Capture.TCPPackets == 0 {
		t.Errorf("report %+v", rep)
	}
	for _, field := range []string{
		`"capture"`, `"file"`, `"format": "pcapng"`, `"link_types"`, `"packets"`, `"tcp_packets"`,
		`"udp443_flows": 0`, `"ip_fragments_skipped": 0`, `"notes": []`, `"connections"`, `"client"`,
		`"server"`, `"server_name": "localhost"`, `"offered_versions"`, `"offered_groups"`,
		`"offered_pq_groups"`, `"key_shares"`, `"hello_retry_request": true`,
		`"retry_group": "SecP256r1MLKEM768"`, `"verdict": "READY"`, `"summary"`, `"client_no_pq": 0`,
		`"server_declined_pq": 0`, `"tls12_or_older": 0`, `"incomplete": 0`,
	} {
		if !strings.Contains(out, field) {
			t.Errorf("JSON lacks %s", field)
		}
	}
}

// Hand-built hellos cover what crypto/tls cannot produce: the withdrawn
// Kyber draft, pure ML-KEM, record-layer fragmentation and resumption
// without key exchange.
func TestCaptureHandBuiltHellos(t *testing.T) {
	ch := func(groups, shares []uint16) []byte {
		return tlsRecord(recordHandshake, buildClientHello("draft.example", []uint16{tls.VersionTLS13, tls.VersionTLS12}, groups, shares))
	}
	sh := func(group uint16) []byte {
		return tlsRecord(recordHandshake, buildServerHello(tls.VersionTLS13, group, false))
	}
	cases := []struct {
		name     string
		h        handshakeBytes
		verdict  string
		inReason string
	}{
		{"server picks the Kyber draft", handshakeBytes{ch([]uint16{groupX25519Kyber768, groupX25519}, []uint16{groupX25519Kyber768}), sh(groupX25519Kyber768)},
			capDeprecatedDraft, "withdrawn pre-standard Kyber draft"},
		{"client offers only the Kyber draft", handshakeBytes{ch([]uint16{0x2A2A, groupX25519Kyber768, groupX25519}, []uint16{0x2A2A, groupX25519}), sh(groupX25519)},
			capClientNoPQ, "it offered only a withdrawn pre-standard Kyber draft"},
		{"pure ML-KEM", handshakeBytes{ch([]uint16{groupMLKEM768, groupX25519}, []uint16{groupMLKEM768}), sh(groupMLKEM768)},
			capReady, "ML-KEM on its own"},
		{"resumption without key exchange", handshakeBytes{ch([]uint16{groupX25519MLKEM768}, []uint16{groupX25519MLKEM768}), sh(0)},
			capIncomplete, "resumption without a key exchange"},
		{"unknown version", handshakeBytes{ch([]uint16{groupX25519}, nil), tlsRecord(recordHandshake, buildServerHello(0x0999, groupX25519, false))},
			capIncomplete, "unknown version"},
	}
	for _, tc := range cases {
		rep := analyse(t, pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(tc.h, flowOptions{client: client4, server: server4, segment: 5})))
		if len(rep.Connections) != 1 {
			t.Errorf("%s: %d connections", tc.name, len(rep.Connections))
			continue
		}
		c := rep.Connections[0]
		if c.Verdict != tc.verdict || !strings.Contains(c.Reason, tc.inReason) {
			t.Errorf("%s: %s %q", tc.name, c.Verdict, c.Reason)
		}
	}

	// A ClientHello split across two TLS records.
	msg := buildClientHello("split.example", []uint16{tls.VersionTLS13}, []uint16{groupX25519MLKEM768}, []uint16{groupX25519MLKEM768})
	split := append(tlsRecord(recordHandshake, msg[:50]), tlsRecord(recordHandshake, msg[50:])...)
	c := onlyConn(t, analyse(t, pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(handshakeBytes{split, sh(groupX25519MLKEM768)}, defaultFlow()))))
	if c.Verdict != capReady || c.ServerName != "split.example" {
		t.Errorf("split ClientHello: %+v", c)
	}
}

// A hostile stream that claims a huge handshake message is cut off at the
// buffer limit, not buffered without end.
func TestCaptureOversizedHandshake(t *testing.T) {
	huge := tlsRecord(recordHandshake, []byte{msgClientHello, 0xFF, 0xFF, 0xFF, 1, 2, 3})
	h := handshakeBytes{client: huge, server: tlsRecord(recordHandshake, buildServerHello(tls.VersionTLS13, groupX25519, false))}
	c := onlyConn(t, analyse(t, pcapOf(frameVariant{linkType: linkEthernet}, tcpFlow(h, defaultFlow()))))
	if c.Verdict != capClassical || !strings.Contains(c.Reason, "the ClientHello was not captured") {
		t.Errorf("connection %+v", c)
	}

	var s handshakeStream
	stream := bytes.Repeat(tlsRecord(recordHandshake, bytes.Repeat([]byte{0}, 16000)), 6)
	s.feed(stream, func(byte, []byte) bool { return true })
	if !s.done || s.err != "handshake larger than the buffer limit" {
		t.Errorf("stream state done=%v err=%q", s.done, s.err)
	}
}

// Packet decoding for each link type and IP feature.
func TestDecodePacket(t *testing.T) {
	seg := tcpHeader(packetSpec{src: client4, dst: server4, seq: 7, flags: tcpACK, data: []byte("hi")})
	ip4 := ipv4(client4.Addr(), server4.Addr(), protoTCP, seg, false)
	ip6 := ipv6(client6.Addr(), server6.Addr(), protoTCP, seg, true)
	be := make([]byte, 4)
	binary.BigEndian.PutUint32(be, 2)
	qinq := append([]byte{}, make([]byte, 12)...)
	qinq = append(qinq, 0x88, 0xA8, 0, 1, 0x81, 0x00, 0, 2, 0x08, 0x00)
	cases := []struct {
		name     string
		linkType uint32
		frame    []byte
		want     decodeStatus
	}{
		{"ethernet", linkEthernet, frame(ip4, frameVariant{linkType: linkEthernet}), decodeOK},
		{"stacked VLAN tags", linkEthernet, append(qinq, ip4...), decodeOK},
		{"ethernet padding", linkEthernet, append(frame(ip4, frameVariant{linkType: linkEthernet}), 0, 0, 0, 0), decodeOK},
		{"SLL", linkSLL, frame(ip6, frameVariant{linkType: linkSLL}), decodeOK},
		{"SLL2", linkSLL2, frame(ip4, frameVariant{linkType: linkSLL2}), decodeOK},
		{"raw IPv6", linkIPv6, ip6, decodeOK},
		{"raw IPv4 (old DLT value)", linkRawAlt1, ip4, decodeOK},
		{"BSD loopback, big-endian family", linkLoop, append(be, ip4...), decodeOK},
		{"unknown link type", 9999, ip4, decodeUnsupported},
		{"short ethernet", linkEthernet, []byte{1, 2, 3}, decodeMalformed},
		{"raw garbage", linkRaw, []byte{0x12, 0x34}, decodeMalformed},
		{"IPv4 ICMP", linkRaw, ipv4(client4.Addr(), server4.Addr(), 1, make([]byte, 8), false), decodeUnsupported},
		{"IPv4 bad header length", linkRaw, append([]byte{0x41}, ip4[1:]...), decodeMalformed},
	}
	for _, tc := range cases {
		p, st := decodePacket(tc.linkType, tc.frame)
		if st != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, st, tc.want)
			continue
		}
		if st == decodeOK {
			s, ok := decodeTCP(p.payload)
			if !ok || s.seq != 7 || string(s.data) != "hi" {
				t.Errorf("%s: segment %+v", tc.name, s)
			}
		}
	}

	// IPv6 fragments are skipped; an atomic fragment is a whole packet.
	fragHdr := func(offset uint16, more bool) []byte {
		h := []byte{protoTCP, 0, byte(offset >> 5), byte(offset << 3), 0, 0, 0, 1}
		if more {
			h[3] |= 1
		}
		return h
	}
	frag6 := ipv6(client6.Addr(), server6.Addr(), 44, append(fragHdr(0, true), seg...), false)
	if _, st := decodePacket(linkRaw, frag6); st != decodeFragment {
		t.Errorf("IPv6 fragment: status %d", st)
	}
	atomic := ipv6(client6.Addr(), server6.Addr(), 44, append(fragHdr(0, false), seg...), false)
	if _, st := decodePacket(linkRaw, atomic); st != decodeOK {
		t.Errorf("IPv6 atomic fragment: status %d", st)
	}
	esp := ipv6(client6.Addr(), server6.Addr(), 50, make([]byte, 16), false)
	if _, st := decodePacket(linkRaw, esp); st != decodeUnsupported {
		t.Errorf("IPv6 ESP: status %d", st)
	}
	ah := append([]byte{protoTCP, 1, 0, 0}, make([]byte, 8)...) // 12-byte AH
	if _, st := decodePacket(linkRaw, ipv6(client6.Addr(), server6.Addr(), 51, append(ah, seg...), false)); st != decodeOK {
		t.Errorf("IPv6 AH: status %d", st)
	}
	short := ip4[:len(ip4)-1] // cut by the snapshot length
	if p, st := decodePacket(linkRaw, short); st != decodeOK || !p.truncated {
		t.Errorf("truncated IPv4: status %d, truncated %v", st, p.truncated)
	}
}

// Parsers return errors for malformed hellos instead of guessing.
func TestParseHellos(t *testing.T) {
	msg := buildClientHello("a.example", []uint16{0x3A3A, tls.VersionTLS13}, []uint16{groupX25519MLKEM768, groupX25519}, []uint16{groupX25519MLKEM768})
	ch, err := parseClientHello(msg[4:])
	if err != nil {
		t.Fatal(err)
	}
	if ch.serverName != "a.example" || len(ch.groups) != 2 || len(ch.keyShares) != 1 || ch.versions[1] != tls.VersionTLS13 {
		t.Errorf("parsed %+v", ch)
	}
	const fixedPart = 2 + 32 + 33 + 4 + 2 // version, random, session id, cipher suites, compression
	for cut := 1; cut < len(msg)-4; cut += 7 {
		if len(msg)-4-cut == fixedPart {
			continue // a hello without extensions is valid
		}
		if _, err := parseClientHello(msg[4 : len(msg)-cut]); err == nil {
			t.Errorf("ClientHello cut by %d bytes parsed", cut)
		}
	}
	legacy, err := parseClientHello(msg[4 : 4+fixedPart]) // no extensions at all
	if err != nil || len(legacy.versions) != 1 || legacy.versions[0] != tls.VersionTLS12 {
		t.Errorf("hello without extensions: %+v, %v", legacy, err)
	}

	many := make([]uint16, 1000)
	for i := range many {
		many[i] = uint16(0x1000 + i)
	}
	big, err := parseClientHello(buildClientHello("", nil, many, many[:200])[4:])
	if err != nil || len(big.groups) != maxListEntries || len(big.keyShares) != maxListEntries {
		t.Errorf("long lists kept %d groups and %d key shares, %v", len(big.groups), len(big.keyShares), err)
	}

	hrr, err := parseServerHello(buildServerHello(tls.VersionTLS13, groupSecP256r1MLKEM768, true)[4:])
	if err != nil || !hrr.hrr || hrr.group != groupSecP256r1MLKEM768 || hrr.version != tls.VersionTLS13 {
		t.Errorf("HelloRetryRequest %+v, %v", hrr, err)
	}
	if _, err := parseServerHello([]byte{3, 3, 1}); err == nil {
		t.Error("short ServerHello parsed")
	}

	if g, ok := parseECDHEGroup(append([]byte{3, 0, 29, 32}, make([]byte, 32)...)); !ok || g != groupX25519 {
		t.Errorf("ServerKeyExchange X25519: %d %v", g, ok)
	}
	if _, ok := parseECDHEGroup(append([]byte{3, 0, 23, 32}, make([]byte, 32)...)); ok {
		t.Error("secp256r1 with a 32-byte point accepted")
	}
	if _, ok := parseECDHEGroup([]byte{1, 0, 1}); ok {
		t.Error("finite-field DHE accepted as ECDHE")
	}
}

// --- Fuzz targets: each runs its seed corpus under go test --------------

func seedCaptures(t testing.TB) [][]byte {
	h := recordedHandshakes(t)
	flow := flowOptions{client: client4, server: server4, segment: 400, reorder: true}
	v := frameVariant{linkType: linkEthernet}
	pcap := writePcap(binary.LittleEndian, false, linkEthernet, framesFor(tcpFlow(h.retry, flow), v))
	ng := writePcapng(binary.BigEndian, linkSLL2, framesFor(tcpFlow(h.tls12, flow), frameVariant{linkType: linkSLL2}))
	return [][]byte{pcap, ng, pcap[:len(pcap)/2], ng[:len(ng)/3], pcap[:40]}
}

func FuzzAnalyseCapture(f *testing.F) {
	for _, s := range seedCaptures(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		rep, err := analyseCapture(bytes.NewReader(data), "fuzz")
		if err == nil && rep.Summary.Connections != len(rep.Connections) {
			t.Fatalf("summary %d, connections %d", rep.Summary.Connections, len(rep.Connections))
		}
	})
}

func FuzzDecodePacket(f *testing.F) {
	seg := tcpHeader(packetSpec{src: client4, dst: server4, seq: 1, flags: tcpACK, data: []byte{22, 3, 1}})
	f.Add(uint32(linkEthernet), frame(ipv4(client4.Addr(), server4.Addr(), protoTCP, seg, true), frameVariant{linkType: linkEthernet, vlan: true}))
	f.Add(uint32(linkSLL), frame(ipv6(client6.Addr(), server6.Addr(), protoTCP, seg, true), frameVariant{linkType: linkSLL}))
	f.Add(uint32(linkSLL2), frame(ipv4(client4.Addr(), server4.Addr(), protoUDP, seg, false), frameVariant{linkType: linkSLL2}))
	f.Add(uint32(linkNull), frame(ipv6(client6.Addr(), server6.Addr(), protoTCP, seg, false), frameVariant{linkType: linkNull}))
	f.Fuzz(func(t *testing.T, linkType uint32, frame []byte) {
		p, st := decodePacket(linkType, frame)
		if st == decodeOK && p.proto == protoTCP {
			decodeTCP(p.payload)
		}
	})
}

func FuzzParseClientHello(f *testing.F) {
	h := recordedHandshakes(f)
	f.Add(h.ready.client[9:])
	f.Add(buildClientHello("x.example", []uint16{tls.VersionTLS13}, []uint16{groupX25519Kyber768}, []uint16{groupX25519Kyber768})[4:])
	f.Fuzz(func(t *testing.T, body []byte) {
		ch, err := parseClientHello(body)
		if err == nil && (len(ch.groups) > maxListEntries || len(ch.keyShares) > maxListEntries || len(ch.serverName) > maxServerName) {
			t.Fatalf("implausible parse %+v", ch)
		}
	})
}

func FuzzParseServerHello(f *testing.F) {
	h := recordedHandshakes(f)
	f.Add(h.ready.server[9:])
	f.Add(buildServerHello(tls.VersionTLS13, groupSecP384r1MLKEM1024, true)[4:])
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = parseServerHello(body)
		_, _ = parseECDHEGroup(body)
	})
}

func FuzzHandshakeStream(f *testing.F) {
	h := recordedHandshakes(f)
	f.Add(h.retry.server, uint8(13))
	f.Add(h.tls12.server, uint8(1))
	f.Add(h.ready.client, uint8(200))
	f.Fuzz(func(t *testing.T, stream []byte, step uint8) {
		var s handshakeStream
		n := int(step) + 1
		for end := 0; end < len(stream); {
			end = min(end+n, len(stream))
			s.feed(stream[:end], func(typ byte, body []byte) bool {
				if typ == msgServerHello {
					s.allowCCS = true
				}
				return true
			})
		}
		if len(s.hs) > maxHandshakeBuffer {
			t.Fatalf("handshake buffer grew to %d", len(s.hs))
		}
	})
}
