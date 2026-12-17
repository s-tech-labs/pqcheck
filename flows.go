// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
)

// Limits on what is buffered while reassembling TCP streams.
const (
	// maxStreamBytes caps the bytes kept for one direction of one
	// connection: enough for any ClientHello or ServerHello, and for most
	// TLS 1.2 certificate chains before the ServerKeyExchange.
	maxStreamBytes = 64 << 10
	// maxPendingSegments caps the out-of-order segments held per direction.
	maxPendingSegments = 64
	// maxUnanchored caps the data held for a direction whose start has not
	// been seen (no SYN and no segment that begins a TLS record).
	maxUnanchored = 16 << 10
	// maxBufferedTotal caps the bytes buffered across all connections.
	maxBufferedTotal = 64 << 20
	// maxConnections caps the TCP connections tracked over the whole
	// capture.
	maxConnections = 100000
	// maxQUICFlows caps the distinct UDP/443 flows counted.
	maxQUICFlows = 100000
)

// Verdicts for captured connections.
const (
	capReady            = "READY"
	capClientNoPQ       = "CLIENT_NO_PQ"
	capServerDeclinedPQ = "SERVER_DECLINED_PQ"
	capDeprecatedDraft  = "DEPRECATED_DRAFT"
	capOldTLS           = "TLS12_OR_OLDER"
	capClassical        = "CLASSICAL"
	capIncomplete       = "INCOMPLETE"
)

var capturedLabels = map[string]string{
	capReady:            "READY",
	capClientNoPQ:       "CLIENT DID NOT OFFER PQ",
	capServerDeclinedPQ: "SERVER DECLINED PQ",
	capDeprecatedDraft:  "DEPRECATED DRAFT",
	capOldTLS:           "TLS 1.2 OR OLDER",
	capClassical:        "CLASSICAL",
	capIncomplete:       "INCOMPLETE",
}

type captureReport struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	Mode        string         `json:"mode"`
	Capture     captureStats   `json:"capture"`
	Connections []connReport   `json:"connections"`
	Summary     captureSummary `json:"summary"`
}

type captureStats struct {
	File            string   `json:"file"`
	Format          string   `json:"format"`
	LinkTypes       []string `json:"link_types"`
	Packets         int64    `json:"packets"`
	TCPPackets      int64    `json:"tcp_packets"`
	UDP443Packets   int64    `json:"udp443_packets"`
	UDP443Flows     int      `json:"udp443_flows"`
	Fragments       int64    `json:"ip_fragments_skipped"`
	Truncated       int64    `json:"truncated_packets"`
	Unsupported     int64    `json:"unsupported_packets"`
	Malformed       int64    `json:"malformed_packets"`
	SkippedBlocks   int64    `json:"skipped_blocks"`
	UntrackedPkts   int64    `json:"untracked_tcp_packets"`
	BufferLimitHits int64    `json:"buffer_limit_hits"`
	Notes           []string `json:"notes"`
}

type captureSummary struct {
	Connections      int `json:"connections"`
	Ready            int `json:"ready"`
	ClientNoPQ       int `json:"client_no_pq"`
	ServerDeclinedPQ int `json:"server_declined_pq"`
	DeprecatedDraft  int `json:"deprecated_draft"`
	OldTLS           int `json:"tls12_or_older"`
	Classical        int `json:"classical"`
	Incomplete       int `json:"incomplete"`
}

// connReport describes one TLS handshake seen in a capture.
type connReport struct {
	Client            string   `json:"client"`
	Server            string   `json:"server"`
	ServerName        string   `json:"server_name"`
	OfferedVersions   []string `json:"offered_versions"`
	OfferedGroups     []string `json:"offered_groups"`
	OfferedPQGroups   []string `json:"offered_pq_groups"`
	KeyShares         []string `json:"key_shares"`
	HelloRetryRequest bool     `json:"hello_retry_request"`
	RetryGroup        string   `json:"retry_group,omitempty"`
	Version           string   `json:"version,omitempty"`
	CipherSuite       string   `json:"cipher_suite,omitempty"`
	Group             string   `json:"group,omitempty"`
	Verdict           string   `json:"verdict"`
	Reason            string   `json:"reason"`
}

func runCapture(path string, jsonOut, color bool, stdout, stderr io.Writer) int {
	var r io.Reader
	name := path
	if path == "-" {
		r, name = os.Stdin, "standard input"
	} else {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "%s: cannot open capture: %v\n", toolName, err)
			return exitError
		}
		defer f.Close()
		r = f
	}
	rep, err := analyseCapture(r, name)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v\n", toolName, cleanText(name), err)
		return exitError
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
			return exitError
		}
	} else {
		writeCaptureReport(stdout, rep, color)
	}
	s := rep.Summary
	judged := s.Connections - s.Incomplete
	switch {
	case judged == 0:
		fmt.Fprintf(stderr, "%s: no complete TLS handshake found in %s\n", toolName, cleanText(name))
		return exitError
	case s.Ready == judged:
		return exitReady
	default:
		return exitNotReady
	}
}

// analyseCapture reads a pcap or pcapng capture and reports every TLS
// handshake in it.
func analyseCapture(r io.Reader, name string) (*captureReport, error) {
	src, err := openCapture(&limitReader{r: r, limit: maxCaptureBytes})
	if err != nil {
		return nil, err
	}
	a := newAnalyser()
	for {
		frame, linkType, err := src.next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				a.note("Stopped reading: " + err.Error() + ".")
			}
			break
		}
		a.packet(linkType, frame)
	}
	if ng, ok := src.(*pcapngReader); ok {
		a.stats.SkippedBlocks = ng.skipped
	}
	return a.finish(name, src.format()), nil
}

type connKey struct{ a, b netip.AddrPort }

// makeKey orders the endpoints so both directions share a key, and says
// which side src is.
func makeKey(src, dst netip.AddrPort) (connKey, int) {
	if src.Compare(dst) <= 0 {
		return connKey{src, dst}, 0
	}
	return connKey{dst, src}, 1
}

type analyser struct {
	conns     map[connKey]*tcpConn
	retired   []*tcpConn
	quic      map[connKey]struct{}
	linkTypes map[uint32]bool
	created   int
	buffered  int
	stats     captureStats
}

func newAnalyser() *analyser {
	return &analyser{
		conns:     map[connKey]*tcpConn{},
		quic:      map[connKey]struct{}{},
		linkTypes: map[uint32]bool{},
	}
}

func (a *analyser) note(msg string) {
	a.stats.Notes = append(a.stats.Notes, msg)
}

func (a *analyser) packet(linkType uint32, frame []byte) {
	a.stats.Packets++
	if len(a.linkTypes) < 16 {
		a.linkTypes[linkType] = true
	}
	ip, st := decodePacket(linkType, frame)
	switch st {
	case decodeFragment:
		a.stats.Fragments++
		return
	case decodeMalformed:
		a.stats.Malformed++
		return
	case decodeUnsupported:
		a.stats.Unsupported++
		return
	}
	if ip.truncated {
		a.stats.Truncated++
	}
	switch ip.proto {
	case protoTCP:
		seg, ok := decodeTCP(ip.payload)
		if !ok {
			a.stats.Malformed++
			return
		}
		a.stats.TCPPackets++
		a.tcp(netip.AddrPortFrom(ip.src, seg.srcPort), netip.AddrPortFrom(ip.dst, seg.dstPort), seg)
	case protoUDP:
		if len(ip.payload) < 8 {
			a.stats.Malformed++
			return
		}
		sport := uint16(ip.payload[0])<<8 | uint16(ip.payload[1])
		dport := uint16(ip.payload[2])<<8 | uint16(ip.payload[3])
		if sport == 443 || dport == 443 {
			a.stats.UDP443Packets++
			key, _ := makeKey(netip.AddrPortFrom(ip.src, sport), netip.AddrPortFrom(ip.dst, dport))
			if len(a.quic) < maxQUICFlows {
				a.quic[key] = struct{}{}
			}
		}
	}
}

// tcpConn tracks one TCP connection until both hellos are parsed.
type tcpConn struct {
	id         int
	ends       [2]netip.AddrPort
	streams    [2]*halfStream
	client     int // side that sent the ClientHello, or -1
	ch         *clientHello
	hrr        *serverHello
	sh         *serverHello
	tls12Group uint16
	alert      string // a plaintext alert that ended the handshake
	problem    string // why a hello could not be read
}

// halfStream reassembles one direction of a TCP connection.
type halfStream struct {
	started      bool   // base is known
	base         uint32 // sequence number of buf[0]
	buf          []byte
	pending      []pendingSegment
	pendingBytes int
	closed       bool
	limited      bool // data was dropped at a buffer limit
	role         int
	parser       handshakeStream
}

type pendingSegment struct {
	seq  uint32
	data []byte
}

const (
	roleUnknown = iota
	roleClient
	roleServer
)

func (c *tcpConn) stream(side int) *halfStream {
	if c.streams[side] == nil {
		c.streams[side] = &halfStream{}
	}
	return c.streams[side]
}

func (c *tcpConn) seenHello() bool { return c.ch != nil || c.sh != nil || c.hrr != nil }

func (c *tcpConn) seenData() bool {
	for _, h := range c.streams {
		if h != nil && (h.started || len(h.pending) > 0 || h.closed) {
			return true
		}
	}
	return false
}

func (a *analyser) tcp(src, dst netip.AddrPort, seg tcpSegment) {
	key, side := makeKey(src, dst)
	c := a.conns[key]
	syn := seg.flags&tcpSYN != 0
	if c != nil && syn && seg.flags&tcpACK == 0 && c.seenData() {
		// A new connection reuses the address pair.
		a.retire(key, c)
		c = nil
	}
	if c == nil {
		if a.created >= maxConnections {
			a.stats.UntrackedPkts++
			return
		}
		c = &tcpConn{id: a.created, ends: [2]netip.AddrPort{key.a, key.b}, client: -1}
		a.created++
		a.conns[key] = c
	}
	h := c.stream(side)
	seq := seg.seq
	if syn {
		seq++ // data on a SYN starts after it
		if !h.started && !h.closed {
			h.started, h.base = true, seq
			a.drain(h)
			a.parse(c, side)
		}
	}
	if len(seg.data) > 0 {
		a.addData(c, side, seq, seg.data)
	}
}

// retire stops tracking c, keeping it for the report if it held a hello.
func (a *analyser) retire(key connKey, c *tcpConn) {
	for _, h := range c.streams {
		if h != nil {
			a.release(h)
		}
	}
	delete(a.conns, key)
	if c.seenHello() {
		a.retired = append(a.retired, c)
	}
}

func (a *analyser) addData(c *tcpConn, side int, seq uint32, data []byte) {
	h := c.stream(side)
	if h.closed {
		return
	}
	if !h.started {
		// No SYN seen: the stream starts at the first segment that begins
		// with a handshake record holding a ClientHello or ServerHello.
		if looksLikeHelloStart(data) {
			h.started, h.base = true, seq
		} else {
			if h.pendingBytes+len(data) > maxUnanchored {
				a.release(h)
				return
			}
			a.stash(h, seq, data)
			return
		}
	}
	a.insert(h, seq, data)
	a.drain(h)
	a.parse(c, side)
}

// looksLikeHelloStart reports whether data begins with a TLS handshake
// record header followed by a ClientHello or ServerHello message header.
func looksLikeHelloStart(data []byte) bool {
	if len(data) < 6 || data[0] != recordHandshake || data[1] != 3 || data[2] > 4 {
		return false
	}
	n := int(data[3])<<8 | int(data[4])
	return n >= 4 && n <= maxRecordLen && (data[5] == msgClientHello || data[5] == msgServerHello)
}

// relative returns seq's offset from the start of the stream, which may be
// negative for data before it (sequence numbers wrap around).
func (h *halfStream) relative(seq uint32) int64 {
	return int64(int32(seq - h.base))
}

// insert adds data at seq: appended if it continues the stream (any part
// already held is ignored, so retransmissions are harmless), held back if
// it lies beyond a gap.
func (a *analyser) insert(h *halfStream, seq uint32, data []byte) {
	rel := h.relative(seq)
	if rel < 0 {
		if rel+int64(len(data)) <= 0 {
			return
		}
		data = data[-rel:]
		rel = 0
	}
	end := int64(len(h.buf))
	if rel > end {
		if rel >= maxStreamBytes {
			h.limited = true
			return
		}
		a.stash(h, h.base+uint32(rel), data)
		return
	}
	if overlap := end - rel; overlap < int64(len(data)) {
		a.appendData(h, data[overlap:])
	}
}

func (a *analyser) appendData(h *halfStream, data []byte) {
	room := maxStreamBytes - len(h.buf)
	if room <= 0 {
		h.limited = true
		return
	}
	if len(data) > room {
		data = data[:room]
		h.limited = true
	}
	if a.buffered+len(data) > maxBufferedTotal {
		a.stats.BufferLimitHits++
		h.limited = true
		return
	}
	h.buf = append(h.buf, data...)
	a.buffered += len(data)
}

func (a *analyser) stash(h *halfStream, seq uint32, data []byte) {
	if len(h.pending) >= maxPendingSegments || h.pendingBytes+len(data) > maxStreamBytes {
		h.limited = true
		return
	}
	if a.buffered+len(data) > maxBufferedTotal {
		a.stats.BufferLimitHits++
		h.limited = true
		return
	}
	h.pending = append(h.pending, pendingSegment{seq: seq, data: bytes.Clone(data)})
	h.pendingBytes += len(data)
	a.buffered += len(data)
}

// drain moves held-back segments that now continue the stream into it.
func (a *analyser) drain(h *halfStream) {
	if !h.started || len(h.pending) == 0 {
		return
	}
	sort.SliceStable(h.pending, func(i, j int) bool {
		return h.relative(h.pending[i].seq) < h.relative(h.pending[j].seq)
	})
	used := 0
	for _, seg := range h.pending {
		if h.relative(seg.seq) > int64(len(h.buf)) {
			break
		}
		used++
		h.pendingBytes -= len(seg.data)
		a.buffered -= len(seg.data)
		a.insert(h, seg.seq, seg.data)
	}
	h.pending = slices.Delete(h.pending, 0, used)
}

// release frees a direction's buffers and stops collecting it.
func (a *analyser) release(h *halfStream) {
	a.buffered -= len(h.buf) + h.pendingBytes
	h.buf, h.pending, h.pendingBytes = nil, nil, 0
	h.closed = true
}

func (a *analyser) parse(c *tcpConn, side int) {
	h := c.streams[side]
	if h == nil || h.closed || !h.started {
		return
	}
	h.parser.feed(h.buf, func(typ byte, body []byte) bool {
		return c.onMessage(side, h, typ, body)
	})
	if h.parser.done {
		if h.parser.alert != "" && c.alert == "" {
			c.alert = h.parser.alert
		}
		if h.parser.err != "" && h.role != roleUnknown && c.problem == "" {
			c.problem = h.parser.err
		}
		a.release(h)
	} else if h.limited && len(h.pending) == 0 && h.role != roleUnknown && c.problem == "" {
		c.problem = "buffer limit reached before the handshake message was complete"
	}
}

// onMessage handles one handshake message from side and returns whether
// the stream should be read further.
func (c *tcpConn) onMessage(side int, h *halfStream, typ byte, body []byte) bool {
	switch h.role {
	case roleUnknown:
		switch typ {
		case msgClientHello:
			if c.client >= 0 && c.client != side {
				return false
			}
			ch, err := parseClientHello(body)
			if err != nil {
				c.problem = "malformed ClientHello"
				return false
			}
			h.role, c.client, c.ch = roleClient, side, ch
			return false // the first ClientHello holds the offer
		case msgServerHello:
			if c.client == side {
				return false
			}
			sh, err := parseServerHello(body)
			if err != nil {
				c.problem = "malformed ServerHello"
				return false
			}
			h.role, c.client = roleServer, 1-side
			return c.onServerHello(h, sh)
		}
		return false
	case roleServer:
		switch typ {
		case msgServerHello:
			sh, err := parseServerHello(body)
			if err != nil {
				c.problem = "malformed ServerHello"
				return false
			}
			return c.onServerHello(h, sh)
		case msgServerKeyExchange:
			if g, ok := parseECDHEGroup(body); ok {
				c.tls12Group = g
			}
			return false
		case msgServerHelloDone:
			return false
		}
		// Certificate, CertificateStatus and the like come before the
		// ServerKeyExchange in TLS 1.2.
		return c.sh != nil && isPreTLS13(c.sh.version) && typ != msgClientHello
	}
	return false
}

func (c *tcpConn) onServerHello(h *halfStream, sh *serverHello) bool {
	if sh.hrr {
		if c.hrr != nil {
			return false // a second HelloRetryRequest is not allowed
		}
		c.hrr = sh
		h.parser.allowCCS = true // the real ServerHello may follow a ChangeCipherSpec
		return true
	}
	c.sh = sh
	h.parser.allowCCS = false
	// In TLS 1.2 the key exchange group is in the ServerKeyExchange.
	return isPreTLS13(sh.version)
}

// isTLS13 accepts TLS 1.3 and its draft versions (0x7Fxx).
func isTLS13(v uint16) bool { return v == tls.VersionTLS13 || v>>8 == 0x7F }

// isPreTLS13 accepts SSL 3.0 to TLS 1.2.
func isPreTLS13(v uint16) bool { return v >= 0x0300 && v <= tls.VersionTLS12 }

func (a *analyser) finish(name, format string) *captureReport {
	keys := make([]connKey, 0, len(a.conns))
	for k := range a.conns {
		keys = append(keys, k)
	}
	conns := slices.Clone(a.retired)
	for _, k := range keys {
		if c := a.conns[k]; c.seenHello() {
			conns = append(conns, c)
		}
	}
	sort.Slice(conns, func(i, j int) bool { return conns[i].id < conns[j].id })

	a.stats.File = name
	a.stats.Format = format
	a.stats.UDP443Flows = len(a.quic)
	a.stats.LinkTypes = []string{}
	lts := make([]uint32, 0, len(a.linkTypes))
	for lt := range a.linkTypes {
		lts = append(lts, lt)
	}
	slices.Sort(lts)
	for _, lt := range lts {
		a.stats.LinkTypes = append(a.stats.LinkTypes, linkTypeName(lt))
	}
	if a.stats.Fragments > 0 {
		a.note(fmt.Sprintf("%d IP fragments were skipped: handshakes carried in fragmented packets are not reassembled.", a.stats.Fragments))
	}
	if a.stats.UDP443Flows > 0 {
		a.note(fmt.Sprintf("%d UDP/443 flows (QUIC, HTTP/3) were counted but not analysed.", a.stats.UDP443Flows))
	}
	if a.stats.UntrackedPkts > 0 {
		a.note(fmt.Sprintf("%d TCP packets belonged to connections beyond the tracking limit.", a.stats.UntrackedPkts))
	}
	if a.stats.BufferLimitHits > 0 {
		a.note("The memory limit for buffered TCP data was reached; some handshakes may show as incomplete.")
	}
	if a.stats.Notes == nil {
		a.stats.Notes = []string{}
	}

	rep := &captureReport{Tool: toolName, Version: Version, Mode: "pcap", Capture: a.stats, Connections: []connReport{}}
	for _, c := range conns {
		cr := c.report()
		rep.Connections = append(rep.Connections, cr)
		rep.Summary.add(cr.Verdict)
	}
	return rep
}

func (s *captureSummary) add(verdict string) {
	s.Connections++
	switch verdict {
	case capReady:
		s.Ready++
	case capClientNoPQ:
		s.ClientNoPQ++
	case capServerDeclinedPQ:
		s.ServerDeclinedPQ++
	case capDeprecatedDraft:
		s.DeprecatedDraft++
	case capOldTLS:
		s.OldTLS++
	case capClassical:
		s.Classical++
	default:
		s.Incomplete++
	}
}

// report decides a captured connection's verdict from the hellos seen.
func (c *tcpConn) report() connReport {
	client := c.client
	if client < 0 {
		client = 0
	}
	r := connReport{
		Client:          c.ends[client].String(),
		Server:          c.ends[1-client].String(),
		OfferedVersions: []string{},
		OfferedGroups:   []string{},
		OfferedPQGroups: []string{},
		KeyShares:       []string{},
	}
	if ch := c.ch; ch != nil {
		r.ServerName = ch.serverName
		r.OfferedVersions = versionList(ch.versions)
		r.OfferedGroups = groupList(ch.groups)
		r.OfferedPQGroups = pqGroups(ch.groups)
		r.KeyShares = groupList(ch.keyShares)
	}
	if c.hrr != nil {
		r.HelloRetryRequest = true
		r.RetryGroup = groupName(c.hrr.group)
	}
	sh := c.sh
	if sh != nil {
		r.Version = versionName(sh.version)
		r.CipherSuite = cipherSuiteName(sh.cipherSuite)
		switch {
		case isTLS13(sh.version) && sh.hasKeyShare:
			r.Group = groupName(sh.group)
		case isPreTLS13(sh.version) && c.tls12Group != 0:
			r.Group = groupName(c.tls12Group)
		}
	}
	clientPQ := c.ch != nil && len(r.OfferedPQGroups) > 0
	clientDraft := c.ch != nil && hasGroupKind(c.ch.groups, kindDraft)

	switch {
	case sh == nil:
		r.Verdict = capIncomplete
		switch {
		case c.alert != "":
			r.Reason = "the handshake was refused with a " + c.alert + " alert"
		case c.problem != "":
			r.Reason = "no ServerHello: " + c.problem
		default:
			r.Reason = "no ServerHello was captured"
		}
		if c.ch != nil {
			if clientPQ {
				r.Reason += "; the client offered " + strings.Join(r.OfferedPQGroups, ", ")
			} else {
				r.Reason += "; the client offered no ML-KEM group"
			}
		}
	case !isTLS13(sh.version) && !isPreTLS13(sh.version):
		r.Verdict = capIncomplete
		r.Reason = "the ServerHello names an unknown version " + r.Version
	case isPreTLS13(sh.version):
		r.Verdict = capOldTLS
		r.Reason = r.Version + " was negotiated; post-quantum key exchange needs TLS 1.3"
		if c.ch != nil && slices.Contains(c.ch.versions, tls.VersionTLS13) {
			r.Reason += " (the client offered TLS 1.3, so the server needs upgrading)"
		}
	case !sh.hasKeyShare:
		r.Verdict = capIncomplete
		r.Reason = "TLS 1.3 resumption without a key exchange, so there is no group to judge"
	case isPQGroup(sh.group):
		r.Verdict = capReady
		r.Reason = r.Group + " was negotiated"
		if classifyGroup(sh.group) == kindPureMLKEM {
			r.Reason += " (ML-KEM on its own, without a classical component)"
		}
		if c.hrr != nil {
			r.Reason += ", after a HelloRetryRequest (an extra round trip: the client sent no key share for it)"
		}
	case classifyGroup(sh.group) == kindDraft:
		r.Verdict = capDeprecatedDraft
		r.Reason = "the server chose a withdrawn pre-standard Kyber draft; move both sides to X25519MLKEM768"
	case c.ch == nil:
		r.Verdict = capClassical
		r.Reason = "classical key exchange (" + r.Group + "); the ClientHello was not captured"
	case !clientPQ:
		r.Verdict = capClientNoPQ
		r.Reason = "the client offered no ML-KEM group, so " + r.Group + " was used"
		if clientDraft {
			r.Reason += " (it offered only a withdrawn pre-standard Kyber draft)"
		}
	default:
		r.Verdict = capServerDeclinedPQ
		r.Reason = "the client offered " + strings.Join(r.OfferedPQGroups, ", ") + " but the server chose " + r.Group
	}
	return r
}

func writeCaptureReport(w io.Writer, rep *captureReport, color bool) {
	st := rep.Capture
	fmt.Fprintf(w, "%s  %s: %s, %s\n", paint(color, colorBold, "Capture"), cleanText(st.File), st.Format, joinOrNone(st.LinkTypes))
	fmt.Fprintf(w, "%s  %d packets: %d TCP, %d UDP/443\n", paint(color, colorBold, "Packets"), st.Packets, st.TCPPackets, st.UDP443Packets)
	for _, n := range st.Notes {
		writeBullet(w, 2, "-", cleanText(n))
	}

	for _, c := range rep.Connections {
		fmt.Fprintln(w)
		head := c.Client + " -> " + c.Server
		if c.ServerName != "" {
			head += "  SNI " + cleanText(c.ServerName)
		}
		fmt.Fprintln(w, paint(color, colorBold, head))
		row := func(label, value string) { writeRow(w, 2, 18, label, "", value) }
		if len(c.OfferedVersions) > 0 || len(c.OfferedGroups) > 0 {
			row("Client versions", joinOrNone(c.OfferedVersions))
			row("Client groups", joinOrNone(c.OfferedGroups))
			row("Key shares sent", joinOrNone(c.KeyShares))
		}
		if c.HelloRetryRequest {
			row("HelloRetryRequest", "yes, for "+c.RetryGroup)
		}
		if c.Version != "" {
			selected := c.Version + ", " + c.CipherSuite
			if c.Group != "" {
				selected += ", " + c.Group
			}
			row("Server selected", selected)
		}
		row("Verdict", paintCaptured(color, c.Verdict)+": "+cleanText(c.Reason))
	}

	s := rep.Summary
	fmt.Fprintln(w)
	parts := []string{
		fmt.Sprintf("%d READY", s.Ready),
		fmt.Sprintf("%d client did not offer PQ", s.ClientNoPQ),
		fmt.Sprintf("%d server declined PQ", s.ServerDeclinedPQ),
		fmt.Sprintf("%d TLS 1.2 or older", s.OldTLS),
	}
	if s.DeprecatedDraft > 0 {
		parts = append(parts, fmt.Sprintf("%d deprecated draft", s.DeprecatedDraft))
	}
	if s.Classical > 0 {
		parts = append(parts, fmt.Sprintf("%d classical (ClientHello not captured)", s.Classical))
	}
	if s.Incomplete > 0 {
		parts = append(parts, fmt.Sprintf("%d incomplete", s.Incomplete))
	}
	noun := "TLS connections"
	if s.Connections == 1 {
		noun = "TLS connection"
	}
	writeWrapped(w, "", "  ", fmt.Sprintf("Summary: %d %s: %s", s.Connections, noun, strings.Join(parts, ", ")))
}

func paintCaptured(color bool, verdict string) string {
	label := capturedLabels[verdict]
	switch verdict {
	case capReady:
		return paint(color, colorGreen, label)
	case capIncomplete:
		return paint(color, colorYellow, label)
	default:
		return paint(color, colorRed, label)
	}
}
