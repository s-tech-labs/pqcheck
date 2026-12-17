// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// A capture file is hostile input: every length is checked against what
// is left, and these limits bound the work and memory one file can cause.
const (
	// maxCaptureBytes is how much of a capture is read.
	maxCaptureBytes = 1 << 30
	// maxPacketLen is the largest packet record accepted (the largest
	// snapshot length tcpdump uses).
	maxPacketLen = 256 << 10
	// maxBlockLen is the largest pcapng packet or interface block read
	// into memory: a packet plus room for options.
	maxBlockLen = maxPacketLen + 64<<10
	// maxInterfaces caps the interfaces one pcapng section may describe.
	maxInterfaces = 1024
)

var (
	errNotCapture   = errors.New("not a pcap or pcapng capture file")
	errCaptureLimit = fmt.Errorf("stopped after the first %d MiB", maxCaptureBytes>>20)
)

// limitReader returns errCaptureLimit, rather than io.EOF, once limit
// bytes have been read, so a capped read is not mistaken for the end.
type limitReader struct {
	r     io.Reader
	n     int64
	limit int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n >= l.limit {
		return 0, errCaptureLimit
	}
	if int64(len(p)) > l.limit-l.n {
		p = p[:l.limit-l.n]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	return n, err
}

// packetSource yields the packets of a capture file in order. The returned
// slice is only valid until the next call.
type packetSource interface {
	next() (data []byte, linkType uint32, err error)
	format() string
}

// errTruncated means the file ended part way through a record, as happens
// when a capture is copied while still being written.
var errTruncated = errors.New("the file ends part way through a packet")

func openCapture(r io.Reader) (packetSource, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	magic, err := br.Peek(4)
	if err != nil {
		if errors.Is(err, errCaptureLimit) {
			return nil, err
		}
		return nil, errNotCapture
	}
	if binary.BigEndian.Uint32(magic) == pcapngSHB {
		return newPcapngReader(br)
	}
	return newPcapReader(br)
}

// readErr turns a short read into errTruncated, keeping io.EOF at a clean
// record boundary and the size limit as they are.
func readErr(err error, atBoundary bool) error {
	switch {
	case errors.Is(err, errCaptureLimit):
		return errCaptureLimit
	case errors.Is(err, io.EOF) && atBoundary:
		return io.EOF
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errTruncated
	}
	return err
}

// pcapReader reads the classic libpcap format, in either byte order, with
// microsecond or nanosecond timestamps.
type pcapReader struct {
	r        *bufio.Reader
	order    binary.ByteOrder
	nano     bool
	linkType uint32
	hdr      [16]byte
	buf      []byte
}

func newPcapReader(r *bufio.Reader) (*pcapReader, error) {
	var h [24]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		if errors.Is(err, errCaptureLimit) {
			return nil, err
		}
		return nil, errNotCapture
	}
	p := &pcapReader{r: r}
	switch binary.LittleEndian.Uint32(h[0:4]) {
	case 0xA1B2C3D4:
		p.order = binary.LittleEndian
	case 0xA1B23C4D:
		p.order, p.nano = binary.LittleEndian, true
	case 0xD4C3B2A1:
		p.order = binary.BigEndian
	case 0x4D3CB2A1:
		p.order, p.nano = binary.BigEndian, true
	default:
		return nil, errNotCapture
	}
	if major := p.order.Uint16(h[4:6]); major != 2 {
		return nil, fmt.Errorf("unsupported pcap version %d", major)
	}
	// The low 16 bits hold the link type; the high bits can carry FCS
	// information.
	p.linkType = p.order.Uint32(h[20:24]) & 0xFFFF
	return p, nil
}

func (p *pcapReader) format() string {
	if p.nano {
		return "pcap (nanosecond timestamps)"
	}
	return "pcap"
}

func (p *pcapReader) next() ([]byte, uint32, error) {
	if _, err := io.ReadFull(p.r, p.hdr[:]); err != nil {
		return nil, 0, readErr(err, true)
	}
	caplen := p.order.Uint32(p.hdr[8:12])
	if caplen > maxPacketLen {
		return nil, 0, fmt.Errorf("corrupt packet record: %d bytes", caplen)
	}
	if cap(p.buf) < int(caplen) {
		p.buf = make([]byte, caplen)
	}
	buf := p.buf[:caplen]
	if _, err := io.ReadFull(p.r, buf); err != nil {
		return nil, 0, readErr(err, false)
	}
	return buf, p.linkType, nil
}

// pcapng block types.
const (
	pcapngSHB = 0x0A0D0D0A // section header
	pcapngIDB = 0x00000001 // interface description
	pcapngOPB = 0x00000002 // packet (obsolete)
	pcapngSPB = 0x00000003 // simple packet
	pcapngEPB = 0x00000006 // enhanced packet
)

// pcapngReader reads the pcapng format: sections of blocks, each section
// with its own byte order and interfaces.
type pcapngReader struct {
	r      *bufio.Reader
	order  binary.ByteOrder
	ifaces []pcapngIface
	buf    []byte
	// skipped counts packet blocks too large to read or naming an unknown
	// interface.
	skipped int64
}

type pcapngIface struct {
	linkType uint32
	snaplen  uint32
}

func newPcapngReader(r *bufio.Reader) (*pcapngReader, error) {
	p := &pcapngReader{r: r}
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, errNotCapture
	}
	if err := p.readSection(h); err != nil {
		if errors.Is(err, errCaptureLimit) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", errNotCapture, err)
	}
	return p, nil
}

func (p *pcapngReader) format() string { return "pcapng" }

// readSection reads the rest of a section header block whose first eight
// bytes (type and length) are in h. The byte-order magic decides how the
// length is read.
func (p *pcapngReader) readSection(h [8]byte) error {
	var bom [4]byte
	if _, err := io.ReadFull(p.r, bom[:]); err != nil {
		return readErr(err, false)
	}
	switch binary.LittleEndian.Uint32(bom[:]) {
	case 0x1A2B3C4D:
		p.order = binary.LittleEndian
	case 0x4D3C2B1A:
		p.order = binary.BigEndian
	default:
		return errors.New("bad byte-order magic in section header")
	}
	length := p.order.Uint32(h[4:8])
	if length < 28 || length%4 != 0 || length > maxBlockLen {
		return fmt.Errorf("bad section header length %d", length)
	}
	rest := make([]byte, length-12)
	if _, err := io.ReadFull(p.r, rest); err != nil {
		return readErr(err, false)
	}
	if p.order.Uint32(rest[len(rest)-4:]) != length {
		return errors.New("section header lengths do not match")
	}
	if major := p.order.Uint16(rest[0:2]); major != 1 {
		return fmt.Errorf("unsupported pcapng version %d", major)
	}
	p.ifaces = p.ifaces[:0]
	return nil
}

func (p *pcapngReader) next() ([]byte, uint32, error) {
	for {
		var h [8]byte
		if _, err := io.ReadFull(p.r, h[:]); err != nil {
			return nil, 0, readErr(err, true)
		}
		typ := p.order.Uint32(h[0:4])
		if typ == pcapngSHB {
			if err := p.readSection(h); err != nil {
				return nil, 0, err
			}
			continue
		}
		length := p.order.Uint32(h[4:8])
		if length < 12 || length%4 != 0 {
			return nil, 0, fmt.Errorf("corrupt pcapng block length %d", length)
		}
		body := int64(length) - 12
		switch typ {
		case pcapngIDB, pcapngEPB, pcapngSPB, pcapngOPB:
		default:
			// Name resolution, statistics, decryption secrets and other
			// blocks are skipped without being held in memory.
			if _, err := io.CopyN(io.Discard, p.r, body+4); err != nil {
				return nil, 0, readErr(err, false)
			}
			continue
		}
		if body > maxBlockLen {
			p.skipped++
			if _, err := io.CopyN(io.Discard, p.r, body+4); err != nil {
				return nil, 0, readErr(err, false)
			}
			continue
		}
		if cap(p.buf) < int(body)+4 {
			p.buf = make([]byte, body+4)
		}
		b := p.buf[:body+4]
		if _, err := io.ReadFull(p.r, b); err != nil {
			return nil, 0, readErr(err, false)
		}
		if p.order.Uint32(b[body:]) != length {
			return nil, 0, errors.New("corrupt pcapng block: lengths do not match")
		}
		b = b[:body]

		switch typ {
		case pcapngIDB:
			if len(b) < 8 {
				return nil, 0, errors.New("corrupt pcapng interface block")
			}
			if len(p.ifaces) >= maxInterfaces {
				return nil, 0, fmt.Errorf("more than %d interfaces in one section", maxInterfaces)
			}
			p.ifaces = append(p.ifaces, pcapngIface{
				linkType: uint32(p.order.Uint16(b[0:2])),
				snaplen:  p.order.Uint32(b[4:8]),
			})
		case pcapngEPB:
			if len(b) < 20 {
				return nil, 0, errors.New("corrupt pcapng packet block")
			}
			iface := p.order.Uint32(b[0:4])
			caplen := p.order.Uint32(b[12:16])
			if int64(caplen) > int64(len(b)-20) || iface >= uint32(len(p.ifaces)) {
				p.skipped++
				continue
			}
			return b[20 : 20+caplen], p.ifaces[iface].linkType, nil
		case pcapngOPB:
			if len(b) < 20 {
				return nil, 0, errors.New("corrupt pcapng packet block")
			}
			iface := uint32(p.order.Uint16(b[0:2]))
			caplen := p.order.Uint32(b[12:16])
			if int64(caplen) > int64(len(b)-20) || iface >= uint32(len(p.ifaces)) {
				p.skipped++
				continue
			}
			return b[20 : 20+caplen], p.ifaces[iface].linkType, nil
		case pcapngSPB:
			// A simple packet block belongs to the first interface and its
			// captured length is implied by the snapshot length.
			if len(b) < 4 || len(p.ifaces) == 0 {
				p.skipped++
				continue
			}
			n := int64(p.order.Uint32(b[0:4]))
			n = min(n, int64(len(b)-4))
			if snap := int64(p.ifaces[0].snaplen); snap > 0 {
				n = min(n, snap)
			}
			return b[4 : 4+n], p.ifaces[0].linkType, nil
		}
	}
}

// Link-layer header types (https://www.tcpdump.org/linktypes.html).
const (
	linkNull     = 0
	linkEthernet = 1
	linkRaw      = 101
	linkLoop     = 108
	linkSLL      = 113
	linkIPv4     = 228
	linkIPv6     = 229
	linkSLL2     = 276
	// Some old files store the platform DLT_RAW value instead of 101.
	linkRawAlt1 = 12
	linkRawAlt2 = 14
)

func linkTypeName(lt uint32) string {
	switch lt {
	case linkNull:
		return "BSD loopback"
	case linkEthernet:
		return "Ethernet"
	case linkRaw, linkRawAlt1, linkRawAlt2:
		return "raw IP"
	case linkLoop:
		return "OpenBSD loopback"
	case linkSLL:
		return "Linux cooked (SLL)"
	case linkIPv4:
		return "raw IPv4"
	case linkIPv6:
		return "raw IPv6"
	case linkSLL2:
		return "Linux cooked v2 (SLL2)"
	}
	return fmt.Sprintf("unsupported link type %d", lt)
}

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86DD
	protoTCP  = 6
	protoUDP  = 17
)

// decodeStatus says why a packet was or was not passed on for analysis.
type decodeStatus int

const (
	decodeOK          decodeStatus = iota
	decodeUnsupported              // not IP, or an unsupported link or transport
	decodeFragment                 // an IP fragment
	decodeMalformed
)

// ipPacket is a decoded IP packet carrying TCP or UDP.
type ipPacket struct {
	src, dst  netip.Addr
	proto     byte
	payload   []byte // the transport header and data
	truncated bool   // the capture holds less than the packet's length
}

// decodePacket strips the link-layer and IP headers from a captured frame.
func decodePacket(linkType uint32, frame []byte) (ipPacket, decodeStatus) {
	etherType, payload, st := decodeLink(linkType, frame)
	if st != decodeOK {
		return ipPacket{}, st
	}
	switch etherType {
	case etherIPv4:
		return decodeIPv4(payload)
	case etherIPv6:
		return decodeIPv6(payload)
	}
	return ipPacket{}, decodeUnsupported
}

func decodeLink(linkType uint32, b []byte) (uint16, []byte, decodeStatus) {
	switch linkType {
	case linkEthernet:
		if len(b) < 14 {
			return 0, nil, decodeMalformed
		}
		etherType := binary.BigEndian.Uint16(b[12:14])
		b = b[14:]
		// 802.1Q and 802.1ad tags, possibly stacked.
		for tags := 0; etherType == 0x8100 || etherType == 0x88A8 || etherType == 0x9100; tags++ {
			if tags == 4 || len(b) < 4 {
				return 0, nil, decodeMalformed
			}
			etherType = binary.BigEndian.Uint16(b[2:4])
			b = b[4:]
		}
		return etherType, b, decodeOK
	case linkSLL:
		if len(b) < 16 {
			return 0, nil, decodeMalformed
		}
		return binary.BigEndian.Uint16(b[14:16]), b[16:], decodeOK
	case linkSLL2:
		if len(b) < 20 {
			return 0, nil, decodeMalformed
		}
		return binary.BigEndian.Uint16(b[0:2]), b[20:], decodeOK
	case linkRaw, linkRawAlt1, linkRawAlt2, linkIPv4, linkIPv6:
		if len(b) < 1 {
			return 0, nil, decodeMalformed
		}
		switch b[0] >> 4 {
		case 4:
			return etherIPv4, b, decodeOK
		case 6:
			return etherIPv6, b, decodeOK
		}
		return 0, nil, decodeMalformed
	case linkNull, linkLoop:
		// A 4-byte address family, in the capturing host's byte order
		// (NULL) or network order (LOOP). AF_INET is 2 everywhere; AF_INET6
		// is 24, 28 or 30 depending on the BSD.
		if len(b) < 4 {
			return 0, nil, decodeMalformed
		}
		family := binary.LittleEndian.Uint32(b[0:4])
		if family > 0xFFFF {
			family = binary.BigEndian.Uint32(b[0:4])
		}
		switch family {
		case 2:
			return etherIPv4, b[4:], decodeOK
		case 24, 28, 30:
			return etherIPv6, b[4:], decodeOK
		}
		return 0, nil, decodeUnsupported
	}
	return 0, nil, decodeUnsupported
}

func decodeIPv4(b []byte) (ipPacket, decodeStatus) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return ipPacket{}, decodeMalformed
	}
	ihl := int(b[0]&0x0F) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < 20 || total < ihl || len(b) < ihl {
		return ipPacket{}, decodeMalformed
	}
	p := ipPacket{proto: b[9]}
	p.src, _ = netip.AddrFromSlice(b[12:16])
	p.dst, _ = netip.AddrFromSlice(b[16:20])
	// Trim Ethernet padding; note a packet cut short by the snapshot length.
	if total <= len(b) {
		b = b[:total]
	} else {
		p.truncated = true
	}
	flags := binary.BigEndian.Uint16(b[6:8])
	if flags&0x2000 != 0 || flags&0x1FFF != 0 {
		return p, decodeFragment
	}
	p.payload = b[ihl:]
	if p.proto != protoTCP && p.proto != protoUDP {
		return p, decodeUnsupported
	}
	return p, decodeOK
}

func decodeIPv6(b []byte) (ipPacket, decodeStatus) {
	if len(b) < 40 || b[0]>>4 != 6 {
		return ipPacket{}, decodeMalformed
	}
	p := ipPacket{}
	p.src, _ = netip.AddrFromSlice(b[8:24])
	p.dst, _ = netip.AddrFromSlice(b[24:40])
	plen := int(binary.BigEndian.Uint16(b[4:6]))
	next := b[6]
	b = b[40:]
	if plen == 0 {
		// A jumbogram (RFC 2675), not seen on ordinary links.
		return p, decodeUnsupported
	}
	if plen <= len(b) {
		b = b[:plen]
	} else {
		p.truncated = true
	}
	// Walk the extension headers.
	for hops := 0; ; hops++ {
		if hops == 16 {
			return p, decodeMalformed
		}
		switch next {
		case protoTCP, protoUDP:
			p.proto, p.payload = next, b
			return p, decodeOK
		case 0, 43, 60, 135, 139, 140: // hop-by-hop, routing, destination options, mobility, HIP, shim6
			if len(b) < 2 {
				return p, decodeMalformed
			}
			n := (int(b[1]) + 1) * 8
			if len(b) < n {
				return p, decodeMalformed
			}
			next, b = b[0], b[n:]
		case 44: // fragment
			if len(b) < 8 {
				return p, decodeMalformed
			}
			offset := binary.BigEndian.Uint16(b[2:4]) >> 3
			more := b[3]&1 != 0
			if offset != 0 || more {
				return p, decodeFragment
			}
			next, b = b[0], b[8:] // an atomic fragment holds the whole packet
		case 51: // authentication header
			if len(b) < 2 {
				return p, decodeMalformed
			}
			n := (int(b[1]) + 2) * 4
			if len(b) < n {
				return p, decodeMalformed
			}
			next, b = b[0], b[n:]
		default: // ESP, no next header, or another protocol
			return p, decodeUnsupported
		}
	}
}

// tcpSegment is a decoded TCP header and its data.
type tcpSegment struct {
	srcPort, dstPort uint16
	seq              uint32
	flags            byte
	data             []byte
}

const (
	tcpSYN = 0x02
	tcpACK = 0x10
)

func decodeTCP(b []byte) (tcpSegment, bool) {
	if len(b) < 20 {
		return tcpSegment{}, false
	}
	off := int(b[12]>>4) * 4
	if off < 20 || off > len(b) {
		return tcpSegment{}, false
	}
	return tcpSegment{
		srcPort: binary.BigEndian.Uint16(b[0:2]),
		dstPort: binary.BigEndian.Uint16(b[2:4]),
		seq:     binary.BigEndian.Uint32(b[4:8]),
		flags:   b[13],
		data:    b[off:],
	}, true
}
