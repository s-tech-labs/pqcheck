// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

package main

import (
	"bytes"
	"errors"
)

// TLS record content types and handshake message types (RFC 8446).
const (
	recordChangeCipherSpec = 20
	recordAlert            = 21
	recordHandshake        = 22
	recordApplicationData  = 23

	msgClientHello       = 1
	msgServerHello       = 2
	msgCertificate       = 11
	msgServerKeyExchange = 12
	msgServerHelloDone   = 14

	extServerName        = 0
	extSupportedGroups   = 10
	extSupportedVersions = 43
	extKeyShare          = 51

	// maxRecordLen is the largest TLS record body allowed (2^14 plus the
	// ciphertext expansion allowance).
	maxRecordLen = 16384 + 2048
	// maxHandshakeBuffer caps the handshake bytes collected per direction.
	maxHandshakeBuffer = 64 << 10
	// maxServerName caps the SNI kept from a ClientHello (DNS names are at
	// most 253 characters).
	maxServerName = 255
	// maxListEntries caps the versions, groups and key shares kept from one
	// ClientHello; real clients send a dozen or so.
	maxListEntries = 64
)

// helloRetryRandom marks a ServerHello as a HelloRetryRequest
// (RFC 8446, Section 4.1.3): SHA-256 of "HelloRetryRequest".
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

var errMalformed = errors.New("malformed handshake message")

// clientHello holds the ClientHello fields pqcheck reports.
type clientHello struct {
	serverName string
	versions   []uint16 // supported_versions, or the legacy version
	groups     []uint16 // supported_groups
	keyShares  []uint16 // groups of the key_share entries
}

// serverHello holds the ServerHello (or HelloRetryRequest) fields pqcheck
// reports.
type serverHello struct {
	hrr         bool
	version     uint16 // selected version
	cipherSuite uint16
	group       uint16 // key_share group, or the group a HelloRetryRequest asks for
	hasKeyShare bool
}

// fieldReader reads big-endian TLS fields and remembers if it ran out of
// input, so a parser can read on and check once at the end.
type fieldReader struct {
	b   []byte
	bad bool
}

func (c *fieldReader) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b) {
		c.bad = true
		return nil
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out
}

func (c *fieldReader) u8() int {
	b := c.take(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}

func (c *fieldReader) u16() int {
	b := c.take(2)
	if b == nil {
		return 0
	}
	return int(b[0])<<8 | int(b[1])
}

// vec8 and vec16 return a fieldReader over a vector with a 1- or 2-byte length
// prefix. The returned fieldReader is bad if this one is.
func (c *fieldReader) vec8() fieldReader {
	n := c.u8()
	b := c.take(n)
	return fieldReader{b: b, bad: c.bad}
}

func (c *fieldReader) vec16() fieldReader {
	n := c.u16()
	b := c.take(n)
	return fieldReader{b: b, bad: c.bad}
}

func (c *fieldReader) empty() bool { return len(c.b) == 0 }

// parseClientHello parses a ClientHello body (after the 4-byte handshake
// header).
func parseClientHello(body []byte) (*clientHello, error) {
	c := fieldReader{b: body}
	legacy := uint16(c.u16())
	c.take(32) // random
	c.vec8()   // legacy_session_id
	c.vec16()  // cipher_suites
	c.vec8()   // legacy_compression_methods
	if c.bad {
		return nil, errMalformed
	}
	ch := &clientHello{}
	if !c.empty() {
		exts := c.vec16()
		for !exts.bad && !exts.empty() {
			typ := exts.u16()
			data := exts.vec16()
			if exts.bad {
				break
			}
			switch typ {
			case extServerName:
				list := data.vec16()
				for !list.bad && !list.empty() {
					nameType := list.u8()
					name := list.vec16()
					if nameType == 0 && !name.bad && ch.serverName == "" {
						ch.serverName = string(name.b[:min(len(name.b), maxServerName)])
					}
				}
			case extSupportedVersions:
				list := data.vec8()
				for !list.bad && len(list.b) >= 2 && len(ch.versions) < maxListEntries {
					ch.versions = append(ch.versions, uint16(list.u16()))
				}
			case extSupportedGroups:
				list := data.vec16()
				for !list.bad && len(list.b) >= 2 && len(ch.groups) < maxListEntries {
					ch.groups = append(ch.groups, uint16(list.u16()))
				}
			case extKeyShare:
				list := data.vec16()
				for !list.bad && !list.empty() && len(ch.keyShares) < maxListEntries {
					group := uint16(list.u16())
					list.vec16() // key_exchange
					if !list.bad {
						ch.keyShares = append(ch.keyShares, group)
					}
				}
			}
		}
		if exts.bad {
			return nil, errMalformed
		}
	}
	if len(ch.versions) == 0 {
		ch.versions = []uint16{legacy}
	}
	return ch, nil
}

// parseServerHello parses a ServerHello body. A HelloRetryRequest is a
// ServerHello with a fixed random value.
func parseServerHello(body []byte) (*serverHello, error) {
	c := fieldReader{b: body}
	sh := &serverHello{version: uint16(c.u16())}
	random := c.take(32)
	c.vec8() // legacy_session_id_echo
	sh.cipherSuite = uint16(c.u16())
	c.u8() // legacy_compression_method
	if c.bad {
		return nil, errMalformed
	}
	sh.hrr = bytes.Equal(random, helloRetryRandom)
	if !c.empty() {
		exts := c.vec16()
		for !exts.bad && !exts.empty() {
			typ := exts.u16()
			data := exts.vec16()
			if exts.bad {
				break
			}
			switch typ {
			case extSupportedVersions:
				if v := data.u16(); !data.bad {
					sh.version = uint16(v)
				}
			case extKeyShare:
				// A HelloRetryRequest carries only the selected group; a
				// ServerHello carries the group and the server's share.
				if g := data.u16(); !data.bad {
					sh.group = uint16(g)
					sh.hasKeyShare = true
				}
			}
		}
		if exts.bad {
			return nil, errMalformed
		}
	}
	return sh, nil
}

// parseECDHEGroup reads the named group from a TLS 1.2 ServerKeyExchange
// for an ECDHE cipher suite (RFC 8422): curve_type 3 (named_curve), then
// the group and the length-prefixed public point.
func parseECDHEGroup(body []byte) (uint16, bool) {
	c := fieldReader{b: body}
	if c.u8() != 3 {
		return 0, false
	}
	group := uint16(c.u16())
	point := c.vec8()
	if c.bad || point.bad || len(point.b) == 0 {
		return 0, false
	}
	want := map[uint16]int{groupX25519: 32, groupX448: 56, groupSecp256r1: 65, groupSecp384r1: 97, groupSecp521r1: 133}
	if n, ok := want[group]; ok && n != len(point.b) {
		return 0, false
	}
	return group, true
}

// handshakeStream turns one direction of a TCP stream into TLS handshake
// messages. It is fed the reassembled bytes from the start of the stream
// each time more arrive and only parses what is new.
type handshakeStream struct {
	recordOff int    // offset of the next record header in the stream
	hs        []byte // handshake-record payloads, concatenated
	hsOff     int    // offset of the next handshake message in hs
	done      bool
	allowCCS  bool   // a ChangeCipherSpec record may precede the next message
	alert     string // a plaintext alert ended the stream
	err       string // why parsing stopped early, if not at a natural end
}

// feed parses the complete records in stream[recordOff:] and calls onMsg
// for every complete handshake message. onMsg returns false to stop.
func (s *handshakeStream) feed(stream []byte, onMsg func(typ byte, body []byte) bool) {
	for !s.done {
		if len(stream)-s.recordOff < 5 {
			return
		}
		h := stream[s.recordOff:]
		typ, major := h[0], h[1]
		n := int(h[3])<<8 | int(h[4])
		if major != 3 || typ < recordChangeCipherSpec || typ > recordApplicationData || n > maxRecordLen {
			s.stop("not a TLS record stream")
			return
		}
		if len(h) < 5+n {
			return
		}
		frag := h[5 : 5+n]
		s.recordOff += 5 + n
		switch typ {
		case recordChangeCipherSpec:
			// TLS 1.3 sends one for middlebox compatibility before the
			// second ClientHello or ServerHello after a retry. Anywhere else
			// it means the rest of the stream is encrypted.
			if !s.allowCCS {
				s.done = true
				return
			}
		case recordAlert:
			if len(frag) >= 2 {
				s.alert = alertName(frag[1])
			}
			s.done = true
			return
		case recordApplicationData:
			s.done = true
			return
		case recordHandshake:
			if len(s.hs)+len(frag) > maxHandshakeBuffer {
				s.stop("handshake larger than the buffer limit")
				return
			}
			s.hs = append(s.hs, frag...)
			for !s.done {
				rest := s.hs[s.hsOff:]
				if len(rest) < 4 {
					break
				}
				mlen := int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])
				if len(rest)-4 < mlen {
					if mlen > maxHandshakeBuffer {
						s.stop("handshake message larger than the buffer limit")
					}
					break
				}
				s.hsOff += 4 + mlen
				if !onMsg(rest[0], rest[4:4+mlen]) {
					s.done = true
				}
			}
		}
	}
}

func (s *handshakeStream) stop(reason string) {
	s.done = true
	s.err = reason
}
