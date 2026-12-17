// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

package main

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// IANA TLS Supported Groups registry code points that pqcheck names.
const (
	groupSecp256r1          = 0x0017
	groupSecp384r1          = 0x0018
	groupSecp521r1          = 0x0019
	groupX25519             = 0x001D
	groupX448               = 0x001E
	groupMLKEM512           = 0x0200
	groupMLKEM768           = 0x0201
	groupMLKEM1024          = 0x0202
	groupSecP256r1MLKEM768  = 0x11EB
	groupX25519MLKEM768     = 0x11EC
	groupSecP384r1MLKEM1024 = 0x11ED
	groupX25519Kyber768     = 0x6399
	groupSecP256r1Kyber768  = 0x639A
)

var groupNames = map[uint16]string{
	groupSecp256r1:          "secp256r1",
	groupSecp384r1:          "secp384r1",
	groupSecp521r1:          "secp521r1",
	26:                      "brainpoolP256r1",
	27:                      "brainpoolP384r1",
	28:                      "brainpoolP512r1",
	groupX25519:             "X25519",
	groupX448:               "X448",
	31:                      "brainpoolP256r1tls13",
	32:                      "brainpoolP384r1tls13",
	33:                      "brainpoolP512r1tls13",
	256:                     "ffdhe2048",
	257:                     "ffdhe3072",
	258:                     "ffdhe4096",
	259:                     "ffdhe6144",
	260:                     "ffdhe8192",
	groupMLKEM512:           "MLKEM512",
	groupMLKEM768:           "MLKEM768",
	groupMLKEM1024:          "MLKEM1024",
	groupSecP256r1MLKEM768:  "SecP256r1MLKEM768",
	groupX25519MLKEM768:     "X25519MLKEM768",
	groupSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	groupX25519Kyber768:     "X25519Kyber768Draft00",
	groupSecP256r1Kyber768:  "SecP256r1Kyber768Draft00",
}

// groupKind sorts a key exchange group by what it protects against.
type groupKind int

const (
	kindClassical groupKind = iota // (EC)DH only: open to a future quantum computer
	kindHybrid                     // classical ECDH combined with ML-KEM
	kindPureMLKEM                  // ML-KEM on its own
	kindDraft                      // pre-standard Kyber code point, now withdrawn
	kindGREASE                     // RFC 8701 placeholder value, not a real group
	kindUnknown
)

func classifyGroup(g uint16) groupKind {
	switch {
	case isGREASE(g):
		return kindGREASE
	case g == groupX25519MLKEM768 || g == groupSecP256r1MLKEM768 || g == groupSecP384r1MLKEM1024:
		return kindHybrid
	case g == groupMLKEM512 || g == groupMLKEM768 || g == groupMLKEM1024:
		return kindPureMLKEM
	case g == groupX25519Kyber768 || g == groupSecP256r1Kyber768:
		return kindDraft
	case g >= 1 && g <= 33, g >= 256 && g <= 260:
		return kindClassical
	default:
		return kindUnknown
	}
}

// isPQGroup reports whether a group includes ML-KEM, the standardised
// post-quantum key encapsulation (FIPS 203).
func isPQGroup(g uint16) bool {
	k := classifyGroup(g)
	return k == kindHybrid || k == kindPureMLKEM
}

// isGREASE reports whether v is one of the reserved 0x?A?A values that
// clients send to keep servers tolerant of unknown values (RFC 8701).
func isGREASE(v uint16) bool {
	return v&0x0F0F == 0x0A0A && v>>8 == v&0xFF
}

// groupName returns the IANA name of a group, marking the withdrawn Kyber
// drafts so they are never mistaken for ML-KEM.
func groupName(g uint16) string {
	name, ok := groupNames[g]
	if !ok {
		return fmt.Sprintf("0x%04X", g)
	}
	if classifyGroup(g) == kindDraft {
		return name + " (deprecated draft, not PQ-ready)"
	}
	return name
}

// groupList names the groups in order, leaving out GREASE values.
func groupList(groups []uint16) []string {
	out := []string{}
	for _, g := range groups {
		if !isGREASE(g) {
			out = append(out, groupName(g))
		}
	}
	return out
}

// pqGroups returns the names of the ML-KEM groups in groups.
func pqGroups(groups []uint16) []string {
	out := []string{}
	for _, g := range groups {
		if isPQGroup(g) {
			out = append(out, groupName(g))
		}
	}
	return out
}

func hasGroupKind(groups []uint16, kind groupKind) bool {
	for _, g := range groups {
		if classifyGroup(g) == kind {
			return true
		}
	}
	return false
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	}
	if v>>8 == 0x7F {
		return fmt.Sprintf("TLS 1.3 draft %d", v&0xFF)
	}
	return fmt.Sprintf("0x%04X", v)
}

// versionList names the versions in order, leaving out GREASE values.
func versionList(versions []uint16) []string {
	out := []string{}
	for _, v := range versions {
		if !isGREASE(v) {
			out = append(out, versionName(v))
		}
	}
	return out
}

func cipherSuiteName(id uint16) string {
	return tls.CipherSuiteName(id)
}

// alertNames covers the alerts a server or client sends while refusing a
// handshake (RFC 8446, Section 6).
var alertNames = map[byte]string{
	0:   "close_notify",
	10:  "unexpected_message",
	20:  "bad_record_mac",
	22:  "record_overflow",
	40:  "handshake_failure",
	42:  "bad_certificate",
	43:  "unsupported_certificate",
	44:  "certificate_revoked",
	45:  "certificate_expired",
	46:  "certificate_unknown",
	47:  "illegal_parameter",
	48:  "unknown_ca",
	49:  "access_denied",
	50:  "decode_error",
	51:  "decrypt_error",
	70:  "protocol_version",
	71:  "insufficient_security",
	80:  "internal_error",
	86:  "inappropriate_fallback",
	90:  "user_canceled",
	109: "missing_extension",
	110: "unsupported_extension",
	112: "unrecognized_name",
	116: "certificate_required",
	120: "no_application_protocol",
}

func alertName(d byte) string {
	if name, ok := alertNames[d]; ok {
		return name
	}
	return fmt.Sprintf("alert %d", d)
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}
