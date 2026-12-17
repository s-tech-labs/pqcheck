// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"time"
)

// certReport describes the certificate chain a server sent. It is about
// authentication, which a future quantum computer threatens only at the
// time of a connection, unlike key exchange, whose recorded traffic can be
// decrypted later.
type certReport struct {
	Verified    bool       `json:"verified"`
	Roots       string     `json:"verified_against"`
	VerifyError string     `json:"verify_error,omitempty"`
	PostQuantum bool       `json:"post_quantum"`
	Summary     string     `json:"summary"`
	Note        string     `json:"note"`
	Chain       []certInfo `json:"chain"`
	Problems    []string   `json:"problems"`
}

type certInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Key       string    `json:"key"`
	Signature string    `json:"signature"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// NIST object identifiers for ML-DSA (FIPS 204) keys and signatures.
var mldsaOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

// analyseCertificates verifies the chain against roots (nil: the system
// roots) for name, and reports each certificate's algorithms and any
// present-day weakness.
func analyseCertificates(certs []*x509.Certificate, name string, roots *x509.CertPool, rootsName string, now time.Time) certReport {
	r := certReport{Roots: rootsName, Chain: []certInfo{}, Problems: []string{}}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       name,
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
	})
	if err != nil {
		r.VerifyError = err.Error()
		r.Problems = append(r.Problems, "certificate not trusted: "+err.Error())
	} else {
		r.Verified = true
	}

	for i, c := range certs {
		key, pq, rsaBits := describeKey(c)
		sig, sigPQ := describeSignature(c)
		r.Chain = append(r.Chain, certInfo{
			Subject:   c.Subject.String(),
			Issuer:    c.Issuer.String(),
			Key:       key,
			Signature: sig,
			NotBefore: c.NotBefore.UTC(),
			NotAfter:  c.NotAfter.UTC(),
		})
		if i == 0 {
			r.PostQuantum = pq && sigPQ
		}
		if rsaBits > 0 && rsaBits < 2048 {
			r.Problems = append(r.Problems, fmt.Sprintf("certificate %d has a %d-bit RSA key: use at least 2048 bits", i, rsaBits))
		}
		selfSigned := bytes.Equal(c.RawSubject, c.RawIssuer)
		if weakSignature(c.SignatureAlgorithm) && !selfSigned {
			r.Problems = append(r.Problems, fmt.Sprintf("certificate %d is signed with %s, which is broken: reissue it with SHA-256 or better", i, c.SignatureAlgorithm))
		}
		if err == nil {
			continue
		}
		// Verify stops at the first error; say plainly which certificate
		// has expired.
		switch {
		case now.After(c.NotAfter):
			r.Problems = append(r.Problems, fmt.Sprintf("certificate %d expired on %s", i, c.NotAfter.UTC().Format(time.DateOnly)))
		case now.Before(c.NotBefore):
			r.Problems = append(r.Problems, fmt.Sprintf("certificate %d is not valid until %s", i, c.NotBefore.UTC().Format(time.DateOnly)))
		}
	}

	if r.PostQuantum {
		r.Summary = "yes: the server certificate uses ML-DSA"
		r.Note = "Clients must support ML-DSA signatures to connect."
	} else {
		r.Summary = fmt.Sprintf("no: classical signatures (%s); plan the migration", r.Chain[0].Key)
		r.Note = "ML-DSA certificates are not yet part of the Web PKI, so there is nothing to change today. Signatures cannot be forged after the fact, so classical authentication is not a harvest-now-decrypt-later risk."
	}
	return r
}

// describeKey names a certificate's public key, says whether it is
// post-quantum, and returns the RSA modulus size (0 for other keys).
func describeKey(c *x509.Certificate) (string, bool, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return fmt.Sprintf("RSA %d", bits), false, bits
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name, false, 0
	case ed25519.PublicKey:
		return "Ed25519", false, 0
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		return "unknown", false, 0
	}
	oid := spki.Algorithm.Algorithm.String()
	if name, ok := mldsaOIDs[oid]; ok {
		return name, true, 0
	}
	return "unknown (OID " + oid + ")", false, 0
}

// describeSignature names the algorithm the issuer signed with.
func describeSignature(c *x509.Certificate) (string, bool) {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String(), false
	}
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &outer); err != nil {
		return "unknown", false
	}
	oid := outer.Algorithm.Algorithm.String()
	if name, ok := mldsaOIDs[oid]; ok {
		return name, true
	}
	return "unknown (OID " + oid + ")", false
}

func weakSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func describeCert(c certInfo) string {
	subject := c.Subject
	if subject == "" {
		subject = "(empty subject)"
	}
	return fmt.Sprintf("%s, %s, signed with %s, valid until %s",
		cleanText(subject), c.Key, c.Signature, c.NotAfter.Format(time.DateOnly))
}
