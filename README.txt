pqcheck 0.1.0
Post-quantum readiness checker for TLS servers, clients and packet captures.

Tells you whether TLS connections use post-quantum key exchange, and what to
change when they do not. Against a server it runs a few short handshakes: the
full offer a current client makes, each hybrid ML-KEM group (X25519MLKEM768,
SecP256r1MLKEM768, SecP384r1MLKEM1024) on its own, and classical groups only.
It reports READY, PARTIAL (ML-KEM only after a HelloRetryRequest, or only when
it is the sole offer) or NOT READY (no TLS 1.3, or TLS 1.3 without ML-KEM),
with concrete fixes such as the nginx and OpenSSL 3.5 setting. It also
verifies the certificate chain and flags present-day weaknesses: untrusted or
expired certificates, RSA keys under 2048 bits and SHA-1 signatures. --listen
checks clients instead: point curl or any TLS client at it to see which groups
it offered and what was negotiated. --pcap reads pcap and pcapng captures,
reassembles TCP streams and reports every TLS handshake it finds, including
clients still offering the withdrawn X25519Kyber768Draft00. Probes send no
application data.

  Version:   0.1.0
  Language:  Go
  Platform:  Linux x86-64 (static binary)
  Licence:   MIT
  Manual:    https://labs.stech-sol.com/tools/pqcheck
  Source:    https://github.com/s-tech-labs/pqcheck

FEATURES
  - Probes servers with the full offer, each hybrid ML-KEM group alone, and
    classical groups only
  - READY, PARTIAL or NOT READY verdicts with specific fixes (group order,
    OpenSSL 3.5+, Go 1.24+, BoringSSL/AWS-LC)
  - Spots HelloRetryRequest round trips and servers that accept ML-KEM only as
    the sole offer
  - Certificate checks: trust, RSA under 2048 bits, SHA-1 signatures, expiry
  - --listen checks any TLS client, e.g. curl -k, with a throwaway self-signed
    certificate
  - --pcap reads pcap and pcapng (Ethernet, VLAN, Linux SLL/SLL2, raw IP),
    reassembles TCP and reports each handshake
  - JSON output and exit codes for scripts and CI

INSTALL
  curl -LO https://labs.stech-sol.com/downloads/pqcheck/0.1.0/pqcheck_linux_amd64
  chmod +x pqcheck_linux_amd64
  sudo mv pqcheck_linux_amd64 /usr/local/bin/pqcheck

  Check the download against the published SHA-256 checksums:
    curl -LO https://labs.stech-sol.com/downloads/pqcheck/0.1.0/pqcheck_0.1.0_checksums.txt
    sha256sum --check --ignore-missing pqcheck_0.1.0_checksums.txt

USAGE
  pqcheck v0.1.0 — Post-quantum readiness checker for TLS servers, clients and packet captures.

  Usage:
    pqcheck [options] <HOST[:PORT]> [<HOST[:PORT]> ...]
    pqcheck [options] --file <FILE>
    pqcheck [options] --listen [<ADDR>]
    pqcheck [options] --pcap <FILE>

  Options:
    -f, --file <FILE>         Read targets from a file, one host[:port] per line
                              (# starts a comment)
    -s, --sni <NAME>          Server name to send and verify (default: the target
                              host)
    -t, --timeout <DURATION>  Time limit for each handshake, or for each client
                              with --listen, e.g. 5s or 5 (default: 10s)
    -c, --ca-file <FILE>      Verify certificates against the CA certificates in
                              this PEM file instead of the system roots
    -j, --json                Output as JSON (one line per client with --listen)
    -l, --listen [<ADDR>]     Check TLS clients: serve on ADDR and report each
                              client that connects (default: 127.0.0.1:8443)
    -p, --pcap <FILE>         Analyse the TLS handshakes in a pcap or pcapng file
                              (- reads standard input)
    -h, --help                Show this help and exit
    -V, --version             Show version and licence and exit

  Examples:
    pqcheck example.com
    pqcheck --file targets.txt --json
    pqcheck --listen 127.0.0.1:8443
    pqcheck --pcap capture.pcapng
    pqcheck --sni www.example.com 192.0.2.10 [2001:db8::10]:8443
    curl -k https://127.0.0.1:8443/
    sudo tcpdump -i any -w capture.pcap 'tcp port 443'

  Notes:
    A probe runs a few TLS handshakes per target and sends no application data.
    READY means a hybrid ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768 or
    SecP384r1MLKEM1024) is negotiated by default. The certificate chain is
    verified separately; a failure is reported, not fatal.
    --listen uses a throwaway self-signed certificate, so clients need -k or
    similar, and it listens on loopback unless given another address.

  Exit status:
    0  Every target, or every complete handshake in a capture, is READY;
       --listen stopped normally
    1  At least one target or captured handshake is not READY
    2  Usage error (bad option or argument), or a target or capture could not
       be checked

  Manual: https://labs.stech-sol.com/tools/pqcheck

REQUIREMENTS
  - None for the binary. Building needs Go 1.26 or newer; no third-party
    modules.
  - Dependencies: stdlib only — crypto/tls, crypto/x509, net, encoding/binary

BUILD FROM SOURCE
  git clone https://github.com/s-tech-labs/pqcheck.git
  cd pqcheck
  CGO_ENABLED=0 go build -trimpath -o pqcheck .
  ./pqcheck --version

TEST
  go test ./...

LICENCE
  MIT. Copyright (c) 2026 S-Tech Solutions. See LICENSE.

---
Part of S-Tech Labs (https://labs.stech-sol.com), the open source side of
S-Tech Solutions (https://stech-sol.com). For work bigger than a small tool,
Corporate IO (https://corporate-io.com) is S-Tech's custom software house.
