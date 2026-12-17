// Tests for pqcheck: command line, help, version banner, usage errors, targets and output helpers.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

const wantBanner = `==> S-Tech Labs / pqcheck v0.1.0 <==

  Description:  Post-quantum readiness checker for TLS servers, clients and packet captures.
  Repo:         https://github.com/s-tech-labs/pqcheck
  License:      MIT
  Copyright:    (c) 2026 S-Tech Solutions — https://stech-sol.com

  Part of S-Tech Labs — https://labs.stech-sol.com
`

// pqcheck --version and pqcheck -V print the banner.
func TestVersionBanner(t *testing.T) {
	if Version != "v0.1.0" {
		t.Fatalf("Version = %q, want v0.1.0", Version)
	}
	for _, flag := range []string{"--version", "-V", "-version"} {
		code, out, errOut := runCLI(t, flag)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, stderr %q", flag, code, errOut)
		}
		if out != wantBanner {
			t.Errorf("%s: banner differs:\n%s\nwant:\n%s", flag, out, wantBanner)
		}
	}
}

// pqcheck --help and pqcheck -h print the help to stdout.
func TestHelp(t *testing.T) {
	for _, flag := range []string{"--help", "-h", "-help"} {
		code, out, errOut := runCLI(t, flag)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, stderr %q", flag, code, errOut)
		}
		first, _, _ := strings.Cut(out, "\n")
		if want := "pqcheck v0.1.0 — " + description; first != want {
			t.Errorf("%s: first line %q, want %q", flag, first, want)
		}
		assertContains(t, out,
			"\nUsage:\n", "\nOptions:\n", "\nExamples:\n", "\nNotes:\n", "\nExit status:\n",
			"-f, --file <FILE>",
			"-s, --sni <NAME>",
			"-t, --timeout <DURATION>",
			"-c, --ca-file <FILE>",
			"-j, --json",
			"-l, --listen [<ADDR>]",
			"-p, --pcap <FILE>",
			"-h, --help",
			"-V, --version",
			"  pqcheck example.com\n",
			"  pqcheck --file targets.txt --json\n",
			"  pqcheck --listen 127.0.0.1:8443\n",
			"  pqcheck --pcap capture.pcapng\n",
			"  2  Usage error (bad option or argument)",
			"Manual: https://labs.stech-sol.com/tools/pqcheck\n",
		)
		for i, line := range strings.Split(out, "\n") {
			if n := len([]rune(line)); n > 80 && i > 0 {
				t.Errorf("%s: help line %d is %d columns: %q", flag, i, n, line)
			}
		}
	}
}

// Unknown options, missing values and bad values exit 2 with a hint.
func TestUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--bogus"}, "pqcheck: unknown option --bogus"},
		{[]string{"-x", "example.com"}, "pqcheck: unknown option -x"},
		{[]string{"--sni"}, "pqcheck: option --sni needs a value"},
		{[]string{"--timeout", "soon", "example.com"}, `pqcheck: invalid value "soon" for --timeout`},
		{[]string{"--timeout", "0", "example.com"}, `pqcheck: invalid value "0" for --timeout`},
		{[]string{"-t", "11m", "example.com"}, `pqcheck: invalid value "11m" for -t`},
		{[]string{"--json=maybe", "example.com"}, `pqcheck: invalid value "maybe" for --json`},
		{nil, "pqcheck: no target given"},
		{[]string{"exa mple.com"}, "invalid target"},
		{[]string{"example.com:0"}, "port must be 1-65535"},
		{[]string{"example.com:99999"}, "port must be 1-65535"},
		{[]string{"example.com:"}, "port must be 1-65535"},
		{[]string{"http://example.com"}, "only https:// URLs are accepted"},
		{[]string{"exämple.com"}, "use an ASCII host name"},
		{[]string{"bad!name"}, "bad host name"},
		{[]string{"--sni", "192.0.2.1", "example.com"}, "invalid --sni: an IP address is not a server name"},
		{[]string{"--sni", "a b", "example.com"}, "invalid --sni"},
		{[]string{"--listen", "--pcap", "x.pcap"}, "--pcap cannot be used with --listen"},
		{[]string{"--listen", "--sni", "example.com"}, "--sni cannot be used with --listen"},
		{[]string{"--listen", "--ca-file", "ca.pem"}, "--ca-file cannot be used with --listen"},
		{[]string{"--listen", "--file", "t.txt"}, "--file cannot be used with --listen"},
		{[]string{"--listen", "a:1", "b:2"}, "--listen takes one address"},
		{[]string{"--listen=127.0.0.1:1", "127.0.0.1:2"}, "--listen takes one address"},
		{[]string{"--listen", "no such host!"}, "invalid listen address"},
		{[]string{"--pcap", "x.pcap", "example.com"}, "unexpected argument \"example.com\""},
		{[]string{"--pcap", "x.pcap", "--sni", "example.com"}, "--sni cannot be used with --pcap"},
		{[]string{"--pcap", "x.pcap", "--timeout", "5"}, "--timeout cannot be used with --pcap"},
		{[]string{"--pcap", "x.pcap", "--file", "t.txt"}, "--file cannot be used with --pcap"},
		{[]string{"--pcap", ""}, "--pcap needs a file name"},
		{[]string{"--file", "/nonexistent/targets.txt"}, "cannot read targets"},
		{[]string{"--ca-file", "/nonexistent/ca.pem", "example.com"}, "cannot read --ca-file"},
	}
	for _, tc := range cases {
		code, out, errOut := runCLI(t, tc.args...)
		if code != 2 {
			t.Errorf("%q: exit %d, want 2 (stderr %q)", tc.args, code, errOut)
		}
		if out != "" {
			t.Errorf("%q: unexpected stdout %q", tc.args, out)
		}
		if !strings.Contains(errOut, tc.want) || !strings.HasSuffix(errOut, "Run 'pqcheck --help' for usage.\n") {
			t.Errorf("%q: stderr %q, want %q and the help hint", tc.args, errOut, tc.want)
		}
	}
}

// pqcheck host, host:port, [v6]:port and https:// URLs are all accepted.
func TestParseTarget(t *testing.T) {
	cases := []struct{ in, host, port string }{
		{"example.com", "example.com", "443"},
		{"example.com:8443", "example.com", "8443"},
		{" Example.COM ", "Example.COM", "443"},
		{"192.0.2.10", "192.0.2.10", "443"},
		{"192.0.2.10:993", "192.0.2.10", "993"},
		{"[2001:db8::10]:8443", "2001:db8::10", "8443"},
		{"[2001:db8::10]", "2001:db8::10", "443"},
		{"2001:db8::10", "2001:db8::10", "443"},
		{"https://example.com/path?q=1", "example.com", "443"},
		{"https://example.com:8443/", "example.com", "8443"},
		{"_dmarc.example.com", "_dmarc.example.com", "443"},
		{"example.com.", "example.com.", "443"},
	}
	for _, tc := range cases {
		got, err := parseTarget(tc.in)
		if err != nil {
			t.Errorf("parseTarget(%q): %v", tc.in, err)
			continue
		}
		if got.host != tc.host || got.port != tc.port {
			t.Errorf("parseTarget(%q) = %q %q, want %q %q", tc.in, got.host, got.port, tc.host, tc.port)
		}
	}
	long := strings.Repeat("a", 64) + ".example.com"
	if _, err := parseTarget(long); err == nil {
		t.Errorf("parseTarget accepted a 64-character label")
	}
}

// pqcheck --file targets.txt reads one target per line; # starts a comment.
func TestReadTargetsFile(t *testing.T) {
	path := mustWriteFile(t, "targets.txt", []byte("# servers to check\nexample.com\n\n  api.example.com:8443  # staging\n[2001:db8::1]:443\n"))
	targets, err := readTargetsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tg := range targets {
		got = append(got, tg.addr())
	}
	want := "example.com:443 api.example.com:8443 [2001:db8::1]:443"
	if strings.Join(got, " ") != want {
		t.Errorf("targets = %v, want %s", got, want)
	}

	bad := mustWriteFile(t, "bad.txt", []byte("example.com\nnot a host\n"))
	code, _, errOut := runCLI(t, "--file", bad)
	if code != 2 || !strings.Contains(errOut, "bad.txt line 2: invalid target") {
		t.Errorf("bad file: exit %d, stderr %q", code, errOut)
	}
	empty := mustWriteFile(t, "empty.txt", []byte("# nothing here\n"))
	code, _, errOut = runCLI(t, "-f", empty)
	if code != 2 || !strings.Contains(errOut, "no targets in") {
		t.Errorf("empty file: exit %d, stderr %q", code, errOut)
	}
	huge := mustWriteFile(t, "huge.txt", bytes.Repeat([]byte("example.com\n"), maxTargetsFile/12+1))
	code, _, errOut = runCLI(t, "--file", huge)
	if code != 2 || !strings.Contains(errOut, "larger than") {
		t.Errorf("huge file: exit %d, stderr %q", code, errOut)
	}
}

// --ca-file must hold at least one PEM certificate.
func TestLoadCAFile(t *testing.T) {
	if _, err := loadCAFile(caFile(t)); err != nil {
		t.Fatalf("loadCAFile: %v", err)
	}
	notPEM := mustWriteFile(t, "ca.pem", []byte("not a certificate"))
	code, _, errOut := runCLI(t, "--ca-file", notPEM, "example.com")
	if code != 2 || !strings.Contains(errOut, "holds no PEM certificates") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// --timeout takes a duration or whole seconds.
func TestDurationFlag(t *testing.T) {
	cases := map[string]time.Duration{"5": 5 * time.Second, "1.5s": 1500 * time.Millisecond, "250ms": 250 * time.Millisecond, "2m": 2 * time.Minute, "600": 10 * time.Minute}
	for in, want := range cases {
		var d durationFlag
		if err := d.Set(in); err != nil || time.Duration(d) != want {
			t.Errorf("Set(%q) = %v, %v; want %v", in, time.Duration(d), err, want)
		}
	}
	for _, in := range []string{"0", "-1", "601", "0s", "-5s", "1h", "ten", "99999999999999999999"} {
		var d durationFlag
		if err := d.Set(in); err == nil {
			t.Errorf("Set(%q) accepted %v", in, time.Duration(d))
		}
	}
}

// GODEBUG=tlsmlkem=0 would make every peer look not ready, so pqcheck
// refuses to run with it.
func TestGODEBUGThatDisablesMLKEM(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	code, _, errOut := runCLI(t, "127.0.0.1:1")
	if code != 2 || !strings.Contains(errOut, "GODEBUG=tlsmlkem=0 turns off ML-KEM") {
		t.Errorf("probe: exit %d, stderr %q", code, errOut)
	}
	t.Setenv("GODEBUG", "tlssecpmlkem=0")
	code, _, errOut = runCLI(t, "--listen", "127.0.0.1:0")
	if code != 2 || !strings.Contains(errOut, "GODEBUG=tlssecpmlkem=0") {
		t.Errorf("listen: exit %d, stderr %q", code, errOut)
	}
	t.Setenv("GODEBUG", "tlsmlkem=0,tlsmlkem=1")
	if got := mlkemDisabled(); got != "" {
		t.Errorf("mlkemDisabled() = %q after the setting was turned back on", got)
	}
}

// Text from peers and captures cannot inject terminal escape sequences.
func TestCleanText(t *testing.T) {
	cases := map[string]string{
		"plain.example":       "plain.example",
		"evil\x1b[2Jname":     `evil\x1b[2Jname`,
		"line\nbreak\r\ttab":  `line\nbreak\r\ttab`,
		"bidi\u202eoverride":  `bidi\u202eoverride`,
		"c1\u009bcontrol":     `c1\u009bcontrol`,
		"bad\xffutf8":         `bad\xffutf8`,
		"del\x7f":             `del\x7f`,
		"unicode café, 東京 ok": "unicode café, 東京 ok",
	}
	for in, want := range cases {
		if got := cleanText(in); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
}

// Colour is used only on a terminal and never when NO_COLOR is set.
func TestUseColor(t *testing.T) {
	var buf bytes.Buffer
	if useColor(&buf) {
		t.Error("colour enabled for a buffer")
	}
	t.Setenv("NO_COLOR", "1")
	if useColor(&buf) {
		t.Error("colour enabled with NO_COLOR set")
	}
	if got := paint(false, colorRed, "x"); got != "x" {
		t.Errorf("paint without colour = %q", got)
	}
	if got := paint(true, colorRed, "x"); got != colorRed+"x"+colorReset {
		t.Errorf("paint with colour = %q", got)
	}
}

// Long report lines wrap at 80 columns under the value column.
func TestWriteRowWraps(t *testing.T) {
	var b bytes.Buffer
	writeRow(&b, 2, 10, "Label", "", strings.Repeat("word ", 30))
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("no wrapping:\n%s", b.String())
	}
	for _, l := range lines {
		if len(l) > 80 {
			t.Errorf("line too long (%d): %q", len(l), l)
		}
	}
	if !strings.HasPrefix(lines[0], "  Label      word") || !strings.HasPrefix(lines[1], strings.Repeat(" ", 13)+"word") {
		t.Errorf("bad alignment:\n%s", b.String())
	}
}

// Group, version and alert names follow the IANA registries.
func TestNames(t *testing.T) {
	cases := map[uint16]string{
		0x11EC: "X25519MLKEM768",
		0x11EB: "SecP256r1MLKEM768",
		0x11ED: "SecP384r1MLKEM1024",
		0x001D: "X25519",
		0x0017: "secp256r1",
		0x0201: "MLKEM768",
		0x6399: "X25519Kyber768Draft00 (deprecated draft, not PQ-ready)",
		0xFE30: "0xFE30",
	}
	for g, want := range cases {
		if got := groupName(g); got != want {
			t.Errorf("groupName(0x%04X) = %q, want %q", g, got, want)
		}
	}
	if !isGREASE(0x2A2A) || isGREASE(0x2A2B) || isGREASE(0x11EC) {
		t.Error("isGREASE is wrong")
	}
	if got := groupList([]uint16{0x0A0A, 0x11EC, 0x001D}); strings.Join(got, ",") != "X25519MLKEM768,X25519" {
		t.Errorf("groupList kept GREASE: %v", got)
	}
	if !isPQGroup(0x11EC) || !isPQGroup(0x0202) || isPQGroup(0x6399) || isPQGroup(0x001D) {
		t.Error("isPQGroup is wrong")
	}
	if versionName(0x0304) != "TLS 1.3" || versionName(0x7F1C) != "TLS 1.3 draft 28" || versionName(0x0300) != "SSL 3.0" {
		t.Error("versionName is wrong")
	}
	if alertName(40) != "handshake_failure" || alertName(250) != "alert 250" {
		t.Error("alertName is wrong")
	}
}
