// pqcheck — Post-quantum readiness checker for TLS servers, clients and packet captures.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/pqcheck · https://labs.stech-sol.com/tools/pqcheck

// Command pqcheck reports whether TLS connections use post-quantum (hybrid
// ML-KEM) key exchange. It probes servers, checks the clients that connect to
// it and reads packet captures, and says what to change when a connection is
// not ready.
package main

import (
	"bufio"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var Version = "v0.1.0"

const (
	toolName    = "pqcheck"
	description = "Post-quantum readiness checker for TLS servers, clients and packet captures."
)

const (
	exitReady    = 0 // every target or connection is READY
	exitNotReady = 1 // at least one is PARTIAL or NOT READY
	exitError    = 2 // usage error, or something could not be checked
)

const (
	defaultTimeout    = 10 * time.Second
	maxTimeout        = 10 * time.Minute
	defaultListenAddr = "127.0.0.1:8443"
	defaultPort       = "443"
	// maxTargetsFile caps how much of a --file is read.
	maxTargetsFile = 1 << 20
	maxTargets     = 10000
	// maxCAFile caps how much of a --ca-file is read.
	maxCAFile = 4 << 20
)

const (
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorBold   = "\033[1m"
	colorReset  = "\033[0m"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	// run prints help and errors itself, in the house format.
	fs.SetOutput(io.Discard)
	var (
		showVersion bool
		targetsFile string
		sni         string
		caFile      string
		jsonOut     bool
		pcapPath    string
		listen      listenFlag
		timeout     = durationFlag(defaultTimeout)
	)
	fs.StringVar(&targetsFile, "file", "", "")
	fs.StringVar(&targetsFile, "f", "", "")
	fs.StringVar(&sni, "sni", "", "")
	fs.StringVar(&sni, "s", "", "")
	fs.Var(&timeout, "timeout", "")
	fs.Var(&timeout, "t", "")
	fs.StringVar(&caFile, "ca-file", "", "")
	fs.StringVar(&caFile, "c", "", "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.BoolVar(&jsonOut, "j", false, "")
	fs.Var(&listen, "listen", "")
	fs.Var(&listen, "l", "")
	fs.StringVar(&pcapPath, "pcap", "", "")
	fs.StringVar(&pcapPath, "p", "", "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "V", false, "")

	positional, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printHelp(stdout)
		return 0
	}
	if err != nil {
		return usageError(stderr, "%s", flagMessage(err))
	}
	if showVersion {
		printVersion(stdout)
		return 0
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[longName(f.Name)] = true })
	color := useColor(stdout)

	switch {
	case listen.on:
		if opt := firstSet(set, "pcap", "file", "sni", "ca-file"); opt != "" {
			return usageError(stderr, "--%s cannot be used with --listen", opt)
		}
		addr := listen.addr
		switch {
		case len(positional) > 1:
			return usageError(stderr, "--listen takes one address, got %d", len(positional))
		case len(positional) == 1 && addr != "":
			return usageError(stderr, "--listen takes one address, got %q and %q", addr, positional[0])
		case len(positional) == 1:
			addr = positional[0]
		}
		if setting := mlkemDisabled(); setting != "" {
			return usageError(stderr, "GODEBUG=%s turns off ML-KEM in this program, so it cannot check clients; unset it", setting)
		}
		return runListen(listenConfig{
			addr:    addr,
			timeout: time.Duration(timeout),
			json:    jsonOut,
			color:   color,
		}, stdout, stderr)

	case set["pcap"]:
		if opt := firstSet(set, "file", "sni", "ca-file", "timeout"); opt != "" {
			return usageError(stderr, "--%s cannot be used with --pcap", opt)
		}
		if len(positional) > 0 {
			return usageError(stderr, "unexpected argument %q: --pcap reads one capture file", positional[0])
		}
		if pcapPath == "" {
			return usageError(stderr, "--pcap needs a file name (- reads standard input)")
		}
		return runCapture(pcapPath, jsonOut, color, stdout, stderr)
	}

	targets := make([]target, 0, len(positional))
	for _, arg := range positional {
		t, err := parseTarget(arg)
		if err != nil {
			return usageError(stderr, "%v", err)
		}
		targets = append(targets, t)
	}
	if set["file"] {
		fromFile, err := readTargetsFile(targetsFile)
		if err != nil {
			return usageError(stderr, "%v", err)
		}
		targets = append(targets, fromFile...)
	}
	if len(targets) == 0 {
		return usageError(stderr, "no target given: name a server, or use --file, --listen or --pcap")
	}
	if len(targets) > maxTargets {
		return usageError(stderr, "too many targets (%d): the limit is %d", len(targets), maxTargets)
	}
	if sni != "" {
		if err := checkServerName(sni); err != nil {
			return usageError(stderr, "invalid --sni: %v", err)
		}
	}
	var roots *x509.CertPool
	rootsName := "system roots"
	if set["ca-file"] {
		roots, err = loadCAFile(caFile)
		if err != nil {
			return usageError(stderr, "%v", err)
		}
		rootsName = caFile
	}
	if setting := mlkemDisabled(); setting != "" {
		return usageError(stderr, "GODEBUG=%s turns off ML-KEM in this program, so it cannot probe servers; unset it", setting)
	}
	return runProbe(targets, probeOptions{
		sni:       sni,
		timeout:   time.Duration(timeout),
		roots:     roots,
		rootsName: rootsName,
	}, jsonOut, color, stdout, stderr)
}

const helpText = `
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
`

func printHelp(w io.Writer) {
	fmt.Fprintf(w, "%s %s — %s\n", toolName, Version, description)
	_, _ = io.WriteString(w, helpText)
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "==> S-Tech Labs / %s %s <==\n\n", toolName, Version)
	fmt.Fprintf(w, "  Description:  %s\n", description)
	fmt.Fprintf(w, "  Repo:         https://github.com/s-tech-labs/%s\n", toolName)
	fmt.Fprintln(w, "  License:      MIT")
	fmt.Fprintln(w, "  Copyright:    (c) 2026 S-Tech Solutions — https://stech-sol.com")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Part of S-Tech Labs — https://labs.stech-sol.com")
}

// usageError reports a mistake on the command line and returns exit status 2.
func usageError(w io.Writer, format string, a ...any) int {
	fmt.Fprintf(w, "%s: %s\n", toolName, cleanText(fmt.Sprintf(format, a...)))
	fmt.Fprintf(w, "Run '%s --help' for usage.\n", toolName)
	return exitError
}

// parseArgs parses flags that appear before or after the positional
// arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

var shortNames = map[string]string{
	"f": "file", "s": "sni", "t": "timeout", "c": "ca-file", "j": "json",
	"l": "listen", "p": "pcap", "V": "version",
}

func longName(name string) string {
	if long, ok := shortNames[name]; ok {
		return long
	}
	return name
}

func firstSet(set map[string]bool, names ...string) string {
	for _, n := range names {
		if set[n] {
			return n
		}
	}
	return ""
}

// flagMessage restates an error from the flag package with the option
// spelt the way it is documented ("--long" or "-x").
func flagMessage(err error) string {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		return "unknown option " + optionName(name)
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return "option " + optionName(name) + " needs a value"
	}
	if arg, ok := strings.CutPrefix(msg, "bad flag syntax: "); ok {
		return "invalid option " + arg
	}
	// The flag package words a rejected value in one of two ways:
	//   invalid value "x" for flag -name: detail
	//   invalid boolean value "x" for -name: detail
	for _, prefix := range []string{"invalid value ", "invalid boolean value "} {
		rest, ok := strings.CutPrefix(msg, prefix)
		if !ok {
			continue
		}
		value, err := strconv.QuotedPrefix(rest)
		if err != nil {
			break
		}
		rest, ok = strings.CutPrefix(rest[len(value):], " for ")
		if !ok {
			break
		}
		rest = strings.TrimPrefix(strings.TrimPrefix(rest, "flag "), "-")
		name, detail, ok := strings.Cut(rest, ": ")
		if !ok {
			break
		}
		msg = "invalid value " + value + " for " + optionName(name)
		if detail != "parse error" {
			msg += ": " + detail
		}
		return msg
	}
	return msg
}

func optionName(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

// durationFlag accepts a Go duration ("1m30s", "500ms") or a whole number
// of seconds.
type durationFlag time.Duration

func (d *durationFlag) String() string { return time.Duration(*d).String() }

func (d *durationFlag) Set(s string) error {
	var v time.Duration
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 || n > int(maxTimeout/time.Second) {
			return fmt.Errorf("must be between 1 and %d seconds", int(maxTimeout/time.Second))
		}
		v = time.Duration(n) * time.Second
	} else {
		v, err = time.ParseDuration(s)
		if err != nil {
			return errors.New("want a duration such as 10s or a number of seconds")
		}
	}
	if v <= 0 || v > maxTimeout {
		return fmt.Errorf("must be more than 0 and at most %s", maxTimeout)
	}
	*d = durationFlag(v)
	return nil
}

// listenFlag is --listen with an optional address: "--listen" alone,
// "--listen ADDR" (the address arrives as a positional argument) or
// "--listen=ADDR".
type listenFlag struct {
	on   bool
	addr string
}

func (l *listenFlag) String() string {
	if l == nil {
		return ""
	}
	return l.addr
}

func (l *listenFlag) IsBoolFlag() bool { return true }

func (l *listenFlag) Set(v string) error {
	switch v {
	case "true":
		l.on = true
	case "false":
		l.on, l.addr = false, ""
	default:
		l.on, l.addr = true, v
	}
	return nil
}

// target is one server to probe.
type target struct {
	raw  string // as given, for the report
	host string // host name or IP address, without brackets
	port string
}

func (t target) addr() string { return net.JoinHostPort(t.host, t.port) }

// parseTarget accepts host, host:port, [v6]:port, a bare IPv6 address or
// an https:// URL.
func parseTarget(s string) (target, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return target{}, errors.New("empty target")
	}
	for _, r := range raw {
		if r <= ' ' || r == 0x7f || r >= utf8.RuneSelf {
			return target{}, fmt.Errorf("invalid target %q: use an ASCII host name (punycode for IDNs) or an IP address", raw)
		}
	}
	var host, port string
	switch {
	case strings.Contains(raw, "://"):
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return target{}, fmt.Errorf("invalid target %q: only https:// URLs are accepted", raw)
		}
		host, port = u.Hostname(), u.Port()
	default:
		h, p, err := net.SplitHostPort(raw)
		if err == nil {
			host, port = h, p
		} else {
			host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		}
	}
	if port == "" && !strings.HasSuffix(raw, ":") {
		port = defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return target{}, fmt.Errorf("invalid target %q: port must be 1-65535", raw)
	}
	if net.ParseIP(host) == nil {
		if err := checkServerName(host); err != nil {
			return target{}, fmt.Errorf("invalid target %q: %v", raw, err)
		}
	}
	return target{raw: raw, host: host, port: strconv.Itoa(n)}, nil
}

// checkServerName accepts a DNS host name as sent in SNI: letters, digits,
// hyphens, underscores and dots, at most 253 characters. IP addresses are
// not names (RFC 6066).
func checkServerName(name string) error {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return errors.New("host name must be 1-253 characters")
	}
	if net.ParseIP(name) != nil {
		return errors.New("an IP address is not a server name")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("bad host name %q", name)
		}
		for _, r := range label {
			ok := r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !ok {
				return fmt.Errorf("bad host name %q", name)
			}
		}
	}
	return nil
}

// readTargetsFile reads one target per line. Blank lines are skipped and
// "#" starts a comment.
func readTargetsFile(path string) ([]target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read targets: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTargetsFile+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read targets: %v", err)
	}
	if len(data) > maxTargetsFile {
		return nil, fmt.Errorf("targets file %s is larger than %d bytes", path, maxTargetsFile)
	}
	var targets []target
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 4096), maxTargetsFile)
	for line := 1; sc.Scan(); line++ {
		text, _, _ := strings.Cut(sc.Text(), "#")
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		t, err := parseTarget(text)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %v", path, line, err)
		}
		targets = append(targets, t)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cannot read targets: %v", err)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets in %s", path)
	}
	return targets, nil
}

// loadCAFile reads PEM CA certificates to trust instead of the system roots.
func loadCAFile(path string) (*x509.CertPool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read --ca-file: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCAFile+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read --ca-file: %v", err)
	}
	if len(data) > maxCAFile {
		return nil, fmt.Errorf("--ca-file %s is larger than %d bytes", path, maxCAFile)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("--ca-file %s holds no PEM certificates", path)
	}
	return pool, nil
}

// mlkemDisabled returns the GODEBUG setting that turns off ML-KEM in
// crypto/tls, if one is in effect. With it, pqcheck could neither offer nor
// accept ML-KEM and would report every peer as not ready.
func mlkemDisabled() string {
	last := map[string]string{}
	for _, kv := range strings.Split(os.Getenv("GODEBUG"), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		last[k] = v
	}
	for _, k := range []string{"tlsmlkem", "tlssecpmlkem"} {
		if last[k] == "0" {
			return k + "=0"
		}
	}
	return ""
}

// useColor reports whether w is a terminal and NO_COLOR is unset, so colour
// codes are never written into a pipe or file.
func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func paint(on bool, color, s string) string {
	if !on {
		return s
	}
	return color + s + colorReset
}

// cleanText makes untrusted text (server names from captures and clients,
// certificate names, peer error messages) safe to print on a terminal.
// Control characters (C0, DEL, C1), bidirectional overrides and invalid
// UTF-8 are shown as escape sequences, so the text cannot reposition output,
// change colours, set the window title or reorder what is shown.
func cleanText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// outputWidth is the column at which report lines are wrapped.
const outputWidth = 80

// writeRow prints "label value" with the value wrapped to outputWidth and
// continuation lines aligned under the value. labelColor, if set, colours
// the label without upsetting the alignment.
func writeRow(w io.Writer, indent, labelWidth int, label, labelColor, value string) {
	pad := labelWidth - utf8.RuneCountInString(label)
	if pad < 0 {
		pad = 0
	}
	if labelColor != "" {
		label = labelColor + label + colorReset
	}
	prefix := strings.Repeat(" ", indent) + label + strings.Repeat(" ", pad) + " "
	cont := strings.Repeat(" ", indent+labelWidth+1)
	writeWrapped(w, prefix, cont, value)
}

// writeBullet prints a wrapped bullet point.
func writeBullet(w io.Writer, indent int, bullet, text string) {
	prefix := strings.Repeat(" ", indent) + bullet + " "
	writeWrapped(w, prefix, strings.Repeat(" ", utf8.RuneCountInString(prefix)), text)
}

func writeWrapped(w io.Writer, first, cont, text string) {
	width := max(outputWidth-utf8.RuneCountInString(cont), 20)
	line := ""
	prefix := first
	for _, word := range strings.Fields(text) {
		if line != "" && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width {
			fmt.Fprintln(w, prefix+line)
			prefix, line = cont, ""
		}
		if line == "" {
			line = word
		} else {
			line += " " + word
		}
	}
	fmt.Fprintln(w, prefix+line)
}
