package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"mainspring/internal/cryptoaudit"
	"mainspring/internal/doh"
	"mainspring/internal/model"
	"mainspring/internal/probe"
	"mainspring/internal/report"
	"mainspring/internal/store"
)

// Exit codes
const (
	ExitOK           = 0
	ExitRuntimeError = 1
	ExitPolicyFlag   = 2
	ExitTrustFailure = 3
)

// Hooks allows tests to inject in-memory transports without opening sockets.
type Hooks struct {
	DialFunc  func(ctx context.Context, vantage, addr string) (net.Conn, error)
	DoHClient *http.Client
}

// Run executes the mainspring CLI and returns a process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return RunWithHooks(ctx, args, stdout, stderr, Hooks{})
}

// RunWithHooks executes the mainspring CLI with optional transport hooks.
func RunWithHooks(ctx context.Context, args []string, stdout, stderr io.Writer, hooks Hooks) int {
	if len(args) == 0 {
		printUsage(stderr)
		return ExitRuntimeError
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return ExitOK
	case "inspect":
		return runInspectOrVerify(ctx, "inspect", rest, stdout, stderr, hooks)
	case "verify":
		return runInspectOrVerify(ctx, "verify", rest, stdout, stderr, hooks)
	case "resolve":
		return runResolve(ctx, rest, stdout, stderr, hooks)
	case "pin":
		return runPin(rest, stdout, stderr)
	case "history":
		return runHistory(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return ExitRuntimeError
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `mainspring — self-contained certificate, PQC, multi-DoH & out-of-band pin verifier

Usage:
  mainspring <subcommand> [options] [target]

Subcommands:
  inspect <domain[:port]>   Inspect TLS key exchange, full cert chain, DoH resolvers, SCTs, and local pin/history
  verify  <domain[:port]>   Strictly verify out-of-band pin, cert agreement across resolvers, PQ key exchange & chain policy
  resolve <domain>          Compare DNS A/AAAA & DNSSEC algorithms across multiple independent DoH resolvers
  pin     <add|list|show|remove>  Manage out-of-band verified SHA-256 certificate/SPKI pins (no blind TOFU)
  history [domain[:port]]   Show local observation timeline and detected changes

Exit codes:
  0  All checks passed
  1  Usage, configuration, or runtime/network error
  2  Cryptographic or policy finding (e.g., non-PQ key exchange, P-256/Ed25519 in chain, invalid/expired cert)
  3  Trust violation (pin mismatch, unpinned in verify mode, cert disagreement across resolvers/vantages, or quorum failure)

Run "mainspring <subcommand> --help" for subcommand options.
`)
}

func runInspectOrVerify(ctx context.Context, mode string, args []string, stdout, stderr io.Writer, hooks Hooks) int {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		jsonOut            bool
		dataDir            string
		resolversFlag      string
		quorum             int
		maxIPs             int
		connectIP          string
		vantagesFlag       string
		expectedPin        string
		expectedSPKI       string
		strictPQC          bool
		failOnWarn         bool
		requireIPAgreement bool
		caFile             string
		noRecord           bool
		checkDNSSEC        bool
		timeout            time.Duration
	)

	fs.BoolVar(&jsonOut, "json", false, "output structured JSON")
	fs.StringVar(&dataDir, "data-dir", "", "local data directory for pins and history (default ~/.config/mainspring)")
	fs.StringVar(&resolversFlag, "resolvers", "cloudflare,google,quad9", "comma-separated DoH resolvers (cloudflare,google,quad9,system,https://..., or none)")
	fs.IntVar(&quorum, "quorum", 0, "minimum resolver agreement quorum (0 = majority)")
	fs.IntVar(&maxIPs, "max-ips", 4, "maximum distinct resolved IPs to probe")
	fs.StringVar(&connectIP, "connect-ip", "", "dial a specific IP directly instead of resolving DNS")
	fs.StringVar(&vantagesFlag, "vantage", "direct", "comma-separated network vantages (direct or http(s)://proxy:port)")
	fs.StringVar(&expectedPin, "expected-pin", "", "expected out-of-band leaf certificate SHA-256 hex fingerprint")
	fs.StringVar(&expectedPin, "pin", "", "alias for --expected-pin")
	fs.StringVar(&expectedSPKI, "expected-spki", "", "expected out-of-band leaf SPKI SHA-256 hex fingerprint")
	fs.BoolVar(&strictPQC, "strict-pqc", false, "treat classical stopgaps (RSA, P-384, P-521) as critical")
	fs.BoolVar(&failOnWarn, "fail-on-warn", false, "return exit code 2 on warnings as well as critical findings")
	fs.BoolVar(&requireIPAgreement, "require-ip-agreement", false, "treat DNS IP disagreement across resolvers as trust failure (exit 3)")
	fs.StringVar(&caFile, "ca-file", "", "custom root CA PEM bundle for chain verification")
	fs.BoolVar(&noRecord, "no-record", false, "do not append this observation to local history")
	fs.BoolVar(&checkDNSSEC, "dnssec", true, "query DNSKEY/RRSIG records to inspect DNSSEC algorithms")
	fs.DurationVar(&timeout, "timeout", 8*time.Second, "per-operation network timeout")

	reordered := reorderFlags(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitRuntimeError
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "usage: mainspring %s [options] <domain[:port]>\n", mode)
		return ExitRuntimeError
	}

	target, err := model.ParseTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitRuntimeError
	}

	var normExpectedCert, normExpectedSPKI string
	if strings.TrimSpace(expectedPin) != "" {
		normExpectedCert, err = cryptoaudit.NormalizeFingerprint(expectedPin)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --expected-pin: %v\n", err)
			return ExitRuntimeError
		}
	}
	if strings.TrimSpace(expectedSPKI) != "" {
		normExpectedSPKI, err = cryptoaudit.NormalizeFingerprint(expectedSPKI)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --expected-spki: %v\n", err)
			return ExitRuntimeError
		}
	}

	probeOpts := probe.Options{
		Timeout: timeout,
		Policy: cryptoaudit.Policy{
			RequirePQKeyExchange: true,
			StrictPQC:            strictPQC,
		},
		Now:      time.Now().UTC(),
		DialFunc: hooks.DialFunc,
	}
	if strings.TrimSpace(caFile) != "" {
		pool, err := probe.LoadRootCAs(caFile)
		if err != nil {
			fmt.Fprintf(stderr, "error loading --ca-file: %v\n", err)
			return ExitRuntimeError
		}
		probeOpts.RootCAs = pool
	}

	vantages := splitCSV(vantagesFlag)
	if len(vantages) == 0 {
		vantages = []string{"direct"}
	}

	rep := model.InspectReport{
		Timestamp: time.Now().UTC(),
		Mode:      mode,
		Target:    target,
	}

	var plans []probe.ProbePlan
	if strings.TrimSpace(connectIP) != "" {
		ip := net.ParseIP(strings.TrimSpace(connectIP))
		if ip == nil {
			fmt.Fprintf(stderr, "error: invalid --connect-ip %q\n", connectIP)
			return ExitRuntimeError
		}
		for _, v := range vantages {
			plans = append(plans, probe.ProbePlan{
				Vantage:         v,
				DialAddress:     net.JoinHostPort(ip.String(), target.Port),
				ServerName:      target.Host,
				ResolverSources: []string{"connect-ip"},
			})
		}
	} else if strings.EqualFold(strings.TrimSpace(resolversFlag), "none") {
		for _, v := range vantages {
			plans = append(plans, probe.ProbePlan{
				Vantage:     v,
				DialAddress: target.Address(),
				ServerName:  target.Host,
			})
		}
	} else {
		specs, err := doh.ParseResolverList(resolversFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		resSummary := doh.ResolveAll(ctx, target.Host, doh.Options{
			Resolvers:       specs,
			Timeout:         timeout,
			Quorum:          quorum,
			CheckDNSSECAlgs: checkDNSSEC,
			HTTPClient:      hooks.DoHClient,
		})
		rep.Resolution = &resSummary
		rep.Findings = append(rep.Findings, resSummary.Findings...)
		plans = probe.BuildPlansFromResolution(target, &resSummary, vantages, maxIPs)
	}

	rep.Probes = probe.RunPlans(ctx, plans, probeOpts)

	// Aggregate probe results, check cert agreement & quorum
	leafCounts := map[string]int{}
	spkiSet := map[string]struct{}{}
	chainSet := map[string]struct{}{}
	kexSet := map[string]struct{}{}
	successCount := 0

	for _, p := range rep.Probes {
		if p.Error != "" {
			rep.Findings = append(rep.Findings, model.Finding{
				Code:     "PROBE_FAILED",
				Severity: model.SeverityWarn,
				Scope:    p.DialAddress + "@" + p.Vantage,
				Message:  p.Error,
			})
			continue
		}
		successCount++
		leafCounts[p.LeafSHA256]++
		spkiSet[p.LeafSPKISHA256] = struct{}{}
		kexSet[p.KeyExchange.Name] = struct{}{}
		for _, c := range p.PeerCertificates {
			chainSet[c.SHA256Fingerprint] = struct{}{}
		}
		if p.VerifiedRoot != nil {
			chainSet[p.VerifiedRoot.SHA256Fingerprint] = struct{}{}
		}
		rep.Findings = append(rep.Findings, p.Findings...)
	}

	for fp := range leafCounts {
		rep.DistinctLeaves = append(rep.DistinctLeaves, fp)
	}
	sort.Strings(rep.DistinctLeaves)

	if successCount == 0 {
		rep.CertAgreement = false
		rep.CertQuorumMet = false
		rep.Findings = append(rep.Findings, model.Finding{
			Code:     "ALL_PROBES_FAILED",
			Severity: model.SeverityCritical,
			Scope:    "probe",
			Message:  "All TLS probes failed; unable to inspect target certificate",
		})
	} else {
		rep.CertAgreement = len(rep.DistinctLeaves) == 1
		rep.CertQuorumMet = rep.CertAgreement && (rep.Resolution == nil || rep.Resolution.QuorumMet)
		if !rep.CertAgreement {
			rep.Findings = append(rep.Findings, model.Finding{
				Code:     "CERT_DISAGREEMENT",
				Severity: model.SeverityCritical,
				Scope:    "quorum",
				Message:  fmt.Sprintf("Probed endpoints presented %d different leaf certificates across resolvers/vantages: %v", len(rep.DistinctLeaves), rep.DistinctLeaves),
			})
		}
	}

	// Pin evaluation (flag overrides store)
	st := store.Open(dataDir)
	rep.PinCheck = evaluatePin(st, target, normExpectedCert, normExpectedSPKI, rep.Probes)
	switch rep.PinCheck.Status {
	case "mismatch":
		rep.Findings = append(rep.Findings, model.Finding{
			Code:     "PIN_MISMATCH",
			Severity: model.SeverityCritical,
			Scope:    "pin",
			Message:  rep.PinCheck.Message,
		})
	case "unpinned":
		sev := model.SeverityInfo
		if mode == "verify" {
			sev = model.SeverityCritical
		}
		rep.Findings = append(rep.Findings, model.Finding{
			Code:     "PIN_UNPINNED",
			Severity: sev,
			Scope:    "pin",
			Message:  rep.PinCheck.Message,
		})
	}

	if requireIPAgreement && rep.Resolution != nil && rep.Resolution.Disagreement {
		rep.Findings = append(rep.Findings, model.Finding{
			Code:     "DNS_IP_DISAGREEMENT_REQUIRED",
			Severity: model.SeverityCritical,
			Scope:    "dns",
			Message:  "DNS resolvers did not return identical IP sets (--require-ip-agreement)",
		})
	}

	rep.Findings = dedupeFindings(rep.Findings)

	// Build observation & diff against local history
	obs := buildObservation(mode, target, rep, spkiSet, chainSet, kexSet)
	if prev, err := st.LastObservation(target); err == nil && prev != nil {
		diff := store.DiffObservations(*prev, obs)
		rep.HistoryDiff = &diff
	}
	if !noRecord && successCount > 0 {
		if err := st.AppendObservation(obs); err != nil {
			fmt.Fprintf(stderr, "warning: could not record history: %v\n", err)
		}
	}

	// Compute exit code and summary
	rep.ExitCode, rep.Summary = computeOutcome(mode, rep, successCount, failOnWarn, requireIPAgreement)

	if jsonOut {
		if err := report.WriteJSON(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "error writing JSON: %v\n", err)
			return ExitRuntimeError
		}
	} else {
		report.WriteInspect(stdout, rep)
	}
	return rep.ExitCode
}

func evaluatePin(st *store.Store, target model.Target, flagCert, flagSPKI string, probes []model.ProbeResult) model.PinCheckStatus {
	status := model.PinCheckStatus{
		Status:    "unpinned",
		PinOrigin: "none",
	}

	var expCert, expSPKI, source string
	if flagCert != "" || flagSPKI != "" {
		expCert = flagCert
		expSPKI = flagSPKI
		status.PinOrigin = "flag"
		source = "command-line flag"
	} else if stored, err := st.GetPin(target); err == nil && stored != nil {
		expCert = stored.CertSHA256
		expSPKI = stored.SPKISHA256
		status.PinOrigin = "store"
		source = stored.Source
	}

	// Capture first successful probe's fingerprints for display
	for _, p := range probes {
		if p.Error == "" {
			status.ObservedCertSHA256 = p.LeafSHA256
			status.ObservedSPKISHA256 = p.LeafSPKISHA256
			break
		}
	}

	if expCert == "" && expSPKI == "" {
		status.Message = "No out-of-band pin configured (enroll with: mainspring pin add " + target.Canonical() + " --sha256 <verified-hex>)"
		return status
	}

	status.ExpectedCertSHA256 = expCert
	status.ExpectedSPKISHA256 = expSPKI
	status.PinSource = source

	matchedAny := false
	for _, p := range probes {
		if p.Error != "" {
			continue
		}
		matchedAny = true
		if expCert != "" && p.LeafSHA256 != expCert {
			status.Status = "mismatch"
			status.ObservedCertSHA256 = p.LeafSHA256
			status.Message = fmt.Sprintf("Leaf cert SHA-256 mismatch on %s (%s): observed %s, expected %s",
				p.DialAddress, p.Vantage, p.LeafSHA256, expCert)
			return status
		}
		if expSPKI != "" && p.LeafSPKISHA256 != expSPKI {
			status.Status = "mismatch"
			status.ObservedSPKISHA256 = p.LeafSPKISHA256
			status.Message = fmt.Sprintf("Leaf SPKI SHA-256 mismatch on %s (%s): observed %s, expected %s",
				p.DialAddress, p.Vantage, p.LeafSPKISHA256, expSPKI)
			return status
		}
	}

	if !matchedAny {
		status.Status = "mismatch"
		status.Message = "No successful TLS probes to verify against pin"
		return status
	}

	status.Status = "match"
	status.Message = "All probed endpoints matched the out-of-band SHA-256 pin"
	return status
}

func buildObservation(mode string, target model.Target, rep model.InspectReport, spkiSet, chainSet, kexSet map[string]struct{}) model.Observation {
	obs := model.Observation{
		Timestamp:        rep.Timestamp,
		Command:          mode,
		Target:           target.Canonical(),
		LeafSHA256s:      append([]string(nil), rep.DistinctLeaves...),
		PinStatus:        rep.PinCheck.Status,
		CertDisagreement: !rep.CertAgreement,
	}
	if rep.Resolution != nil {
		obs.ResolvedIPs = append([]string(nil), rep.Resolution.DistinctIPs...)
		obs.IPDisagreement = rep.Resolution.Disagreement
		obs.ResolverIPs = map[string][]string{}
		for _, r := range rep.Resolution.Resolvers {
			if r.Error == "" {
				obs.ResolverIPs[r.Name] = append([]string(nil), r.AllIPs...)
			}
		}
	}
	for k := range spkiSet {
		obs.LeafSPKISHA256s = append(obs.LeafSPKISHA256s, k)
	}
	for k := range chainSet {
		obs.ChainSHA256s = append(obs.ChainSHA256s, k)
	}
	for k := range kexSet {
		obs.KeyExchanges = append(obs.KeyExchanges, k)
	}
	sort.Strings(obs.LeafSPKISHA256s)
	sort.Strings(obs.ChainSHA256s)
	sort.Strings(obs.KeyExchanges)

	codeSet := map[string]struct{}{}
	for _, f := range rep.Findings {
		switch f.Severity {
		case model.SeverityCritical:
			obs.CriticalCount++
		case model.SeverityWarn:
			obs.WarnCount++
		case model.SeverityStopgap:
			obs.StopgapCount++
		}
		codeSet[f.Code] = struct{}{}
	}
	for c := range codeSet {
		obs.FindingCodes = append(obs.FindingCodes, c)
	}
	sort.Strings(obs.FindingCodes)
	return obs
}

func computeOutcome(mode string, rep model.InspectReport, successCount int, failOnWarn, requireIPAgreement bool) (int, string) {
	if successCount == 0 {
		return ExitRuntimeError, "all TLS probes failed"
	}

	// Trust violations take precedence (exit 3)
	if rep.PinCheck.Status == "mismatch" {
		return ExitTrustFailure, "FAIL: out-of-band pin mismatch"
	}
	if mode == "verify" && rep.PinCheck.Status == "unpinned" {
		return ExitTrustFailure, "FAIL: verify requires an out-of-band pin"
	}
	if !rep.CertAgreement {
		return ExitTrustFailure, "FAIL: probed endpoints disagree on leaf certificate"
	}
	if rep.Resolution != nil && !rep.Resolution.QuorumMet {
		return ExitTrustFailure, "FAIL: DNS resolver quorum not met"
	}
	if requireIPAgreement && rep.Resolution != nil && rep.Resolution.Disagreement {
		return ExitTrustFailure, "FAIL: DNS resolvers disagree on IP addresses"
	}

	// Cryptographic / policy findings (exit 2)
	critCount := 0
	warnCount := 0
	for _, f := range rep.Findings {
		switch f.Severity {
		case model.SeverityCritical:
			critCount++
		case model.SeverityWarn:
			warnCount++
		}
	}
	if critCount > 0 {
		return ExitPolicyFlag, fmt.Sprintf("FLAGGED: %d critical cryptographic/policy finding(s)", critCount)
	}
	if failOnWarn && warnCount > 0 {
		return ExitPolicyFlag, fmt.Sprintf("FLAGGED: %d warning finding(s) (--fail-on-warn)", warnCount)
	}

	if rep.PinCheck.Status == "match" {
		return ExitOK, "PASS: pin verified, PQ key exchange & policy checks passed"
	}
	return ExitOK, "OK: cryptographic & quorum checks passed (unpinned)"
}

func runResolve(ctx context.Context, args []string, stdout, stderr io.Writer, hooks Hooks) int {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		jsonOut            bool
		resolversFlag      string
		quorum             int
		checkDNSSEC        bool
		requireExactMatch  bool
		failOnWarn         bool
		timeout            time.Duration
	)
	fs.BoolVar(&jsonOut, "json", false, "output structured JSON")
	fs.StringVar(&resolversFlag, "resolvers", "cloudflare,google,quad9", "comma-separated DoH resolvers")
	fs.IntVar(&quorum, "quorum", 0, "minimum resolver agreement quorum (0 = majority)")
	fs.BoolVar(&checkDNSSEC, "dnssec", true, "query DNSKEY/RRSIG records to inspect DNSSEC algorithms")
	fs.BoolVar(&requireExactMatch, "require-exact-match", false, "fail with exit 3 if resolvers return differing IP sets")
	fs.BoolVar(&failOnWarn, "fail-on-warn", false, "fail with exit 2 on warnings")
	fs.DurationVar(&timeout, "timeout", 6*time.Second, "per-resolver query timeout")

	reordered := reorderFlags(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitRuntimeError
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: mainspring resolve [options] <domain>")
		return ExitRuntimeError
	}

	target, err := model.ParseTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitRuntimeError
	}

	specs, err := doh.ParseResolverList(resolversFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitRuntimeError
	}

	res := doh.ResolveAll(ctx, target.Host, doh.Options{
		Resolvers:       specs,
		Timeout:         timeout,
		Quorum:          quorum,
		CheckDNSSECAlgs: checkDNSSEC,
		HTTPClient:      hooks.DoHClient,
	})

	if jsonOut {
		if err := report.WriteJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "error writing JSON: %v\n", err)
			return ExitRuntimeError
		}
	} else {
		report.WriteResolve(stdout, res)
		if len(res.Findings) > 0 {
			fmt.Fprintf(stdout, "\nFindings (%d):\n", len(res.Findings))
			for _, f := range res.Findings {
				fmt.Fprintf(stdout, "  [%s] %s (%s) %s\n", strings.ToUpper(string(f.Severity)), f.Code, f.Scope, f.Message)
			}
		}
	}

	if !res.QuorumMet || (requireExactMatch && res.Disagreement) {
		return ExitTrustFailure
	}
	if failOnWarn {
		for _, f := range res.Findings {
			if f.Severity == model.SeverityWarn || f.Severity == model.SeverityCritical {
				return ExitPolicyFlag
			}
		}
	}
	return ExitOK
}

func runPin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stderr, `Usage:
  mainspring pin add    <domain[:port]> --sha256 <hex> [--spki-sha256 <hex>] [--source "..."] [--note "..."] [--json]
  mainspring pin list   [--json] [--data-dir <dir>]
  mainspring pin show   <domain[:port]> [--json] [--data-dir <dir>]
  mainspring pin remove <domain[:port]> [--json] [--data-dir <dir>]

Note: pin enrollment intentionally requires an independently verified out-of-band SHA-256 fingerprint
      and will never blindly trust-on-first-use from the network.
`)
		if len(args) > 0 {
			return ExitOK
		}
		return ExitRuntimeError
	}

	action := args[0]
	rest := args[1:]

	switch action {
	case "add":
		fs := flag.NewFlagSet("pin add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var sha256Hex, spkiHex, source, note, dataDir string
		var jsonOut bool
		fs.StringVar(&sha256Hex, "sha256", "", "out-of-band verified leaf certificate SHA-256 hex digest")
		fs.StringVar(&spkiHex, "spki-sha256", "", "out-of-band verified leaf SPKI SHA-256 hex digest")
		fs.StringVar(&source, "source", "", "where this fingerprint was independently verified out-of-band")
		fs.StringVar(&note, "note", "", "optional note")
		fs.StringVar(&dataDir, "data-dir", "", "local data directory")
		fs.BoolVar(&jsonOut, "json", false, "output JSON")

		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			if err == flag.ErrHelp {
				return ExitOK
			}
			return ExitRuntimeError
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: mainspring pin add <domain[:port]> --sha256 <hex> [--spki-sha256 <hex>] [--source ...]")
			return ExitRuntimeError
		}
		target, err := model.ParseTarget(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		st := store.Open(dataDir)
		entry, err := st.AddPin(target, sha256Hex, spkiHex, source, note, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if jsonOut {
			_ = report.WriteJSON(stdout, entry)
		} else {
			fmt.Fprintf(stdout, "Pinned %s\n", entry.Target)
			report.WritePins(stdout, []model.PinEntry{entry})
		}
		return ExitOK

	case "list":
		fs := flag.NewFlagSet("pin list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var dataDir string
		var jsonOut bool
		fs.StringVar(&dataDir, "data-dir", "", "local data directory")
		fs.BoolVar(&jsonOut, "json", false, "output JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			if err == flag.ErrHelp {
				return ExitOK
			}
			return ExitRuntimeError
		}
		st := store.Open(dataDir)
		pins, err := st.ListPins()
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if jsonOut {
			_ = report.WriteJSON(stdout, pins)
		} else {
			report.WritePins(stdout, pins)
		}
		return ExitOK

	case "show":
		fs := flag.NewFlagSet("pin show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var dataDir string
		var jsonOut bool
		fs.StringVar(&dataDir, "data-dir", "", "local data directory")
		fs.BoolVar(&jsonOut, "json", false, "output JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			if err == flag.ErrHelp {
				return ExitOK
			}
			return ExitRuntimeError
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: mainspring pin show <domain[:port]>")
			return ExitRuntimeError
		}
		target, err := model.ParseTarget(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		st := store.Open(dataDir)
		entry, err := st.GetPin(target)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if entry == nil {
			fmt.Fprintf(stderr, "no pin found for %s\n", target.Canonical())
			return ExitTrustFailure
		}
		if jsonOut {
			_ = report.WriteJSON(stdout, entry)
		} else {
			report.WritePins(stdout, []model.PinEntry{*entry})
		}
		return ExitOK

	case "remove", "rm", "delete":
		fs := flag.NewFlagSet("pin remove", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var dataDir string
		var jsonOut bool
		fs.StringVar(&dataDir, "data-dir", "", "local data directory")
		fs.BoolVar(&jsonOut, "json", false, "output JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			if err == flag.ErrHelp {
				return ExitOK
			}
			return ExitRuntimeError
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: mainspring pin remove <domain[:port]>")
			return ExitRuntimeError
		}
		target, err := model.ParseTarget(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		st := store.Open(dataDir)
		removed, err := st.RemovePin(target)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if jsonOut {
			_ = report.WriteJSON(stdout, map[string]any{"target": target.Canonical(), "removed": removed})
		} else if removed {
			fmt.Fprintf(stdout, "Removed pin for %s\n", target.Canonical())
		} else {
			fmt.Fprintf(stdout, "No pin existed for %s\n", target.Canonical())
		}
		return ExitOK

	default:
		fmt.Fprintf(stderr, "unknown pin action %q (use add, list, show, remove)\n", action)
		return ExitRuntimeError
	}
}

func runHistory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dataDir     string
		limit       int
		changesOnly bool
		jsonOut     bool
	)
	fs.StringVar(&dataDir, "data-dir", "", "local data directory")
	fs.IntVar(&limit, "limit", 20, "maximum number of recent entries to display (0 = all)")
	fs.BoolVar(&changesOnly, "changes-only", false, "only show entries where a change occurred from the previous observation")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitRuntimeError
	}

	var targetFilter string
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: mainspring history [options] [domain[:port]]")
		return ExitRuntimeError
	}
	if fs.NArg() == 1 {
		t, err := model.ParseTarget(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		targetFilter = t.Canonical()
	}

	st := store.Open(dataDir)
	all, err := st.LoadObservations(targetFilter, 0)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitRuntimeError
	}

	// Compute per-target sequential diffs
	lastByTarget := map[string]model.Observation{}
	diffs := make([]model.ObservationDiff, len(all))
	for i, obs := range all {
		if prev, ok := lastByTarget[obs.Target]; ok {
			diffs[i] = store.DiffObservations(prev, obs)
		}
		lastByTarget[obs.Target] = obs
	}

	if changesOnly {
		var filtered []model.Observation
		var filteredDiffs []model.ObservationDiff
		for i, obs := range all {
			if diffs[i].Changed {
				filtered = append(filtered, obs)
				filteredDiffs = append(filteredDiffs, diffs[i])
			}
		}
		all = filtered
		diffs = filteredDiffs
	}

	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
		diffs = diffs[len(diffs)-limit:]
	}

	if jsonOut {
		type item struct {
			Observation model.Observation      `json:"observation"`
			Diff        *model.ObservationDiff `json:"diff,omitempty"`
		}
		out := make([]item, len(all))
		for i := range all {
			it := item{Observation: all[i]}
			if !diffs[i].PreviousTimestamp.IsZero() {
				d := diffs[i]
				it.Diff = &d
			}
			out[i] = it
		}
		_ = report.WriteJSON(stdout, out)
	} else {
		report.WriteHistory(stdout, all, diffs)
	}
	return ExitOK
}

// reorderFlags moves flags before positional arguments so users can write
// `mainspring inspect example.com --json` or `mainspring inspect --json example.com`.
func reorderFlags(fs *flag.FlagSet, args []string) []string {
	boolFlags := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})

	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagArgs = append(flagArgs, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	return append(flagArgs, posArgs...)
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func dedupeFindings(in []model.Finding) []model.Finding {
	seen := map[string]bool{}
	var out []model.Finding
	for _, f := range in {
		key := string(f.Severity) + "|" + f.Code + "|" + f.Scope + "|" + f.Message
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}
