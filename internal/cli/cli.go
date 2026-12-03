package cli

import (
	"bufio"
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickgwsmith/mainspring/internal/cryptoaudit"
	"github.com/patrickgwsmith/mainspring/internal/doh"
	"github.com/patrickgwsmith/mainspring/internal/model"
	"github.com/patrickgwsmith/mainspring/internal/probe"
	"github.com/patrickgwsmith/mainspring/internal/report"
	"github.com/patrickgwsmith/mainspring/internal/store"
)

// Exit codes
const (
	ExitOK           = 0
	ExitRuntimeError = 1
	ExitPolicyFlag   = 2
	ExitTrustFailure = 3
)

// Hardcoded operational defaults.
const (
	defaultMaxIPs            = 4
	defaultTimeout           = 8 * time.Second
	defaultSurveyConcurrency = 6
)

// Hooks allows tests to inject in-memory transports, roots, and stdin without opening sockets.
type Hooks struct {
	DialFunc  func(ctx context.Context, addr string) (net.Conn, error)
	DoHClient *http.Client
	RootCAs   *x509.CertPool
	Stdin     io.Reader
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
		return runInspect(ctx, rest, stdout, stderr, hooks)
	case "survey":
		return runSurvey(ctx, rest, stdout, stderr, hooks)
	case "resolve":
		return runResolve(ctx, rest, stdout, stderr, hooks)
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
  inspect <domain[:port]>       Inspect TLS key exchange, full cert chain, DoH resolvers, SCTs, optional --pin/--spki & history (--data-dir)
  survey  <domain[:port]> ...   Concurrently audit multiple domains (args or stdin) and print a concise worst-first table
  resolve <domain>              Compare DNS A/AAAA & DNSSEC algorithms across independent DoH resolvers (Cloudflare, Google, Quad9, Cisco)
  history [domain[:port]]       Show local observation timeline and detected changes (requires --data-dir)

Exit codes:
  0  All checks passed
  1  Usage or runtime/network error
  2  Cryptographic or policy finding (e.g., non-PQ key exchange, P-256/Ed25519 in chain, invalid/expired cert)
  3  Trust violation (pin mismatch, cert disagreement across resolvers, or DNS resolver quorum failure)

Run "mainspring <subcommand> --help" for subcommand options.
`)
}

func runInspect(ctx context.Context, args []string, stdout, stderr io.Writer, hooks Hooks) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		jsonOut   bool
		dataDir   string
		connectIP string
		pinFlag   string
		spkiFlag  string
		strictPQC bool
	)

	fs.BoolVar(&jsonOut, "json", false, "output structured JSON")
	fs.StringVar(&dataDir, "data-dir", "", "local data directory for reading/recording history (disabled unless set)")
	fs.StringVar(&connectIP, "connect-ip", "", "dial a specific IP directly instead of resolving DNS")
	fs.StringVar(&pinFlag, "pin", "", "expected out-of-band leaf certificate SHA-256 hex fingerprint")
	fs.StringVar(&spkiFlag, "spki", "", "expected out-of-band leaf SPKI SHA-256 hex fingerprint")
	fs.BoolVar(&strictPQC, "strict-pqc", false, "treat classical stopgaps (RSA, P-384, P-521) as critical")

	reordered := reorderFlags(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitRuntimeError
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: mainspring inspect [options] <domain[:port]>")
		return ExitRuntimeError
	}

	target, err := model.ParseTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitRuntimeError
	}

	var normExpectedCert, normExpectedSPKI string
	if strings.TrimSpace(pinFlag) != "" {
		normExpectedCert, err = cryptoaudit.NormalizeFingerprint(pinFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --pin: %v\n", err)
			return ExitRuntimeError
		}
	}
	if strings.TrimSpace(spkiFlag) != "" {
		normExpectedSPKI, err = cryptoaudit.NormalizeFingerprint(spkiFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --spki: %v\n", err)
			return ExitRuntimeError
		}
	}

	var parsedConnectIP net.IP
	if strings.TrimSpace(connectIP) != "" {
		parsedConnectIP = net.ParseIP(strings.TrimSpace(connectIP))
		if parsedConnectIP == nil {
			fmt.Fprintf(stderr, "error: invalid --connect-ip %q\n", connectIP)
			return ExitRuntimeError
		}
	}

	cfg := inspectConfig{
		mode:            "inspect",
		connectIP:       parsedConnectIP,
		expectedCertPin: normExpectedCert,
		expectedSPKIPin: normExpectedSPKI,
		strictPQC:       strictPQC,
	}

	var st *store.Store
	if strings.TrimSpace(dataDir) != "" {
		st, err = store.Open(dataDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
	}
	var spin *report.Spinner
	if !jsonOut {
		label := fmt.Sprintf("Inspecting %s...", target.Display())
		spin = report.StartSpinner(stderr, func() string { return label })
	}
	rep, obs, successCount := executeInspect(ctx, cfg, target, st, hooks)
	spin.Stop()
	if st != nil && successCount > 0 {
		if err := st.AppendObservation(obs); err != nil {
			fmt.Fprintf(stderr, "warning: could not record history: %v\n", err)
		}
	}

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

type inspectConfig struct {
	mode            string
	connectIP       net.IP
	expectedCertPin string
	expectedSPKIPin string
	strictPQC       bool
}

func executeInspect(ctx context.Context, cfg inspectConfig, target model.Target, st *store.Store, hooks Hooks) (model.InspectReport, model.Observation, int) {
	now := time.Now().UTC()
	probeOpts := probe.Options{
		Timeout: defaultTimeout,
		Policy: cryptoaudit.Policy{
			RequirePQKeyExchange: true,
			StrictPQC:            cfg.strictPQC,
		},
		RootCAs:  hooks.RootCAs,
		Now:      now,
		DialFunc: hooks.DialFunc,
	}

	rep := model.InspectReport{
		Timestamp: now,
		Mode:      cfg.mode,
		Target:    target,
	}

	var plans []probe.ProbePlan
	if cfg.connectIP != nil {
		plans = []probe.ProbePlan{{
			DialAddress:     net.JoinHostPort(cfg.connectIP.String(), target.Port),
			ServerName:      target.Host,
			ResolverSources: []string{"connect-ip"},
		}}
	} else {
		resSummary := doh.ResolveAll(ctx, target.Host, doh.Options{
			Timeout:    defaultTimeout,
			HTTPClient: hooks.DoHClient,
		})
		rep.Resolution = &resSummary
		rep.Findings = append(rep.Findings, resSummary.Findings...)
		plans = probe.BuildPlansFromResolution(target, &resSummary, defaultMaxIPs)
	}

	rep.Probes = probe.RunPlans(ctx, plans, probeOpts)

	// Aggregate probe results, check cert agreement & quorum
	leafCounts := map[string]int{}
	spkiSet := map[string]struct{}{}
	chainSet := map[string]struct{}{}
	kexSet := map[string]struct{}{}
	successCount := 0
	allChainsVerified := true

	for _, p := range rep.Probes {
		if p.Error != "" {
			rep.Findings = append(rep.Findings, model.Finding{
				Code:     "PROBE_FAILED",
				Severity: model.SeverityWarn,
				Scope:    p.DialAddress,
				Message:  p.Error,
			})
			continue
		}
		successCount++
		if !p.SystemChainVerified {
			allChainsVerified = false
		}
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
			if allChainsVerified {
				rep.Findings = append(rep.Findings, model.Finding{
					Code:     "CERT_DISAGREEMENT",
					Severity: model.SeverityInfo,
					Scope:    "quorum",
					Message:  fmt.Sprintf("Probed endpoints presented %d different valid leaf certificates across IPs (common with multi-CDN, CA rotation, or per-LB certs): %v", len(rep.DistinctLeaves), rep.DistinctLeaves),
				})
			} else {
				rep.Findings = append(rep.Findings, model.Finding{
					Code:     "CERT_DISAGREEMENT",
					Severity: model.SeverityCritical,
					Scope:    "quorum",
					Message:  fmt.Sprintf("Probed endpoints presented %d different leaf certificates across resolvers and at least one failed chain verification: %v", len(rep.DistinctLeaves), rep.DistinctLeaves),
				})
			}
		}
	}

	// Pin evaluation (explicit flag only; skipped for survey)
	if cfg.mode != "survey" {
		pinCheck := evaluatePin(cfg.expectedCertPin, cfg.expectedSPKIPin, rep.Probes)
		rep.PinCheck = &pinCheck
		switch rep.PinCheck.Status {
		case "mismatch":
			rep.Findings = append(rep.Findings, model.Finding{
				Code:     "PIN_MISMATCH",
				Severity: model.SeverityCritical,
				Scope:    "pin",
				Message:  rep.PinCheck.Message,
			})
		case "unpinned":
			rep.Findings = append(rep.Findings, model.Finding{
				Code:     "PIN_UNPINNED",
				Severity: model.SeverityInfo,
				Scope:    "pin",
				Message:  rep.PinCheck.Message,
			})
		}
	}

	rep.Findings = dedupeFindings(rep.Findings)

	// Build observation & diff against local history (only when --data-dir is set)
	obs := buildObservation(cfg.mode, target, rep, spkiSet, chainSet, kexSet)
	if st != nil {
		if prev, err := st.LastObservation(target); err == nil && prev != nil {
			diff := store.DiffObservations(*prev, obs)
			rep.HistoryDiff = &diff
		}
	}

	// Compute exit code and summary
	rep.ExitCode, rep.Summary = computeOutcome(cfg.mode, rep, successCount)
	return rep, obs, successCount
}

func runSurvey(ctx context.Context, args []string, stdout, stderr io.Writer, hooks Hooks) int {
	fs := flag.NewFlagSet("survey", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		jsonOut   bool
		dataDir   string
		strictPQC bool
	)

	fs.BoolVar(&jsonOut, "json", false, "output structured JSON")
	fs.StringVar(&dataDir, "data-dir", "", "local data directory for reading/recording history (disabled unless set)")
	fs.BoolVar(&strictPQC, "strict-pqc", false, "treat classical stopgaps (RSA, P-384, P-521) as critical")

	reordered := reorderFlags(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitRuntimeError
	}

	rawTargets, err := collectSurveyTargets(fs.Args(), hooks.Stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error reading targets: %v\n", err)
		return ExitRuntimeError
	}
	if len(rawTargets) == 0 {
		fmt.Fprintln(stderr, "usage: mainspring survey [options] <domain[:port]> [domain[:port]...] (or pipe domains via stdin)")
		return ExitRuntimeError
	}

	targets := make([]model.Target, 0, len(rawTargets))
	seenTargets := map[string]bool{}
	for _, raw := range rawTargets {
		t, err := model.ParseTarget(raw)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		key := t.Canonical()
		if !seenTargets[key] {
			seenTargets[key] = true
			targets = append(targets, t)
		}
	}

	concurrency := defaultSurveyConcurrency
	if concurrency > len(targets) {
		concurrency = len(targets)
	}

	cfg := inspectConfig{
		mode:      "survey",
		strictPQC: strictPQC,
	}

	var st *store.Store
	if strings.TrimSpace(dataDir) != "" {
		st, err = store.Open(dataDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
	}

	type surveyJobResult struct {
		rep          model.InspectReport
		obs          model.Observation
		successCount int
	}

	results := make([]surveyJobResult, len(targets))
	var completed atomic.Int32
	var spin *report.Spinner
	if !jsonOut {
		total := len(targets)
		domainWord := "domains"
		if total == 1 {
			domainWord = "domain"
		}
		spin = report.StartSpinner(stderr, func() string {
			return fmt.Sprintf("Surveying %d %s (%d/%d)...", total, domainWord, completed.Load(), total)
		})
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t model.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rep, obs, successCount := executeInspect(ctx, cfg, t, st, hooks)
			results[idx] = surveyJobResult{
				rep:          rep,
				obs:          obs,
				successCount: successCount,
			}
			completed.Add(1)
		}(i, target)
	}
	wg.Wait()
	spin.Stop()

	if st != nil {
		for _, res := range results {
			if res.successCount > 0 {
				if err := st.AppendObservation(res.obs); err != nil {
					fmt.Fprintf(stderr, "warning: could not record history for %s: %v\n", res.rep.Target.Canonical(), err)
				}
			}
		}
	}

	rows := make([]model.SurveyRow, len(results))
	totals := model.SurveyTotals{Total: len(results)}
	worstExit := ExitOK

	for i, res := range results {
		row := buildSurveyRow(res.rep, res.successCount)
		rows[i] = row

		totals.Critical += row.CriticalCount
		totals.Warnings += row.WarnCount
		switch row.ExitCode {
		case ExitOK:
			totals.Passed++
		case ExitPolicyFlag:
			totals.Flagged++
		case ExitTrustFailure:
			totals.TrustFailed++
		default:
			totals.Errors++
		}
		if exitSeverityRank(row.ExitCode) > exitSeverityRank(worstExit) {
			worstExit = row.ExitCode
		}
	}

	// Sort worst-first: highest exit severity, then critical count, warning count, then domain name
	sort.Slice(rows, func(i, j int) bool {
		ri, rj := exitSeverityRank(rows[i].ExitCode), exitSeverityRank(rows[j].ExitCode)
		if ri != rj {
			return ri > rj
		}
		if rows[i].CriticalCount != rows[j].CriticalCount {
			return rows[i].CriticalCount > rows[j].CriticalCount
		}
		if rows[i].WarnCount != rows[j].WarnCount {
			return rows[i].WarnCount > rows[j].WarnCount
		}
		return rows[i].DisplayTarget < rows[j].DisplayTarget
	})

	surveyRep := model.SurveyReport{
		Timestamp: time.Now().UTC(),
		Targets:   rows,
		Totals:    totals,
		ExitCode:  worstExit,
	}

	if jsonOut {
		if err := report.WriteJSON(stdout, surveyRep); err != nil {
			fmt.Fprintf(stderr, "error writing JSON: %v\n", err)
			return ExitRuntimeError
		}
	} else {
		report.WriteSurvey(stdout, surveyRep)
	}
	return worstExit
}

func collectSurveyTargets(args []string, injectedStdin io.Reader) ([]string, error) {
	readStdin := func() ([]string, error) {
		r := injectedStdin
		if r == nil {
			r = os.Stdin
		}
		var out []string
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = line[:idx]
			}
			for _, tok := range strings.Fields(line) {
				out = append(out, tok)
			}
		}
		return out, sc.Err()
	}

	if len(args) == 0 {
		if injectedStdin != nil {
			return readStdin()
		}
		fi, err := os.Stdin.Stat()
		if err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
			return readStdin()
		}
		return nil, nil
	}

	var out []string
	stdinRead := false
	for _, a := range args {
		if a == "-" {
			if !stdinRead {
				stdinRead = true
				fromStdin, err := readStdin()
				if err != nil {
					return nil, err
				}
				out = append(out, fromStdin...)
			}
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func buildSurveyRow(rep model.InspectReport, successCount int) model.SurveyRow {
	row := model.SurveyRow{
		Target:        rep.Target.Canonical(),
		DisplayTarget: rep.Target.Display(),
		ExitCode:      rep.ExitCode,
		KeyExchange:   "-",
		LeafKey:       "-",
		Issue:         surveyIssueSummary(rep, successCount),
		Summary:       rep.Summary,
		Report:        rep,
	}

	for _, f := range rep.Findings {
		switch f.Severity {
		case model.SeverityCritical:
			row.CriticalCount++
		case model.SeverityWarn:
			row.WarnCount++
		case model.SeverityStopgap:
			row.StopgapCount++
		}
	}

	if successCount == 0 {
		for _, p := range rep.Probes {
			if p.Error != "" {
				row.Error = p.Error
				break
			}
		}
		if row.Error == "" {
			row.Error = rep.Summary
		}
		return row
	}

	kexSet := map[string]struct{}{}
	leafSet := map[string]struct{}{}
	allPQ := true
	for _, p := range rep.Probes {
		if p.Error != "" {
			continue
		}
		if p.KeyExchange.Name != "" {
			kexSet[p.KeyExchange.Name] = struct{}{}
		}
		if !p.KeyExchange.PostQuantum {
			allPQ = false
		}
		if len(p.PeerCertificates) > 0 {
			leafSet[conciseLeafKey(p.PeerCertificates[0])] = struct{}{}
		}
	}

	row.PostQuantum = allPQ
	if len(kexSet) == 1 {
		for k := range kexSet {
			row.KeyExchange = k
		}
	} else if len(kexSet) > 1 {
		row.KeyExchange = fmt.Sprintf("mixed(%d)", len(kexSet))
	}

	if len(leafSet) == 1 {
		for k := range leafSet {
			row.LeafKey = k
		}
	} else if len(leafSet) > 1 {
		row.LeafKey = fmt.Sprintf("mixed(%d)", len(leafSet))
	}

	return row
}

func conciseLeafKey(c model.CertInfo) string {
	detail := strings.TrimSpace(c.PublicKeyDetail)
	if idx := strings.Index(detail, " ("); idx > 0 {
		detail = strings.TrimSpace(detail[:idx])
	}
	if detail != "" {
		return detail
	}
	if strings.TrimSpace(c.PublicKeyAlg) != "" {
		return strings.TrimSpace(c.PublicKeyAlg)
	}
	return "-"
}

type prioritizedIssue struct {
	priority int
	label    string
}

func surveyIssueSummary(rep model.InspectReport, successCount int) string {
	if successCount == 0 {
		if rep.Resolution != nil && rep.Resolution.HealthyCount == 0 {
			return "DNS failed"
		}
		for _, p := range rep.Probes {
			if p.Error == "" {
				continue
			}
			lower := strings.ToLower(p.Error)
			switch {
			case strings.Contains(lower, "tls handshake"):
				return "TLS handshake failed"
			case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
				return "timeout"
			case strings.Contains(lower, "connection refused"):
				return "connection refused"
			case strings.Contains(lower, "no such host"):
				return "DNS failed"
			}
		}
		return "unreachable"
	}

	if rep.ExitCode == ExitTrustFailure {
		var parts []string
		if rep.PinCheck != nil && rep.PinCheck.Status == "mismatch" {
			parts = append(parts, "pin mismatch")
		}
		if hasChainVerifyFailure(rep) {
			parts = append(parts, chainVerifyFailureLabel(rep))
			if !rep.CertAgreement {
				parts = append(parts, "cert mismatch")
			}
		}
		if rep.Resolution != nil && !rep.Resolution.QuorumMet {
			parts = append(parts, "DNS quorum unmet")
		}
		if len(parts) > 0 {
			return strings.Join(parts, ", ")
		}
		return "trust failure"
	}

	if rep.ExitCode == ExitPolicyFlag {
		hasExpiryIssue := false
		for _, f := range rep.Findings {
			if f.Severity == model.SeverityCritical && (f.Code == "CERT_EXPIRED" || f.Code == "CERT_NOT_YET_VALID") {
				hasExpiryIssue = true
				break
			}
		}

		var items []prioritizedIssue
		for _, f := range rep.Findings {
			if f.Severity != model.SeverityCritical {
				continue
			}
			prio, label, ok := criticalFindingLabel(f, hasExpiryIssue)
			if !ok {
				continue
			}
			items = append(items, prioritizedIssue{priority: prio, label: label})
		}
		labels := uniqueOrderedLabels(items)
		switch len(labels) {
		case 0:
			return "policy finding"
		case 1:
			return labels[0]
		case 2:
			return labels[0] + ", " + labels[1]
		default:
			return fmt.Sprintf("%s, %s (+%d)", labels[0], labels[1], len(labels)-2)
		}
	}

	var warnItems []prioritizedIssue
	for _, f := range rep.Findings {
		if f.Severity != model.SeverityWarn {
			continue
		}
		prio, label := warnFindingLabel(f)
		warnItems = append(warnItems, prioritizedIssue{priority: prio, label: label})
	}
	warnLabels := uniqueOrderedLabels(warnItems)
	switch len(warnLabels) {
	case 0:
		return "ok"
	case 1:
		return "ok (" + warnLabels[0] + ")"
	default:
		return fmt.Sprintf("ok (%s, +%d)", warnLabels[0], len(warnLabels)-1)
	}
}

func criticalFindingLabel(f model.Finding, hasExpiryIssue bool) (int, string, bool) {
	role, roleRank := scopeRoleAndRank(f.Scope)
	roleTier := roleRank * 100
	msgLower := strings.ToLower(f.Message)

	switch f.Code {
	case "CERT_EXPIRED":
		return 100 + roleRank, "expired " + role, true
	case "CERT_NOT_YET_VALID":
		return 110 + roleRank, "not yet valid " + role, true
	case "CHAIN_VERIFY_FAILED":
		if strings.Contains(msgLower, "not valid for") || strings.Contains(msgLower, "doesn't match") {
			return 120, "hostname mismatch", true
		}
		if hasExpiryIssue && (strings.Contains(msgLower, "expired") || strings.Contains(msgLower, "not yet valid")) {
			return 0, "", false
		}
		return 120, "untrusted chain", true
	case "KEX_256BIT_ECC", "KEX_NON_PQ", "KEX_LEGACY_NONE":
		return 200, "no PQ kex", true
	case "KEX_UNKNOWN":
		return 210, "unknown kex", true
	case "TLS_VERSION_LEGACY":
		switch {
		case strings.Contains(f.Message, "TLS 1.2"):
			return 250, "TLS 1.2", true
		case strings.Contains(f.Message, "TLS 1.1"):
			return 250, "TLS 1.1", true
		case strings.Contains(f.Message, "TLS 1.0"):
			return 250, "TLS 1.0", true
		default:
			return 250, "TLS < 1.3", true
		}
	case "CERT_PUBKEY_P256":
		return 300 + roleTier, "P-256 " + role, true
	case "CERT_PUBKEY_ED25519":
		return 301 + roleTier, "Ed25519 " + role, true
	case "CERT_PUBKEY_256BIT_ECC":
		return 302 + roleTier, "256-bit ECC " + role, true
	case "CERT_PUBKEY_WEAK_ECC":
		return 303 + roleTier, "weak ECC " + role, true
	case "CERT_PUBKEY_RSA_WEAK":
		return 304 + roleTier, "weak RSA " + role, true
	case "CERT_PUBKEY_DSA":
		return 305 + roleTier, "DSA " + role, true
	case "CERT_SIG_ED25519":
		return 306 + roleTier, "Ed25519 sig (" + role + ")", true
	case "CERT_SIG_DEPRECATED":
		return 307 + roleTier, "deprecated sig (" + role + ")", true
	case "CERT_PUBKEY_RSA_2048":
		return 308 + roleTier, "RSA-2048 " + role, true
	case "CERT_SIG_ECDSA_SHA256":
		return 309 + roleTier, "ECDSA-SHA256 sig (" + role + ")", true
	case "CERT_PUBKEY_STOPGAP_P384":
		return 310 + roleTier, "non-PQ P-384 " + role, true
	case "CERT_PUBKEY_STOPGAP_P521":
		return 311 + roleTier, "non-PQ P-521 " + role, true
	case "CERT_PUBKEY_STOPGAP_RSA":
		return 312 + roleTier, "non-PQ RSA " + role, true
	case "CERT_PUBKEY_STOPGAP_ECC":
		return 313 + roleTier, "non-PQ Ed448 " + role, true
	case "CERT_SIG_STOPGAP":
		return 314 + roleTier, "non-PQ sig (" + role + ")", true
	default:
		return 900, strings.ToLower(strings.ReplaceAll(f.Code, "_", " ")), true
	}
}

func warnFindingLabel(f model.Finding) (int, string) {
	role, roleRank := scopeRoleAndRank(f.Scope)
	roleTier := roleRank * 10
	switch f.Code {
	case "CERT_EXPIRING_SOON":
		return 100 + roleRank, "expiring soon"
	case "CERT_PUBKEY_RSA_2048":
		return 200 + roleTier, "RSA-2048 " + role
	case "CERT_SIG_ECDSA_SHA256":
		return 250 + roleTier, "ECDSA-SHA256 sig (" + role + ")"
	case "DNSSEC_256BIT_ECC":
		if strings.Contains(f.Message, "ED25519") {
			return 300, "DNSSEC Ed25519"
		}
		return 300, "DNSSEC P-256"
	case "DNS_IP_DISJOINT":
		return 400, "disjoint DNS IPs"
	case "PROBE_FAILED":
		return 500, "partial probe failure"
	case "CERT_PUBKEY_UNKNOWN":
		return 600 + roleTier, "unknown key (" + role + ")"
	case "CERT_SIG_UNKNOWN":
		return 610 + roleTier, "unknown sig (" + role + ")"
	default:
		return 900, strings.ToLower(strings.ReplaceAll(f.Code, "_", " "))
	}
}

func scopeRoleAndRank(scope string) (string, int) {
	if strings.HasPrefix(scope, "chain[") && strings.HasSuffix(scope, "]") {
		inner := scope[len("chain[") : len(scope)-1]
		if idx := strings.IndexByte(inner, ':'); idx >= 0 {
			role := inner[idx+1:]
			switch role {
			case "leaf":
				return "leaf", 0
			case "intermediate":
				return "intermediate", 1
			case "root":
				return "root", 2
			default:
				if role != "" {
					return role, 3
				}
			}
		}
	}
	return "cert", 3
}

func uniqueOrderedLabels(items []prioritizedIssue) []string {
	sort.Slice(items, func(i, j int) bool {
		if items[i].priority != items[j].priority {
			return items[i].priority < items[j].priority
		}
		return items[i].label < items[j].label
	})
	seen := map[string]bool{}
	var out []string
	for _, it := range items {
		if !seen[it.label] {
			seen[it.label] = true
			out = append(out, it.label)
		}
	}
	return out
}

func exitSeverityRank(code int) int {
	switch code {
	case ExitTrustFailure:
		return 3
	case ExitPolicyFlag:
		return 2
	case ExitRuntimeError:
		return 1
	default:
		return 0
	}
}

func evaluatePin(flagCert, flagSPKI string, probes []model.ProbeResult) model.PinCheckStatus {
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
		status.Message = "No out-of-band pin supplied (pass --pin <sha256-hex> or --spki <sha256-hex>)"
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
			status.Message = fmt.Sprintf("Leaf cert SHA-256 mismatch on %s: observed %s, expected %s",
				p.DialAddress, p.LeafSHA256, expCert)
			return status
		}
		if expSPKI != "" && p.LeafSPKISHA256 != expSPKI {
			status.Status = "mismatch"
			status.ObservedSPKISHA256 = p.LeafSPKISHA256
			status.Message = fmt.Sprintf("Leaf SPKI SHA-256 mismatch on %s: observed %s, expected %s",
				p.DialAddress, p.LeafSPKISHA256, expSPKI)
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
	pinStatus := ""
	if rep.PinCheck != nil {
		pinStatus = rep.PinCheck.Status
	}
	obs := model.Observation{
		Timestamp:        rep.Timestamp,
		Command:          mode,
		Target:           target.Canonical(),
		LeafSHA256s:      append([]string(nil), rep.DistinctLeaves...),
		PinStatus:        pinStatus,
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

func hasChainVerifyFailure(rep model.InspectReport) bool {
	for _, p := range rep.Probes {
		if p.Error == "" && !p.SystemChainVerified {
			return true
		}
	}
	for _, f := range rep.Findings {
		if f.Code == "CHAIN_VERIFY_FAILED" {
			return true
		}
	}
	return false
}

func chainVerifyFailureLabel(rep model.InspectReport) string {
	for _, f := range rep.Findings {
		if f.Code != "CHAIN_VERIFY_FAILED" {
			continue
		}
		msgLower := strings.ToLower(f.Message)
		switch {
		case strings.Contains(msgLower, "not valid for") || strings.Contains(msgLower, "doesn't match"):
			return "hostname mismatch"
		case strings.Contains(msgLower, "expired"):
			return "expired cert"
		case strings.Contains(msgLower, "not yet valid"):
			return "not yet valid"
		}
	}
	return "untrusted chain"
}

func computeOutcome(mode string, rep model.InspectReport, successCount int) (int, string) {
	if successCount == 0 {
		return ExitRuntimeError, "all TLS probes failed"
	}

	// Trust violations take precedence (exit 3)
	if rep.PinCheck != nil && rep.PinCheck.Status == "mismatch" {
		return ExitTrustFailure, "FAIL: out-of-band pin mismatch"
	}
	if hasChainVerifyFailure(rep) {
		return ExitTrustFailure, "FAIL: TLS certificate chain verification failed"
	}
	if rep.Resolution != nil && !rep.Resolution.QuorumMet {
		return ExitTrustFailure, "FAIL: DNS resolver quorum not met"
	}

	// Cryptographic / policy findings (exit 2)
	critCount := 0
	for _, f := range rep.Findings {
		if f.Severity == model.SeverityCritical {
			critCount++
		}
	}
	if critCount > 0 {
		return ExitPolicyFlag, fmt.Sprintf("FLAGGED: %d critical cryptographic/policy finding(s)", critCount)
	}

	if rep.PinCheck != nil && rep.PinCheck.Status == "match" {
		return ExitOK, "PASS: pin verified, PQ key exchange & policy checks passed"
	}
	if mode == "survey" {
		return ExitOK, "OK: cryptographic & quorum checks passed"
	}
	return ExitOK, "OK: cryptographic & quorum checks passed (unpinned)"
}

func runResolve(ctx context.Context, args []string, stdout, stderr io.Writer, hooks Hooks) int {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "output structured JSON")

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

	var spin *report.Spinner
	if !jsonOut {
		label := fmt.Sprintf("Resolving %s...", target.Host)
		spin = report.StartSpinner(stderr, func() string { return label })
	}
	res := doh.ResolveAll(ctx, target.Host, doh.Options{
		Timeout:    defaultTimeout,
		HTTPClient: hooks.DoHClient,
	})
	spin.Stop()

	if jsonOut {
		if err := report.WriteJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "error writing JSON: %v\n", err)
			return ExitRuntimeError
		}
	} else {
		report.WriteResolve(stdout, res)
		// Transport findings are about mainspring's own DoH connections, so
		// they are shown here but never counted by inspect or survey.
		findings := append(append([]model.Finding{}, res.Findings...), res.TransportFindings...)
		if len(findings) > 0 {
			fmt.Fprintln(stdout)
			report.WriteFindings(stdout, findings)
		}
	}

	if !res.QuorumMet {
		return ExitTrustFailure
	}
	return ExitOK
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
	fs.StringVar(&dataDir, "data-dir", "", "local data directory containing history.jsonl (required)")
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
		fmt.Fprintln(stderr, "usage: mainspring history --data-dir <dir> [options] [domain[:port]]")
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

	st, err := store.Open(dataDir)
	if err != nil {
		fmt.Fprintln(stderr, "error: --data-dir is required")
		fmt.Fprintln(stderr, "usage: mainspring history --data-dir <dir> [options] [domain[:port]]")
		return ExitRuntimeError
	}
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
