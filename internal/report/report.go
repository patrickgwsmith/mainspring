package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"mainspring/internal/model"
)

// WriteJSON encodes v as indented JSON to w.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func badge(sev model.Severity) string {
	switch sev {
	case model.SeverityOK:
		return "[OK]"
	case model.SeverityInfo:
		return "[INFO]"
	case model.SeverityStopgap:
		return "[STOPGAP]"
	case model.SeverityWarn:
		return "[WARN]"
	case model.SeverityCritical:
		return "[CRITICAL]"
	default:
		return "[" + strings.ToUpper(string(sev)) + "]"
	}
}

func shortFP(fp string) string {
	if len(fp) <= 16 {
		return fp
	}
	return fp[:16] + "..." + fp[len(fp)-8:]
}

// WriteInspect writes a human-readable report for inspect.
func WriteInspect(w io.Writer, rep model.InspectReport) {
	fmt.Fprintf(w, "=== mainspring %s: %s ===\n", rep.Mode, rep.Target.Canonical())
	fmt.Fprintf(w, "Time:    %s\n", rep.Timestamp.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "Summary: %s (exit %d)\n", rep.Summary, rep.ExitCode)

	// Pin status
	if rep.PinCheck != nil {
		fmt.Fprintf(w, "\nPin Status: %s", strings.ToUpper(rep.PinCheck.Status))
		if rep.PinCheck.PinOrigin != "" && rep.PinCheck.PinOrigin != "none" {
			fmt.Fprintf(w, " (origin: %s", rep.PinCheck.PinOrigin)
			if rep.PinCheck.PinSource != "" {
				fmt.Fprintf(w, ", source: %s", rep.PinCheck.PinSource)
			}
			fmt.Fprintf(w, ")")
		}
		fmt.Fprintln(w)
		if rep.PinCheck.Message != "" {
			fmt.Fprintf(w, "  %s\n", rep.PinCheck.Message)
		}
		if rep.PinCheck.ExpectedCertSHA256 != "" {
			fmt.Fprintf(w, "  Expected Cert SHA-256: %s\n", rep.PinCheck.ExpectedCertSHA256)
		}
		if rep.PinCheck.ExpectedSPKISHA256 != "" {
			fmt.Fprintf(w, "  Expected SPKI SHA-256: %s\n", rep.PinCheck.ExpectedSPKISHA256)
		}
	}

	// DNS Resolution
	if rep.Resolution != nil {
		fmt.Fprintln(w)
		WriteResolve(w, *rep.Resolution)
	}

	// Probes
	fmt.Fprintf(w, "\nTLS Probes (%d total, cert agreement: %v, distinct leaves: %d):\n",
		len(rep.Probes), rep.CertAgreement, len(rep.DistinctLeaves))
	for i, p := range rep.Probes {
		src := ""
		if len(p.ResolverSources) > 0 {
			src = fmt.Sprintf(" resolvers=[%s]", strings.Join(p.ResolverSources, ","))
		}
		fmt.Fprintf(w, "\n  Probe #%d: %s%s (%dms)\n", i+1, p.DialAddress, src, p.LatencyMS)
		if p.Error != "" {
			fmt.Fprintf(w, "    [CRITICAL] Error: %s\n", p.Error)
			continue
		}
		fmt.Fprintf(w, "    TLS:          %s | %s", p.TLSVersion, p.CipherSuite)
		if p.ALPN != "" {
			fmt.Fprintf(w, " | ALPN=%s", p.ALPN)
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "    Key Exchange: %s %s (PQ=%v) — %s\n",
			badge(p.KeyExchange.Risk), p.KeyExchange.Name, p.KeyExchange.PostQuantum, p.KeyExchange.Detail)
		fmt.Fprintf(w, "    Leaf SHA-256: %s\n", p.LeafSHA256)
		fmt.Fprintf(w, "    SPKI SHA-256: %s\n", p.LeafSPKISHA256)
		if p.SystemChainVerified {
			fmt.Fprintf(w, "    Chain Verify: [OK] verified against trust store\n")
		} else {
			fmt.Fprintf(w, "    Chain Verify: [CRITICAL] %s\n", p.SystemVerifyError)
		}
		fmt.Fprintf(w, "    CT / OCSP:    %d distinct CT log SCT(s), OCSP stapled=%v\n", p.DistinctCTLogs, p.OCSPStapled)

		fmt.Fprintf(w, "    Certificate Chain:\n")
		for _, c := range p.PeerCertificates {
			writeCertLine(w, c)
		}
		if p.VerifiedRoot != nil {
			writeCertLine(w, *p.VerifiedRoot)
		}
	}

	// History diff
	if rep.HistoryDiff != nil {
		fmt.Fprintf(w, "\nLocal History Comparison (vs %s):\n", rep.HistoryDiff.PreviousTimestamp.UTC().Format(time.RFC3339))
		if !rep.HistoryDiff.Changed {
			fmt.Fprintln(w, "  No changes since previous observation.")
		} else {
			for _, ch := range rep.HistoryDiff.Changes {
				fmt.Fprintf(w, "  * %s\n", ch)
			}
		}
	}

	// Findings summary
	if len(rep.Findings) > 0 {
		fmt.Fprintf(w, "\nFindings (%d):\n", len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Fprintf(w, "  %-10s %-28s (%s) %s\n", badge(f.Severity), f.Code, f.Scope, f.Message)
		}
	} else {
		fmt.Fprintln(w, "\nFindings: none")
	}
}

func writeCertLine(w io.Writer, c model.CertInfo) {
	fmt.Fprintf(w, "      [%d:%s] %s\n", c.Position, c.Role, c.Subject)
	fmt.Fprintf(w, "          Issuer:    %s\n", c.Issuer)
	fmt.Fprintf(w, "          PubKey:    %s %s | Sig: %s %s\n",
		badge(c.PublicKeyRisk), c.PublicKeyDetail, badge(c.SignatureRisk), c.SignatureAlg)
	fmt.Fprintf(w, "          Valid:     %s .. %s (%d days remaining)\n",
		c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"), c.DaysRemaining)
	fmt.Fprintf(w, "          SHA-256:   %s\n", c.SHA256Fingerprint)
	fmt.Fprintf(w, "          SPKI:      %s\n", c.SPKISHA256Fingerprint)
	if len(c.DNSNames) > 0 {
		shown := c.DNSNames
		suffix := ""
		if len(shown) > 6 {
			suffix = fmt.Sprintf(" (+%d more)", len(shown)-6)
			shown = shown[:6]
		}
		fmt.Fprintf(w, "          SANs:      %s%s\n", strings.Join(shown, ", "), suffix)
	}
	if len(c.EmbeddedSCTs) > 0 {
		fmt.Fprintf(w, "          SCTs:      %d embedded\n", len(c.EmbeddedSCTs))
	}
}

// WriteResolve writes a human-readable multi-resolver summary.
func WriteResolve(w io.Writer, res model.ResolveSummary) {
	fmt.Fprintf(w, "DNS Resolution for %s (healthy: %d/%d, quorum: %d, met: %v, exact match: %v):\n",
		res.Host, res.HealthyCount, len(res.Resolvers), res.QuorumRequired, res.QuorumMet, res.ExactMatch)
	for _, r := range res.Resolvers {
		if r.Error != "" {
			fmt.Fprintf(w, "  %-12s [ERROR] %s (%dms)\n", r.Name, r.Error, r.LatencyMS)
			continue
		}
		kex := ""
		if r.DoHKeyExchange != "" {
			kex = " doh-kex=" + r.DoHKeyExchange
		}
		fmt.Fprintf(w, "  %-12s IPs=[%s] AD=%v%s (%dms)\n",
			r.Name, strings.Join(r.AllIPs, ", "), r.DNSSECValidated, kex, r.LatencyMS)
		for _, alg := range r.DNSSECAlgs {
			fmt.Fprintf(w, "               DNSSEC %-6s %s %s (alg %d)\n",
				alg.RecordType, badge(alg.Risk), alg.AlgName, alg.AlgNumber)
		}
	}
	if len(res.DistinctIPs) > 0 {
		var parts []string
		for _, ip := range res.DistinctIPs {
			parts = append(parts, fmt.Sprintf("%s (%d/%d)", ip, res.IPAgreement[ip], res.HealthyCount))
		}
		fmt.Fprintf(w, "  Agreement:   %s\n", strings.Join(parts, ", "))
	}
}

// WriteHistory writes a human-readable timeline of observations with diffs.
func WriteHistory(w io.Writer, entries []model.Observation, diffs []model.ObservationDiff) {
	if len(entries) == 0 {
		fmt.Fprintln(w, "No observations recorded.")
		return
	}
	for i, obs := range entries {
		leaves := make([]string, len(obs.LeafSHA256s))
		for j, fp := range obs.LeafSHA256s {
			leaves[j] = shortFP(fp)
		}
		pin := obs.PinStatus
		if pin == "" {
			pin = "-"
		}
		fmt.Fprintf(w, "%s  %-26s  pin=%-8s  kex=[%s]  leaf=[%s]  crit=%d warn=%d\n",
			obs.Timestamp.UTC().Format(time.RFC3339),
			obs.Target,
			pin,
			strings.Join(obs.KeyExchanges, ","),
			strings.Join(leaves, ","),
			obs.CriticalCount,
			obs.WarnCount,
		)
		if i < len(diffs) && diffs[i].Changed {
			for _, ch := range diffs[i].Changes {
				fmt.Fprintf(w, "    CHANGE: %s\n", ch)
			}
		}
	}
}

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiRed   = "\x1b[31m"
	ansiGreen = "\x1b[32m"
)

// colorEnabled reports whether w is an interactive terminal that should get ANSI colors.
// Colors are disabled for non-terminals (pipes, files, buffers), when NO_COLOR is set,
// or when TERM is "dumb".
func colorEnabled(w io.Writer) bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func paint(s, code string, color bool) string {
	if !color {
		return s
	}
	return code + s + ansiReset
}

// WriteSurvey writes a concise, worst-first multi-domain summary table and a one-line total.
// When w is a terminal, rows with critical findings are red and rows with none are green.
func WriteSurvey(w io.Writer, rep model.SurveyReport) {
	writeSurvey(w, rep, colorEnabled(w))
}

func writeSurvey(w io.Writer, rep model.SurveyReport, color bool) {
	if len(rep.Targets) == 0 {
		fmt.Fprintln(w, "No targets surveyed.")
		return
	}

	headers := []string{"DOMAIN", "KEY EXCHANGE", "LEAF KEY", "CRIT", "WARN", "ISSUE"}
	rightAlign := []bool{false, false, false, true, true, false}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}

	rows := make([][]string, len(rep.Targets))
	for i, r := range rep.Targets {
		domain := r.DisplayTarget
		if domain == "" {
			domain = r.Target
		}
		kex := r.KeyExchange
		if kex == "" {
			kex = "-"
		}
		leafKey := r.LeafKey
		if leafKey == "" {
			leafKey = "-"
		}
		issue := r.Issue
		if issue == "" {
			issue = "-"
		}
		row := []string{
			domain,
			kex,
			leafKey,
			strconv.Itoa(r.CriticalCount),
			strconv.Itoa(r.WarnCount),
			issue,
		}
		rows[i] = row
		for j, cell := range row {
			if len(cell) > widths[j] {
				widths[j] = len(cell)
			}
		}
	}

	fmt.Fprintln(w, paint(formatTableRow(headers, widths, rightAlign), ansiBold, color))
	for i, row := range rows {
		rowColor := ansiGreen
		if rep.Targets[i].CriticalCount > 0 {
			rowColor = ansiRed
		}
		fmt.Fprintln(w, paint(formatTableRow(row, widths, rightAlign), rowColor, color))
	}

	totalColor := ansiGreen
	if rep.Totals.Critical > 0 {
		totalColor = ansiRed
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, paint(formatSurveyTotal(rep.Totals, rep.ExitCode), totalColor, color))
}

func formatTableRow(cols []string, widths []int, rightAlign []bool) string {
	var b strings.Builder
	for i, cell := range cols {
		if i > 0 {
			b.WriteString("  ")
		}
		isLast := i == len(cols)-1
		pad := widths[i] - len(cell)
		if rightAlign[i] {
			if pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
			b.WriteString(cell)
		} else {
			b.WriteString(cell)
			if !isLast && pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
	}
	return b.String()
}

func formatSurveyTotal(t model.SurveyTotals, exitCode int) string {
	domainWord := "domains"
	if t.Total == 1 {
		domainWord = "domain"
	}
	warnWord := "warnings"
	if t.Warnings == 1 {
		warnWord = "warning"
	}

	outcomes := []string{
		fmt.Sprintf("%d ok", t.Passed),
		fmt.Sprintf("%d flagged", t.Flagged),
	}
	if t.TrustFailed > 0 {
		outcomes = append(outcomes, fmt.Sprintf("%d trust", t.TrustFailed))
	}
	if t.Errors > 0 {
		errWord := "errors"
		if t.Errors == 1 {
			errWord = "error"
		}
		outcomes = append(outcomes, fmt.Sprintf("%d %s", t.Errors, errWord))
	}

	return fmt.Sprintf("Total: %d %s | %s | %d critical, %d %s (exit %d)",
		t.Total, domainWord, strings.Join(outcomes, ", "), t.Critical, t.Warnings, warnWord, exitCode)
}
