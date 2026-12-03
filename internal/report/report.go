package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patrickgwsmith/mainspring/internal/model"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiCyan    = "\x1b[36m"
	ansiBoldRed = "\x1b[1;31m"
)

// WriteJSON encodes v as indented JSON to w.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func colorEnabled(w io.Writer) bool {
	return IsInteractive(w)
}

func paint(s, code string, color bool) string {
	if !color || code == "" || s == "" {
		return s
	}
	return code + s + ansiReset
}

func severityGlyph(sev model.Severity) string {
	switch sev {
	case model.SeverityOK:
		return "✓"
	case model.SeverityInfo:
		return "·"
	case model.SeverityStopgap:
		return "◆"
	case model.SeverityWarn:
		return "▲"
	case model.SeverityCritical:
		return "✗"
	default:
		return "·"
	}
}

func severityColor(sev model.Severity) string {
	switch sev {
	case model.SeverityOK:
		return ansiGreen
	case model.SeverityInfo:
		return ansiDim
	case model.SeverityStopgap:
		return ansiCyan
	case model.SeverityWarn:
		return ansiYellow
	case model.SeverityCritical:
		return ansiRed
	default:
		return ""
	}
}

func styledGlyph(sev model.Severity, color bool) string {
	return paint(severityGlyph(sev), severityColor(sev), color)
}

func shortFP(fp string) string {
	if len(fp) <= 16 {
		return fp
	}
	return fp[:16] + "..." + fp[len(fp)-8:]
}

// WriteInspect writes a human-readable report for inspect.
func WriteInspect(w io.Writer, rep model.InspectReport) {
	writeInspect(w, rep, colorEnabled(w))
}

func writeInspect(w io.Writer, rep model.InspectReport, color bool) {
	dot := paint(" · ", ansiDim, color)

	// Header
	statusGlyph := paint("✓", ansiGreen, color)
	summaryColor := ansiGreen
	if rep.ExitCode != 0 {
		statusGlyph = paint("✗", ansiRed, color)
		summaryColor = ansiRed
	}
	targetName := rep.Target.Display()
	if targetName == "" {
		targetName = rep.Target.Canonical()
	}
	fmt.Fprintf(w, "%s %s  %s%s%s\n",
		statusGlyph,
		paint(targetName, ansiBold, color),
		paint(rep.Summary, summaryColor, color),
		dot,
		paint(fmt.Sprintf("exit %d", rep.ExitCode), ansiDim, color),
	)
	fmt.Fprintf(w, "  %s\n", paint(rep.Timestamp.UTC().Format(time.RFC3339), ansiDim, color))
	fmt.Fprintln(w, paint(strings.Repeat("─", 72), ansiDim, color))

	// Pin status
	if rep.PinCheck != nil {
		fmt.Fprintln(w)
		fmt.Fprintln(w, paint("Pin", ansiBold, color))
		pinGlyph := paint("·", ansiDim, color)
		pinLabelColor := ansiDim
		switch rep.PinCheck.Status {
		case "match":
			pinGlyph = paint("✓", ansiGreen, color)
			pinLabelColor = ansiGreen
		case "mismatch":
			pinGlyph = paint("✗", ansiRed, color)
			pinLabelColor = ansiRed
		}
		meta := ""
		if rep.PinCheck.PinOrigin != "" && rep.PinCheck.PinOrigin != "none" {
			parts := []string{"origin: " + rep.PinCheck.PinOrigin}
			if rep.PinCheck.PinSource != "" {
				parts = append(parts, "source: "+rep.PinCheck.PinSource)
			}
			meta = " " + paint("("+strings.Join(parts, ", ")+")", ansiDim, color)
		}
		fmt.Fprintf(w, "  %s %s%s\n", pinGlyph, paint(strings.ToUpper(rep.PinCheck.Status), pinLabelColor, color), meta)
		if rep.PinCheck.Message != "" {
			fmt.Fprintf(w, "    %s\n", paint(rep.PinCheck.Message, ansiDim, color))
		}
		if rep.PinCheck.ExpectedCertSHA256 != "" {
			fmt.Fprintf(w, "    %s  %s\n", paint("Expected Cert", ansiDim, color), rep.PinCheck.ExpectedCertSHA256)
		}
		if rep.PinCheck.ExpectedSPKISHA256 != "" {
			fmt.Fprintf(w, "    %s  %s\n", paint("Expected SPKI", ansiDim, color), rep.PinCheck.ExpectedSPKISHA256)
		}
	}

	// DNS Resolution
	if rep.Resolution != nil {
		fmt.Fprintln(w)
		writeResolve(w, *rep.Resolution, color)
	}

	// TLS Probes
	fmt.Fprintln(w)
	probeWord := "probes"
	if len(rep.Probes) == 1 {
		probeWord = "probe"
	}
	leafWord := "leaves"
	if len(rep.DistinctLeaves) == 1 {
		leafWord = "leaf"
	}
	agreeText := paint("cert agreement", ansiGreen, color)
	if !rep.CertAgreement {
		allVerified := true
		for _, p := range rep.Probes {
			if p.Error == "" && !p.SystemChainVerified {
				allVerified = false
				break
			}
		}
		if allVerified {
			agreeText = paint("multiple valid certs", ansiDim, color)
		} else {
			agreeText = paint("cert mismatch", ansiRed, color)
		}
	}
	fmt.Fprintf(w, "%s  %s%s%s%s%s\n",
		paint("TLS Probes", ansiBold, color),
		paint(fmt.Sprintf("%d %s", len(rep.Probes), probeWord), ansiDim, color),
		dot,
		agreeText,
		dot,
		paint(fmt.Sprintf("%d %s", len(rep.DistinctLeaves), leafWord), ansiDim, color),
	)

	for i, p := range rep.Probes {
		if i > 0 {
			fmt.Fprintln(w)
		}
		bullet := paint("●", ansiGreen, color)
		if p.Error != "" || !p.SystemChainVerified {
			bullet = paint("●", ansiRed, color)
		}
		var headerParts []string
		if len(p.ResolverSources) > 0 {
			headerParts = append(headerParts, strings.Join(p.ResolverSources, ", "))
		}
		headerParts = append(headerParts, fmt.Sprintf("%dms", p.LatencyMS))
		fmt.Fprintf(w, "  %s %s  %s\n",
			bullet,
			paint(p.DialAddress, ansiBold, color),
			paint(strings.Join(headerParts, " · "), ansiDim, color),
		)
		if p.Error != "" {
			fmt.Fprintf(w, "    %s %s\n", paint("✗", ansiRed, color), paint(p.Error, ansiRed, color))
			continue
		}

		tlsParts := []string{p.TLSVersion, p.CipherSuite}
		if p.ALPN != "" {
			tlsParts = append(tlsParts, p.ALPN)
		}
		fmt.Fprintf(w, "    %s  %s\n", paint("TLS         ", ansiDim, color), strings.Join(tlsParts, dot))
		fmt.Fprintf(w, "    %s  %s %s  %s\n",
			paint("Key Exchange", ansiDim, color),
			styledGlyph(p.KeyExchange.Risk, color),
			paint(p.KeyExchange.Name, severityColor(p.KeyExchange.Risk), color),
			paint(p.KeyExchange.Detail, ansiDim, color),
		)
		if p.SystemChainVerified {
			fmt.Fprintf(w, "    %s  %s %s\n",
				paint("Chain Verify", ansiDim, color),
				paint("✓", ansiGreen, color),
				paint("verified against trust store", ansiGreen, color),
			)
		} else {
			fmt.Fprintf(w, "    %s  %s %s\n",
				paint("Chain Verify", ansiDim, color),
				paint("✗", ansiRed, color),
				paint(p.SystemVerifyError, ansiRed, color),
			)
		}
		fmt.Fprintf(w, "    %s  %s\n", paint("Leaf SHA-256", ansiDim, color), p.LeafSHA256)
		fmt.Fprintf(w, "    %s  %s\n", paint("SPKI SHA-256", ansiDim, color), p.LeafSPKISHA256)
		fmt.Fprintf(w, "    %s  %d CT log SCT(s)%sOCSP stapled=%v\n",
			paint("CT / OCSP   ", ansiDim, color),
			p.DistinctCTLogs,
			dot,
			p.OCSPStapled,
		)

		certs := make([]model.CertInfo, 0, len(p.PeerCertificates)+1)
		certs = append(certs, p.PeerCertificates...)
		if p.VerifiedRoot != nil {
			certs = append(certs, *p.VerifiedRoot)
		}
		if len(certs) > 0 {
			fmt.Fprintf(w, "\n    %s\n", paint("Certificate Chain", ansiDim, color))
			for ci, c := range certs {
				writeCertNode(w, c, ci == len(certs)-1, color)
			}
		}
	}

	// History diff
	if rep.HistoryDiff != nil {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "%s  %s\n",
			paint("History", ansiBold, color),
			paint("vs "+rep.HistoryDiff.PreviousTimestamp.UTC().Format(time.RFC3339), ansiDim, color),
		)
		if !rep.HistoryDiff.Changed {
			fmt.Fprintf(w, "  %s\n", paint("No changes since previous observation.", ansiDim, color))
		} else {
			for _, ch := range rep.HistoryDiff.Changes {
				fmt.Fprintf(w, "  %s %s\n", paint("↳", ansiYellow, color), ch)
			}
		}
	}

	// Findings summary
	fmt.Fprintln(w)
	writeFindings(w, rep.Findings, color)
}

// WriteFindings writes a styled list of cryptographic, DNS, or trust findings.
func WriteFindings(w io.Writer, findings []model.Finding) {
	writeFindings(w, findings, colorEnabled(w))
}

func writeFindings(w io.Writer, findings []model.Finding, color bool) {
	if len(findings) == 0 {
		fmt.Fprintf(w, "%s  %s\n", paint("Findings", ansiBold, color), paint("none", ansiDim, color))
		return
	}
	fmt.Fprintf(w, "%s %s\n", paint("Findings", ansiBold, color), paint(fmt.Sprintf("(%d)", len(findings)), ansiDim, color))
	codeWidth := 0
	scopeWidth := 0
	for _, f := range findings {
		if len(f.Code) > codeWidth {
			codeWidth = len(f.Code)
		}
		if len(f.Scope) > scopeWidth {
			scopeWidth = len(f.Scope)
		}
	}
	for _, f := range findings {
		sevName := string(f.Severity)
		sevPad := strings.Repeat(" ", max(0, 8-len(sevName)))
		codePad := strings.Repeat(" ", max(0, codeWidth-len(f.Code)))
		scopePad := strings.Repeat(" ", max(0, scopeWidth-len(f.Scope)))
		fmt.Fprintf(w, "  %s %s%s  %s%s  %s%s  %s\n",
			styledGlyph(f.Severity, color),
			paint(sevName, severityColor(f.Severity), color),
			sevPad,
			paint(f.Code, ansiDim, color),
			codePad,
			paint(f.Scope, ansiDim, color),
			scopePad,
			f.Message,
		)
	}
}

func writeCertNode(w io.Writer, c model.CertInfo, isLast bool, color bool) {
	branch := "├─"
	cont := "│ "
	if isLast {
		branch = "└─"
		cont = "  "
	}
	branchStr := paint(branch, ansiDim, color)
	contStr := paint(cont, ansiDim, color)
	dot := paint(" · ", ansiDim, color)

	roleTag := paint(fmt.Sprintf("%d:%s", c.Position, c.Role), ansiDim, color)
	fmt.Fprintf(w, "    %s %s  %s\n", branchStr, roleTag, paint(c.Subject, ansiBold, color))
	fmt.Fprintf(w, "    %s %s  %s\n", contStr, paint("Issuer ", ansiDim, color), c.Issuer)
	fmt.Fprintf(w, "    %s %s  %s %s%s%s %s %s\n",
		contStr,
		paint("PubKey ", ansiDim, color),
		styledGlyph(c.PublicKeyRisk, color),
		paint(c.PublicKeyDetail, severityColor(c.PublicKeyRisk), color),
		dot,
		paint("Sig", ansiDim, color),
		styledGlyph(c.SignatureRisk, color),
		paint(c.SignatureAlg, severityColor(c.SignatureRisk), color),
	)
	daysColor := ansiDim
	if c.DaysRemaining <= 0 {
		daysColor = ansiRed
	} else if c.DaysRemaining <= 14 {
		daysColor = ansiYellow
	}
	fmt.Fprintf(w, "    %s %s  %s → %s %s\n",
		contStr,
		paint("Valid  ", ansiDim, color),
		c.NotBefore.Format("2006-01-02"),
		c.NotAfter.Format("2006-01-02"),
		paint(fmt.Sprintf("(%dd remaining)", c.DaysRemaining), daysColor, color),
	)
	fmt.Fprintf(w, "    %s %s  %s\n", contStr, paint("SHA-256", ansiDim, color), paint(c.SHA256Fingerprint, ansiDim, color))
	fmt.Fprintf(w, "    %s %s  %s\n", contStr, paint("SPKI   ", ansiDim, color), paint(c.SPKISHA256Fingerprint, ansiDim, color))
	if len(c.DNSNames) > 0 {
		shown := c.DNSNames
		suffix := ""
		if len(shown) > 6 {
			suffix = paint(fmt.Sprintf(" (+%d more)", len(shown)-6), ansiDim, color)
			shown = shown[:6]
		}
		fmt.Fprintf(w, "    %s %s  %s%s\n", contStr, paint("SANs   ", ansiDim, color), strings.Join(shown, ", "), suffix)
	}
	if len(c.EmbeddedSCTs) > 0 {
		fmt.Fprintf(w, "    %s %s  %d embedded\n", contStr, paint("SCTs   ", ansiDim, color), len(c.EmbeddedSCTs))
	}
}

// WriteResolve writes a human-readable multi-resolver summary.
func WriteResolve(w io.Writer, res model.ResolveSummary) {
	writeResolve(w, res, colorEnabled(w))
}

func writeResolve(w io.Writer, res model.ResolveSummary, color bool) {
	dot := paint(" · ", ansiDim, color)

	quorumStr := paint(fmt.Sprintf("✓ quorum %d/%d", res.HealthyCount, len(res.Resolvers)), ansiGreen, color)
	if !res.QuorumMet {
		quorumStr = paint(fmt.Sprintf("✗ quorum %d/%d (need %d)", res.HealthyCount, len(res.Resolvers), res.QuorumRequired), ansiRed, color)
	}
	matchStr := ""
	if res.ExactMatch {
		matchStr = dot + paint("exact match", ansiDim, color)
	} else if res.Disagreement {
		matchStr = dot + paint("IPs differ", ansiYellow, color)
	}
	fmt.Fprintf(w, "%s%s%s  %s%s\n",
		paint("DNS Resolution", ansiBold, color),
		dot,
		res.Host,
		quorumStr,
		matchStr,
	)

	nameWidth := 10
	for _, r := range res.Resolvers {
		if len(r.Name) > nameWidth {
			nameWidth = len(r.Name)
		}
	}

	for _, r := range res.Resolvers {
		pad := strings.Repeat(" ", max(0, nameWidth-len(r.Name)))
		lat := paint(fmt.Sprintf("%dms", r.LatencyMS), ansiDim, color)
		if r.Error != "" {
			fmt.Fprintf(w, "  %s %s%s  %s  %s\n",
				paint("✗", ansiRed, color),
				r.Name,
				pad,
				paint(r.Error, ansiRed, color),
				lat,
			)
			continue
		}

		ips := "-"
		if len(r.AllIPs) > 0 {
			ips = strings.Join(r.AllIPs, ", ")
		}
		meta := []string{paint(fmt.Sprintf("AD=%v", r.DNSSECValidated), ansiDim, color)}
		if r.DoHKeyExchange != "" {
			kexCol := ansiYellow
			if r.DoHPostQuantum {
				kexCol = ansiGreen
			}
			meta = append(meta, paint("doh=", ansiDim, color)+paint(r.DoHKeyExchange, kexCol, color))
		}
		meta = append(meta, lat)

		fmt.Fprintf(w, "  %s %s%s  %s  %s\n",
			paint("✓", ansiGreen, color),
			r.Name,
			pad,
			ips,
			strings.Join(meta, "  "),
		)
		for ai, alg := range r.DNSSECAlgs {
			branch := "├─"
			if ai == len(r.DNSSECAlgs)-1 {
				branch = "└─"
			}
			fmt.Fprintf(w, "    %s %s %s %s %s %s\n",
				paint(branch, ansiDim, color),
				paint("DNSSEC", ansiDim, color),
				paint(fmt.Sprintf("%-6s", alg.RecordType), ansiDim, color),
				styledGlyph(alg.Risk, color),
				paint(alg.AlgName, severityColor(alg.Risk), color),
				paint(fmt.Sprintf("(alg %d)", alg.AlgNumber), ansiDim, color),
			)
		}
	}

	if len(res.DistinctIPs) > 0 {
		var parts []string
		for _, ip := range res.DistinctIPs {
			parts = append(parts, fmt.Sprintf("%s %s", ip, paint(fmt.Sprintf("(%d/%d)", res.IPAgreement[ip], res.HealthyCount), ansiDim, color)))
		}
		fmt.Fprintf(w, "  %s  %s\n", paint("Agreement", ansiDim, color), strings.Join(parts, ", "))
	}
}

// WriteHistory writes a human-readable timeline of observations with diffs.
func WriteHistory(w io.Writer, entries []model.Observation, diffs []model.ObservationDiff) {
	writeHistory(w, entries, diffs, colorEnabled(w))
}

func writeHistory(w io.Writer, entries []model.Observation, diffs []model.ObservationDiff, color bool) {
	if len(entries) == 0 {
		fmt.Fprintln(w, paint("No observations recorded.", ansiDim, color))
		return
	}
	for i, obs := range entries {
		leaves := make([]string, len(obs.LeafSHA256s))
		for j, fp := range obs.LeafSHA256s {
			leaves[j] = shortFP(fp)
		}
		pin := obs.PinStatus
		pinCol := ansiDim
		if pin == "" {
			pin = "-"
		} else if pin == "match" {
			pinCol = ansiGreen
		} else if pin == "mismatch" {
			pinCol = ansiRed
		}

		critCol := ansiDim
		if obs.CriticalCount > 0 {
			critCol = ansiBoldRed
		}
		warnCol := ansiDim
		if obs.WarnCount > 0 {
			warnCol = ansiYellow
		}

		targetPad := strings.Repeat(" ", max(0, 26-len(obs.Target)))
		pinPad := strings.Repeat(" ", max(0, 8-len(pin)))

		fmt.Fprintf(w, "%s  %s%s  %s%s%s  %s%s  %s%s  %s%s %s%s\n",
			paint(obs.Timestamp.UTC().Format(time.RFC3339), ansiDim, color),
			paint(obs.Target, ansiBold, color),
			targetPad,
			paint("pin=", ansiDim, color),
			paint(pin, pinCol, color),
			pinPad,
			paint("kex=", ansiDim, color),
			strings.Join(obs.KeyExchanges, ","),
			paint("leaf=", ansiDim, color),
			paint(strings.Join(leaves, ","), ansiDim, color),
			paint("crit=", ansiDim, color),
			paint(strconv.Itoa(obs.CriticalCount), critCol, color),
			paint("warn=", ansiDim, color),
			paint(strconv.Itoa(obs.WarnCount), warnCol, color),
		)
		if i < len(diffs) && diffs[i].Changed {
			for _, ch := range diffs[i].Changes {
				fmt.Fprintf(w, "  %s %s\n", paint("↳", ansiYellow, color), ch)
			}
		}
	}
}

type styledCell struct {
	plain  string
	styled string
}

// WriteSurvey writes a concise, worst-first multi-domain summary table and a one-line footer.
// On an interactive terminal, status glyphs, weak/PQ values, counts, and issues receive
// targeted semantic coloring while domain names stay neutral and scaffolding stays muted.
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
		widths[i] = utf8.RuneCountInString(h)
	}

	rows := make([][]styledCell, len(rep.Targets))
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
		critStr := strconv.Itoa(r.CriticalCount)
		warnStr := strconv.Itoa(r.WarnCount)

		critCol := ansiDim
		if r.CriticalCount > 0 {
			critCol = ansiBoldRed
		}
		warnCol := ansiDim
		if r.WarnCount > 0 {
			warnCol = ansiYellow
		}

		row := []styledCell{
			{plain: domain, styled: domain},
			{plain: kex, styled: paint(kex, surveyKexColor(r, kex), color)},
			{plain: leafKey, styled: paint(leafKey, surveyLeafKeyColor(r, leafKey), color)},
			{plain: critStr, styled: paint(critStr, critCol, color)},
			{plain: warnStr, styled: paint(warnStr, warnCol, color)},
			{plain: issue, styled: formatSurveyIssue(r, issue, color)},
		}
		rows[i] = row
		for j, cell := range row {
			if n := utf8.RuneCountInString(cell.plain); n > widths[j] {
				widths[j] = n
			}
		}
	}

	// Table width = 2 (leading glyph + space) + sum(column widths) + 2*(cols-1)
	tableWidth := 2 + 2*(len(headers)-1)
	for _, wd := range widths {
		tableWidth += wd
	}
	rule := paint(strings.Repeat("─", tableWidth), ansiDim, color)

	headerCells := make([]styledCell, len(headers))
	for i, h := range headers {
		headerCells[i] = styledCell{plain: h, styled: paint(h, ansiDim, color)}
	}

	fmt.Fprintln(w, "  "+formatStyledRow(headerCells, widths, rightAlign))
	fmt.Fprintln(w, rule)
	for i, row := range rows {
		r := rep.Targets[i]
		glyph := paint("✓", ansiGreen, color)
		if r.CriticalCount > 0 || r.ExitCode != 0 {
			glyph = paint("✗", ansiRed, color)
		}
		fmt.Fprintln(w, glyph+" "+formatStyledRow(row, widths, rightAlign))
	}
	fmt.Fprintln(w, rule)
	fmt.Fprintln(w, formatSurveyTotal(rep.Totals, rep.ExitCode, color))
}

func surveyKexColor(r model.SurveyRow, kex string) string {
	if kex == "-" {
		return ansiDim
	}
	if !strings.HasPrefix(kex, "mixed(") && (r.PostQuantum || strings.Contains(kex, "MLKEM")) {
		return ansiGreen
	}
	return ansiRed
}

func surveyLeafKeyColor(r model.SurveyRow, leafKey string) string {
	if leafKey == "-" {
		return ansiDim
	}
	if strings.HasPrefix(leafKey, "mixed(") {
		return ansiRed
	}
	// Prefer the audited leaf risk from the underlying report when available
	// (accurately reflects --strict-pqc and all key types).
	for _, p := range r.Report.Probes {
		if p.Error == "" && len(p.PeerCertificates) > 0 {
			switch p.PeerCertificates[0].PublicKeyRisk {
			case model.SeverityCritical:
				return ansiRed
			case model.SeverityWarn:
				return ansiYellow
			case model.SeverityOK:
				return ansiGreen
			default:
				return ""
			}
		}
	}
	// Fallback for summary-only SurveyRow values
	switch {
	case strings.Contains(leafKey, "P-256"),
		strings.Contains(leafKey, "P-224"),
		strings.Contains(leafKey, "Ed25519"),
		strings.Contains(leafKey, "DSA"),
		strings.Contains(leafKey, "RSA-1024"):
		return ansiRed
	case strings.Contains(leafKey, "RSA-2048"):
		return ansiYellow
	case strings.Contains(leafKey, "ML-DSA"):
		return ansiGreen
	default:
		return ""
	}
}

func formatSurveyIssue(r model.SurveyRow, issue string, color bool) string {
	if r.CriticalCount > 0 || r.ExitCode != 0 {
		return paint(issue, ansiRed, color)
	}
	if issue == "ok" {
		return paint(issue, ansiGreen, color)
	}
	if strings.HasPrefix(issue, "ok (") {
		return paint("ok", ansiGreen, color) + paint(issue[2:], ansiDim, color)
	}
	return issue
}

func formatStyledRow(cols []styledCell, widths []int, rightAlign []bool) string {
	var b strings.Builder
	for i, cell := range cols {
		if i > 0 {
			b.WriteString("  ")
		}
		isLast := i == len(cols)-1
		pad := widths[i] - utf8.RuneCountInString(cell.plain)
		if rightAlign[i] {
			if pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
			b.WriteString(cell.styled)
		} else {
			b.WriteString(cell.styled)
			if !isLast && pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
	}
	return b.String()
}

func formatSurveyTotal(t model.SurveyTotals, exitCode int, color bool) string {
	domainWord := "domains"
	if t.Total == 1 {
		domainWord = "domain"
	}
	warnWord := "warnings"
	if t.Warnings == 1 {
		warnWord = "warning"
	}

	glyph := paint("✓", ansiGreen, color)
	if t.Critical > 0 || exitCode != 0 {
		glyph = paint("✗", ansiRed, color)
	}

	var outcomes []string
	if t.Passed > 0 || (t.Flagged == 0 && t.TrustFailed == 0 && t.Errors == 0) {
		col := ansiGreen
		if t.Passed == 0 {
			col = ansiDim
		}
		outcomes = append(outcomes, paint(fmt.Sprintf("%d ok", t.Passed), col, color))
	}
	if t.Flagged > 0 {
		outcomes = append(outcomes, paint(fmt.Sprintf("%d flagged", t.Flagged), ansiRed, color))
	}
	if t.TrustFailed > 0 {
		outcomes = append(outcomes, paint(fmt.Sprintf("%d trust", t.TrustFailed), ansiRed, color))
	}
	if t.Errors > 0 {
		errWord := "errors"
		if t.Errors == 1 {
			errWord = "error"
		}
		outcomes = append(outcomes, paint(fmt.Sprintf("%d %s", t.Errors, errWord), ansiRed, color))
	}

	critCol := ansiDim
	if t.Critical > 0 {
		critCol = ansiRed
	}
	warnCol := ansiDim
	if t.Warnings > 0 {
		warnCol = ansiYellow
	}

	sep := paint(" · ", ansiDim, color)
	comma := paint(", ", ansiDim, color)

	parts := []string{
		paint(fmt.Sprintf("%d %s", t.Total, domainWord), ansiBold, color),
		strings.Join(outcomes, comma),
		paint(fmt.Sprintf("%d critical", t.Critical), critCol, color) + comma + paint(fmt.Sprintf("%d %s", t.Warnings, warnWord), warnCol, color),
		paint(fmt.Sprintf("exit %d", exitCode), ansiDim, color),
	}

	return glyph + " " + strings.Join(parts, sep)
}
