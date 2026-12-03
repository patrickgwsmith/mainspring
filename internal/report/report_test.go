package report

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/patrickgwsmith/mainspring/internal/model"
)

var ansiRegexp = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string {
	return ansiRegexp.ReplaceAllString(s, "")
}

func TestWriteSurveyFormatting(t *testing.T) {
	rep := model.SurveyReport{
		ExitCode: 3,
		Totals: model.SurveyTotals{
			Total:       4,
			Passed:      1,
			Flagged:     1,
			TrustFailed: 1,
			Errors:      1,
			Critical:    4,
			Warnings:    2,
		},
		Targets: []model.SurveyRow{
			{
				Target:        "split.example.com:443",
				DisplayTarget: "split.example.com",
				ExitCode:      3,
				KeyExchange:   "X25519MLKEM768",
				PostQuantum:   true,
				LeafKey:       "mixed(2)",
				CriticalCount: 1,
				WarnCount:     0,
				Issue:         "cert mismatch",
			},
			{
				Target:        "weak.example.com:443",
				DisplayTarget: "weak.example.com",
				ExitCode:      2,
				KeyExchange:   "X25519",
				LeafKey:       "ECDSA P-256",
				CriticalCount: 2,
				WarnCount:     1,
				Issue:         "no PQ kex, P-256 leaf",
			},
			{
				Target:        "down.example.com:8443",
				DisplayTarget: "down.example.com:8443",
				ExitCode:      1,
				KeyExchange:   "-",
				LeafKey:       "-",
				CriticalCount: 1,
				WarnCount:     1,
				Issue:         "unreachable",
			},
			{
				Target:        "ok.example.com:443",
				DisplayTarget: "ok.example.com",
				ExitCode:      0,
				KeyExchange:   "X25519MLKEM768",
				PostQuantum:   true,
				LeafKey:       "ECDSA P-384",
				CriticalCount: 0,
				WarnCount:     0,
				Issue:         "ok",
			},
		},
	}

	var buf bytes.Buffer
	WriteSurvey(&buf, rep)
	out := buf.String()

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	// header + top rule + 4 rows + bottom rule + footer = 8 lines
	if len(lines) != 8 {
		t.Fatalf("expected 8 lines (header + rule + 4 rows + rule + total), got %d:\n%s", len(lines), out)
	}
	for i, line := range lines {
		if strings.HasSuffix(line, " ") {
			t.Errorf("line %d has trailing whitespace: %q", i, line)
		}
	}

	if !strings.HasPrefix(lines[0], "  DOMAIN") || !strings.Contains(lines[0], "KEY EXCHANGE") || !strings.Contains(lines[0], "LEAF KEY") || !strings.HasSuffix(lines[0], "ISSUE") {
		t.Errorf("unexpected header line: %q", lines[0])
	}
	if strings.Contains(lines[0], "STATUS") || strings.Contains(lines[0], "PIN") {
		t.Errorf("header line should not contain STATUS or PIN column: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "─") || lines[1] != lines[6] {
		t.Errorf("expected matching hairline rules on lines 1 and 6, got %q and %q", lines[1], lines[6])
	}
	if !strings.HasPrefix(lines[2], "✗ split.example.com") || !strings.HasSuffix(lines[2], "cert mismatch") {
		t.Errorf("expected cert mismatch row first, got: %q", lines[2])
	}
	if !strings.HasPrefix(lines[3], "✗ weak.example.com") || !strings.HasSuffix(lines[3], "no PQ kex, P-256 leaf") {
		t.Errorf("expected weak row second, got: %q", lines[3])
	}
	if !strings.HasPrefix(lines[4], "✗ down.example.com:8443") || !strings.HasSuffix(lines[4], "unreachable") {
		t.Errorf("expected unreachable row third, got: %q", lines[4])
	}
	if !strings.HasPrefix(lines[5], "✓ ok.example.com") || !strings.Contains(lines[5], "ECDSA P-384") || !strings.HasSuffix(lines[5], "ok") {
		t.Errorf("expected ok row last, got: %q", lines[5])
	}
	wantTotal := "✗ 4 domains · 1 ok, 1 flagged, 1 trust, 1 error · 4 critical, 2 warnings · exit 3"
	if lines[7] != wantTotal {
		t.Errorf("unexpected total line:\n got: %q\nwant: %q", lines[7], wantTotal)
	}
}

func TestWriteSurveyColorPerCell(t *testing.T) {
	rep := model.SurveyReport{
		ExitCode: 2,
		Totals:   model.SurveyTotals{Total: 3, Passed: 2, Flagged: 1, Critical: 1, Warnings: 2},
		Targets: []model.SurveyRow{
			{
				DisplayTarget: "bad.example.com",
				ExitCode:      2,
				KeyExchange:   "X25519MLKEM768",
				PostQuantum:   true,
				LeafKey:       "ECDSA P-256",
				CriticalCount: 1,
				WarnCount:     0,
				Issue:         "P-256 leaf",
			},
			{
				DisplayTarget: "warn.example.com",
				ExitCode:      0,
				KeyExchange:   "X25519MLKEM768",
				PostQuantum:   true,
				LeafKey:       "RSA-2048",
				CriticalCount: 0,
				WarnCount:     2,
				Issue:         "ok (RSA-2048 leaf, +1)",
			},
			{
				DisplayTarget: "clean.example.com",
				ExitCode:      0,
				KeyExchange:   "X25519MLKEM768",
				PostQuantum:   true,
				LeafKey:       "ECDSA P-384",
				CriticalCount: 0,
				WarnCount:     0,
				Issue:         "ok",
			},
		},
	}

	var plain, colored bytes.Buffer
	writeSurvey(&plain, rep, false)
	writeSurvey(&colored, rep, true)

	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("plain output should not contain ANSI escapes: %q", plain.String())
	}
	if got := stripANSI(colored.String()); got != plain.String() {
		t.Fatalf("stripped colored output should match plain output exactly:\n--- got ---\n%s\n--- want ---\n%s", got, plain.String())
	}

	lines := strings.Split(strings.TrimSuffix(colored.String(), "\n"), "\n")
	// Header and hairlines should be muted (dim)
	if !strings.Contains(lines[0], ansiDim+"DOMAIN"+ansiReset) {
		t.Errorf("expected dim header, got: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], ansiDim+"─") {
		t.Errorf("expected dim hairline rule, got: %q", lines[1])
	}
	// bad.example.com: neutral domain, green PQ kex, red P-256 leaf, bold red crit, dim zero warn, red issue
	if !strings.Contains(lines[2], ansiRed+"✗"+ansiReset+" bad.example.com") {
		t.Errorf("expected red glyph and neutral domain on bad row, got: %q", lines[2])
	}
	if !strings.Contains(lines[2], ansiGreen+"X25519MLKEM768"+ansiReset) {
		t.Errorf("expected green PQ kex even on flagged row, got: %q", lines[2])
	}
	if !strings.Contains(lines[2], ansiRed+"ECDSA P-256"+ansiReset) {
		t.Errorf("expected red P-256 leaf key, got: %q", lines[2])
	}
	if !strings.Contains(lines[2], ansiBoldRed+"1"+ansiReset) {
		t.Errorf("expected bold red critical count, got: %q", lines[2])
	}
	// warn.example.com: green glyph, yellow RSA-2048, yellow warn count, green ok + dim detail
	if !strings.Contains(lines[3], ansiGreen+"✓"+ansiReset+" warn.example.com") {
		t.Errorf("expected green glyph on 0-critical row, got: %q", lines[3])
	}
	if !strings.Contains(lines[3], ansiYellow+"RSA-2048"+ansiReset) {
		t.Errorf("expected yellow RSA-2048 leaf key, got: %q", lines[3])
	}
	if !strings.Contains(lines[3], ansiGreen+"ok"+ansiReset+ansiDim+" (RSA-2048 leaf, +1)"+ansiReset) {
		t.Errorf("expected green ok with dim warning detail, got: %q", lines[3])
	}
	// clean.example.com: green ok, dim zeros
	if !strings.Contains(lines[4], ansiGreen+"ok"+ansiReset) {
		t.Errorf("expected green ok on clean row, got: %q", lines[4])
	}
}

func TestWriteInspectAndResolvePlainMatchesStrippedColor(t *testing.T) {
	now := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	rep := model.InspectReport{
		Timestamp:     now,
		Mode:          "inspect",
		Target:        model.Target{Host: "example.com", Port: "443"},
		CertAgreement: true,
		DistinctLeaves: []string{
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		ExitCode: 2,
		Summary:  "Critical cryptographic/policy findings detected",
		PinCheck: &model.PinCheckStatus{
			Status:    "unpinned",
			PinOrigin: "none",
			Message:   "No out-of-band pin supplied",
		},
		Resolution: &model.ResolveSummary{
			Host:           "example.com",
			HealthyCount:   3,
			QuorumRequired: 2,
			QuorumMet:      true,
			ExactMatch:     true,
			DistinctIPs:    []string{"93.184.216.34"},
			IPAgreement:    map[string]int{"93.184.216.34": 3},
			Resolvers: []model.ResolverResult{
				{Name: "cloudflare", AllIPs: []string{"93.184.216.34"}, DoHKeyExchange: "X25519MLKEM768", LatencyMS: 22},
			},
		},
		Probes: []model.ProbeResult{
			{
				DialAddress:         "93.184.216.34:443",
				ResolverSources:     []string{"cloudflare"},
				LatencyMS:           40,
				TLSVersion:          "TLS 1.3",
				CipherSuite:         "TLS_AES_128_GCM_SHA256",
				ALPN:                "h2",
				SystemChainVerified: true,
				LeafSHA256:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				LeafSPKISHA256:      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				DistinctCTLogs:      2,
				KeyExchange: model.KeyExchangeInfo{
					Name:        "X25519MLKEM768",
					PostQuantum: true,
					Risk:        model.SeverityOK,
					Detail:      "post-quantum hybrid",
				},
				PeerCertificates: []model.CertInfo{
					{
						Position:              0,
						Role:                  "leaf",
						Subject:               "CN=example.com",
						Issuer:                "CN=Test Intermediate",
						PublicKeyDetail:       "ECDSA P-256",
						PublicKeyRisk:         model.SeverityCritical,
						SignatureAlg:          "ECDSA-SHA256",
						SignatureRisk:         model.SeverityWarn,
						NotBefore:             now.Add(-24 * time.Hour),
						NotAfter:              now.Add(60 * 24 * time.Hour),
						DaysRemaining:         60,
						SHA256Fingerprint:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
						SPKISHA256Fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
						DNSNames:              []string{"example.com"},
					},
				},
			},
		},
		Findings: []model.Finding{
			{
				Code:     "CERT_PUBKEY_P256",
				Severity: model.SeverityCritical,
				Scope:    "chain[0:leaf]",
				Message:  "Leaf uses ECDSA P-256",
			},
		},
	}

	var plain, colored bytes.Buffer
	writeInspect(&plain, rep, false)
	writeInspect(&colored, rep, true)

	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("plain inspect output should not contain ANSI escapes")
	}
	if got := stripANSI(colored.String()); got != plain.String() {
		t.Fatalf("stripped colored inspect output differs from plain:\n--- got ---\n%s\n--- want ---\n%s", got, plain.String())
	}
	if !strings.Contains(plain.String(), "└─ 0:leaf  CN=example.com") {
		t.Errorf("expected tree connector for cert chain in inspect output:\n%s", plain.String())
	}
}

func TestColorEnabledAndSpinnerNonTerminal(t *testing.T) {
	var buf bytes.Buffer
	if colorEnabled(&buf) {
		t.Error("colorEnabled should be false for a non-file writer")
	}
	spin := StartSpinner(&buf, func() string { return "working..." })
	spin.Stop()
	if buf.Len() != 0 {
		t.Errorf("spinner should not write to non-terminal writer, got %q", buf.String())
	}
	t.Setenv("NO_COLOR", "1")
	if colorEnabled(os.Stdout) {
		t.Error("colorEnabled should be false when NO_COLOR is set")
	}
}

func TestWriteSurveyEmpty(t *testing.T) {
	var buf bytes.Buffer
	WriteSurvey(&buf, model.SurveyReport{})
	if got := buf.String(); got != "No targets surveyed.\n" {
		t.Fatalf("unexpected empty output: %q", got)
	}
}
