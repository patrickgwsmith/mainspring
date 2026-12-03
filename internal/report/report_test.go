package report

import (
	"bytes"
	"strings"
	"testing"

	"mainspring/internal/model"
)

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
				Status:        "TRUST",
				ExitCode:      3,
				KeyExchange:   "X25519MLKEM768",
				LeafKey:       "mixed(2)",
				CriticalCount: 1,
				WarnCount:     0,
			},
			{
				Target:        "weak.example.com:443",
				DisplayTarget: "weak.example.com",
				Status:        "FLAG",
				ExitCode:      2,
				KeyExchange:   "X25519",
				LeafKey:       "ECDSA P-256",
				CriticalCount: 2,
				WarnCount:     1,
			},
			{
				Target:        "down.example.com:8443",
				DisplayTarget: "down.example.com:8443",
				Status:        "ERR",
				ExitCode:      1,
				KeyExchange:   "-",
				LeafKey:       "-",
				CriticalCount: 1,
				WarnCount:     1,
			},
			{
				Target:        "ok.example.com:443",
				DisplayTarget: "ok.example.com",
				Status:        "OK",
				ExitCode:      0,
				KeyExchange:   "X25519MLKEM768",
				LeafKey:       "ECDSA P-384",
				CriticalCount: 0,
				WarnCount:     0,
			},
		},
	}

	var buf bytes.Buffer
	WriteSurvey(&buf, rep)
	out := buf.String()

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 lines (header + 4 rows + blank + total), got %d:\n%s", len(lines), out)
	}
	for i, line := range lines {
		if strings.HasSuffix(line, " ") {
			t.Errorf("line %d has trailing whitespace: %q", i, line)
		}
	}

	if !strings.HasPrefix(lines[0], "DOMAIN") || !strings.Contains(lines[0], "KEY EXCHANGE") || !strings.Contains(lines[0], "LEAF KEY") || !strings.HasSuffix(lines[0], "WARN") {
		t.Errorf("unexpected header line: %q", lines[0])
	}
	if strings.Contains(lines[0], "PIN") {
		t.Errorf("header line should not contain PIN column: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "split.example.com") || !strings.Contains(lines[1], "TRUST") {
		t.Errorf("expected TRUST row first, got: %q", lines[1])
	}
	if !strings.HasPrefix(lines[4], "ok.example.com") || !strings.Contains(lines[4], "ECDSA P-384") {
		t.Errorf("expected OK row last, got: %q", lines[4])
	}
	wantTotal := "Total: 4 domains | 1 ok, 1 flagged, 1 trust, 1 error | 4 critical, 2 warnings (exit 3)"
	if lines[6] != wantTotal {
		t.Errorf("unexpected total line:\n got: %q\nwant: %q", lines[6], wantTotal)
	}
}

func TestWriteSurveyEmpty(t *testing.T) {
	var buf bytes.Buffer
	WriteSurvey(&buf, model.SurveyReport{})
	if got := buf.String(); got != "No targets surveyed.\n" {
		t.Fatalf("unexpected empty output: %q", got)
	}
}
