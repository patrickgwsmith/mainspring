package report

import (
	"bytes"
	"os"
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
				ExitCode:      3,
				KeyExchange:   "X25519MLKEM768",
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
	if len(lines) != 7 {
		t.Fatalf("expected 7 lines (header + 4 rows + blank + total), got %d:\n%s", len(lines), out)
	}
	for i, line := range lines {
		if strings.HasSuffix(line, " ") {
			t.Errorf("line %d has trailing whitespace: %q", i, line)
		}
	}

	if !strings.HasPrefix(lines[0], "DOMAIN") || !strings.Contains(lines[0], "KEY EXCHANGE") || !strings.Contains(lines[0], "LEAF KEY") || !strings.HasSuffix(lines[0], "ISSUE") {
		t.Errorf("unexpected header line: %q", lines[0])
	}
	if strings.Contains(lines[0], "STATUS") || strings.Contains(lines[0], "PIN") {
		t.Errorf("header line should not contain STATUS or PIN column: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "split.example.com") || !strings.HasSuffix(lines[1], "cert mismatch") {
		t.Errorf("expected cert mismatch row first, got: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "weak.example.com") || !strings.HasSuffix(lines[2], "no PQ kex, P-256 leaf") {
		t.Errorf("expected weak row second, got: %q", lines[2])
	}
	if !strings.HasPrefix(lines[3], "down.example.com:8443") || !strings.HasSuffix(lines[3], "unreachable") {
		t.Errorf("expected unreachable row third, got: %q", lines[3])
	}
	if !strings.HasPrefix(lines[4], "ok.example.com") || !strings.Contains(lines[4], "ECDSA P-384") || !strings.HasSuffix(lines[4], "ok") {
		t.Errorf("expected ok row last, got: %q", lines[4])
	}
	wantTotal := "Total: 4 domains | 1 ok, 1 flagged, 1 trust, 1 error | 4 critical, 2 warnings (exit 3)"
	if lines[6] != wantTotal {
		t.Errorf("unexpected total line:\n got: %q\nwant: %q", lines[6], wantTotal)
	}
}

func TestWriteSurveyColor(t *testing.T) {
	rep := model.SurveyReport{
		ExitCode: 2,
		Totals:   model.SurveyTotals{Total: 2, Passed: 1, Flagged: 1, Critical: 1},
		Targets: []model.SurveyRow{
			{DisplayTarget: "bad.example.com", KeyExchange: "X25519", LeafKey: "ECDSA P-256", CriticalCount: 1, Issue: "P-256 leaf"},
			{DisplayTarget: "good.example.com", KeyExchange: "X25519MLKEM768", LeafKey: "ECDSA P-384", WarnCount: 1, Issue: "ok"},
		},
	}

	var plain, colored bytes.Buffer
	writeSurvey(&plain, rep, false)
	writeSurvey(&colored, rep, true)

	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("plain output should not contain ANSI escapes: %q", plain.String())
	}

	lines := strings.Split(strings.TrimSuffix(colored.String(), "\n"), "\n")
	plainLines := strings.Split(strings.TrimSuffix(plain.String(), "\n"), "\n")
	if len(lines) != 5 || len(plainLines) != 5 {
		t.Fatalf("expected 5 lines, got %d colored / %d plain", len(lines), len(plainLines))
	}
	checks := []struct {
		idx  int
		code string
	}{
		{0, ansiBold},
		{1, ansiRed},
		{2, ansiGreen},
		{4, ansiRed},
	}
	for _, c := range checks {
		want := c.code + plainLines[c.idx] + ansiReset
		if lines[c.idx] != want {
			t.Errorf("line %d:\n got: %q\nwant: %q", c.idx, lines[c.idx], want)
		}
	}
	if lines[3] != "" {
		t.Errorf("blank separator line should stay uncolored: %q", lines[3])
	}
}

func TestColorEnabledNonTerminal(t *testing.T) {
	var buf bytes.Buffer
	if colorEnabled(&buf) {
		t.Error("colorEnabled should be false for a non-file writer")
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
