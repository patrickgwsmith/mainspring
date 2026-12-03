package store

import (
	"testing"
	"time"

	"github.com/patrickgwsmith/mainspring/internal/model"
)

func TestOpenRequiresExplicitDir(t *testing.T) {
	t.Setenv("MAINSPRING_DATA_DIR", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	if _, err := Open(""); err == nil {
		t.Fatal("expected error from Open(\"\") even when env vars are set")
	}
	if _, err := Open("   "); err == nil {
		t.Fatal("expected error from Open(\"   \")")
	}
}

func TestHistoryAndDiff(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	obs1 := model.Observation{
		Timestamp:    t0,
		Command:      "inspect",
		Target:       "example.com:443",
		ResolvedIPs:  []string{"203.0.113.1"},
		LeafSHA256s:  []string{"aaaa"},
		KeyExchanges: []string{"X25519MLKEM768"},
		PinStatus:    "match",
	}
	obs2 := model.Observation{
		Timestamp:    t0.Add(time.Hour),
		Command:      "inspect",
		Target:       "example.com:443",
		ResolvedIPs:  []string{"203.0.113.2"},
		LeafSHA256s:  []string{"bbbb"},
		KeyExchanges: []string{"X25519"},
		PinStatus:    "mismatch",
	}

	if err := st.AppendObservation(obs1); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendObservation(obs2); err != nil {
		t.Fatal(err)
	}

	loaded, err := st.LoadObservations("example.com:443", 10)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("LoadObservations: len=%d err=%v", len(loaded), err)
	}

	diff := DiffObservations(loaded[0], loaded[1])
	if !diff.Changed || len(diff.Changes) < 4 {
		t.Fatalf("expected multiple changes, got %+v", diff)
	}

	// Empty PinStatus (e.g. from survey) should not report a spurious pin status diff.
	obsSurvey := obs1
	obsSurvey.Command = "survey"
	obsSurvey.PinStatus = ""
	if d := DiffObservations(obs1, obsSurvey); d.Changed {
		t.Fatalf("expected no change when comparing pinless survey observation, got %+v", d)
	}
}
