package store

import (
	"testing"
	"time"

	"mainspring/internal/model"
)

func TestPinsNoBlindTOFUAndRotation(t *testing.T) {
	st := Open(t.TempDir())
	target, _ := model.ParseTarget("example.com")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	// Refuses empty fingerprint
	if _, err := st.AddPin(target, "", "", "oops", "", now); err == nil {
		t.Fatal("expected error when enrolling pin without out-of-band SHA-256")
	}

	fp1 := "1111111111111111111111111111111111111111111111111111111111111111"
	fp2 := "2222222222222222222222222222222222222222222222222222222222222222"

	p1, err := st.AddPin(target, fp1, "", "verified via ops phone call", "initial", now)
	if err != nil {
		t.Fatalf("AddPin 1: %v", err)
	}
	if p1.CertSHA256 != fp1 {
		t.Fatalf("unexpected fp1: %s", p1.CertSHA256)
	}

	p2, err := st.AddPin(target, fp2, "", "signed rotation notice", "rotated", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("AddPin 2: %v", err)
	}
	if len(p2.Previous) != 1 || p2.Previous[0].CertSHA256 != fp1 {
		t.Fatalf("expected previous pin version recorded, got %+v", p2.Previous)
	}

	got, err := st.GetPin(target)
	if err != nil || got == nil || got.CertSHA256 != fp2 {
		t.Fatalf("GetPin mismatch: %+v err=%v", got, err)
	}

	removed, err := st.RemovePin(target)
	if err != nil || !removed {
		t.Fatalf("RemovePin failed: removed=%v err=%v", removed, err)
	}
}

func TestHistoryAndDiff(t *testing.T) {
	st := Open(t.TempDir())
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
}
