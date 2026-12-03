package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"mainspring/internal/cryptoaudit"
	"mainspring/internal/model"
)

// Store manages local out-of-band pins (pins.json) and append-only observation history (history.jsonl).
type Store struct {
	Dir string
}

// DefaultDir resolves the default local state directory.
func DefaultDir() string {
	if env := strings.TrimSpace(os.Getenv("MAINSPRING_DATA_DIR")); env != "" {
		return env
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "mainspring")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".mainspring"
	}
	return filepath.Join(home, ".config", "mainspring")
}

// Open initializes a Store rooted at dir (or DefaultDir if empty).
func Open(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDir()
	}
	return &Store{Dir: dir}
}

func (s *Store) pinsPath() string {
	return filepath.Join(s.Dir, "pins.json")
}

func (s *Store) historyPath() string {
	return filepath.Join(s.Dir, "history.jsonl")
}

func (s *Store) ensureDir() error {
	return os.MkdirAll(s.Dir, 0o700)
}

type pinFile struct {
	Version int                       `json:"version"`
	Pins    map[string]model.PinEntry `json:"pins"`
}

func (s *Store) loadPinFile() (*pinFile, error) {
	pf := &pinFile{Version: 1, Pins: map[string]model.PinEntry{}}
	data, err := os.ReadFile(s.pinsPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pf, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return pf, nil
	}
	if err := json.Unmarshal(data, pf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.pinsPath(), err)
	}
	if pf.Pins == nil {
		pf.Pins = map[string]model.PinEntry{}
	}
	return pf, nil
}

func (s *Store) savePinFile(pf *pinFile) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := s.pinsPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.pinsPath())
}

// AddPin enrolls or updates an out-of-band verified SHA-256 fingerprint pin.
// At least one of certSHA256 or spkiSHA256 MUST be explicitly supplied.
func (s *Store) AddPin(target model.Target, certSHA256, spkiSHA256, source, note string, now time.Time) (model.PinEntry, error) {
	if strings.TrimSpace(certSHA256) == "" && strings.TrimSpace(spkiSHA256) == "" {
		return model.PinEntry{}, fmt.Errorf("out-of-band pin requires --sha256 and/or --spki-sha256 (refusing blind TOFU)")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var normCert, normSPKI string
	var err error
	if strings.TrimSpace(certSHA256) != "" {
		normCert, err = cryptoaudit.NormalizeFingerprint(certSHA256)
		if err != nil {
			return model.PinEntry{}, fmt.Errorf("invalid --sha256: %w", err)
		}
	}
	if strings.TrimSpace(spkiSHA256) != "" {
		normSPKI, err = cryptoaudit.NormalizeFingerprint(spkiSHA256)
		if err != nil {
			return model.PinEntry{}, fmt.Errorf("invalid --spki-sha256: %w", err)
		}
	}
	if strings.TrimSpace(source) == "" {
		source = "manual out-of-band"
	}

	pf, err := s.loadPinFile()
	if err != nil {
		return model.PinEntry{}, err
	}

	key := target.Canonical()
	existing, exists := pf.Pins[key]
	entry := model.PinEntry{
		Target:     key,
		CertSHA256: normCert,
		SPKISHA256: normSPKI,
		Source:     strings.TrimSpace(source),
		Note:       strings.TrimSpace(note),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if exists {
		entry.CreatedAt = existing.CreatedAt
		entry.Previous = append([]model.PinVersion(nil), existing.Previous...)
		if existing.CertSHA256 != normCert || existing.SPKISHA256 != normSPKI {
			entry.Previous = append(entry.Previous, model.PinVersion{
				CertSHA256: existing.CertSHA256,
				SPKISHA256: existing.SPKISHA256,
				Source:     existing.Source,
				Note:       existing.Note,
				ReplacedAt: now,
			})
		}
	}

	pf.Pins[key] = entry
	if err := s.savePinFile(pf); err != nil {
		return model.PinEntry{}, err
	}
	return entry, nil
}

// GetPin returns the stored pin for target, if any.
func (s *Store) GetPin(target model.Target) (*model.PinEntry, error) {
	pf, err := s.loadPinFile()
	if err != nil {
		return nil, err
	}
	entry, ok := pf.Pins[target.Canonical()]
	if !ok {
		return nil, nil
	}
	return &entry, nil
}

// ListPins returns all stored pins sorted by target.
func (s *Store) ListPins() ([]model.PinEntry, error) {
	pf, err := s.loadPinFile()
	if err != nil {
		return nil, err
	}
	out := make([]model.PinEntry, 0, len(pf.Pins))
	for _, entry := range pf.Pins {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Target < out[j].Target
	})
	return out, nil
}

// RemovePin deletes a stored pin. Returns true if a pin existed and was removed.
func (s *Store) RemovePin(target model.Target) (bool, error) {
	pf, err := s.loadPinFile()
	if err != nil {
		return false, err
	}
	key := target.Canonical()
	if _, ok := pf.Pins[key]; !ok {
		return false, nil
	}
	delete(pf.Pins, key)
	if err := s.savePinFile(pf); err != nil {
		return false, err
	}
	return true, nil
}

// AppendObservation appends a single observation line to history.jsonl.
func (s *Store) AppendObservation(obs model.Observation) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	line, err := json.Marshal(obs)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.historyPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// LoadObservations reads recorded observations, optionally filtered by canonical target.
// If limit > 0, returns at most the most recent `limit` entries (ordered oldest to newest).
func (s *Store) LoadObservations(targetFilter string, limit int) ([]model.Observation, error) {
	f, err := os.Open(s.historyPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var all []model.Observation
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		txt := strings.TrimSpace(scanner.Text())
		if txt == "" {
			continue
		}
		var obs model.Observation
		if err := json.Unmarshal([]byte(txt), &obs); err != nil {
			continue
		}
		if targetFilter != "" && obs.Target != targetFilter {
			continue
		}
		all = append(all, obs)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

// LastObservation returns the most recent recorded observation for target, or nil.
func (s *Store) LastObservation(target model.Target) (*model.Observation, error) {
	list, err := s.LoadObservations(target.Canonical(), 1)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// DiffObservations compares a previous observation with a current one and lists changes.
func DiffObservations(prev, curr model.Observation) model.ObservationDiff {
	diff := model.ObservationDiff{
		PreviousTimestamp: prev.Timestamp,
	}

	if !sameStringSet(prev.LeafSHA256s, curr.LeafSHA256s) {
		diff.Changes = append(diff.Changes, fmt.Sprintf("leaf cert SHA-256 changed: %v -> %v", prev.LeafSHA256s, curr.LeafSHA256s))
	}
	if !sameStringSet(prev.LeafSPKISHA256s, curr.LeafSPKISHA256s) {
		diff.Changes = append(diff.Changes, fmt.Sprintf("leaf SPKI SHA-256 changed: %v -> %v", prev.LeafSPKISHA256s, curr.LeafSPKISHA256s))
	}
	if !sameStringSet(prev.ChainSHA256s, curr.ChainSHA256s) {
		diff.Changes = append(diff.Changes, "certificate chain changed")
	}
	if !sameStringSet(prev.KeyExchanges, curr.KeyExchanges) {
		diff.Changes = append(diff.Changes, fmt.Sprintf("key exchange changed: %v -> %v", prev.KeyExchanges, curr.KeyExchanges))
	}
	if !sameStringSet(prev.ResolvedIPs, curr.ResolvedIPs) {
		diff.Changes = append(diff.Changes, fmt.Sprintf("resolved IPs changed: %v -> %v", prev.ResolvedIPs, curr.ResolvedIPs))
	}
	if prev.PinStatus != curr.PinStatus {
		diff.Changes = append(diff.Changes, fmt.Sprintf("pin status changed: %s -> %s", prev.PinStatus, curr.PinStatus))
	}
	if prev.CriticalCount != curr.CriticalCount {
		diff.Changes = append(diff.Changes, fmt.Sprintf("critical findings count changed: %d -> %d", prev.CriticalCount, curr.CriticalCount))
	}

	diff.Changed = len(diff.Changes) > 0
	return diff
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}
