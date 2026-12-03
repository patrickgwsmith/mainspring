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
	"sync"

	"github.com/patrickgwsmith/mainspring/internal/model"
)

// Store manages append-only local observation history (history.jsonl).
type Store struct {
	Dir string
	mu  sync.Mutex
}

// Open initializes a Store rooted at dir. dir must be explicitly provided and non-empty.
func Open(dir string) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("data directory is required")
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) historyPath() string {
	return filepath.Join(s.Dir, "history.jsonl")
}

func (s *Store) ensureDir() error {
	return os.MkdirAll(s.Dir, 0o700)
}

// AppendObservation appends a single observation line to history.jsonl.
func (s *Store) AppendObservation(obs model.Observation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	s.mu.Lock()
	defer s.mu.Unlock()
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
	if prev.PinStatus != "" && curr.PinStatus != "" && prev.PinStatus != curr.PinStatus {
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
