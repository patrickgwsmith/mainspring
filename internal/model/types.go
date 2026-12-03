package model

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// Severity classifies cryptographic, protocol, and trust findings.
type Severity string

const (
	SeverityOK       Severity = "ok"
	SeverityInfo     Severity = "info"
	SeverityStopgap  Severity = "stopgap"
	SeverityWarn     Severity = "warn"
	SeverityCritical Severity = "critical"
)

// Finding describes a single cryptographic, DNS, quorum, or trust finding.
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Scope    string   `json:"scope"`
	Message  string   `json:"message"`
}

// Target represents a normalized domain:port target.
type Target struct {
	Host string `json:"host"`
	Port string `json:"port"`
}

// ParseTarget parses "example.com", "example.com:443", "[::1]:443", or "https://example.com/path".
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	if strings.HasPrefix(s, "https://") {
		s = strings.TrimPrefix(s, "https://")
	} else if strings.HasPrefix(s, "http://") {
		s = strings.TrimPrefix(s, "http://")
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return Target{}, fmt.Errorf("empty host in target %q", raw)
	}

	host := s
	port := "443"

	if strings.HasPrefix(s, "[") {
		h, p, err := net.SplitHostPort(s)
		if err == nil {
			host = h
			port = p
		} else {
			host = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid target %q: %w", raw, err)
		}
		host = h
		port = p
	}

	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return Target{}, fmt.Errorf("empty host in target %q", raw)
	}
	if port == "" {
		port = "443"
	}
	return Target{Host: host, Port: port}, nil
}

func (t Target) Address() string {
	return net.JoinHostPort(t.Host, t.Port)
}

func (t Target) Canonical() string {
	return t.Host + ":" + t.Port
}

// Display returns host for the default HTTPS port 443, or host:port otherwise.
func (t Target) Display() string {
	if t.Port == "443" {
		return t.Host
	}
	return t.Canonical()
}

// SCTInfo holds parsed RFC 6962 Signed Certificate Timestamp metadata.
type SCTInfo struct {
	Source    string    `json:"source"` // "x509-extension" or "tls-handshake"
	Version   uint8     `json:"version"`
	LogID     string    `json:"log_id"`
	Timestamp time.Time `json:"timestamp"`
	HashAlg   string    `json:"hash_alg"`
	SigAlg    string    `json:"sig_alg"`
}

// CertInfo captures complete details and risk analysis for one X.509 certificate.
type CertInfo struct {
	Position              int       `json:"position"`
	Role                  string    `json:"role"` // "leaf", "intermediate", "root"
	Subject               string    `json:"subject"`
	Issuer                string    `json:"issuer"`
	SerialHex             string    `json:"serial_hex"`
	Version               int       `json:"version"`
	NotBefore             time.Time `json:"not_before"`
	NotAfter              time.Time `json:"not_after"`
	DaysRemaining         int       `json:"days_remaining"`
	IsCA                  bool      `json:"is_ca"`
	MaxPathLen            int       `json:"max_path_len,omitempty"`
	DNSNames              []string  `json:"dns_names,omitempty"`
	IPAddresses           []string  `json:"ip_addresses,omitempty"`
	EmailAddresses        []string  `json:"email_addresses,omitempty"`
	URIs                  []string  `json:"uris,omitempty"`
	KeyUsage              []string  `json:"key_usage,omitempty"`
	ExtKeyUsage           []string  `json:"ext_key_usage,omitempty"`
	PublicKeyAlg          string    `json:"public_key_alg"`
	PublicKeyDetail       string    `json:"public_key_detail"`
	PublicKeyBits         int       `json:"public_key_bits,omitempty"`
	PublicKeyOID          string    `json:"public_key_oid,omitempty"`
	PublicKeyRisk         Severity  `json:"public_key_risk"`
	SignatureAlg          string    `json:"signature_alg"`
	SignatureOID          string    `json:"signature_oid,omitempty"`
	SignatureRisk         Severity  `json:"signature_risk"`
	SHA256Fingerprint     string    `json:"sha256_fingerprint"`
	SPKISHA256Fingerprint string    `json:"spki_sha256_fingerprint"`
	EmbeddedSCTs          []SCTInfo `json:"embedded_scts,omitempty"`
	OCSPServers           []string  `json:"ocsp_servers,omitempty"`
	IssuingCertURLs       []string  `json:"issuing_cert_urls,omitempty"`
	Findings              []Finding `json:"findings,omitempty"`
}

// KeyExchangeInfo captures the negotiated TLS key exchange group and risk.
type KeyExchangeInfo struct {
	CurveID     uint16   `json:"curve_id"`
	Name        string   `json:"name"`
	PostQuantum bool     `json:"post_quantum"`
	Hybrid      bool     `json:"hybrid"`
	Risk        Severity `json:"risk"`
	Detail      string   `json:"detail"`
}

// ProbeResult captures a single TLS connection inspection to a specific IP.
type ProbeResult struct {
	ResolverSources     []string        `json:"resolver_sources,omitempty"`
	DialAddress         string          `json:"dial_address"`
	RemoteIP            string          `json:"remote_ip"`
	ServerName          string          `json:"server_name"`
	Error               string          `json:"error,omitempty"`
	LatencyMS           int64           `json:"latency_ms"`
	TLSVersion          string          `json:"tls_version,omitempty"`
	CipherSuite         string          `json:"cipher_suite,omitempty"`
	ALPN                string          `json:"alpn,omitempty"`
	ECHAccepted         bool            `json:"ech_accepted,omitempty"`
	HelloRetryRequest   bool            `json:"hello_retry_request,omitempty"`
	OCSPStapled         bool            `json:"ocsp_stapled,omitempty"`
	KeyExchange         KeyExchangeInfo `json:"key_exchange"`
	SystemChainVerified bool            `json:"system_chain_verified"`
	SystemVerifyError   string          `json:"system_verify_error,omitempty"`
	PeerCertificates    []CertInfo      `json:"peer_certificates,omitempty"`
	VerifiedRoot        *CertInfo       `json:"verified_root,omitempty"`
	HandshakeSCTs       []SCTInfo       `json:"handshake_scts,omitempty"`
	DistinctCTLogs      int             `json:"distinct_ct_logs"`
	LeafSHA256          string          `json:"leaf_sha256,omitempty"`
	LeafSPKISHA256      string          `json:"leaf_spki_sha256,omitempty"`
	Findings            []Finding       `json:"findings,omitempty"`
}

// DNSSECAlgInfo reports a DNSSEC algorithm observed via DNSKEY/RRSIG records.
type DNSSECAlgInfo struct {
	RecordType string   `json:"record_type"`
	AlgNumber  uint8    `json:"alg_number"`
	AlgName    string   `json:"alg_name"`
	Risk       Severity `json:"risk"`
	Detail     string   `json:"detail"`
}

// ResolverResult records answers from one DNS/DoH resolver.
type ResolverResult struct {
	Name            string          `json:"name"`
	Endpoint        string          `json:"endpoint"`
	Error           string          `json:"error,omitempty"`
	LatencyMS       int64           `json:"latency_ms"`
	A               []string        `json:"a,omitempty"`
	AAAA            []string        `json:"aaaa,omitempty"`
	AllIPs          []string        `json:"all_ips,omitempty"`
	DNSSECValidated bool            `json:"dnssec_ad,omitempty"`
	DNSSECAlgs      []DNSSECAlgInfo `json:"dnssec_algs,omitempty"`
	DoHKeyExchange  string          `json:"doh_key_exchange,omitempty"`
	DoHPostQuantum  bool            `json:"doh_post_quantum,omitempty"`
}

// ResolveSummary aggregates multi-resolver responses and quorum evaluation.
type ResolveSummary struct {
	Host           string           `json:"host"`
	QueriedAt      time.Time        `json:"queried_at"`
	Resolvers      []ResolverResult `json:"resolvers"`
	HealthyCount   int              `json:"healthy_count"`
	QuorumRequired int              `json:"quorum_required"`
	DistinctIPs    []string         `json:"distinct_ips,omitempty"`
	IPAgreement    map[string]int   `json:"ip_agreement,omitempty"`
	ExactMatch     bool             `json:"exact_match"`
	HasCommonIP    bool             `json:"has_common_ip"`
	CommonIPs      []string         `json:"common_ips,omitempty"`
	QuorumIPs      []string         `json:"quorum_ips,omitempty"`
	Disagreement   bool             `json:"disagreement"`
	QuorumMet      bool             `json:"quorum_met"`
	Findings       []Finding        `json:"findings,omitempty"`
	// TransportFindings describe mainspring's own DoH connections to the
	// resolvers (e.g. non-PQ key exchange). They say nothing about the queried
	// domain, so inspect and survey do not count them.
	TransportFindings []Finding `json:"transport_findings,omitempty"`
}

// PinCheckStatus reports how observed certificates matched an expected pin.
type PinCheckStatus struct {
	Status             string `json:"status"`               // "match", "mismatch", "unpinned"
	PinOrigin          string `json:"pin_origin,omitempty"` // "flag", "none"
	ExpectedCertSHA256 string `json:"expected_cert_sha256,omitempty"`
	ExpectedSPKISHA256 string `json:"expected_spki_sha256,omitempty"`
	ObservedCertSHA256 string `json:"observed_cert_sha256,omitempty"`
	ObservedSPKISHA256 string `json:"observed_spki_sha256,omitempty"`
	PinSource          string `json:"pin_source,omitempty"`
	Message            string `json:"message"`
}

// Observation records a point-in-time local observation in history.jsonl.
type Observation struct {
	Timestamp        time.Time           `json:"timestamp"`
	Command          string              `json:"command"`
	Target           string              `json:"target"`
	ResolvedIPs      []string            `json:"resolved_ips,omitempty"`
	ResolverIPs      map[string][]string `json:"resolver_ips,omitempty"`
	LeafSHA256s      []string            `json:"leaf_sha256s,omitempty"`
	LeafSPKISHA256s  []string            `json:"leaf_spki_sha256s,omitempty"`
	ChainSHA256s     []string            `json:"chain_sha256s,omitempty"`
	KeyExchanges     []string            `json:"key_exchanges,omitempty"`
	PinStatus        string              `json:"pin_status,omitempty"`
	CertDisagreement bool                `json:"cert_disagreement"`
	IPDisagreement   bool                `json:"ip_disagreement"`
	CriticalCount    int                 `json:"critical_count"`
	WarnCount        int                 `json:"warn_count"`
	StopgapCount     int                 `json:"stopgap_count"`
	FindingCodes     []string            `json:"finding_codes,omitempty"`
}

// ObservationDiff describes changes compared to the previous local observation.
type ObservationDiff struct {
	PreviousTimestamp time.Time `json:"previous_timestamp"`
	Changed           bool      `json:"changed"`
	Changes           []string  `json:"changes,omitempty"`
}

// InspectReport is the top-level structured output for inspect and survey target details.
type InspectReport struct {
	Timestamp      time.Time        `json:"timestamp"`
	Mode           string           `json:"mode"` // "inspect" or "survey"
	Target         Target           `json:"target"`
	Resolution     *ResolveSummary  `json:"resolution,omitempty"`
	Probes         []ProbeResult    `json:"probes"`
	CertAgreement  bool             `json:"cert_agreement"`
	CertQuorumMet  bool             `json:"cert_quorum_met"`
	DistinctLeaves []string         `json:"distinct_leaves,omitempty"`
	PinCheck       *PinCheckStatus  `json:"pin_check,omitempty"`
	HistoryDiff    *ObservationDiff `json:"history_diff,omitempty"`
	Findings       []Finding        `json:"findings,omitempty"`
	ExitCode       int              `json:"exit_code"`
	Summary        string           `json:"summary"`
}

// SurveyRow summarizes the audit result for one domain in a multi-domain survey.
type SurveyRow struct {
	Target        string        `json:"target"`
	DisplayTarget string        `json:"display_target"`
	ExitCode      int           `json:"exit_code"`
	KeyExchange   string        `json:"key_exchange"`
	PostQuantum   bool          `json:"post_quantum"`
	LeafKey       string        `json:"leaf_key"`
	CriticalCount int           `json:"critical_count"`
	WarnCount     int           `json:"warn_count"`
	StopgapCount  int           `json:"stopgap_count"`
	Issue         string        `json:"issue"`
	Error         string        `json:"error,omitempty"`
	Summary       string        `json:"summary"`
	Report        InspectReport `json:"report"`
}

// SurveyTotals aggregates outcome and finding counts across all surveyed domains.
type SurveyTotals struct {
	Total       int `json:"total"`
	Passed      int `json:"passed"`
	Flagged     int `json:"flagged"`
	TrustFailed int `json:"trust_failed"`
	Errors      int `json:"errors"`
	Critical    int `json:"critical"`
	Warnings    int `json:"warnings"`
}

// SurveyReport is the top-level structured output for the survey subcommand.
type SurveyReport struct {
	Timestamp time.Time    `json:"timestamp"`
	Targets   []SurveyRow  `json:"targets"`
	Totals    SurveyTotals `json:"totals"`
	ExitCode  int          `json:"exit_code"`
}
