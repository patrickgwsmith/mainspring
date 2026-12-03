package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"mainspring/internal/cryptoaudit"
	"mainspring/internal/model"
)

// ResolverSpec defines a DNS or DoH resolver to query.
type ResolverSpec struct {
	Name       string
	Endpoint   string // "system" or "https://..."
	ServerName string // optional TLS SNI override when Endpoint uses an IP literal
	DialAddr   string // optional IP:port override so DoH does not depend on system DNS
}

// DefaultResolvers returns three independent IP-addressed DoH resolvers.
func DefaultResolvers() []ResolverSpec {
	return []ResolverSpec{
		{
			Name:       "cloudflare",
			Endpoint:   "https://1.1.1.1/dns-query",
			ServerName: "cloudflare-dns.com",
			DialAddr:   "1.1.1.1:443",
		},
		{
			Name:       "google",
			Endpoint:   "https://8.8.8.8/dns-query",
			ServerName: "dns.google",
			DialAddr:   "8.8.8.8:443",
		},
		{
			Name:       "quad9",
			Endpoint:   "https://9.9.9.9/dns-query",
			ServerName: "dns.quad9.net",
			DialAddr:   "9.9.9.9:443",
		},
	}
}

// ParseResolverList converts a comma-separated list of resolver names or URLs into specs.
func ParseResolverList(spec string) ([]ResolverSpec, error) {
	if strings.TrimSpace(spec) == "" {
		return DefaultResolvers(), nil
	}
	known := map[string]ResolverSpec{}
	for _, r := range DefaultResolvers() {
		known[r.Name] = r
	}
	known["system"] = ResolverSpec{Name: "system", Endpoint: "system"}

	parts := strings.Split(spec, ",")
	var out []ResolverSpec
	for _, raw := range parts {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		lower := strings.ToLower(item)
		if r, ok := known[lower]; ok {
			out = append(out, r)
			continue
		}
		if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
			u, err := url.Parse(item)
			if err != nil || u.Host == "" {
				return nil, fmt.Errorf("invalid DoH resolver URL %q", item)
			}
			out = append(out, ResolverSpec{
				Name:     u.Host,
				Endpoint: item,
			})
			continue
		}
		return nil, fmt.Errorf("unknown resolver %q (use cloudflare, google, quad9, system, or an https:// DoH URL)", item)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no resolvers specified")
	}
	return out, nil
}

// Options configures multi-resolver queries.
type Options struct {
	Resolvers        []ResolverSpec
	Timeout          time.Duration
	Quorum           int // 0 => majority of resolvers (at least 2 if >=2 resolvers, else 1)
	CheckDNSSECAlgs  bool
	HTTPClient       *http.Client // optional override for testing
	AllowDisagreeIPs bool         // if false, IP set disagreement is flagged as warning/critical
}

// ResolveAll queries all configured resolvers concurrently and computes agreement & quorum.
func ResolveAll(ctx context.Context, host string, opts Options) model.ResolveSummary {
	resolvers := opts.Resolvers
	if len(resolvers) == 0 {
		resolvers = DefaultResolvers()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	quorumReq := opts.Quorum
	if quorumReq <= 0 {
		if len(resolvers) == 1 {
			quorumReq = 1
		} else {
			quorumReq = (len(resolvers) / 2) + 1
		}
	}

	summary := model.ResolveSummary{
		Host:           host,
		QueriedAt:      time.Now().UTC(),
		Resolvers:      make([]model.ResolverResult, len(resolvers)),
		QuorumRequired: quorumReq,
		IPAgreement:    make(map[string]int),
	}

	// If host is already an IP literal, no DNS resolution needed.
	if ip := net.ParseIP(host); ip != nil {
		ipStr := ip.String()
		summary.Resolvers = []model.ResolverResult{{
			Name:     "literal",
			Endpoint: "ip-literal",
			AllIPs:   []string{ipStr},
		}}
		summary.HealthyCount = 1
		summary.QuorumRequired = 1
		summary.DistinctIPs = []string{ipStr}
		summary.IPAgreement[ipStr] = 1
		summary.ExactMatch = true
		summary.HasCommonIP = true
		summary.CommonIPs = []string{ipStr}
		summary.QuorumIPs = []string{ipStr}
		summary.QuorumMet = true
		return summary
	}

	var wg sync.WaitGroup
	for i, spec := range resolvers {
		wg.Add(1)
		go func(idx int, r ResolverSpec) {
			defer wg.Done()
			qctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			summary.Resolvers[idx] = queryOneResolver(qctx, host, r, opts)
		}(i, spec)
	}
	wg.Wait()

	analyzeResolution(&summary)
	return summary
}

func queryOneResolver(ctx context.Context, host string, spec ResolverSpec, opts Options) model.ResolverResult {
	start := time.Now()
	res := model.ResolverResult{
		Name:     spec.Name,
		Endpoint: spec.Endpoint,
	}

	if spec.Endpoint == "system" {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		res.LatencyMS = time.Since(start).Milliseconds()
		if err != nil {
			res.Error = err.Error()
			return res
		}
		for _, ipa := range ips {
			if v4 := ipa.IP.To4(); v4 != nil {
				res.A = appendUnique(res.A, v4.String())
			} else {
				res.AAAA = appendUnique(res.AAAA, ipa.IP.String())
			}
		}
		sort.Strings(res.A)
		sort.Strings(res.AAAA)
		res.AllIPs = mergeSorted(res.A, res.AAAA)
		return res
	}

	client := opts.HTTPClient
	if client == nil {
		client = buildDoHClient(spec)
	}

	var errs []string
	algSeen := map[string]model.DNSSECAlgInfo{}

	// Query A
	msgA, kexA, errA := doDoHQuery(ctx, client, spec.Endpoint, host, TypeA, true)
	if kexA != "" {
		res.DoHKeyExchange = kexA
	}
	if errA != nil {
		errs = append(errs, "A: "+errA.Error())
	} else {
		if msgA.AD {
			res.DNSSECValidated = true
		}
		for _, rr := range msgA.Answers {
			if ip, ok := ParseIPFromRecord(rr); ok {
				res.A = appendUnique(res.A, ip)
			}
			if alg, ok := ParseRRSIGAlgorithm(rr); ok {
				key := fmt.Sprintf("RRSIG:%d", alg)
				algSeen[key] = cryptoaudit.AssessDNSSECAlgorithm("RRSIG", alg)
			}
		}
	}

	// Query AAAA
	msgAAAA, kexAAAA, errAAAA := doDoHQuery(ctx, client, spec.Endpoint, host, TypeAAAA, true)
	if res.DoHKeyExchange == "" && kexAAAA != "" {
		res.DoHKeyExchange = kexAAAA
	}
	if errAAAA != nil {
		errs = append(errs, "AAAA: "+errAAAA.Error())
	} else {
		if msgAAAA.AD {
			res.DNSSECValidated = true
		}
		for _, rr := range msgAAAA.Answers {
			if ip, ok := ParseIPFromRecord(rr); ok {
				res.AAAA = appendUnique(res.AAAA, ip)
			}
			if alg, ok := ParseRRSIGAlgorithm(rr); ok {
				key := fmt.Sprintf("RRSIG:%d", alg)
				algSeen[key] = cryptoaudit.AssessDNSSECAlgorithm("RRSIG", alg)
			}
		}
	}

	// Optional DNSKEY query on apex/host to inspect DNSSEC algorithms
	if opts.CheckDNSSECAlgs && (errA == nil || errAAAA == nil) {
		if msgKey, _, errK := doDoHQuery(ctx, client, spec.Endpoint, host, TypeDNSKEY, true); errK == nil {
			for _, rr := range msgKey.Answers {
				if alg, ok := ParseDNSKEYAlgorithm(rr); ok {
					key := fmt.Sprintf("DNSKEY:%d", alg)
					algSeen[key] = cryptoaudit.AssessDNSSECAlgorithm("DNSKEY", alg)
				}
				if alg, ok := ParseRRSIGAlgorithm(rr); ok {
					key := fmt.Sprintf("RRSIG:%d", alg)
					algSeen[key] = cryptoaudit.AssessDNSSECAlgorithm("RRSIG", alg)
				}
			}
		}
	}

	res.LatencyMS = time.Since(start).Milliseconds()
	sort.Strings(res.A)
	sort.Strings(res.AAAA)
	res.AllIPs = mergeSorted(res.A, res.AAAA)

	for _, info := range algSeen {
		res.DNSSECAlgs = append(res.DNSSECAlgs, info)
	}
	sort.Slice(res.DNSSECAlgs, func(i, j int) bool {
		if res.DNSSECAlgs[i].RecordType != res.DNSSECAlgs[j].RecordType {
			return res.DNSSECAlgs[i].RecordType < res.DNSSECAlgs[j].RecordType
		}
		return res.DNSSECAlgs[i].AlgNumber < res.DNSSECAlgs[j].AlgNumber
	})

	if len(res.AllIPs) == 0 && len(errs) > 0 {
		res.Error = strings.Join(errs, "; ")
	}
	return res
}

func buildDoHClient(spec ResolverSpec) *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP384,
			tls.CurveP256,
		},
	}
	if spec.ServerName != "" {
		tlsCfg.ServerName = spec.ServerName
	}

	tr := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
		Proxy:             http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if spec.DialAddr != "" {
				return dialer.DialContext(ctx, network, spec.DialAddr)
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{Transport: tr}
}

func doDoHQuery(ctx context.Context, client *http.Client, endpoint, host string, qtype uint16, dnssecOK bool) (*DNSMessage, string, error) {
	wire, err := EncodeQuery(0, host, qtype, dnssecOK)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	var kex string
	if resp.TLS != nil && resp.TLS.CurveID != 0 {
		info, _ := cryptoaudit.AssessKeyExchange(resp.TLS.CurveID, cryptoaudit.DefaultPolicy())
		kex = info.Name
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, kex, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, kex, err
	}
	msg, err := DecodeResponse(body)
	if err != nil {
		return nil, kex, err
	}
	if msg.Rcode != 0 && msg.Rcode != 3 { // allow NOERROR and NXDOMAIN (for AAAA-less hosts)
		return msg, kex, fmt.Errorf("DNS rcode %d", msg.Rcode)
	}
	return msg, kex, nil
}

func analyzeResolution(summary *model.ResolveSummary) {
	var healthySets [][]string
	ipCounts := map[string]int{}
	dnssecCritSeen := map[string]bool{}

	for _, r := range summary.Resolvers {
		if r.Error == "" && len(r.AllIPs) > 0 {
			summary.HealthyCount++
			healthySets = append(healthySets, r.AllIPs)
			for _, ip := range r.AllIPs {
				ipCounts[ip]++
			}
		}
		for _, alg := range r.DNSSECAlgs {
			if alg.Risk == model.SeverityCritical {
				key := fmt.Sprintf("%s:%d", alg.RecordType, alg.AlgNumber)
				if !dnssecCritSeen[key] {
					dnssecCritSeen[key] = true
					summary.Findings = append(summary.Findings, model.Finding{
						Code:     "DNSSEC_256BIT_ECC",
						Severity: model.SeverityWarn,
						Scope:    "dns." + r.Name,
						Message:  fmt.Sprintf("DNSSEC %s uses %s (alg %d): %s", alg.RecordType, alg.AlgName, alg.AlgNumber, alg.Detail),
					})
				}
			}
		}
	}

	summary.IPAgreement = ipCounts
	for ip := range ipCounts {
		summary.DistinctIPs = append(summary.DistinctIPs, ip)
	}
	sort.Strings(summary.DistinctIPs)

	if summary.HealthyCount < summary.QuorumRequired {
		summary.QuorumMet = false
		summary.Disagreement = true
		summary.Findings = append(summary.Findings, model.Finding{
			Code:     "DNS_QUORUM_UNMET",
			Severity: model.SeverityCritical,
			Scope:    "dns",
			Message:  fmt.Sprintf("Only %d/%d resolvers succeeded (quorum requires %d)", summary.HealthyCount, len(summary.Resolvers), summary.QuorumRequired),
		})
		return
	}

	summary.QuorumMet = true
	summary.ExactMatch = true
	first := healthySets[0]
	for _, set := range healthySets[1:] {
		if !stringSlicesEqual(first, set) {
			summary.ExactMatch = false
			break
		}
	}

	for _, ip := range summary.DistinctIPs {
		cnt := ipCounts[ip]
		if cnt == summary.HealthyCount {
			summary.CommonIPs = append(summary.CommonIPs, ip)
		}
		if cnt >= summary.QuorumRequired {
			summary.QuorumIPs = append(summary.QuorumIPs, ip)
		}
	}
	summary.HasCommonIP = len(summary.CommonIPs) > 0

	if !summary.ExactMatch {
		summary.Disagreement = true
		if len(summary.QuorumIPs) == 0 {
			summary.Findings = append(summary.Findings, model.Finding{
				Code:     "DNS_IP_DISJOINT",
				Severity: model.SeverityWarn,
				Scope:    "dns",
				Message:  fmt.Sprintf("Resolvers returned disjoint IP sets (%d distinct IPs, none reached quorum %d); may be geo/CDN steering or DNS manipulation — verify certificates across all IPs against out-of-band pin", len(summary.DistinctIPs), summary.QuorumRequired),
			})
		} else {
			summary.Findings = append(summary.Findings, model.Finding{
				Code:     "DNS_IP_PARTIAL_DISAGREEMENT",
				Severity: model.SeverityInfo,
				Scope:    "dns",
				Message:  fmt.Sprintf("Resolvers returned slightly different IP sets (%d distinct IPs, %d met quorum %d)", len(summary.DistinctIPs), len(summary.QuorumIPs), summary.QuorumRequired),
			})
		}
	}
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func mergeSorted(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	sort.Strings(out)
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
