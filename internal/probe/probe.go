package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"mainspring/internal/cryptoaudit"
	"mainspring/internal/model"
)

// ProbePlan defines one concrete endpoint to dial.
type ProbePlan struct {
	Vantage         string   // "direct" or proxy URL like "http://127.0.0.1:8080"
	DialAddress     string   // ip:port or host:port
	ServerName      string   // SNI and hostname verification name
	ResolverSources []string // which resolvers returned this IP
}

// Options configures TLS probing.
type Options struct {
	Timeout  time.Duration
	Policy   cryptoaudit.Policy
	RootCAs  *x509.CertPool
	Now      time.Time
	DialFunc func(ctx context.Context, vantage, addr string) (net.Conn, error)
}

// LoadRootCAs loads PEM certificates from a file into an x509.CertPool.
func LoadRootCAs(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no valid PEM certificates found in %s", path)
	}
	return pool, nil
}

// RunPlans executes all probe plans concurrently and returns results in the same order.
func RunPlans(ctx context.Context, plans []ProbePlan, opts Options) []model.ProbeResult {
	results := make([]model.ProbeResult, len(plans))
	var wg sync.WaitGroup
	for i, plan := range plans {
		wg.Add(1)
		go func(idx int, p ProbePlan) {
			defer wg.Done()
			results[idx] = ProbeOne(ctx, p, opts)
		}(i, plan)
	}
	wg.Wait()
	return results
}

// ProbeOne dials one target endpoint, inspects the TLS handshake & certificate chain,
// verifies against system/custom roots, and collects cryptographic findings.
func ProbeOne(ctx context.Context, plan ProbePlan, opts Options) model.ProbeResult {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	vantage := plan.Vantage
	if vantage == "" {
		vantage = "direct"
	}

	res := model.ProbeResult{
		Vantage:         vantage,
		ResolverSources: append([]string(nil), plan.ResolverSources...),
		DialAddress:     plan.DialAddress,
		ServerName:      plan.ServerName,
	}

	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var rawConn net.Conn
	var err error
	if opts.DialFunc != nil {
		rawConn, err = opts.DialFunc(pctx, vantage, plan.DialAddress)
	} else {
		rawConn, err = dialWithVantage(pctx, vantage, plan.DialAddress, timeout)
	}
	if err != nil {
		res.LatencyMS = time.Since(start).Milliseconds()
		res.Error = fmt.Sprintf("dial %s via %s: %v", plan.DialAddress, vantage, err)
		return res
	}
	defer rawConn.Close()

	if remote := rawConn.RemoteAddr(); remote != nil {
		if h, _, splitErr := net.SplitHostPort(remote.String()); splitErr == nil {
			res.RemoteIP = h
		} else {
			res.RemoteIP = remote.String()
		}
	}
	if h, _, splitErr := net.SplitHostPort(plan.DialAddress); splitErr == nil && net.ParseIP(h) != nil {
		res.RemoteIP = h
	}

	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // We explicitly verify below so broken/untrusted certs are still fully inspected.
		MinVersion:         tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP384,
			tls.CurveP256,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
	if net.ParseIP(plan.ServerName) == nil {
		tlsCfg.ServerName = plan.ServerName
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		res.LatencyMS = time.Since(start).Milliseconds()
		res.Error = fmt.Sprintf("tls handshake: %v", err)
		return res
	}
	res.LatencyMS = time.Since(start).Milliseconds()
	state := tlsConn.ConnectionState()

	res.TLSVersion = cryptoaudit.TLSVersionName(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	res.ALPN = state.NegotiatedProtocol
	res.ECHAccepted = state.ECHAccepted
	res.HelloRetryRequest = state.HelloRetryRequest
	res.OCSPStapled = len(state.OCSPResponse) > 0

	if state.Version < tls.VersionTLS13 {
		res.Findings = append(res.Findings, model.Finding{
			Code:     "TLS_VERSION_LEGACY",
			Severity: model.SeverityCritical,
			Scope:    "tls.version",
			Message:  fmt.Sprintf("Negotiated %s (TLS 1.3 is required for post-quantum hybrid key exchange)", res.TLSVersion),
		})
	}

	kexInfo, kexFindings := cryptoaudit.AssessKeyExchange(state.CurveID, opts.Policy)
	res.KeyExchange = kexInfo
	res.Findings = append(res.Findings, kexFindings...)

	// Inspect peer certificate chain
	if len(state.PeerCertificates) == 0 {
		res.Error = "peer sent no certificates"
		return res
	}

	intermediates := x509.NewCertPool()
	for i, cert := range state.PeerCertificates {
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		} else if i == len(state.PeerCertificates)-1 && cert.Subject.String() == cert.Issuer.String() {
			role = "root"
		}
		if i > 0 {
			intermediates.AddCert(cert)
		}
		ci := cryptoaudit.InspectCertificate(cert, i, role, now, opts.Policy)
		res.PeerCertificates = append(res.PeerCertificates, ci)
		res.Findings = append(res.Findings, ci.Findings...)
	}

	res.LeafSHA256 = res.PeerCertificates[0].SHA256Fingerprint
	res.LeafSPKISHA256 = res.PeerCertificates[0].SPKISHA256Fingerprint

	// Verify chain against system roots (or custom RootCAs)
	verifyOpts := x509.VerifyOptions{
		DNSName:       plan.ServerName,
		Intermediates: intermediates,
		Roots:         opts.RootCAs,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	chains, verifyErr := state.PeerCertificates[0].Verify(verifyOpts)
	if verifyErr != nil {
		res.SystemChainVerified = false
		res.SystemVerifyError = verifyErr.Error()
		res.Findings = append(res.Findings, model.Finding{
			Code:     "CHAIN_VERIFY_FAILED",
			Severity: model.SeverityCritical,
			Scope:    "chain",
			Message:  fmt.Sprintf("System/root X.509 verification failed: %v", verifyErr),
		})
	} else {
		res.SystemChainVerified = true
		if len(chains) > 0 && len(chains[0]) > 0 {
			rootCert := chains[0][len(chains[0])-1]
			rootFP := cryptoaudit.CertSHA256(rootCert)
			// Only attach VerifiedRoot if it was not already sent in PeerCertificates
			alreadySent := false
			for _, pc := range res.PeerCertificates {
				if pc.SHA256Fingerprint == rootFP {
					alreadySent = true
					break
				}
			}
			if !alreadySent {
				rootInfo := cryptoaudit.InspectCertificate(rootCert, len(res.PeerCertificates), "root", now, opts.Policy)
				res.VerifiedRoot = &rootInfo
				res.Findings = append(res.Findings, rootInfo.Findings...)
			}
		}
	}

	// Parse handshake SCTs and count distinct CT logs across embedded + handshake SCTs
	res.HandshakeSCTs = cryptoaudit.ParseHandshakeSCTs(state.SignedCertificateTimestamps)
	logIDs := map[string]struct{}{}
	for _, sct := range res.PeerCertificates[0].EmbeddedSCTs {
		logIDs[sct.LogID] = struct{}{}
	}
	for _, sct := range res.HandshakeSCTs {
		logIDs[sct.LogID] = struct{}{}
	}
	res.DistinctCTLogs = len(logIDs)
	if res.DistinctCTLogs < 2 {
		res.Findings = append(res.Findings, model.Finding{
			Code:     "CT_LOW_LOG_COUNT",
			Severity: model.SeverityInfo,
			Scope:    "ct",
			Message:  fmt.Sprintf("Only %d distinct Certificate Transparency log SCT(s) observed (expected >= 2 for public WebPKI)", res.DistinctCTLogs),
		})
	}

	return res
}

func dialWithVantage(ctx context.Context, vantage, targetAddr string, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	if vantage == "" || strings.EqualFold(vantage, "direct") {
		return dialer.DialContext(ctx, "tcp", targetAddr)
	}

	u, err := url.Parse(vantage)
	if err != nil {
		return nil, fmt.Errorf("invalid vantage proxy URL %q: %w", vantage, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported vantage scheme %q (use direct, http://, or https:// CONNECT proxy)", u.Scheme)
	}
	proxyAddr := u.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		if u.Scheme == "https" {
			proxyAddr = net.JoinHostPort(proxyAddr, "443")
		} else {
			proxyAddr = net.JoinHostPort(proxyAddr, "8080")
		}
	}

	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}

	if u.Scheme == "https" {
		tconn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tconn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy TLS handshake: %w", err)
		}
		conn = tconn
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if u.User != nil {
		creds := base64.StdEncoding.EncodeToString([]byte(u.User.String()))
		req.Header.Set("Proxy-Authorization", "Basic "+creds)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("write CONNECT request: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected: %s", resp.Status)
	}
	return conn, nil
}

// BuildPlansFromResolution selects up to maxIPs distinct IPs across resolvers (prioritizing
// quorum/common IPs first, then remaining IPs so disagreements are also probed) for each vantage.
func BuildPlansFromResolution(target model.Target, res *model.ResolveSummary, vantages []string, maxIPs int) []ProbePlan {
	if len(vantages) == 0 {
		vantages = []string{"direct"}
	}
	if maxIPs <= 0 {
		maxIPs = 6
	}

	if res == nil || len(res.DistinctIPs) == 0 {
		var plans []ProbePlan
		for _, v := range vantages {
			plans = append(plans, ProbePlan{
				Vantage:     v,
				DialAddress: target.Address(),
				ServerName:  target.Host,
			})
		}
		return plans
	}

	// Map IP -> sorted resolver names that returned it
	ipSources := map[string][]string{}
	for _, r := range res.Resolvers {
		if r.Error != "" {
			continue
		}
		for _, ip := range r.AllIPs {
			ipSources[ip] = append(ipSources[ip], r.Name)
		}
	}

	// Order IPs: highest agreement first, then IPv4 before IPv6, then lexicographical
	ips := append([]string(nil), res.DistinctIPs...)
	sort.Slice(ips, func(i, j int) bool {
		ci := res.IPAgreement[ips[i]]
		cj := res.IPAgreement[ips[j]]
		if ci != cj {
			return ci > cj
		}
		vi := net.ParseIP(ips[i]).To4() != nil
		vj := net.ParseIP(ips[j]).To4() != nil
		if vi != vj {
			return vi
		}
		return ips[i] < ips[j]
	})

	// If there is disagreement and more IPs than maxIPs, guarantee at least one IP per resolver when possible
	selected := make([]string, 0, maxIPs)
	seen := map[string]bool{}
	for _, r := range res.Resolvers {
		if r.Error != "" || len(r.AllIPs) == 0 {
			continue
		}
		// Pick an IPv4 if available, else first IP from this resolver
		pick := r.AllIPs[0]
		for _, ip := range r.AllIPs {
			if net.ParseIP(ip).To4() != nil {
				pick = ip
				break
			}
		}
		if !seen[pick] && len(selected) < maxIPs {
			seen[pick] = true
			selected = append(selected, pick)
		}
	}
	for _, ip := range ips {
		if len(selected) >= maxIPs {
			break
		}
		if !seen[ip] {
			seen[ip] = true
			selected = append(selected, ip)
		}
	}

	var plans []ProbePlan
	for _, v := range vantages {
		for _, ip := range selected {
			sources := append([]string(nil), ipSources[ip]...)
			sort.Strings(sources)
			plans = append(plans, ProbePlan{
				Vantage:         v,
				DialAddress:     net.JoinHostPort(ip, target.Port),
				ServerName:      target.Host,
				ResolverSources: sources,
			})
		}
	}
	return plans
}
