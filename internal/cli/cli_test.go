package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickgwsmith/mainspring/internal/cryptoaudit"
	"github.com/patrickgwsmith/mainspring/internal/model"
)

const (
	dohCloudflare = "https://1.1.1.1/dns-query"
	dohGoogle     = "https://8.8.8.8/dns-query"
	dohQuad9      = "https://9.9.9.10/dns-query"
	dohCisco      = "https://208.67.222.2/dns-query"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type inMemoryTLSFixture struct {
	cert   *x509.Certificate
	caCert *x509.Certificate
	tlsCfg *tls.Config
}

func makeInMemoryTLSFixture(t *testing.T, curve elliptic.Curve, curves []tls.CurveID, host string, ip net.IP, serial int64) inMemoryTLSFixture {
	t.Helper()
	now := time.Now().UTC()

	// Root CA uses P-384 so root does not trigger 256-bit ECC critical findings
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100 + serial),
		Subject:               pkix.Name{CommonName: fmt.Sprintf("Mainspring Test Root CA %d", serial)},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(200 + serial),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		IPAddresses:  []net.IP{ip},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}

	return inMemoryTLSFixture{
		cert:   leafCert,
		caCert: caCert,
		tlsCfg: tlsCfg,
	}
}

func makeRootPool(fixtures ...inMemoryTLSFixture) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, fx := range fixtures {
		pool.AddCert(fx.caCert)
	}
	return pool
}

func dialPipeTLS(configsByAddr map[string]*tls.Config) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		cfg, ok := configsByAddr[addr]
		if !ok {
			return nil, fmt.Errorf("no in-memory TLS server for %s", addr)
		}
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			tlsSrv := tls.Server(serverConn, cfg)
			_ = tlsSrv.HandshakeContext(ctx)
		}()
		return clientConn, nil
	}
}

func makeMockDoHClient(urlToIP map[string]net.IP) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			ip, ok := urlToIP[r.URL.String()]
			if !ok {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(bytes.NewBufferString("resolver error")),
					Header:     make(http.Header),
				}, nil
			}
			q, _ := io.ReadAll(r.Body)
			id := binary.BigEndian.Uint16(q[0:2])
			off := 12
			for off < len(q) && q[off] != 0 {
				off += 1 + int(q[off])
			}
			qEnd := off + 5
			qtype := binary.BigEndian.Uint16(q[off+1 : off+3])

			hdr := make([]byte, 12)
			binary.BigEndian.PutUint16(hdr[0:2], id)
			binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
			binary.BigEndian.PutUint16(hdr[4:6], 1)
			var ans []byte
			if qtype == 1 && ip != nil {
				ip4 := ip.To4()
				binary.BigEndian.PutUint16(hdr[6:8], 1)
				ans = append([]byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}, ip4...)
			}
			out := append(hdr, q[12:qEnd]...)
			out = append(out, ans...)
			h := make(http.Header)
			h.Set("Content-Type", "application/dns-message")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(out)),
				Header:     h,
			}, nil
		}),
	}
}

func makeMockDoHClientByHost(urlHostToIP map[string]map[string]net.IP) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			byHost, ok := urlHostToIP[r.URL.String()]
			if !ok {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(bytes.NewBufferString("resolver error")),
					Header:     make(http.Header),
				}, nil
			}
			q, _ := io.ReadAll(r.Body)
			id := binary.BigEndian.Uint16(q[0:2])
			var labels []string
			off := 12
			for off < len(q) && q[off] != 0 {
				n := int(q[off])
				labels = append(labels, string(q[off+1:off+1+n]))
				off += 1 + n
			}
			qname := strings.ToLower(strings.Join(labels, "."))
			qEnd := off + 5
			qtype := binary.BigEndian.Uint16(q[off+1 : off+3])

			hdr := make([]byte, 12)
			binary.BigEndian.PutUint16(hdr[0:2], id)
			binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
			binary.BigEndian.PutUint16(hdr[4:6], 1)
			var ans []byte
			if qtype == 1 {
				if ip, found := byHost[qname]; found && ip != nil {
					ip4 := ip.To4()
					binary.BigEndian.PutUint16(hdr[6:8], 1)
					ans = append([]byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}, ip4...)
				}
			}
			out := append(hdr, q[12:qEnd]...)
			out = append(out, ans...)
			h := make(http.Header)
			h.Set("Content-Type", "application/dns-message")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(out)),
				Header:     h,
			}, nil
		}),
	}
}

func makeUniformDoHClient(hostToIP map[string]net.IP) *http.Client {
	return makeMockDoHClientByHost(map[string]map[string]net.IP{
		dohCloudflare: hostToIP,
		dohGoogle:     hostToIP,
		dohQuad9:      hostToIP,
		dohCisco:      hostToIP,
	})
}

func TestRemovedSubcommandsAndFlagsRejected(t *testing.T) {
	cases := [][]string{
		{"verify", "example.com"},
		{"pin", "add", "example.com"},
		{"inspect", "example.com", "--expected-pin", "abc"},
		{"inspect", "example.com", "--expected-spki", "abc"},
		{"inspect", "example.com", "--resolvers", "cloudflare"},
		{"inspect", "example.com", "--quorum", "2"},
		{"inspect", "example.com", "--max-ips", "2"},
		{"inspect", "example.com", "--vantage", "direct"},
		{"inspect", "example.com", "--ca-file", "ca.pem"},
		{"inspect", "example.com", "--fail-on-warn"},
		{"inspect", "example.com", "--require-ip-agreement"},
		{"inspect", "example.com", "--no-record"},
		{"inspect", "example.com", "--dnssec=false"},
		{"inspect", "example.com", "--timeout", "5s"},
		{"survey", "example.com", "--concurrency", "2"},
		{"survey", "example.com", "--resolvers", "none"},
		{"survey", "example.com", "--no-record"},
		{"resolve", "example.com", "--resolvers", "cloudflare"},
		{"resolve", "example.com", "--require-exact-match"},
		{"resolve", "example.com", "--fail-on-warn"},
		{"resolve", "example.com", "--timeout", "5s"},
	}

	for _, args := range cases {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), args, &out, &errBuf)
		if code != ExitRuntimeError {
			t.Errorf("args %v: expected ExitRuntimeError(1), got %d (stdout=%q stderr=%q)", args, code, out.String(), errBuf.String())
		}
	}
}

func TestEndToEndInspectPinSPKIAndHistory(t *testing.T) {
	dataDir := t.TempDir()
	host := "app.test.local"
	ip := net.ParseIP("203.0.113.10")

	fx := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, host, ip, 1)
	hooks := Hooks{
		DialFunc: dialPipeTLS(map[string]*tls.Config{"203.0.113.10:443": fx.tlsCfg}),
		RootCAs:  makeRootPool(fx),
	}
	leafFP := cryptoaudit.CertSHA256(fx.cert)
	spkiFP := cryptoaudit.SPKISHA256(fx.cert)

	// Inspect with explicit --pin -> MUST exit 0 and negotiate X25519MLKEM768
	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.10",
		"--pin", leafFP,
		"--data-dir", dataDir,
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) for pinned P-384 + PQ kex, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var rep model.InspectReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal inspect JSON: %v", err)
	}
	if rep.PinCheck == nil || rep.PinCheck.Status != "match" || rep.PinCheck.PinOrigin != "flag" || !rep.Probes[0].KeyExchange.PostQuantum || rep.Probes[0].KeyExchange.Name != "X25519MLKEM768" {
		t.Fatalf("unexpected inspect report: pin=%+v kex=%+v", rep.PinCheck, rep.Probes[0].KeyExchange)
	}

	// Inspect with --spki -> MUST exit 0 on match
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.10",
		"--spki", spkiFP,
	}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) for matching --spki, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	// Inspect with wrong --spki -> MUST exit 3
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.10",
		"--spki", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) for --spki mismatch, got %d", code)
	}

	// Inspect with --strict-pqc -> MUST exit 2 because P-384 is a classical stopgap
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.10",
		"--pin", leafFP,
		"--strict-pqc",
	}, &out, &errBuf, hooks)
	if code != ExitPolicyFlag {
		t.Fatalf("expected ExitPolicyFlag(2) with --strict-pqc on P-384, got %d", code)
	}

	// Inspect with wrong --pin -> MUST exit 3
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.10",
		"--pin", "0000000000000000000000000000000000000000000000000000000000000000",
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) for --pin mismatch, got %d", code)
	}

	// Simulate certificate rotation and confirm history diff detects it (and --pin flags mismatch)
	fx2 := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, host, ip, 2)
	hooks2 := Hooks{
		DialFunc: dialPipeTLS(map[string]*tls.Config{"203.0.113.10:443": fx2.tlsCfg}),
		RootCAs:  makeRootPool(fx2),
	}
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.10",
		"--pin", leafFP,
		"--data-dir", dataDir,
		"--json",
	}, &out, &errBuf, hooks2)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) after unexpected cert rotation against --pin, got %d", code)
	}
	var rotRep model.InspectReport
	if err := json.Unmarshal(out.Bytes(), &rotRep); err != nil {
		t.Fatal(err)
	}
	if rotRep.HistoryDiff == nil || !rotRep.HistoryDiff.Changed {
		t.Fatalf("expected HistoryDiff.Changed=true after cert rotation, got %+v", rotRep.HistoryDiff)
	}

	// History command with --changes-only should surface the rotation
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"history", host, "--changes-only", "--data-dir", dataDir, "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("history failed: code=%d stderr=%s", code, errBuf.String())
	}
	var hist []map[string]any
	if err := json.Unmarshal(out.Bytes(), &hist); err != nil || len(hist) == 0 {
		t.Fatalf("expected non-empty --changes-only history JSON, got len=%d err=%v", len(hist), err)
	}
}

func TestFlagsP256AndNonPQKex(t *testing.T) {
	dataDir := t.TempDir()
	host := "weak.test.local"
	ip := net.ParseIP("203.0.113.20")

	fx := makeInMemoryTLSFixture(t, elliptic.P256(), []tls.CurveID{tls.X25519}, host, ip, 3)
	hooks := Hooks{
		DialFunc: dialPipeTLS(map[string]*tls.Config{"203.0.113.20:443": fx.tlsCfg}),
		RootCAs:  makeRootPool(fx),
	}
	leafFP := cryptoaudit.CertSHA256(fx.cert)

	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.20",
		"--pin", leafFP,
		"--data-dir", dataDir,
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitPolicyFlag {
		t.Fatalf("expected ExitPolicyFlag(2) for P-256 + X25519, got %d stdout=%s", code, out.String())
	}

	var rep model.InspectReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{}
	for _, f := range rep.Findings {
		codes[f.Code] = true
	}
	if !codes["KEX_256BIT_ECC"] || !codes["CERT_PUBKEY_P256"] {
		t.Fatalf("expected KEX_256BIT_ECC and CERT_PUBKEY_P256, got %+v", codes)
	}
}

func TestMultiResolverCertDisagreementAndResolve(t *testing.T) {
	host := "split.test.local"
	ip1 := net.ParseIP("203.0.113.10")
	ip2 := net.ParseIP("203.0.113.20")

	fx1 := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, host, ip1, 10)
	fx2 := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, host, ip2, 20)

	// 1. resolve with 3/4 resolvers failing -> quorum unmet -> ExitTrustFailure (3)
	failingHooks := Hooks{
		DoHClient: makeMockDoHClient(map[string]net.IP{
			dohCloudflare: ip1,
			// google, quad9 and cisco missing -> HTTP 500
		}),
	}
	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{"resolve", host, "--json"}, &out, &errBuf, failingHooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) when resolver quorum unmet, got %d stdout=%s", code, out.String())
	}

	// 2. resolve with all 4 resolvers healthy -> ExitOK (0)
	hooks := Hooks{
		DoHClient: makeMockDoHClient(map[string]net.IP{
			dohCloudflare: ip1,
			dohGoogle:     ip1,
			dohQuad9:      ip2,
			dohCisco:      ip1,
		}),
		DialFunc: dialPipeTLS(map[string]*tls.Config{
			"203.0.113.10:443": fx1.tlsCfg,
			"203.0.113.20:443": fx2.tlsCfg,
		}),
		RootCAs: makeRootPool(fx1, fx2),
	}
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{"resolve", host, "--json"}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) when majority quorum met on resolve, got %d stdout=%s", code, out.String())
	}

	// 3. inspect across default resolvers probes BOTH IPs: both certs verify -> ExitOK (0) with info CERT_DISAGREEMENT
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--data-dir", t.TempDir(),
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) when distinct leaf certs all verify, got %d stdout=%s", code, out.String())
	}
	var rep model.InspectReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.CertAgreement || len(rep.DistinctLeaves) != 2 {
		t.Fatalf("expected 2 distinct leaves and CertAgreement=false, got agree=%v leaves=%v", rep.CertAgreement, rep.DistinctLeaves)
	}
	foundInfoDisagreement := false
	for _, f := range rep.Findings {
		if f.Code == "CERT_DISAGREEMENT" && f.Severity == model.SeverityInfo {
			foundInfoDisagreement = true
		}
	}
	if !foundInfoDisagreement {
		t.Fatalf("expected CERT_DISAGREEMENT with severity info, got findings=%+v", rep.Findings)
	}

	// 4. inspect when one endpoint serves an untrusted cert -> ExitTrustFailure (3) with critical CERT_DISAGREEMENT
	untrustedHooks := hooks
	untrustedHooks.RootCAs = makeRootPool(fx1) // fx2 is untrusted
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--data-dir", t.TempDir(),
		"--json",
	}, &out, &errBuf, untrustedHooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) when an endpoint fails chain verification, got %d stdout=%s", code, out.String())
	}
	var untrustedRep model.InspectReport
	if err := json.Unmarshal(out.Bytes(), &untrustedRep); err != nil {
		t.Fatal(err)
	}
	foundCritDisagreement := false
	for _, f := range untrustedRep.Findings {
		if f.Code == "CERT_DISAGREEMENT" && f.Severity == model.SeverityCritical {
			foundCritDisagreement = true
		}
	}
	if !foundCritDisagreement {
		t.Fatalf("expected CERT_DISAGREEMENT with severity critical when unverified, got findings=%+v", untrustedRep.Findings)
	}
}

func TestSurveyMultiDomainWorstFirstTableAndJSON(t *testing.T) {
	dataDir := t.TempDir()
	goodIP := net.ParseIP("203.0.113.11")
	weakIP := net.ParseIP("203.0.113.12")
	downIP := net.ParseIP("203.0.113.13")
	splitIP1 := net.ParseIP("203.0.113.14")
	splitIP2 := net.ParseIP("203.0.113.15")

	goodFx := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, "good.test.local", goodIP, 31)
	weakFx := makeInMemoryTLSFixture(t, elliptic.P256(), []tls.CurveID{tls.X25519}, "weak.test.local", weakIP, 32)
	splitFx1 := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, "split.test.local", splitIP1, 33)
	splitFx2 := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, "split.test.local", splitIP2, 34)

	dohClient := makeMockDoHClientByHost(map[string]map[string]net.IP{
		dohCloudflare: {
			"good.test.local":  goodIP,
			"weak.test.local":  weakIP,
			"down.test.local":  downIP,
			"split.test.local": splitIP1,
		},
		dohGoogle: {
			"good.test.local":  goodIP,
			"weak.test.local":  weakIP,
			"down.test.local":  downIP,
			"split.test.local": splitIP1,
		},
		dohQuad9: {
			"good.test.local":  goodIP,
			"weak.test.local":  weakIP,
			"down.test.local":  downIP,
			"split.test.local": splitIP2,
		},
		dohCisco: {
			"good.test.local":  goodIP,
			"weak.test.local":  weakIP,
			"down.test.local":  downIP,
			"split.test.local": splitIP1,
		},
	})

	hooks := Hooks{
		DoHClient: dohClient,
		RootCAs:   makeRootPool(goodFx, weakFx, splitFx1), // splitFx2 intentionally untrusted -> ExitTrustFailure
		DialFunc: dialPipeTLS(map[string]*tls.Config{
			"203.0.113.11:443": goodFx.tlsCfg,
			"203.0.113.12:443": weakFx.tlsCfg,
			"203.0.113.14:443": splitFx1.tlsCfg,
			"203.0.113.15:443": splitFx2.tlsCfg,
			// 203.0.113.13:8443 intentionally missing -> dial error
		}),
	}

	// 1. Table output with scrambled input order -> must sort worst-first and exit 3
	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"survey",
		"good.test.local",
		"down.test.local:8443",
		"weak.test.local",
		"split.test.local",
		"--data-dir", dataDir,
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3), got %d stderr=%s stdout=\n%s", code, errBuf.String(), out.String())
	}

	table := out.String()
	lines := strings.Split(strings.TrimSuffix(table, "\n"), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 lines in survey table, got %d:\n%s", len(lines), table)
	}
	if !strings.HasPrefix(lines[0], "  DOMAIN") || !strings.HasSuffix(lines[0], "ISSUE") || strings.Contains(lines[0], "STATUS") || strings.Contains(lines[0], "PIN") {
		t.Fatalf("expected header line with rightmost ISSUE column and without STATUS/PIN, got %q", lines[0])
	}
	wantOrder := []struct {
		glyph string
		host  string
	}{
		{"✗", "split.test.local"},
		{"✗", "weak.test.local"},
		{"✗", "down.test.local:8443"},
		{"✓", "good.test.local"},
	}
	for i, want := range wantOrder {
		prefix := want.glyph + " " + want.host + " "
		if !strings.HasPrefix(lines[i+2], prefix) {
			t.Errorf("row %d: expected prefix %q, got %q", i, prefix, lines[i+2])
		}
	}
	if !strings.Contains(lines[7], "✗ 4 domains · 1 ok, 1 flagged, 1 trust, 1 error ·") || !strings.Contains(lines[7], "exit 3") {
		t.Errorf("unexpected total line: %q", lines[7])
	}

	// Verify 3 reachable observations were recorded in history
	out.Reset()
	errBuf.Reset()
	if hCode := Run(context.Background(), []string{"history", "--data-dir", dataDir, "--json"}, &out, &errBuf); hCode != ExitOK {
		t.Fatalf("history failed: %d %s", hCode, errBuf.String())
	}
	var hist []map[string]any
	if err := json.Unmarshal(out.Bytes(), &hist); err != nil {
		t.Fatalf("unmarshal history: %v", err)
	}
	if len(hist) != 3 {
		t.Fatalf("expected 3 recorded observations for reachable targets, got %d", len(hist))
	}

	// 2. JSON output (stateless without --data-dir)
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"survey",
		"good.test.local",
		"down.test.local:8443",
		"weak.test.local",
		"split.test.local",
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) for JSON survey, got %d", code)
	}

	if strings.Contains(out.String(), `"pin_status"`) || strings.Contains(out.String(), `"pin_check"`) {
		t.Fatalf("survey JSON should not contain pin fields:\n%s", out.String())
	}

	var srep model.SurveyReport
	if err := json.Unmarshal(out.Bytes(), &srep); err != nil {
		t.Fatalf("unmarshal survey JSON: %v\n%s", err, out.String())
	}
	if srep.ExitCode != ExitTrustFailure || srep.Totals.Total != 4 || srep.Totals.Passed != 1 || srep.Totals.Flagged != 1 || srep.Totals.TrustFailed != 1 || srep.Totals.Errors != 1 {
		t.Fatalf("unexpected survey totals: exit=%d totals=%+v", srep.ExitCode, srep.Totals)
	}
	if len(srep.Targets) != 4 {
		t.Fatalf("expected 4 rows, got %d", len(srep.Targets))
	}
	if srep.Targets[0].DisplayTarget != "split.test.local" || srep.Targets[0].Issue != "untrusted chain, cert mismatch" || srep.Targets[0].Report.CertAgreement {
		t.Errorf("unexpected row 0: %+v", srep.Targets[0])
	}
	if srep.Targets[1].DisplayTarget != "weak.test.local" || srep.Targets[1].Issue != "no PQ kex, P-256 leaf" || srep.Targets[1].KeyExchange != "X25519" || srep.Targets[1].LeafKey != "ECDSA P-256" || srep.Targets[1].CriticalCount < 2 {
		t.Errorf("unexpected row 1: %+v", srep.Targets[1])
	}
	if srep.Targets[2].DisplayTarget != "down.test.local:8443" || srep.Targets[2].Issue != "unreachable" || srep.Targets[2].KeyExchange != "-" || srep.Targets[2].LeafKey != "-" || srep.Targets[2].Error == "" {
		t.Errorf("unexpected row 2: %+v", srep.Targets[2])
	}
	if srep.Targets[3].DisplayTarget != "good.test.local" || srep.Targets[3].Issue != "ok" || srep.Targets[3].KeyExchange != "X25519MLKEM768" || srep.Targets[3].LeafKey != "ECDSA P-384" || !srep.Targets[3].PostQuantum {
		t.Errorf("unexpected row 3: %+v", srep.Targets[3])
	}
}

func TestSurveyStdinCommentsDedupAndStrictPQC(t *testing.T) {
	dataDir := t.TempDir()
	ipA := net.ParseIP("203.0.113.41")
	ipB := net.ParseIP("203.0.113.42")
	fxA := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, "a.test.local", ipA, 41)
	fxB := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, "b.test.local", ipB, 42)

	stdinData := strings.NewReader("# production hosts\n\na.test.local\nhttps://a.test.local:443/ # duplicate\nb.test.local\n")
	hooks := Hooks{
		DoHClient: makeUniformDoHClient(map[string]net.IP{
			"a.test.local": ipA,
			"b.test.local": ipB,
		}),
		RootCAs: makeRootPool(fxA, fxB),
		DialFunc: dialPipeTLS(map[string]*tls.Config{
			"203.0.113.41:443": fxA.tlsCfg,
			"203.0.113.42:443": fxB.tlsCfg,
		}),
		Stdin: stdinData,
	}

	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"survey",
		"--data-dir", dataDir,
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) for passing stdin survey, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	var srep model.SurveyReport
	if err := json.Unmarshal(out.Bytes(), &srep); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if srep.Totals.Total != 2 || srep.Totals.Passed != 2 {
		t.Fatalf("expected 2 deduplicated passing targets, got %+v", srep.Totals)
	}

	// Explicit "-" mixed with positional arg + --strict-pqc -> ExitPolicyFlag(2)
	hooks.Stdin = strings.NewReader("b.test.local\n")
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"survey", "a.test.local", "-",
		"--strict-pqc",
	}, &out, &errBuf, hooks)
	if code != ExitPolicyFlag {
		t.Fatalf("expected ExitPolicyFlag(2) under --strict-pqc, got %d stdout=%s", code, out.String())
	}

	// Empty stdin with no args -> ExitRuntimeError(1)
	hooks.Stdin = strings.NewReader("   # comment only\n")
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{"survey"}, &out, &errBuf, hooks)
	if code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError(1) for empty survey target list, got %d", code)
	}
}

func TestHistoryDisabledWithoutDataDirAndIgnoresEnv(t *testing.T) {
	envDataDir := t.TempDir()
	xdgDir := t.TempDir()
	homeDir := t.TempDir()
	t.Setenv("MAINSPRING_DATA_DIR", envDataDir)
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	t.Setenv("HOME", homeDir)

	host := "stateless.test.local"
	ip := net.ParseIP("203.0.113.55")
	fx := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, host, ip, 55)
	hooks := Hooks{
		DoHClient: makeUniformDoHClient(map[string]net.IP{host: ip}),
		RootCAs:   makeRootPool(fx),
		DialFunc: dialPipeTLS(map[string]*tls.Config{
			"203.0.113.55:443": fx.tlsCfg,
		}),
	}

	// inspect without --data-dir must succeed and write nothing to env/config dirs
	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.55",
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) for inspect without --data-dir, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	// survey without --data-dir must succeed and write nothing to env/config dirs
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"survey", host,
	}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) for survey without --data-dir, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	for _, candidate := range []string{
		filepath.Join(envDataDir, "history.jsonl"),
		filepath.Join(xdgDir, "mainspring", "history.jsonl"),
		filepath.Join(homeDir, ".config", "mainspring", "history.jsonl"),
	} {
		if _, err := os.Stat(candidate); !os.IsNotExist(err) {
			t.Errorf("unexpected history file created without --data-dir at %s (err=%v)", candidate, err)
		}
	}

	// history without --data-dir must fail with ExitRuntimeError(1) even when env vars are set
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"history"}, &out, &errBuf)
	if code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError(1) for history without --data-dir, got %d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "--data-dir") {
		t.Errorf("expected stderr to mention --data-dir, got %q", errBuf.String())
	}
}

func TestSurveyIssueSummary(t *testing.T) {
	tests := []struct {
		name         string
		rep          model.InspectReport
		successCount int
		want         string
	}{
		{
			name:         "clean ok",
			rep:          model.InspectReport{ExitCode: ExitOK, CertAgreement: true},
			successCount: 1,
			want:         "ok",
		},
		{
			name: "ok with warning",
			rep: model.InspectReport{
				ExitCode:      ExitOK,
				CertAgreement: true,
				Findings: []model.Finding{
					{Code: "CERT_PUBKEY_RSA_2048", Severity: model.SeverityWarn, Scope: "chain[0:leaf]"},
				},
			},
			successCount: 1,
			want:         "ok (RSA-2048 leaf)",
		},
		{
			name: "ok with multiple warnings",
			rep: model.InspectReport{
				ExitCode:      ExitOK,
				CertAgreement: true,
				Findings: []model.Finding{
					{Code: "DNSSEC_256BIT_ECC", Severity: model.SeverityWarn, Scope: "dns.cloudflare", Message: "ECDSAP256SHA256"},
					{Code: "CERT_EXPIRING_SOON", Severity: model.SeverityWarn, Scope: "chain[0:leaf]"},
				},
			},
			successCount: 1,
			want:         "ok (expiring soon, +1)",
		},
		{
			name: "intermediate P-256 only",
			rep: model.InspectReport{
				ExitCode:      ExitPolicyFlag,
				CertAgreement: true,
				Findings: []model.Finding{
					{Code: "CERT_PUBKEY_P256", Severity: model.SeverityCritical, Scope: "chain[1:intermediate]"},
				},
			},
			successCount: 1,
			want:         "P-256 intermediate",
		},
		{
			name: "expired leaf suppresses duplicate expiry chain error",
			rep: model.InspectReport{
				ExitCode:      ExitPolicyFlag,
				CertAgreement: true,
				Findings: []model.Finding{
					{Code: "CERT_EXPIRED", Severity: model.SeverityCritical, Scope: "chain[0:leaf]"},
					{Code: "CHAIN_VERIFY_FAILED", Severity: model.SeverityCritical, Scope: "chain", Message: "x509: certificate has expired or is not yet valid"},
					{Code: "KEX_256BIT_ECC", Severity: model.SeverityCritical, Scope: "tls.key_exchange"},
				},
			},
			successCount: 1,
			want:         "expired leaf, no PQ kex",
		},
		{
			name: "three critical findings summarize overflow",
			rep: model.InspectReport{
				ExitCode:      ExitPolicyFlag,
				CertAgreement: true,
				Findings: []model.Finding{
					{Code: "CERT_PUBKEY_P256", Severity: model.SeverityCritical, Scope: "chain[1:intermediate]"},
					{Code: "CERT_PUBKEY_P256", Severity: model.SeverityCritical, Scope: "chain[0:leaf]"},
					{Code: "KEX_256BIT_ECC", Severity: model.SeverityCritical, Scope: "tls.key_exchange"},
				},
			},
			successCount: 1,
			want:         "no PQ kex, P-256 leaf (+1)",
		},
		{
			name: "DNS quorum unmet",
			rep: model.InspectReport{
				ExitCode:      ExitTrustFailure,
				CertAgreement: true,
				Resolution:    &model.ResolveSummary{QuorumMet: false},
			},
			successCount: 1,
			want:         "DNS quorum unmet",
		},
		{
			name: "DNS failed when unreachable",
			rep: model.InspectReport{
				ExitCode:   ExitRuntimeError,
				Resolution: &model.ResolveSummary{HealthyCount: 0},
			},
			successCount: 0,
			want:         "DNS failed",
		},
		{
			name: "TLS handshake failed",
			rep: model.InspectReport{
				ExitCode: ExitRuntimeError,
				Probes:   []model.ProbeResult{{Error: "tls handshake: remote error: tls: handshake failure"}},
			},
			successCount: 0,
			want:         "TLS handshake failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := surveyIssueSummary(tc.rep, tc.successCount); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
