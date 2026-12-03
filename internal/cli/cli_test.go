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
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mainspring/internal/cryptoaudit"
	"mainspring/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type inMemoryTLSFixture struct {
	cert      *x509.Certificate
	caPEMPath string
	tlsCfg    *tls.Config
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
		NotAfter:              now.Add(48 * time.Hour),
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
		NotAfter:     now.Add(48 * time.Hour),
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

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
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
		cert:      leafCert,
		caPEMPath: caPath,
		tlsCfg:    tlsCfg,
	}
}

func dialPipeTLS(configsByAddr map[string]*tls.Config) func(ctx context.Context, vantage, addr string) (net.Conn, error) {
	return func(ctx context.Context, vantage, addr string) (net.Conn, error) {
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
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(bytes.NewBufferString("unknown resolver")),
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
			if qtype == 1 {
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

func TestEndToEndPinVerifyInspectHistory(t *testing.T) {
	dataDir := t.TempDir()
	host := "app.test.local"
	ip := net.ParseIP("203.0.113.10")

	fx := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, host, ip, 1)
	hooks := Hooks{
		DialFunc: dialPipeTLS(map[string]*tls.Config{"203.0.113.10:443": fx.tlsCfg}),
	}
	leafFP := cryptoaudit.CertSHA256(fx.cert)

	// Unpinned verify MUST fail with exit 3
	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"verify", host,
		"--connect-ip", "203.0.113.10",
		"--ca-file", fx.caPEMPath,
		"--data-dir", dataDir,
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) for unpinned verify, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	// pin add without --sha256 MUST fail (no blind TOFU)
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"pin", "add", host, "--data-dir", dataDir}, &out, &errBuf)
	if code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError(1) for pin add without fingerprint, got %d", code)
	}

	// Enroll out-of-band pin
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{
		"pin", "add", host,
		"--sha256", leafFP,
		"--source", "out-of-band test fixture",
		"--data-dir", dataDir,
	}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("pin add failed: code=%d stderr=%s", code, errBuf.String())
	}

	// Verify pinned target -> MUST exit 0 and negotiate X25519MLKEM768
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"verify", host,
		"--connect-ip", "203.0.113.10",
		"--ca-file", fx.caPEMPath,
		"--data-dir", dataDir,
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitOK {
		t.Fatalf("expected ExitOK(0) for pinned P-384 + PQ kex, got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var rep model.InspectReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal verify JSON: %v", err)
	}
	if rep.PinCheck.Status != "match" || !rep.Probes[0].KeyExchange.PostQuantum || rep.Probes[0].KeyExchange.Name != "X25519MLKEM768" {
		t.Fatalf("unexpected verify report: pin=%+v kex=%+v", rep.PinCheck, rep.Probes[0].KeyExchange)
	}

	// Verify with --strict-pqc -> MUST exit 2 because P-384 is a classical stopgap
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"verify", host,
		"--connect-ip", "203.0.113.10",
		"--ca-file", fx.caPEMPath,
		"--data-dir", dataDir,
		"--strict-pqc",
	}, &out, &errBuf, hooks)
	if code != ExitPolicyFlag {
		t.Fatalf("expected ExitPolicyFlag(2) with --strict-pqc on P-384, got %d", code)
	}

	// Verify with wrong --expected-pin -> MUST exit 3
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"verify", host,
		"--connect-ip", "203.0.113.10",
		"--ca-file", fx.caPEMPath,
		"--data-dir", dataDir,
		"--expected-pin", "0000000000000000000000000000000000000000000000000000000000000000",
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) for pin mismatch, got %d", code)
	}

	// Simulate certificate rotation and confirm history diff detects it
	fx2 := makeInMemoryTLSFixture(t, elliptic.P384(), []tls.CurveID{tls.X25519MLKEM768}, host, ip, 2)
	hooks2 := Hooks{
		DialFunc: dialPipeTLS(map[string]*tls.Config{"203.0.113.10:443": fx2.tlsCfg}),
	}
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--connect-ip", "203.0.113.10",
		"--ca-file", fx2.caPEMPath,
		"--data-dir", dataDir,
		"--json",
	}, &out, &errBuf, hooks2)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) after unexpected cert rotation against stored pin, got %d", code)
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
	}
	leafFP := cryptoaudit.CertSHA256(fx.cert)

	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"verify", host,
		"--connect-ip", "203.0.113.20",
		"--ca-file", fx.caPEMPath,
		"--expected-pin", leafFP,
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

	dohClient := makeMockDoHClient(map[string]net.IP{
		"https://r1.mock/dns-query": ip1,
		"https://r2.mock/dns-query": ip2,
	})

	hooks := Hooks{
		DoHClient: dohClient,
		DialFunc: dialPipeTLS(map[string]*tls.Config{
			"203.0.113.10:443": fx1.tlsCfg,
			"203.0.113.20:443": fx2.tlsCfg,
		}),
	}

	// 1. resolve with --require-exact-match returns ExitTrustFailure (3)
	var out, errBuf bytes.Buffer
	code := RunWithHooks(context.Background(), []string{
		"resolve", host,
		"--resolvers", "https://r1.mock/dns-query,https://r2.mock/dns-query",
		"--require-exact-match",
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) for disagreeing resolvers with --require-exact-match, got %d stdout=%s", code, out.String())
	}

	// 2. inspect across both resolvers probes BOTH IPs and detects CERT_DISAGREEMENT -> ExitTrustFailure (3)
	out.Reset()
	errBuf.Reset()
	code = RunWithHooks(context.Background(), []string{
		"inspect", host,
		"--resolvers", "https://r1.mock/dns-query,https://r2.mock/dns-query",
		"--data-dir", t.TempDir(),
		"--json",
	}, &out, &errBuf, hooks)
	if code != ExitTrustFailure {
		t.Fatalf("expected ExitTrustFailure(3) for cert disagreement across resolvers, got %d stdout=%s", code, out.String())
	}
	var rep model.InspectReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.CertAgreement || len(rep.DistinctLeaves) != 2 {
		t.Fatalf("expected 2 distinct leaves and CertAgreement=false, got agree=%v leaves=%v", rep.CertAgreement, rep.DistinctLeaves)
	}
}
