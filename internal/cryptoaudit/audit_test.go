package cryptoaudit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	"github.com/patrickgwsmith/mainspring/internal/model"
)

func makeSelfSignedCert(t *testing.T, pub crypto.PublicKey, priv crypto.Signer, notBefore, notAfter time.Time, extraExts []pkix.Extension) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "test.example"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              []string{"test.example"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions:       extraExts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestAssessKeyExchange(t *testing.T) {
	pol := DefaultPolicy()

	pqInfo, pqFindings := AssessKeyExchange(tls.X25519MLKEM768, pol)
	if !pqInfo.PostQuantum || pqInfo.Risk != model.SeverityOK || len(pqFindings) != 0 {
		t.Fatalf("expected X25519MLKEM768 OK, got %+v findings=%+v", pqInfo, pqFindings)
	}

	x25519Info, x25519Findings := AssessKeyExchange(tls.X25519, pol)
	if x25519Info.PostQuantum || x25519Info.Risk != model.SeverityCritical || len(x25519Findings) == 0 {
		t.Fatalf("expected X25519 critical, got %+v findings=%+v", x25519Info, x25519Findings)
	}

	p384Info, p384Findings := AssessKeyExchange(tls.CurveP384, pol)
	if p384Info.PostQuantum || p384Info.Risk != model.SeverityCritical || len(p384Findings) == 0 {
		t.Fatalf("expected P-384 non-PQ critical under default policy, got %+v", p384Info)
	}

	noneInfo, _ := AssessKeyExchange(0, pol)
	if noneInfo.Risk != model.SeverityCritical {
		t.Fatalf("expected curve 0 critical, got %+v", noneInfo)
	}
}

func TestInspectCertificateAlgorithms(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	nb := now.Add(-24 * time.Hour)
	na := now.Add(60 * 24 * time.Hour)
	pol := DefaultPolicy()

	// P-256 -> Critical
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Cert := makeSelfSignedCert(t, &p256Key.PublicKey, p256Key, nb, na, nil)
	ci := InspectCertificate(p256Cert, 0, "leaf", now, pol)
	if ci.PublicKeyRisk != model.SeverityCritical {
		t.Fatalf("expected P-256 critical, got %s", ci.PublicKeyRisk)
	}

	// Ed25519 -> Critical
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edCert := makeSelfSignedCert(t, edPub, edPriv, nb, na, nil)
	ciEd := InspectCertificate(edCert, 0, "leaf", now, pol)
	if ciEd.PublicKeyRisk != model.SeverityCritical || ciEd.SignatureRisk != model.SeverityCritical {
		t.Fatalf("expected Ed25519 pubkey & sig critical, got pk=%s sig=%s", ciEd.PublicKeyRisk, ciEd.SignatureRisk)
	}

	// P-384 -> Stopgap under default, Critical under strict PQC
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Cert := makeSelfSignedCert(t, &p384Key.PublicKey, p384Key, nb, na, nil)
	ci384 := InspectCertificate(p384Cert, 0, "leaf", now, pol)
	if ci384.PublicKeyRisk != model.SeverityStopgap {
		t.Fatalf("expected P-384 stopgap, got %s", ci384.PublicKeyRisk)
	}
	strictPol := Policy{RequirePQKeyExchange: true, StrictPQC: true}
	ci384Strict := InspectCertificate(p384Cert, 0, "leaf", now, strictPol)
	if ci384Strict.PublicKeyRisk != model.SeverityCritical {
		t.Fatalf("expected P-384 critical under StrictPQC, got %s", ci384Strict.PublicKeyRisk)
	}

	// RSA-2048 -> Warn; RSA-3072 -> Stopgap
	rsa2k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa2kCert := makeSelfSignedCert(t, &rsa2k.PublicKey, rsa2k, nb, na, nil)
	ci2k := InspectCertificate(rsa2kCert, 0, "leaf", now, pol)
	if ci2k.PublicKeyRisk != model.SeverityWarn {
		t.Fatalf("expected RSA-2048 warn, got %s", ci2k.PublicKeyRisk)
	}

	// Expired cert -> Critical CERT_EXPIRED
	expCert := makeSelfSignedCert(t, &p384Key.PublicKey, p384Key, now.Add(-48*time.Hour), now.Add(-1*time.Hour), nil)
	ciExp := InspectCertificate(expCert, 0, "leaf", now, pol)
	foundExpired := false
	for _, f := range ciExp.Findings {
		if f.Code == "CERT_EXPIRED" {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatalf("expected CERT_EXPIRED finding, got %+v", ciExp.Findings)
	}
}

func TestParseEmbeddedSCTs(t *testing.T) {
	// Build a minimal valid RFC 6962 v1 SCT list with 1 SCT
	sct := make([]byte, 47)
	sct[0] = 0 // v1
	for i := 1; i < 33; i++ {
		sct[i] = byte(i)
	}
	binary.BigEndian.PutUint64(sct[33:41], 1764720000000)
	binary.BigEndian.PutUint16(sct[41:43], 0) // ext len
	sct[43] = 4                               // SHA256
	sct[44] = 3                               // ECDSA
	binary.BigEndian.PutUint16(sct[45:47], 0) // sig len

	list := make([]byte, 2+2+len(sct))
	binary.BigEndian.PutUint16(list[0:2], uint16(2+len(sct)))
	binary.BigEndian.PutUint16(list[2:4], uint16(len(sct)))
	copy(list[4:], sct)

	extVal, err := asn1.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Now().UTC()
	cert := makeSelfSignedCert(t, &key.PublicKey, key, now.Add(-time.Hour), now.Add(time.Hour), []pkix.Extension{{
		Id:    oidSCTExtension,
		Value: extVal,
	}})

	scts := ParseEmbeddedSCTs(cert)
	if len(scts) != 1 {
		t.Fatalf("expected 1 SCT, got %d", len(scts))
	}
	if scts[0].HashAlg != "SHA256" || scts[0].SigAlg != "ECDSA" {
		t.Fatalf("unexpected SCT alg: %+v", scts[0])
	}
}

func TestNormalizeFingerprintAndDNSSEC(t *testing.T) {
	raw := "SHA256:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	norm, err := NormalizeFingerprint(raw)
	if err != nil {
		t.Fatalf("NormalizeFingerprint failed: %v", err)
	}
	if len(norm) != 64 || norm != "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899" {
		t.Fatalf("unexpected normalized fp: %q", norm)
	}
	if _, err := NormalizeFingerprint("deadbeef"); err == nil {
		t.Fatal("expected error for short fingerprint")
	}

	if got := AssessDNSSECAlgorithm("RRSIG", 13); got.Risk != model.SeverityCritical {
		t.Fatalf("expected DNSSEC alg 13 critical, got %+v", got)
	}
	if got := AssessDNSSECAlgorithm("DNSKEY", 14); got.Risk != model.SeverityStopgap {
		t.Fatalf("expected DNSSEC alg 14 stopgap, got %+v", got)
	}
}
