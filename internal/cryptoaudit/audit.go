package cryptoaudit

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/patrickgwsmith/mainspring/internal/model"
)

// NIST FIPS 204 ML-DSA OIDs (2.16.840.1.101.3.4.3.{17,18,19}) and other PQC/classical OIDs.
var (
	oidMLDSA44       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidEd25519       = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448         = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidSCTExtension  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidSecp256k1     = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
	oidP256          = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384          = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidP521          = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidBrainpoolP256 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
)

// Policy controls how strictly classical algorithms are evaluated.
type Policy struct {
	RequirePQKeyExchange bool // Flag non-PQ key exchange as critical (default true)
	StrictPQC            bool // Also flag RSA/P-384/P-521 stopgaps as critical ("assume RSA & ECC broken")
}

// DefaultPolicy reflects the Dec 2026 NSA/CISA advisory posture:
// require PQ hybrid key exchange, flag 256-bit ECC (P-256/X25519/Ed25519) as critical,
// treat RSA 3072+ / P-384 / P-521 as stopgaps, and RSA 2048 as warning.
func DefaultPolicy() Policy {
	return Policy{
		RequirePQKeyExchange: true,
		StrictPQC:            false,
	}
}

// NormalizeFingerprint strips colons/spaces/prefixes and lowercases a SHA-256 hex digest.
func NormalizeFingerprint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.ToLower(s), "sha256:")
	s = strings.TrimPrefix(s, "sha-256:")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	if len(s) != 64 {
		return "", fmt.Errorf("invalid SHA-256 fingerprint length %d (expected 64 hex chars)", len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("invalid hex in SHA-256 fingerprint: %w", err)
	}
	return s, nil
}

// CertSHA256 returns the lowercase hex SHA-256 digest of the DER-encoded certificate.
func CertSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// SPKISHA256 returns the lowercase hex SHA-256 digest of the DER-encoded SubjectPublicKeyInfo.
func SPKISHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// TLSVersionName formats a Go crypto/tls version constant.
func TLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// AssessKeyExchange evaluates the negotiated TLS key exchange CurveID.
func AssessKeyExchange(curve tls.CurveID, policy Policy) (model.KeyExchangeInfo, []model.Finding) {
	info := model.KeyExchangeInfo{
		CurveID: uint16(curve),
		Name:    curveName(curve),
	}
	var findings []model.Finding

	switch curve {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		info.PostQuantum = true
		info.Hybrid = true
		info.Risk = model.SeverityOK
		info.Detail = "post-quantum hybrid key exchange negotiated"
	case tls.X25519, tls.CurveP256:
		info.Risk = model.SeverityCritical
		info.Detail = "256-bit classical ECC key exchange (non-PQ; vulnerable to HNDL and suspected 256-bit ECC weakness)"
		findings = append(findings, model.Finding{
			Code:     "KEX_256BIT_ECC",
			Severity: model.SeverityCritical,
			Scope:    "tls.key_exchange",
			Message:  fmt.Sprintf("Negotiated %s (256-bit classical ECC, non-PQ); upgrade to X25519MLKEM768 or SecP384r1MLKEM1024", info.Name),
		})
	case tls.CurveP384, tls.CurveP521:
		sev := model.SeverityWarn
		if policy.RequirePQKeyExchange || policy.StrictPQC {
			sev = model.SeverityCritical
		}
		info.Risk = sev
		info.Detail = "classical ECC key exchange without post-quantum KEM (vulnerable to harvest-now-decrypt-later)"
		findings = append(findings, model.Finding{
			Code:     "KEX_NON_PQ",
			Severity: sev,
			Scope:    "tls.key_exchange",
			Message:  fmt.Sprintf("Negotiated %s without ML-KEM post-quantum hybrid protection", info.Name),
		})
	case 0:
		info.Risk = model.SeverityCritical
		info.Detail = "no ECDHE/PQ group negotiated (legacy RSA or static key exchange)"
		findings = append(findings, model.Finding{
			Code:     "KEX_LEGACY_NONE",
			Severity: model.SeverityCritical,
			Scope:    "tls.key_exchange",
			Message:  "No ephemeral PQ/ECDHE key exchange group negotiated",
		})
	default:
		sev := model.SeverityWarn
		if policy.RequirePQKeyExchange || policy.StrictPQC {
			sev = model.SeverityCritical
		}
		info.Risk = sev
		info.Detail = fmt.Sprintf("unrecognized key exchange group 0x%04x", uint16(curve))
		findings = append(findings, model.Finding{
			Code:     "KEX_UNKNOWN",
			Severity: sev,
			Scope:    "tls.key_exchange",
			Message:  fmt.Sprintf("Unrecognized key exchange group %s (0x%04x)", info.Name, uint16(curve)),
		})
	}
	return info, findings
}

func curveName(c tls.CurveID) string {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case 0:
		return "none"
	default:
		return c.String()
	}
}

// InspectCertificate analyzes an X.509 certificate, including its public key,
// signature algorithm (with raw ASN.1 OID fallback for ML-DSA), validity,
// SANs, fingerprints, and embedded SCTs.
func InspectCertificate(cert *x509.Certificate, position int, role string, now time.Time, policy Policy) model.CertInfo {
	daysRem := int(cert.NotAfter.Sub(now).Hours() / 24)
	info := model.CertInfo{
		Position:              position,
		Role:                  role,
		Subject:               cert.Subject.String(),
		Issuer:                cert.Issuer.String(),
		SerialHex:             strings.ToLower(cert.SerialNumber.Text(16)),
		Version:               cert.Version,
		NotBefore:             cert.NotBefore.UTC(),
		NotAfter:              cert.NotAfter.UTC(),
		DaysRemaining:         daysRem,
		IsCA:                  cert.IsCA,
		MaxPathLen:            cert.MaxPathLen,
		DNSNames:              append([]string(nil), cert.DNSNames...),
		EmailAddresses:        append([]string(nil), cert.EmailAddresses...),
		KeyUsage:              formatKeyUsage(cert.KeyUsage),
		ExtKeyUsage:           formatExtKeyUsage(cert.ExtKeyUsage),
		SHA256Fingerprint:     CertSHA256(cert),
		SPKISHA256Fingerprint: SPKISHA256(cert),
		OCSPServers:           append([]string(nil), cert.OCSPServer...),
		IssuingCertURLs:       append([]string(nil), cert.IssuingCertificateURL...),
	}
	for _, ip := range cert.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	for _, u := range cert.URIs {
		info.URIs = append(info.URIs, u.String())
	}

	scope := fmt.Sprintf("chain[%d:%s]", position, role)

	// Validity checks
	if now.After(cert.NotAfter) {
		info.Findings = append(info.Findings, model.Finding{
			Code:     "CERT_EXPIRED",
			Severity: model.SeverityCritical,
			Scope:    scope,
			Message:  fmt.Sprintf("%s certificate expired on %s", role, cert.NotAfter.UTC().Format(time.RFC3339)),
		})
	} else if now.Before(cert.NotBefore) {
		info.Findings = append(info.Findings, model.Finding{
			Code:     "CERT_NOT_YET_VALID",
			Severity: model.SeverityCritical,
			Scope:    scope,
			Message:  fmt.Sprintf("%s certificate not valid until %s", role, cert.NotBefore.UTC().Format(time.RFC3339)),
		})
	} else if daysRem <= 14 {
		info.Findings = append(info.Findings, model.Finding{
			Code:     "CERT_EXPIRING_SOON",
			Severity: model.SeverityWarn,
			Scope:    scope,
			Message:  fmt.Sprintf("%s certificate expires in %d days (%s)", role, daysRem, cert.NotAfter.UTC().Format(time.RFC3339)),
		})
	}

	// Inspect public key (including raw SPKI OID for PQC / non-stdlib algorithms)
	pkAlg, pkDetail, pkBits, pkOID, pkRisk, pkFindings := assessPublicKey(cert, scope, policy)
	info.PublicKeyAlg = pkAlg
	info.PublicKeyDetail = pkDetail
	info.PublicKeyBits = pkBits
	info.PublicKeyOID = pkOID
	info.PublicKeyRisk = pkRisk
	info.Findings = append(info.Findings, pkFindings...)

	// Inspect signature algorithm (including raw ASN.1 OID fallback for ML-DSA)
	sigAlg, sigOID, sigRisk, sigFindings := assessSignature(cert, scope, role, policy)
	info.SignatureAlg = sigAlg
	info.SignatureOID = sigOID
	info.SignatureRisk = sigRisk
	info.Findings = append(info.Findings, sigFindings...)

	// Embedded SCTs from X.509 extension 1.3.6.1.4.1.11129.2.4.2
	info.EmbeddedSCTs = ParseEmbeddedSCTs(cert)

	return info
}

type asn1AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type asn1SPKI struct {
	Algorithm asn1AlgorithmIdentifier
	PublicKey asn1.BitString
}

type asn1CertHeader struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm asn1AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

func extractSPKIOID(raw []byte) (asn1.ObjectIdentifier, asn1.ObjectIdentifier) {
	var spki asn1SPKI
	if _, err := asn1.Unmarshal(raw, &spki); err != nil {
		return nil, nil
	}
	var paramOID asn1.ObjectIdentifier
	if len(spki.Algorithm.Parameters.FullBytes) > 0 {
		_, _ = asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &paramOID)
	}
	return spki.Algorithm.Algorithm, paramOID
}

func extractCertSigOID(raw []byte) asn1.ObjectIdentifier {
	var ch asn1CertHeader
	if _, err := asn1.Unmarshal(raw, &ch); err != nil {
		return nil
	}
	return ch.SignatureAlgorithm.Algorithm
}

func assessPublicKey(cert *x509.Certificate, scope string, policy Policy) (alg, detail string, bits int, oidStr string, risk model.Severity, findings []model.Finding) {
	spkiOID, paramOID := extractSPKIOID(cert.RawSubjectPublicKeyInfo)
	if spkiOID != nil {
		oidStr = spkiOID.String()
	}

	// Check ML-DSA OIDs first (future-proof for FIPS 204 certs)
	switch {
	case spkiOID.Equal(oidMLDSA44):
		return "ML-DSA-44", "ML-DSA-44 (post-quantum)", 0, oidStr, model.SeverityOK, nil
	case spkiOID.Equal(oidMLDSA65):
		return "ML-DSA-65", "ML-DSA-65 (post-quantum)", 0, oidStr, model.SeverityOK, nil
	case spkiOID.Equal(oidMLDSA87):
		return "ML-DSA-87", "ML-DSA-87 (post-quantum CNSA 2.0)", 0, oidStr, model.SeverityOK, nil
	case spkiOID.Equal(oidEd448):
		sev := model.SeverityStopgap
		if policy.StrictPQC {
			sev = model.SeverityCritical
		}
		return "Ed448", "Ed448 (classical ECC stopgap)", 448, oidStr, sev, []model.Finding{{
			Code:     "CERT_PUBKEY_STOPGAP_ECC",
			Severity: sev,
			Scope:    scope,
			Message:  "Public key uses Ed448 (classical ECC; not post-quantum)",
		}}
	}

	switch pk := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		alg = "ECDSA"
		switch pk.Curve {
		case elliptic.P256():
			bits = 256
			detail = "ECDSA P-256"
			risk = model.SeverityCritical
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_P256",
				Severity: model.SeverityCritical,
				Scope:    scope,
				Message:  "Public key uses ECDSA P-256 (256-bit ECC flagged in NSA advisory; migrate to ML-DSA, or P-384/RSA-3072 stopgap)",
			})
		case elliptic.P384():
			bits = 384
			detail = "ECDSA P-384"
			risk = model.SeverityStopgap
			if policy.StrictPQC {
				risk = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_STOPGAP_P384",
				Severity: risk,
				Scope:    scope,
				Message:  "Public key uses ECDSA P-384 (classical ECC interim stopgap; not post-quantum)",
			})
		case elliptic.P521():
			bits = 521
			detail = "ECDSA P-521"
			risk = model.SeverityStopgap
			if policy.StrictPQC {
				risk = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_STOPGAP_P521",
				Severity: risk,
				Scope:    scope,
				Message:  "Public key uses ECDSA P-521 (classical ECC interim stopgap; not post-quantum)",
			})
		default:
			bits = pk.Curve.Params().BitSize
			detail = fmt.Sprintf("ECDSA %s (%d-bit)", pk.Curve.Params().Name, bits)
			risk = model.SeverityCritical
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_WEAK_ECC",
				Severity: model.SeverityCritical,
				Scope:    scope,
				Message:  fmt.Sprintf("Public key uses non-recommended elliptic curve %s", detail),
			})
		}
	case ed25519.PublicKey:
		alg = "Ed25519"
		bits = 256
		detail = "Ed25519"
		risk = model.SeverityCritical
		findings = append(findings, model.Finding{
			Code:     "CERT_PUBKEY_ED25519",
			Severity: model.SeverityCritical,
			Scope:    scope,
			Message:  "Public key uses Ed25519 (256-bit ECC flagged in NSA advisory; migrate to ML-DSA, or P-384/RSA-3072 stopgap)",
		})
	case *rsa.PublicKey:
		alg = "RSA"
		bits = pk.N.BitLen()
		detail = fmt.Sprintf("RSA-%d", bits)
		switch {
		case bits < 2048:
			risk = model.SeverityCritical
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_RSA_WEAK",
				Severity: model.SeverityCritical,
				Scope:    scope,
				Message:  fmt.Sprintf("Public key uses weak %s (< 2048 bits)", detail),
			})
		case bits < 3072:
			risk = model.SeverityWarn
			if policy.StrictPQC {
				risk = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_RSA_2048",
				Severity: risk,
				Scope:    scope,
				Message:  fmt.Sprintf("Public key uses %s (legacy stopgap; NSA recommends ML-DSA, or RSA-3072/P-384 interim)", detail),
			})
		default:
			risk = model.SeverityStopgap
			if policy.StrictPQC {
				risk = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_STOPGAP_RSA",
				Severity: risk,
				Scope:    scope,
				Message:  fmt.Sprintf("Public key uses %s (classical RSA interim stopgap; not post-quantum)", detail),
			})
		}
	default:
		alg = cert.PublicKeyAlgorithm.String()
		if paramOID.Equal(oidSecp256k1) || paramOID.Equal(oidBrainpoolP256) || paramOID.Equal(oidP256) || spkiOID.Equal(oidEd25519) {
			detail = fmt.Sprintf("%s (256-bit curve OID %s)", alg, paramOID.String())
			risk = model.SeverityCritical
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_256BIT_ECC",
				Severity: model.SeverityCritical,
				Scope:    scope,
				Message:  fmt.Sprintf("Public key uses 256-bit ECC (%s)", detail),
			})
		} else if cert.PublicKeyAlgorithm == x509.DSA {
			detail = "DSA (deprecated)"
			risk = model.SeverityCritical
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_DSA",
				Severity: model.SeverityCritical,
				Scope:    scope,
				Message:  "Public key uses deprecated DSA algorithm",
			})
		} else {
			detail = fmt.Sprintf("%s (OID %s)", alg, oidStr)
			risk = model.SeverityWarn
			findings = append(findings, model.Finding{
				Code:     "CERT_PUBKEY_UNKNOWN",
				Severity: model.SeverityWarn,
				Scope:    scope,
				Message:  fmt.Sprintf("Unrecognized public key algorithm %s", detail),
			})
		}
	}
	return alg, detail, bits, oidStr, risk, findings
}

func assessSignature(cert *x509.Certificate, scope, role string, policy Policy) (alg, oidStr string, risk model.Severity, findings []model.Finding) {
	sigOID := extractCertSigOID(cert.Raw)
	if sigOID != nil {
		oidStr = sigOID.String()
	}

	switch {
	case sigOID.Equal(oidMLDSA44):
		return "ML-DSA-44", oidStr, model.SeverityOK, nil
	case sigOID.Equal(oidMLDSA65):
		return "ML-DSA-65", oidStr, model.SeverityOK, nil
	case sigOID.Equal(oidMLDSA87):
		return "ML-DSA-87", oidStr, model.SeverityOK, nil
	case sigOID.Equal(oidEd448):
		sev := model.SeverityStopgap
		if policy.StrictPQC {
			sev = model.SeverityCritical
		}
		return "Ed448", oidStr, sev, []model.Finding{{
			Code:     "CERT_SIG_STOPGAP",
			Severity: sev,
			Scope:    scope,
			Message:  "Certificate signed with Ed448 (classical ECC; not post-quantum)",
		}}
	}

	alg = cert.SignatureAlgorithm.String()
	switch cert.SignatureAlgorithm {
	case x509.PureEd25519:
		risk = model.SeverityCritical
		findings = append(findings, model.Finding{
			Code:     "CERT_SIG_ED25519",
			Severity: model.SeverityCritical,
			Scope:    scope,
			Message:  "Certificate signature uses Ed25519 (256-bit ECC flagged in NSA advisory)",
		})
	case x509.ECDSAWithSHA256:
		// Note: ECDSA-SHA256 is commonly paired with P-256 issuers.
		// If this is a self-signed root with P-384, issuer key is checked separately;
		// for non-self-signed certs, flag ECDSA-SHA256 as warn/critical since issuer is very likely P-256.
		if cert.Subject.String() == cert.Issuer.String() {
			if pk, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && pk.Curve == elliptic.P384() {
				risk = model.SeverityStopgap
				if policy.StrictPQC {
					risk = model.SeverityCritical
				}
				return alg, oidStr, risk, nil
			}
		}
		risk = model.SeverityWarn
		if policy.StrictPQC {
			risk = model.SeverityCritical
		}
		findings = append(findings, model.Finding{
			Code:     "CERT_SIG_ECDSA_SHA256",
			Severity: risk,
			Scope:    scope,
			Message:  fmt.Sprintf("%s certificate signed with ECDSA-SHA256 (commonly P-256 issuer; verify issuer key strength)", role),
		})
	case x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		risk = model.SeverityStopgap
		if policy.StrictPQC {
			risk = model.SeverityCritical
		}
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		risk = model.SeverityStopgap
		if policy.StrictPQC {
			risk = model.SeverityCritical
		}
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.DSAWithSHA256, x509.ECDSAWithSHA1:
		risk = model.SeverityCritical
		findings = append(findings, model.Finding{
			Code:     "CERT_SIG_DEPRECATED",
			Severity: model.SeverityCritical,
			Scope:    scope,
			Message:  fmt.Sprintf("Certificate uses deprecated signature algorithm %s", alg),
		})
	default:
		risk = model.SeverityWarn
		findings = append(findings, model.Finding{
			Code:     "CERT_SIG_UNKNOWN",
			Severity: model.SeverityWarn,
			Scope:    scope,
			Message:  fmt.Sprintf("Unrecognized signature algorithm %s (OID %s)", alg, oidStr),
		})
	}
	return alg, oidStr, risk, findings
}

// AssessDNSSECAlgorithm classifies an IANA DNSSEC algorithm number.
func AssessDNSSECAlgorithm(recordType string, alg uint8) model.DNSSECAlgInfo {
	info := model.DNSSECAlgInfo{
		RecordType: recordType,
		AlgNumber:  alg,
	}
	switch alg {
	case 5:
		info.AlgName = "RSASHA1"
		info.Risk = model.SeverityCritical
		info.Detail = "deprecated SHA-1 RSA DNSSEC algorithm"
	case 7:
		info.AlgName = "RSASHA1-NSEC3-SHA1"
		info.Risk = model.SeverityCritical
		info.Detail = "deprecated SHA-1 RSA DNSSEC algorithm"
	case 8:
		info.AlgName = "RSASHA256"
		info.Risk = model.SeverityStopgap
		info.Detail = "classical RSA DNSSEC algorithm (not post-quantum)"
	case 10:
		info.AlgName = "RSASHA512"
		info.Risk = model.SeverityStopgap
		info.Detail = "classical RSA DNSSEC algorithm (not post-quantum)"
	case 13:
		info.AlgName = "ECDSAP256SHA256"
		info.Risk = model.SeverityCritical
		info.Detail = "256-bit ECC (P-256) DNSSEC algorithm — flagged per NSA advisory; do not rely solely on DNSSEC"
	case 14:
		info.AlgName = "ECDSAP384SHA384"
		info.Risk = model.SeverityStopgap
		info.Detail = "classical P-384 ECC DNSSEC stopgap (not post-quantum)"
	case 15:
		info.AlgName = "ED25519"
		info.Risk = model.SeverityCritical
		info.Detail = "256-bit ECC (Ed25519) DNSSEC algorithm — flagged per NSA advisory; do not rely solely on DNSSEC"
	case 16:
		info.AlgName = "ED448"
		info.Risk = model.SeverityStopgap
		info.Detail = "classical Ed448 ECC DNSSEC stopgap (not post-quantum)"
	default:
		info.AlgName = fmt.Sprintf("ALG-%d", alg)
		info.Risk = model.SeverityInfo
		info.Detail = "other/unclassified DNSSEC algorithm"
	}
	return info
}

// ParseEmbeddedSCTs extracts RFC 6962 SignedCertificateTimestamps from X.509 extension 1.3.6.1.4.1.11129.2.4.2.
func ParseEmbeddedSCTs(cert *x509.Certificate) []model.SCTInfo {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSCTExtension) {
			continue
		}
		var rawList []byte
		if _, err := asn1.Unmarshal(ext.Value, &rawList); err != nil {
			return nil
		}
		return parseSCTList(rawList, "x509-extension")
	}
	return nil
}

// ParseHandshakeSCTs parses raw TLS SignedCertificateTimestamps from ConnectionState.
func ParseHandshakeSCTs(rawSCTs [][]byte) []model.SCTInfo {
	var out []model.SCTInfo
	for _, raw := range rawSCTs {
		if sct, ok := parseSingleSCT(raw, "tls-handshake"); ok {
			out = append(out, sct)
		}
	}
	return out
}

func parseSCTList(data []byte, source string) []model.SCTInfo {
	if len(data) < 2 {
		return nil
	}
	totalLen := int(binary.BigEndian.Uint16(data[:2]))
	if totalLen+2 > len(data) {
		return nil
	}
	pos := 2
	end := 2 + totalLen
	var out []model.SCTInfo
	for pos+2 <= end {
		itemLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2
		if pos+itemLen > end {
			break
		}
		if sct, ok := parseSingleSCT(data[pos:pos+itemLen], source); ok {
			out = append(out, sct)
		}
		pos += itemLen
	}
	return out
}

func parseSingleSCT(b []byte, source string) (model.SCTInfo, bool) {
	// RFC 6962 v1 SCT: 1B version + 32B logID + 8B timestamp + 2B extLen + ext + 1B hash + 1B sig + 2B sigLen + sig
	if len(b) < 43 {
		return model.SCTInfo{}, false
	}
	version := b[0]
	logID := hex.EncodeToString(b[1:33])
	tsMillis := binary.BigEndian.Uint64(b[33:41])
	extLen := int(binary.BigEndian.Uint16(b[41:43]))
	sigOff := 43 + extLen
	hashAlg := "unknown"
	sigAlg := "unknown"
	if sigOff+2 <= len(b) {
		hashAlg = tlsHashName(b[sigOff])
		sigAlg = tlsSigName(b[sigOff+1])
	}
	return model.SCTInfo{
		Source:    source,
		Version:   version,
		LogID:     logID,
		Timestamp: time.UnixMilli(int64(tsMillis)).UTC(),
		HashAlg:   hashAlg,
		SigAlg:    sigAlg,
	}, true
}

func tlsHashName(b byte) string {
	switch b {
	case 1:
		return "MD5"
	case 2:
		return "SHA1"
	case 3:
		return "SHA224"
	case 4:
		return "SHA256"
	case 5:
		return "SHA384"
	case 6:
		return "SHA512"
	default:
		return fmt.Sprintf("0x%02x", b)
	}
}

func tlsSigName(b byte) string {
	switch b {
	case 1:
		return "RSA"
	case 2:
		return "DSA"
	case 3:
		return "ECDSA"
	default:
		return fmt.Sprintf("0x%02x", b)
	}
}

func formatKeyUsage(ku x509.KeyUsage) []string {
	var out []string
	pairs := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	for _, p := range pairs {
		if ku&p.bit != 0 {
			out = append(out, p.name)
		}
	}
	return out
}

func formatExtKeyUsage(ekus []x509.ExtKeyUsage) []string {
	var out []string
	for _, e := range ekus {
		switch e {
		case x509.ExtKeyUsageAny:
			out = append(out, "Any")
		case x509.ExtKeyUsageServerAuth:
			out = append(out, "ServerAuth")
		case x509.ExtKeyUsageClientAuth:
			out = append(out, "ClientAuth")
		case x509.ExtKeyUsageCodeSigning:
			out = append(out, "CodeSigning")
		case x509.ExtKeyUsageEmailProtection:
			out = append(out, "EmailProtection")
		case x509.ExtKeyUsageOCSPSigning:
			out = append(out, "OCSPSigning")
		case x509.ExtKeyUsageTimeStamping:
			out = append(out, "TimeStamping")
		default:
			out = append(out, fmt.Sprintf("EKU(%d)", int(e)))
		}
	}
	return out
}
