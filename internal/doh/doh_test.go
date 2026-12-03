package doh

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/patrickgwsmith/mainspring/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func buildMockDNSResponse(query []byte, aIPs []string, ad bool, rrsigAlg uint8) []byte {
	id := binary.BigEndian.Uint16(query[0:2])
	off := 12
	for off < len(query) && query[off] != 0 {
		off += 1 + int(query[off])
	}
	qEnd := off + 5
	qtype := binary.BigEndian.Uint16(query[off+1 : off+3])

	var answers []byte
	anCount := uint16(0)

	if qtype == TypeA {
		for _, ipStr := range aIPs {
			ip4 := net.ParseIP(ipStr).To4()
			if ip4 == nil {
				continue
			}
			rec := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}
			rec = append(rec, ip4...)
			answers = append(answers, rec...)
			anCount++
		}
		if rrsigAlg != 0 {
			rdata := make([]byte, 18)
			rdata[2] = rrsigAlg
			rec := []byte{0xc0, 0x0c, 0, byte(TypeRRSIG), 0, 1, 0, 0, 0, 60, 0, byte(len(rdata))}
			rec = append(rec, rdata...)
			answers = append(answers, rec...)
			anCount++
		}
	}

	flags := uint16(0x8180)
	if ad {
		flags |= 0x0020
	}
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], anCount)

	out := append(hdr, query[12:qEnd]...)
	out = append(out, answers...)
	return out
}

type mockEndpoint struct {
	ips      []string
	ad       bool
	rrsigAlg uint8
	fail     bool
}

func newMockDoHClient(endpoints map[string]mockEndpoint) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			ep, ok := endpoints[r.URL.String()]
			if !ok || ep.fail {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(bytes.NewBufferString("resolver error")),
					Header:     make(http.Header),
				}, nil
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			respBytes := buildMockDNSResponse(body, ep.ips, ep.ad, ep.rrsigAlg)
			hdr := make(http.Header)
			hdr.Set("Content-Type", "application/dns-message")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(respBytes)),
				Header:     hdr,
			}, nil
		}),
	}
}

func TestWireRoundTrip(t *testing.T) {
	q, err := EncodeQuery(0x1234, "example.com", TypeA, true)
	if err != nil {
		t.Fatal(err)
	}
	rawResp := buildMockDNSResponse(q, []string{"203.0.113.10", "203.0.113.11"}, true, 13)
	msg, err := DecodeResponse(rawResp)
	if err != nil {
		t.Fatal(err)
	}
	if !msg.AD || msg.ID != 0x1234 || len(msg.Answers) != 3 {
		t.Fatalf("unexpected decoded message: %+v", msg)
	}
	alg, ok := ParseRRSIGAlgorithm(msg.Answers[2])
	if !ok || alg != 13 {
		t.Fatalf("expected RRSIG alg 13, got %d ok=%v", alg, ok)
	}
}

func TestResolveAllAgreementAndDisagreement(t *testing.T) {
	client := newMockDoHClient(map[string]mockEndpoint{
		"https://r1.mock/dns-query": {ips: []string{"203.0.113.1"}, ad: true, rrsigAlg: 13},
		"https://r2.mock/dns-query": {ips: []string{"203.0.113.1"}, ad: true, rrsigAlg: 13},
		"https://r3.mock/dns-query": {ips: []string{"203.0.113.2"}, ad: true, rrsigAlg: 13},
		"https://f1.mock/dns-query": {fail: true},
		"https://f2.mock/dns-query": {fail: true},
	})

	// Exact match
	agree := ResolveAll(context.Background(), "example.com", Options{
		Resolvers: []ResolverSpec{
			{Name: "r1", Endpoint: "https://r1.mock/dns-query"},
			{Name: "r2", Endpoint: "https://r2.mock/dns-query"},
		},
		HTTPClient: client,
	})
	if !agree.QuorumMet || !agree.ExactMatch || agree.Disagreement {
		t.Fatalf("expected exact agreement, got %+v", agree)
	}
	foundDNSSEC := false
	for _, f := range agree.Findings {
		if f.Code == "DNSSEC_256BIT_ECC" {
			foundDNSSEC = true
		}
	}
	if !foundDNSSEC {
		t.Fatalf("expected DNSSEC_256BIT_ECC finding, got %+v", agree.Findings)
	}

	// Partial disagreement (2 vs 1)
	partial := ResolveAll(context.Background(), "example.com", Options{
		Resolvers: []ResolverSpec{
			{Name: "r1", Endpoint: "https://r1.mock/dns-query"},
			{Name: "r2", Endpoint: "https://r2.mock/dns-query"},
			{Name: "r3", Endpoint: "https://r3.mock/dns-query"},
		},
		HTTPClient: client,
	})
	if !partial.QuorumMet || partial.ExactMatch || !partial.Disagreement {
		t.Fatalf("expected quorum met with partial disagreement, got %+v", partial)
	}
	if len(partial.QuorumIPs) != 1 || partial.QuorumIPs[0] != "203.0.113.1" {
		t.Fatalf("unexpected quorum IPs: %+v", partial.QuorumIPs)
	}

	// Quorum failure (2 failing)
	unmet := ResolveAll(context.Background(), "example.com", Options{
		Resolvers: []ResolverSpec{
			{Name: "r1", Endpoint: "https://r1.mock/dns-query"},
			{Name: "f1", Endpoint: "https://f1.mock/dns-query"},
			{Name: "f2", Endpoint: "https://f2.mock/dns-query"},
		},
		HTTPClient: client,
	})
	if unmet.QuorumMet {
		t.Fatalf("expected quorum unmet, got %+v", unmet)
	}
}

func TestAnalyzeResolutionDoHTransportFindings(t *testing.T) {
	summary := model.ResolveSummary{
		QuorumRequired: 2,
		Resolvers: []model.ResolverResult{
			{Name: "cloudflare", AllIPs: []string{"192.0.2.1"}, DoHKeyExchange: "X25519MLKEM768", DoHPostQuantum: true},
			{Name: "quad9", AllIPs: []string{"192.0.2.1"}, DoHKeyExchange: "X25519"},
			{Name: "mock", AllIPs: []string{"192.0.2.1"}}, // no TLS observed: no finding
		},
	}
	analyzeResolution(&summary)

	if len(summary.TransportFindings) != 1 {
		t.Fatalf("want 1 transport finding, got %+v", summary.TransportFindings)
	}
	f := summary.TransportFindings[0]
	if f.Code != "DOH_KEX_NON_PQ" || f.Scope != "doh.quad9" || f.Severity != model.SeverityWarn {
		t.Fatalf("unexpected finding: %+v", f)
	}
	for _, f := range summary.Findings {
		if f.Code == "DOH_KEX_NON_PQ" {
			t.Fatalf("transport finding leaked into domain findings: %+v", f)
		}
	}
}
