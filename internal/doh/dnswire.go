package doh

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

const (
	TypeA      uint16 = 1
	TypeAAAA   uint16 = 28
	TypeOPT    uint16 = 41
	TypeRRSIG  uint16 = 46
	TypeDNSKEY uint16 = 48

	ClassIN uint16 = 1
)

// DNSMessage represents a decoded DNS response message.
type DNSMessage struct {
	ID         uint16
	Flags      uint16
	Rcode      uint8
	AD         bool
	Answers    []DNSRecord
	Authority  []DNSRecord
	Additional []DNSRecord
}

// DNSRecord represents a parsed DNS resource record.
type DNSRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
}

// EncodeQuery builds an RFC 1035 DNS wire-format query with optional EDNS0 DO=1.
func EncodeQuery(id uint16, name string, qtype uint16, dnssecOK bool) ([]byte, error) {
	qname, err := encodeDomainName(name)
	if err != nil {
		return nil, err
	}

	arCount := uint16(0)
	if dnssecOK {
		arCount = 1
	}

	buf := make([]byte, 12, 12+len(qname)+4+11)
	binary.BigEndian.PutUint16(buf[0:2], id)
	// RD=1 (0x0100), AD=1 (0x0020) when dnssecOK
	flags := uint16(0x0100)
	if dnssecOK {
		flags |= 0x0020
	}
	binary.BigEndian.PutUint16(buf[2:4], flags)
	binary.BigEndian.PutUint16(buf[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(buf[6:8], 0)
	binary.BigEndian.PutUint16(buf[8:10], 0)
	binary.BigEndian.PutUint16(buf[10:12], arCount)

	buf = append(buf, qname...)
	var qtail [4]byte
	binary.BigEndian.PutUint16(qtail[0:2], qtype)
	binary.BigEndian.PutUint16(qtail[2:4], ClassIN)
	buf = append(buf, qtail[:]...)

	if dnssecOK {
		// EDNS0 OPT pseudo-RR: root name (0x00), TYPE=41, UDP payload=1232, extRcode=0, version=0, DO=0x8000, rdlen=0
		var opt [11]byte
		opt[0] = 0
		binary.BigEndian.PutUint16(opt[1:3], TypeOPT)
		binary.BigEndian.PutUint16(opt[3:5], 1232)
		binary.BigEndian.PutUint16(opt[7:9], 0x8000) // DO bit
		binary.BigEndian.PutUint16(opt[9:11], 0)
		buf = append(buf, opt[:]...)
	}
	return buf, nil
}

func encodeDomainName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if trimmed == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(trimmed, ".")
	out := make([]byte, 0, len(trimmed)+2)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", label, name)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out, nil
}

// DecodeResponse parses an RFC 1035 DNS wire-format response.
func DecodeResponse(msg []byte) (*DNSMessage, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("dns response too short (%d bytes)", len(msg))
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))

	res := &DNSMessage{
		ID:    id,
		Flags: flags,
		Rcode: uint8(flags & 0x000f),
		AD:    (flags & 0x0020) != 0,
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		var err error
		_, off, err = decodeName(msg, off)
		if err != nil {
			return nil, fmt.Errorf("question %d: %w", i, err)
		}
		if off+4 > len(msg) {
			return nil, fmt.Errorf("truncated question %d", i)
		}
		off += 4
	}

	var err error
	res.Answers, off, err = decodeRecords(msg, off, anCount)
	if err != nil {
		return nil, fmt.Errorf("answers: %w", err)
	}
	res.Authority, off, err = decodeRecords(msg, off, nsCount)
	if err != nil {
		return nil, fmt.Errorf("authority: %w", err)
	}
	res.Additional, _, err = decodeRecords(msg, off, arCount)
	if err != nil {
		return nil, fmt.Errorf("additional: %w", err)
	}

	return res, nil
}

func decodeRecords(msg []byte, off, count int) ([]DNSRecord, int, error) {
	out := make([]DNSRecord, 0, count)
	for i := 0; i < count; i++ {
		name, nextOff, err := decodeName(msg, off)
		if err != nil {
			return nil, off, err
		}
		off = nextOff
		if off+10 > len(msg) {
			return nil, off, fmt.Errorf("truncated RR header")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, off, fmt.Errorf("truncated RR rdata")
		}
		rdata := make([]byte, rdlen)
		copy(rdata, msg[off:off+rdlen])
		off += rdlen
		out = append(out, DNSRecord{
			Name:  name,
			Type:  rtype,
			Class: rclass,
			TTL:   ttl,
			RData: rdata,
		})
	}
	return out, off, nil
}

func decodeName(msg []byte, off int) (string, int, error) {
	var labels []string
	visited := 0
	origOff := off
	jumped := false

	for {
		if off >= len(msg) {
			return "", origOff, fmt.Errorf("name offset out of range")
		}
		visited++
		if visited > 128 {
			return "", origOff, fmt.Errorf("DNS compression pointer loop")
		}
		length := int(msg[off])
		if length == 0 {
			off++
			if !jumped {
				origOff = off
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", origOff, fmt.Errorf("truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if !jumped {
				origOff = off + 2
				jumped = true
			}
			off = ptr
			continue
		}
		if length&0xc0 != 0 {
			return "", origOff, fmt.Errorf("unsupported label type 0x%02x", length)
		}
		off++
		if off+length > len(msg) {
			return "", origOff, fmt.Errorf("truncated label")
		}
		labels = append(labels, string(msg[off:off+length]))
		off += length
		if !jumped {
			origOff = off
		}
	}
	return strings.Join(labels, "."), origOff, nil
}

// ParseIPFromRecord extracts an IP string from an A or AAAA record.
func ParseIPFromRecord(rec DNSRecord) (string, bool) {
	switch rec.Type {
	case TypeA:
		if len(rec.RData) == 4 {
			return net.IP(rec.RData).String(), true
		}
	case TypeAAAA:
		if len(rec.RData) == 16 {
			return net.IP(rec.RData).String(), true
		}
	}
	return "", false
}

// ParseRRSIGAlgorithm returns the DNSSEC algorithm byte from an RRSIG record (offset 2).
func ParseRRSIGAlgorithm(rec DNSRecord) (uint8, bool) {
	if rec.Type == TypeRRSIG && len(rec.RData) >= 18 {
		return rec.RData[2], true
	}
	return 0, false
}

// ParseDNSKEYAlgorithm returns the DNSSEC algorithm byte from a DNSKEY record (offset 3).
func ParseDNSKEYAlgorithm(rec DNSRecord) (uint8, bool) {
	if rec.Type == TypeDNSKEY && len(rec.RData) >= 4 {
		return rec.RData[3], true
	}
	return 0, false
}
