package main

import (
	"bytes"
	"strings"
	"testing"
)

func buildTestDnsQuery(domain string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes()
}

func buildTestDnsReply(query []byte, ip [4]byte) []byte {
	resp := make([]byte, len(query))
	copy(resp, query)
	resp[2] = 0x81
	resp[3] = 0x80
	resp[7] = 1
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04)
	resp = append(resp, ip[0], ip[1], ip[2], ip[3])
	return resp
}

func TestIsSinkholeDnsReply(t *testing.T) {
	pubQ := buildTestDnsQuery("de1.provider.invalid")
	if !isSinkholeDnsReply(pubQ, buildTestDnsReply(pubQ, [4]byte{127, 0, 0, 1})) {
		t.Fatal("expected 127.0.0.1 for public FQDN to be flagged as sinkhole")
	}
	if !isSinkholeDnsReply(pubQ, buildTestDnsReply(pubQ, [4]byte{100, 64, 1, 2})) {
		t.Fatal("expected CGNAT 100.64.1.2 for public FQDN to be flagged as sinkhole")
	}
	if !isSinkholeDnsReply(pubQ, buildTestDnsReply(pubQ, [4]byte{10, 0, 0, 1})) {
		t.Fatal("expected 10.0.0.1 for public FQDN to be flagged as sinkhole")
	}
	if isSinkholeDnsReply(pubQ, buildTestDnsReply(pubQ, [4]byte{104, 16, 132, 229})) {
		t.Fatal("expected public IPv4 not to be flagged as sinkhole")
	}

	lanQ := buildTestDnsQuery("printer.local")
	if isSinkholeDnsReply(lanQ, buildTestDnsReply(lanQ, [4]byte{192, 168, 1, 50})) {
		t.Fatal("expected .local private IPv4 NOT to be treated as sinkhole")
	}
}
