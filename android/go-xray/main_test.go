package main

import (
	"encoding/json"
	"testing"
)

func TestOrderDohResultsAndBuildXrayDnsServers(t *testing.T) {
	items := []dohProbeItem{
		{ep: dohEndpoint{Label: "yandex", URL: "https+local://77.88.8.8/dns-query", IsRussian: true}, idx: 0, ok: true, rttMs: 12, note: "12ms"},
		{ep: dohEndpoint{Label: "google", URL: "https+local://8.8.8.8/dns-query", IsRussian: false}, idx: 1, ok: true, rttMs: 90, note: "90ms"},
		{ep: dohEndpoint{Label: "cf", URL: "https+local://1.1.1.1/dns-query", IsRussian: false}, idx: 2, ok: false, note: "timeout"},
		{ep: dohEndpoint{Label: "quad9", URL: "https+local://9.9.9.9/dns-query", IsRussian: false}, idx: 3, ok: true, rttMs: 55, note: "55ms"},
	}
	ordered, summary := orderDohResults(items)
	if summary == "" {
		t.Fatal("summary must not be empty")
	}
	if ordered[0].ep.Label != "quad9" || ordered[1].ep.Label != "google" || ordered[2].ep.Label != "yandex" || ordered[3].ep.Label != "cf" {
		t.Fatalf("unexpected DoH order: %+v", ordered)
	}

	servers := buildXrayDnsServers([]string{"10.0.0.53", "77.88.8.8"}, ordered)
	if len(servers) < 5 {
		t.Fatalf("expected working DoH + UDP + failed DoH, got %d", len(servers))
	}
	if servers[0]["address"] != "https+local://9.9.9.9/dns-query" {
		t.Fatalf("expected fastest working foreign DoH first, got %v", servers[0]["address"])
	}
	if servers[len(servers)-1]["address"] != "https+local://1.1.1.1/dns-query" {
		t.Fatalf("expected failed DoH at tail, got %v", servers[len(servers)-1]["address"])
	}

	patched := injectRuntimeOverrides(`{"inbounds":[],"outbounds":[],"routing":{"rules":[]}}`, "", []string{"77.88.8.8"}, ordered, false)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(patched), &parsed); err != nil {
		t.Fatalf("patched xray json invalid: %v", err)
	}
	dnsObj := parsed["dns"].(map[string]any)
	if dnsObj["tag"] != "dns-internal" {
		t.Fatalf("expected dns-internal tag, got %v", dnsObj["tag"])
	}
}
