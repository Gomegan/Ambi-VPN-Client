package main

/*
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <android/log.h>
#include <android/multinetwork.h>

#cgo LDFLAGS: -llog -landroid

static int bind_fd_to_net(uint64_t net_handle, int fd) {
	if (net_handle == 0) return 0;
	return android_setsocknetwork((net_handle_t)net_handle, fd);
}

static char* jbytes_to_buf(JNIEnv *env, jbyteArray arr, int *out_len) {
	*out_len = 0;
	if (arr == NULL) return NULL;
	jsize n = (*env)->GetArrayLength(env, arr);
	if (n <= 0) return NULL;
	char *buf = (char*)malloc((size_t)n);
	if (buf == NULL) return NULL;
	(*env)->GetByteArrayRegion(env, arr, 0, n, (jbyte*)buf);
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		free(buf);
		return NULL;
	}
	*out_len = (int)n;
	return buf;
}

static jbyteArray bytes_to_jbytes(JNIEnv *env, const char *data, int len) {
	if (len < 0) len = 0;
	jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
	if (arr == NULL) {
		if ((*env)->ExceptionCheck(env)) {
			(*env)->ExceptionClear(env);
		}
		return NULL;
	}
	if (len > 0 && data != NULL) {
		(*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte*)data);
		if ((*env)->ExceptionCheck(env)) {
			(*env)->ExceptionClear(env);
			return NULL;
		}
	}
	return arr;
}

static void log_android(int prio, const char *msg) {
	__android_log_print(prio, "AMBI_XRAY", "%s", msg ? msg : "");
}
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/core"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
	_ "golang.org/x/crypto/x509roots/fallback"
)

const maxXrayLogBytes int64 = 2 * 1024 * 1024

var (
	opMu               sync.Mutex
	xrayMu             sync.Mutex
	xrayInstance       *core.Instance
	dnsMu              sync.RWMutex
	activeDnsList      = []string{"77.88.8.8", "8.8.8.8", "1.1.1.1"}
	activeNetHandle    uint64
	lastDohSummary     = "не проверялся"
	lastRawCfgJson     = ""
	lastPatchedCfgJson = ""
	lastLogPath        = ""
	handoffGen         uint64
)

var unexpectedSinkholeCidrs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

type dohEndpoint struct {
	Label     string
	URL       string
	IsRussian bool
}

var defaultDohEndpoints = []dohEndpoint{
	{Label: "cf", URL: "https+local://1.1.1.1/dns-query", IsRussian: false},
	{Label: "google", URL: "https+local://8.8.8.8/dns-query", IsRussian: false},
	{Label: "quad9", URL: "https+local://9.9.9.9/dns-query", IsRussian: false},
	{Label: "yandex", URL: "https+local://77.88.8.8/dns-query", IsRussian: true},
	{Label: "yandex2", URL: "https+local://77.88.8.1/dns-query", IsRussian: true},
}

var (
	reAnsiEsc      = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	reProxyUri     = regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ss|shadowsocks|hysteria2|hy2|tuic|anytls|socks5|socks)://[^\s"'<>]+`)
	reAuthHeader   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[^\s"',;\}]+`)
	reSecretKv     = regexp.MustCompile(`(?i)\b(password|pass|passwd|username|user|secret|token|auth|uuid|pbk|sid|key)(["']?\s*[:=]\s*)(?:"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|\[[^\]]*\]|[^\s,;}\])&]+)`)
	reUuidVal      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

func sanitizeLogLine(line string) string {
	s := reAnsiEsc.ReplaceAllString(line, "")
	s = reProxyUri.ReplaceAllString(s, "[REDACTED_PROXY_URI]")
	s = reAuthHeader.ReplaceAllString(s, "$1 [REDACTED]")
	s = reSecretKv.ReplaceAllString(s, "$1$2[REDACTED]")
	s = reUuidVal.ReplaceAllString(s, "[REDACTED_UUID]")
	return s
}

func logAndroid(prio int, msg string) {
	c := C.CString(sanitizeLogLine(msg))
	C.log_android(C.int(prio), c)
	C.free(unsafe.Pointer(c))
}

func getActiveNetHandle() uint64 {
	dnsMu.RLock()
	h := activeNetHandle
	dnsMu.RUnlock()
	return h
}

func isLoopbackTarget(address string) bool {
	host := strings.TrimSpace(address)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}

func bindNonLoopbackControl(_, address string, c syscall.RawConn) error {
	if isLoopbackTarget(address) {
		return nil
	}
	nh := getActiveNetHandle()
	if nh == 0 {
		return nil
	}
	_ = c.Control(func(fd uintptr) {
		_ = C.bind_fd_to_net(C.uint64_t(nh), C.int(fd))
	})
	return nil
}

func init() {
	if os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
	}
	_ = internet.RegisterDialerController(bindNonLoopbackControl)
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			servers := getActiveDnsList()
			dialProto := "udp"
			if strings.HasPrefix(network, "tcp") {
				dialProto = "tcp"
			}
			var lastErr error
			for _, host := range servers {
				dialCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
				d := &net.Dialer{
					Timeout: 1200 * time.Millisecond,
					Control: bindNonLoopbackControl,
				}
				conn, err := d.DialContext(dialCtx, dialProto, net.JoinHostPort(host, "53"))
				cancel()
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("no DNS servers available")
		},
	}
}

func goBytesString(env *C.JNIEnv, arr C.jbyteArray) string {
	var n C.int
	p := C.jbytes_to_buf(env, arr, &n)
	if p == nil || n <= 0 {
		return ""
	}
	defer C.free(unsafe.Pointer(p))
	return C.GoStringN(p, n)
}

func jBytesString(env *C.JNIEnv, s string) C.jbyteArray {
	if len(s) == 0 {
		return C.bytes_to_jbytes(env, nil, 0)
	}
	b := []byte(s)
	return C.bytes_to_jbytes(env, (*C.char)(unsafe.Pointer(&b[0])), C.int(len(b)))
}

func parseDnsList(csv string) []string {
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	add := func(raw string) {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
			return
		}
		s := ip.String()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, part := range strings.Split(csv, ",") {
		add(part)
	}
	for _, fb := range []string{"77.88.8.8", "8.8.8.8", "1.1.1.1"} {
		add(fb)
	}
	return out
}

func getActiveDnsList() []string {
	dnsMu.RLock()
	out := make([]string, len(activeDnsList))
	copy(out, activeDnsList)
	dnsMu.RUnlock()
	if len(out) == 0 {
		return []string{"77.88.8.8", "8.8.8.8", "1.1.1.1"}
	}
	return out
}

func applyAndroidResolver(fallbackDnsCsv string, netHandle uint64) []string {
	list := parseDnsList(fallbackDnsCsv)
	dnsMu.Lock()
	activeDnsList = list
	activeNetHandle = netHandle
	dnsMu.Unlock()
	return list
}

func buildDnsAQuery(domain string) []byte {
	var buf bytes.Buffer
	// Header: ID=0x1234, Flags=0x0100 (RD=1), QDCOUNT=1
	buf.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	// QTYPE=A (1), QCLASS=IN (1)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes()
}

func skipDnsName(pkt []byte, offset int) (int, bool) {
	n := len(pkt)
	for jumps := 0; jumps < 32; jumps++ {
		if offset >= n {
			return 0, false
		}
		l := int(pkt[offset])
		if l == 0 {
			return offset + 1, true
		}
		if (l & 0xC0) == 0xC0 {
			if offset+1 >= n {
				return 0, false
			}
			return offset + 2, true
		}
		if (l & 0xC0) != 0 {
			return 0, false
		}
		offset += 1 + l
	}
	return 0, false
}

func isNonSinkholePublicIPv4(raw [4]byte) bool {
	addr := netip.AddrFrom4(raw)
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return false
	}
	// Reject CGNAT 100.64.0.0/10 used by ISP sinkholes
	if raw[0] == 100 && raw[1] >= 64 && raw[1] <= 127 {
		return false
	}
	return true
}

func hasValidPublicIPv4Answer(pkt []byte) bool {
	if len(pkt) < 12 {
		return false
	}
	if (pkt[3] & 0x0F) != 0 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	if an == 0 {
		return false
	}
	off := 12
	for i := 0; i < qd; i++ {
		nextOff, ok := skipDnsName(pkt, off)
		if !ok || nextOff+4 > len(pkt) {
			return false
		}
		off = nextOff + 4
	}
	for i := 0; i < an; i++ {
		nextOff, ok := skipDnsName(pkt, off)
		if !ok || nextOff+10 > len(pkt) {
			return false
		}
		rrType := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(pkt[nextOff+2 : nextOff+4])
		rdLen := int(binary.BigEndian.Uint16(pkt[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		if rdataOff+rdLen > len(pkt) {
			return false
		}
		if rrType == 1 && rrClass == 1 && rdLen == 4 {
			var ip4 [4]byte
			copy(ip4[:], pkt[rdataOff:rdataOff+4])
			if isNonSinkholePublicIPv4(ip4) {
				return true
			}
		}
		off = rdataOff + rdLen
	}
	return false
}

func dohLookupA(ctx context.Context, rawUrl string, domain string, netHandle uint64) (time.Duration, error) {
	httpUrl := strings.Replace(rawUrl, "https+local://", "https://", 1)
	queryPkt := buildDnsAQuery(domain)
	dialer := &net.Dialer{
		Timeout: 1800 * time.Millisecond,
		Control: func(_, address string, c syscall.RawConn) error {
			if netHandle == 0 || isLoopbackTarget(address) {
				return nil
			}
			_ = c.Control(func(fd uintptr) {
				_ = C.bind_fd_to_net(C.uint64_t(netHandle), C.int(fd))
			})
			return nil
		},
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   1800 * time.Millisecond,
		ResponseHeaderTimeout: 2000 * time.Millisecond,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, httpUrl, bytes.NewReader(queryPkt))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, err
	}
	if !hasValidPublicIPv4Answer(body) {
		return 0, errors.New("invalid or sinkholed DNS answer")
	}
	return time.Since(start), nil
}

type dohProbeItem struct {
	ep    dohEndpoint
	idx   int
	ok    bool
	rttMs int64
	note  string
}

func orderDohResults(items []dohProbeItem) ([]dohProbeItem, string) {
	sorted := make([]dohProbeItem, len(items))
	copy(sorted, items)
	// Prefer working foreign DoH by RTT first (to avoid sending foreign VPN server domains to RU
	// resolvers when foreign DoH works), then working RU DoH by RTT, then failed endpoints last.
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].ok != sorted[j].ok {
			return sorted[i].ok
		}
		if sorted[i].ok {
			if sorted[i].ep.IsRussian != sorted[j].ep.IsRussian {
				return !sorted[i].ep.IsRussian
			}
			if sorted[i].rttMs != sorted[j].rttMs {
				return sorted[i].rttMs < sorted[j].rttMs
			}
		}
		return sorted[i].idx < sorted[j].idx
	})
	parts := make([]string, 0, len(sorted))
	for _, it := range sorted {
		parts = append(parts, fmt.Sprintf("%s:%s", it.ep.Label, it.note))
	}
	return sorted, strings.Join(parts, ", ")
}

func probeDoH(netHandle uint64) ([]dohProbeItem, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()

	items := make([]dohProbeItem, len(defaultDohEndpoints))
	var wg sync.WaitGroup
	for i, ep := range defaultDohEndpoints {
		wg.Add(1)
		go func(idx int, cand dohEndpoint) {
			defer wg.Done()
			rtt, err := dohLookupA(ctx, cand.URL, "cp.cloudflare.com", netHandle)
			if err == nil {
				ms := rtt.Milliseconds()
				if ms < 1 {
					ms = 1
				}
				items[idx] = dohProbeItem{
					ep:    cand,
					idx:   idx,
					ok:    true,
					rttMs: ms,
					note:  fmt.Sprintf("%dms", ms),
				}
			} else {
				note := "fail"
				if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
					note = "timeout"
				}
				items[idx] = dohProbeItem{
					ep:   cand,
					idx:  idx,
					ok:   false,
					note: note,
				}
			}
		}(i, ep)
	}
	wg.Wait()

	ordered, summary := orderDohResults(items)
	dnsMu.Lock()
	lastDohSummary = summary
	dnsMu.Unlock()

	logAndroid(4, "[DoH probe] "+summary)
	return ordered, summary
}

func buildXrayDnsServers(dnsList []string, orderedDoh []dohProbeItem) []map[string]any {
	seen := make(map[string]struct{}, 12)
	servers := make([]map[string]any, 0, 12)

	addDoh := func(ep dohEndpoint) {
		if _, ok := seen[ep.URL]; ok {
			return
		}
		seen[ep.URL] = struct{}{}
		servers = append(servers, map[string]any{
			"address":       ep.URL,
			"timeoutMs":     1200,
			"unexpectedIPs": unexpectedSinkholeCidrs,
		})
	}

	if len(orderedDoh) == 0 {
		for _, ep := range defaultDohEndpoints {
			addDoh(ep)
		}
	} else {
		for _, it := range orderedDoh {
			if it.ok {
				addDoh(it.ep)
			}
		}
	}

	// Plain UDP fallback (avoid unsupported udp+local:// and carrier-blocked tcp+local://);
	// routed outbounds via routing rule `inboundTag: ["dns-internal"] -> "direct"` bound to physical net.
	addUdpFallback := func(ipStr string) {
		key := "udp:" + ipStr + ":53"
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		servers = append(servers, map[string]any{
			"address":       ipStr,
			"port":          53,
			"timeoutMs":     1200,
			"unexpectedIPs": unexpectedSinkholeCidrs,
		})
	}

	// Prefer carrier/domestic UDP:53 before 8.8.8.8/1.1.1.1 unless explicitly configured first,
	// while keeping 8.8.8.8/1.1.1.1 (guarded by unexpectedIPs) instead of dropping them unconditionally.
	var foreignUdpFallback []string
	for idx, raw := range dnsList {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !ip.Is4() {
			continue
		}
		s := ip.String()
		if (s == "8.8.8.8" || s == "1.1.1.1") && idx > 0 {
			foreignUdpFallback = append(foreignUdpFallback, s)
			continue
		}
		addUdpFallback(s)
	}
	addUdpFallback("77.88.8.8")
	for _, s := range foreignUdpFallback {
		addUdpFallback(s)
	}

	// Keep failed DoH entries at the very tail after UDP fallbacks in case DoH recovers mid-session.
	for _, it := range orderedDoh {
		if !it.ok {
			addDoh(it.ep)
		}
	}
	return servers
}

func injectRuntimeOverrides(cfgJson string, logPath string, dnsList []string, orderedDoh []dohProbeItem, truncateLog bool) string {
	cleanPath := strings.TrimSpace(logPath)
	if cleanPath != "" {
		if truncateLog {
			if f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
				_ = f.Close()
			}
		} else if fi, err := os.Stat(cleanPath); err == nil && fi.Size() >= maxXrayLogBytes {
			_ = os.Rename(cleanPath, cleanPath+".old")
		}
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(cfgJson), &root); err != nil {
		return cfgJson
	}
	logMap, ok := root["log"].(map[string]any)
	if !ok || logMap == nil {
		logMap = make(map[string]any)
	}
	if cleanPath != "" {
		logMap["error"] = cleanPath
	}
	logMap["loglevel"] = "warning"
	logMap["access"] = "none"
	root["log"] = logMap

	dnsMap, ok := root["dns"].(map[string]any)
	if !ok || dnsMap == nil {
		dnsMap = make(map[string]any)
	}
	dnsMap["tag"] = "dns-internal"
	dnsMap["queryStrategy"] = "UseIPv4"
	dnsMap["disableCache"] = false
	dnsMap["serveStale"] = true
	dnsMap["serveExpiredTTL"] = 86400
	dnsMap["enableParallelQuery"] = false
	dnsMap["servers"] = buildXrayDnsServers(dnsList, orderedDoh)
	root["dns"] = dnsMap

	// Ensure dns-internal UDP queries always exit via direct freedom outbound (not Xray proxy outbounds).
	routingMap, ok := root["routing"].(map[string]any)
	if !ok || routingMap == nil {
		routingMap = make(map[string]any)
	}
	rawRules, _ := routingMap["rules"].([]any)
	hasDnsDirectRule := false
	for _, r := range rawRules {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if tags, ok := rm["inboundTag"].([]any); ok {
			for _, t := range tags {
				if t == "dns-internal" && rm["outboundTag"] == "direct" {
					hasDnsDirectRule = true
					break
				}
			}
		}
	}
	if !hasDnsDirectRule {
		dnsRule := map[string]any{
			"type":        "field",
			"inboundTag":  []string{"dns-internal"},
			"outboundTag": "direct",
		}
		routingMap["rules"] = append([]any{dnsRule}, rawRules...)
		root["routing"] = routingMap
	}

	encoded, err := json.Marshal(root)
	if err != nil {
		return cfgJson
	}
	return string(encoded)
}

func stopActiveXrayLocked() string {
	xrayMu.Lock()
	inst := xrayInstance
	xrayInstance = nil
	xrayMu.Unlock()

	if inst != nil {
		done := make(chan error, 1)
		go func(c *core.Instance) {
			done <- c.Close()
		}(inst)
		select {
		case err := <-done:
			debug.FreeOSMemory()
			if err != nil {
				return err.Error()
			}
			return ""
		case <-time.After(5000 * time.Millisecond):
			logAndroid(5, "inst.Close timed out after 5s")
			debug.FreeOSMemory()
			return "xray close timeout"
		}
	}
	debug.FreeOSMemory()
	return ""
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeStartBytes
func Java_com_ambi_vpn_engine_NativeXray_nativeStartBytes(
	env *C.JNIEnv,
	clazz C.jclass,
	jConfigJson C.jbyteArray,
	jLogPath C.jbyteArray,
	jFallbackDns C.jbyteArray,
	jNetHandle C.jlong,
) C.jbyteArray {
	opMu.Lock()
	defer opMu.Unlock()

	cfgJson := goBytesString(env, jConfigJson)
	logPath := goBytesString(env, jLogPath)
	fallbackDns := goBytesString(env, jFallbackDns)
	var netHandle uint64
	if jNetHandle > 0 {
		netHandle = uint64(jNetHandle)
	}

	if stopErr := stopActiveXrayLocked(); stopErr == "xray close timeout" {
		logAndroid(6, "nativeStart aborted: previous Xray instance timed out closing")
		return jBytesString(env, stopErr)
	}
	dnsList := applyAndroidResolver(fallbackDns, netHandle)
	orderedDoh, _ := probeDoH(netHandle)
	patchedCfg := injectRuntimeOverrides(cfgJson, logPath, dnsList, orderedDoh, true)

	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(patchedCfg))
	if err != nil {
		logAndroid(6, "LoadJSONConfig failed: "+err.Error())
		return jBytesString(env, err.Error())
	}

	inst, err := core.New(cfg)
	if err != nil {
		logAndroid(6, "core.New failed: "+err.Error())
		return jBytesString(env, err.Error())
	}

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		logAndroid(6, "inst.Start failed: "+err.Error())
		return jBytesString(env, err.Error())
	}

	xrayMu.Lock()
	xrayInstance = inst
	xrayMu.Unlock()

	dnsMu.Lock()
	lastRawCfgJson = cfgJson
	lastPatchedCfgJson = patchedCfg
	lastLogPath = logPath
	handoffGen++
	dnsMu.Unlock()

	return jBytesString(env, "")
}

func reloadXrayForNetworkHandoff(gen uint64, netHandle uint64) {
	// Debounce rapid Wi-Fi <-> LTE transitions before probing and hot-reloading Xray.
	time.Sleep(500 * time.Millisecond)

	dnsMu.RLock()
	if handoffGen != gen || lastRawCfgJson == "" {
		dnsMu.RUnlock()
		return
	}
	dnsMu.RUnlock()

	orderedDoh, summary := probeDoH(netHandle)

	opMu.Lock()
	defer opMu.Unlock()

	dnsMu.RLock()
	if handoffGen != gen || lastRawCfgJson == "" {
		dnsMu.RUnlock()
		return
	}
	rawCfg := lastRawCfgJson
	prevPatchedCfg := lastPatchedCfgJson
	logPath := lastLogPath
	dnsList := make([]string, len(activeDnsList))
	copy(dnsList, activeDnsList)
	dnsMu.RUnlock()

	xrayMu.Lock()
	running := xrayInstance != nil
	xrayMu.Unlock()
	if !running {
		return
	}

	patchedCfg := injectRuntimeOverrides(rawCfg, logPath, dnsList, orderedDoh, false)
	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(patchedCfg))
	if err != nil {
		logAndroid(5, "[Network handoff] LoadJSONConfig failed: "+err.Error())
		return
	}
	newInst, err := core.New(cfg)
	if err != nil {
		logAndroid(5, "[Network handoff] core.New failed: "+err.Error())
		return
	}

	// Re-check generation before stopping the live instance so stale handoffs cannot bounce Xray.
	dnsMu.RLock()
	stillCurrent := handoffGen == gen
	dnsMu.RUnlock()
	if !stillCurrent {
		_ = newInst.Close()
		return
	}

	// Stop old instance first so the local SOCKS5 bridge port is released cleanly.
	// Abort reload on close timeout instead of starting a conflicting second instance on the same port.
	if stopErr := stopActiveXrayLocked(); stopErr == "xray close timeout" {
		_ = newInst.Close()
		logAndroid(6, "[Network handoff] aborted reload: previous Xray close timed out")
		return
	}
	if err := newInst.Start(); err != nil {
		_ = newInst.Close()
		logAndroid(6, "[Network handoff] newInst.Start failed, rolling back: "+err.Error())
		if prevPatchedCfg != "" {
			if rbCfg, rbErr := coreserial.LoadJSONConfig(strings.NewReader(prevPatchedCfg)); rbErr == nil {
				if rbInst, rbNewErr := core.New(rbCfg); rbNewErr == nil {
					if rbStartErr := rbInst.Start(); rbStartErr == nil {
						xrayMu.Lock()
						xrayInstance = rbInst
						xrayMu.Unlock()
						logAndroid(4, "[Network handoff] rollback instance restored")
					} else {
						_ = rbInst.Close()
					}
				}
			}
		}
		return
	}

	xrayMu.Lock()
	xrayInstance = newInst
	xrayMu.Unlock()

	dnsMu.Lock()
	lastPatchedCfgJson = patchedCfg
	dnsMu.Unlock()

	logAndroid(4, fmt.Sprintf("[Network handoff] Xray reloaded on netHandle=%d (%s)", netHandle, summary))
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeUpdateNetworkBytes
func Java_com_ambi_vpn_engine_NativeXray_nativeUpdateNetworkBytes(
	env *C.JNIEnv,
	clazz C.jclass,
	jDnsCsv C.jbyteArray,
	jNetHandle C.jlong,
) {
	var netHandle uint64
	if jNetHandle > 0 {
		netHandle = uint64(jNetHandle)
	}
	prevHandle := getActiveNetHandle()
	applyAndroidResolver(goBytesString(env, jDnsCsv), netHandle)
	if netHandle != 0 && netHandle != prevHandle {
		dnsMu.Lock()
		handoffGen++
		gen := handoffGen
		dnsMu.Unlock()
		go reloadXrayForNetworkHandoff(gen, netHandle)
	}
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeStopBytes
func Java_com_ambi_vpn_engine_NativeXray_nativeStopBytes(env *C.JNIEnv, clazz C.jclass) C.jbyteArray {
	opMu.Lock()
	defer opMu.Unlock()
	dnsMu.Lock()
	handoffGen++
	lastRawCfgJson = ""
	lastPatchedCfgJson = ""
	dnsMu.Unlock()
	return jBytesString(env, stopActiveXrayLocked())
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeIsRunning
func Java_com_ambi_vpn_engine_NativeXray_nativeIsRunning(env *C.JNIEnv, clazz C.jclass) C.jboolean {
	xrayMu.Lock()
	running := xrayInstance != nil
	xrayMu.Unlock()
	if running {
		return C.JNI_TRUE
	}
	return C.JNI_FALSE
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeVersionBytes
func Java_com_ambi_vpn_engine_NativeXray_nativeVersionBytes(env *C.JNIEnv, clazz C.jclass) C.jbyteArray {
	return jBytesString(env, core.Version())
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeGetDohSummaryBytes
func Java_com_ambi_vpn_engine_NativeXray_nativeGetDohSummaryBytes(env *C.JNIEnv, clazz C.jclass) C.jbyteArray {
	dnsMu.RLock()
	s := lastDohSummary
	dnsMu.RUnlock()
	return jBytesString(env, s)
}

func main() {}
