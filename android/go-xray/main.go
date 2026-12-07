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

static const char* jstr_to_cstr(JNIEnv *env, jstring s) {
	if (s == NULL) return NULL;
	return (*env)->GetStringUTFChars(env, s, NULL);
}

static void release_cstr(JNIEnv *env, jstring s, const char *c) {
	if (s != NULL && c != NULL) {
		(*env)->ReleaseStringUTFChars(env, s, c);
	}
}

static jstring cstr_to_jstr(JNIEnv *env, const char *s) {
	return (*env)->NewStringUTF(env, s ? s : "");
}

static void log_android(int prio, const char *msg) {
	__android_log_print(prio, "AMBI_XRAY", "%s", msg ? msg : "");
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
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

var (
	xrayMu          sync.Mutex
	xrayInstance    *core.Instance
	dnsMu           sync.RWMutex
	activeDnsList   = []string{"77.88.8.8", "8.8.8.8", "1.1.1.1"}
	activeNetHandle uint64
)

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
			var lastErr error
			for _, host := range servers {
				dialCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				d := &net.Dialer{
					Timeout: 1500 * time.Millisecond,
					Control: bindNonLoopbackControl,
				}
				conn, err := d.DialContext(dialCtx, network, net.JoinHostPort(host, "53"))
				cancel()
				if err == nil {
					return conn, nil
				}
				lastErr = err
				if strings.HasPrefix(network, "udp") {
					tcpCtx, tcpCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
					connTcp, errTcp := d.DialContext(tcpCtx, "tcp", net.JoinHostPort(host, "53"))
					tcpCancel()
					if errTcp == nil {
						return connTcp, nil
					}
					lastErr = errTcp
				}
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("no DNS servers available")
		},
	}
}

func goString(env *C.JNIEnv, js C.jstring) string {
	c := C.jstr_to_cstr(env, js)
	if c == nil {
		return ""
	}
	defer C.release_cstr(env, js, c)
	return C.GoString(c)
}

func jString(env *C.JNIEnv, s string) C.jstring {
	c := C.CString(s)
	defer C.free(unsafe.Pointer(c))
	return C.cstr_to_jstr(env, c)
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

func buildXrayDnsServers(dnsList []string) []string {
	seen := make(map[string]struct{}, 8)
	servers := make([]string, 0, 8)
	add := func(s string) {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			servers = append(servers, s)
		}
	}

	// Local-mode encrypted DoH bypasses Xray's routing dispatcher (zero recursion)
	// and avoids ISP UDP :53 poisoning on cellular networks.
	add("https+local://8.8.8.8/dns-query")
	add("https+local://1.1.1.1/dns-query")

	// Include direct TCP local DNS for custom Russian DNS / whitelists.
	for _, raw := range dnsList {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err == nil && ip.Is4() && ip.String() != "8.8.8.8" && ip.String() != "1.1.1.1" {
			add("tcp+local://" + net.JoinHostPort(ip.String(), "53"))
			break
		}
	}
	add("tcp+local://77.88.8.8:53")

	// Fallback to Go's net.DefaultResolver (carrier IPv4/IPv6 DNS + UDP/TCP).
	add("localhost")
	return servers
}

func injectRuntimeOverrides(cfgJson string, logPath string, dnsList []string) string {
	cleanPath := strings.TrimSpace(logPath)
	if cleanPath != "" {
		if f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
			_ = f.Close()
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
	dnsMap["enableParallelQuery"] = true
	dnsMap["servers"] = buildXrayDnsServers(dnsList)
	root["dns"] = dnsMap

	encoded, err := json.Marshal(root)
	if err != nil {
		return cfgJson
	}
	return string(encoded)
}

func stopActiveXray() string {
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
		case <-time.After(2500 * time.Millisecond):
			debug.FreeOSMemory()
			return ""
		}
	}
	debug.FreeOSMemory()
	return ""
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeStart
func Java_com_ambi_vpn_engine_NativeXray_nativeStart(
	env *C.JNIEnv,
	clazz C.jclass,
	jConfigJson C.jstring,
	jLogPath C.jstring,
	jFallbackDns C.jstring,
	jNetHandle C.jlong,
) C.jstring {
	cfgJson := goString(env, jConfigJson)
	logPath := goString(env, jLogPath)
	fallbackDns := goString(env, jFallbackDns)
	var netHandle uint64
	if jNetHandle > 0 {
		netHandle = uint64(jNetHandle)
	}

	stopActiveXray()
	dnsList := applyAndroidResolver(fallbackDns, netHandle)
	patchedCfg := injectRuntimeOverrides(cfgJson, logPath, dnsList)

	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(patchedCfg))
	if err != nil {
		c := C.CString("LoadJSONConfig failed: " + err.Error())
		C.log_android(6, c)
		C.free(unsafe.Pointer(c))
		return jString(env, err.Error())
	}

	inst, err := core.New(cfg)
	if err != nil {
		c := C.CString("core.New failed: " + err.Error())
		C.log_android(6, c)
		C.free(unsafe.Pointer(c))
		return jString(env, err.Error())
	}

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		c := C.CString("inst.Start failed: " + err.Error())
		C.log_android(6, c)
		C.free(unsafe.Pointer(c))
		return jString(env, err.Error())
	}

	xrayMu.Lock()
	xrayInstance = inst
	xrayMu.Unlock()

	return jString(env, "")
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeUpdateNetwork
func Java_com_ambi_vpn_engine_NativeXray_nativeUpdateNetwork(
	env *C.JNIEnv,
	clazz C.jclass,
	jDnsCsv C.jstring,
	jNetHandle C.jlong,
) {
	var netHandle uint64
	if jNetHandle > 0 {
		netHandle = uint64(jNetHandle)
	}
	applyAndroidResolver(goString(env, jDnsCsv), netHandle)
}

//export Java_com_ambi_vpn_engine_NativeXray_nativeStop
func Java_com_ambi_vpn_engine_NativeXray_nativeStop(env *C.JNIEnv, clazz C.jclass) C.jstring {
	return jString(env, stopActiveXray())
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

//export Java_com_ambi_vpn_engine_NativeXray_nativeVersion
func Java_com_ambi_vpn_engine_NativeXray_nativeVersion(env *C.JNIEnv, clazz C.jclass) C.jstring {
	return jString(env, core.Version())
}

func main() {}
