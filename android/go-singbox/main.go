package main

/*
#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <android/log.h>
#include <android/multinetwork.h>

#cgo LDFLAGS: -llog -landroid

static int bind_fd_to_net(uint64_t net_handle, int fd) {
	if (net_handle == 0) return 0;
	return android_setsocknetwork((net_handle_t)net_handle, fd);
}

static pthread_mutex_t g_jni_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t g_jni_key_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_jni_key;
static JavaVM *g_jvm = NULL;
static jclass g_cls = NULL;
static jmethodID g_mid_protect = NULL;
static jmethodID g_mid_find_owner = NULL;
static jmethodID g_mid_pkg_by_uid = NULL;

static void jni_thread_detach(void *arg) {
	JavaVM *jvm = (JavaVM *)arg;
	if (jvm != NULL) {
		(*jvm)->DetachCurrentThread(jvm);
	}
}

static void init_jni_key(void) {
	pthread_key_create(&g_jni_key, jni_thread_detach);
}

static void log_android(int prio, const char *msg) {
	__android_log_print(prio, "AMBI_SINGBOX", "%s", msg ? msg : "");
}

static void init_jni_bridge(JNIEnv *env) {
	pthread_once(&g_jni_key_once, init_jni_key);
	pthread_mutex_lock(&g_jni_mu);
	if (g_jvm == NULL) {
		(*env)->GetJavaVM(env, &g_jvm);
	}
	if (g_cls != NULL && g_mid_protect != NULL && g_mid_find_owner != NULL && g_mid_pkg_by_uid != NULL) {
		pthread_mutex_unlock(&g_jni_mu);
		return;
	}
	jclass local_cls = (*env)->FindClass(env, "com/ambi/vpn/engine/NativeSingbox");
	if ((*env)->ExceptionCheck(env) || local_cls == NULL) {
		(*env)->ExceptionClear(env);
		pthread_mutex_unlock(&g_jni_mu);
		return;
	}
	if (g_cls == NULL) {
		g_cls = (jclass)(*env)->NewGlobalRef(env, local_cls);
	}
	(*env)->DeleteLocalRef(env, local_cls);
	if (g_cls != NULL) {
		if (g_mid_protect == NULL) {
			g_mid_protect = (*env)->GetStaticMethodID(env, g_cls, "onProtectSocket", "(I)Z");
		}
		if (g_mid_find_owner == NULL) {
			g_mid_find_owner = (*env)->GetStaticMethodID(
				env, g_cls, "onFindConnectionOwner", "(ILjava/lang/String;ILjava/lang/String;I)I");
		}
		if (g_mid_pkg_by_uid == NULL) {
			g_mid_pkg_by_uid = (*env)->GetStaticMethodID(
				env, g_cls, "onPackageNameByUid", "(I)Ljava/lang/String;");
		}
	}
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
	}
	pthread_mutex_unlock(&g_jni_mu);
}

static JNIEnv* attach_jni_env(JavaVM *jvm) {
	if (jvm == NULL) {
		return NULL;
	}
	pthread_once(&g_jni_key_once, init_jni_key);
	JNIEnv *env = NULL;
	jint rc = (*jvm)->GetEnv(jvm, (void**)&env, JNI_VERSION_1_6);
	if (rc == JNI_EDETACHED) {
		if ((*jvm)->AttachCurrentThread(jvm, &env, NULL) != JNI_OK) {
			return NULL;
		}
		// Automatically detach only when this OS thread exits (avoids attach/detach churn per packet).
		pthread_setspecific(g_jni_key, (void*)jvm);
	} else if (rc != JNI_OK) {
		return NULL;
	}
	return env;
}

static int call_protect_socket(int fd) {
	pthread_mutex_lock(&g_jni_mu);
	JavaVM *jvm = g_jvm;
	jclass cls = g_cls;
	jmethodID mid = g_mid_protect;
	pthread_mutex_unlock(&g_jni_mu);
	// Fail-closed: never allow unprotected sockets when JNI callback is unavailable.
	if (jvm == NULL || cls == NULL || mid == NULL) {
		return 0;
	}
	JNIEnv *env = attach_jni_env(jvm);
	if (env == NULL) {
		return 0;
	}
	jboolean ok = (*env)->CallStaticBooleanMethod(env, cls, mid, (jint)fd);
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		ok = JNI_FALSE;
	}
	return ok == JNI_TRUE ? 1 : 0;
}

static int call_find_owner(int proto, const char *src_ip, int src_port, const char *dst_ip, int dst_port) {
	pthread_mutex_lock(&g_jni_mu);
	JavaVM *jvm = g_jvm;
	jclass cls = g_cls;
	jmethodID mid = g_mid_find_owner;
	pthread_mutex_unlock(&g_jni_mu);
	if (jvm == NULL || cls == NULL || mid == NULL) {
		return -1;
	}
	JNIEnv *env = attach_jni_env(jvm);
	if (env == NULL) {
		return -1;
	}
	jstring jsrc = (*env)->NewStringUTF(env, src_ip ? src_ip : "");
	jstring jdst = (*env)->NewStringUTF(env, dst_ip ? dst_ip : "");
	jint uid = -1;
	if (jsrc != NULL && jdst != NULL) {
		uid = (*env)->CallStaticIntMethod(
			env, cls, mid, (jint)proto, jsrc, (jint)src_port, jdst, (jint)dst_port);
	}
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		uid = -1;
	}
	if (jsrc != NULL) (*env)->DeleteLocalRef(env, jsrc);
	if (jdst != NULL) (*env)->DeleteLocalRef(env, jdst);
	return (int)uid;
}

static char* call_pkg_by_uid(int uid) {
	pthread_mutex_lock(&g_jni_mu);
	JavaVM *jvm = g_jvm;
	jclass cls = g_cls;
	jmethodID mid = g_mid_pkg_by_uid;
	pthread_mutex_unlock(&g_jni_mu);
	if (jvm == NULL || cls == NULL || mid == NULL) {
		return NULL;
	}
	JNIEnv *env = attach_jni_env(jvm);
	if (env == NULL) {
		return NULL;
	}
	jstring jpkg = (jstring)(*env)->CallStaticObjectMethod(env, cls, mid, (jint)uid);
	char *out = NULL;
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
	} else if (jpkg != NULL) {
		const char *utf = (*env)->GetStringUTFChars(env, jpkg, NULL);
		if (utf != NULL) {
			out = strdup(utf);
			(*env)->ReleaseStringUTFChars(env, jpkg, utf);
		}
		(*env)->DeleteLocalRef(env, jpkg);
	}
	return out;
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
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	Cconst "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
)

type stringIter struct {
	vals []string
	idx  int
}

func (it *stringIter) Len() int32 {
	return int32(len(it.vals))
}

func (it *stringIter) HasNext() bool {
	return it.idx < len(it.vals)
}

func (it *stringIter) Next() string {
	if it.idx >= len(it.vals) {
		return ""
	}
	v := it.vals[it.idx]
	it.idx++
	return v
}

type netIfIter struct {
	vals []*libbox.NetworkInterface
	idx  int
}

func (it *netIfIter) HasNext() bool {
	return it.idx < len(it.vals)
}

func (it *netIfIter) Next() *libbox.NetworkInterface {
	if it.idx >= len(it.vals) {
		return nil
	}
	v := it.vals[it.idx]
	it.idx++
	return v
}

type ifaceSnapshot struct {
	name      string
	index     int32
	cidrs     []string
	dns       []string
	metered   bool
	netHandle uint64
}

const maxSingboxLogBytes int64 = 2 * 1024 * 1024

type ambiPlatform struct {
	mu         sync.Mutex
	isVpnMode  bool
	tunFd      int32
	tunTaken   bool
	logFile    *os.File
	logPath    string
	logBytes   int64
	ifListener libbox.InterfaceUpdateListener
	iface      ifaceSnapshot
}

var (
	opMu                  sync.Mutex
	svcMu                 sync.Mutex
	activeSvc             *libbox.BoxService
	activePlat            *ambiPlatform
	dohPoolMu             sync.Mutex
	dohPoolNetHandle      uint64
	dohPoolTransport      *http.Transport
	dohPoolClient         *http.Client
	resolverMu            sync.RWMutex
	activeResolverDnsList = []string{"77.88.8.8", "8.8.8.8", "1.1.1.1"}
	cachedIface           = ifaceSnapshot{
		name:    "wlan0",
		index:   1,
		cidrs:   []string{"192.168.1.2/24"},
		dns:     []string{"77.88.8.8"},
		metered: false,
	}
)

func protectActiveSocketControl(_, _ string, c syscall.RawConn) error {
	svcMu.Lock()
	plat := activePlat
	netHandle := cachedIface.netHandle
	svcMu.Unlock()

	var innerErr error
	if err := c.Control(func(fd uintptr) {
		if plat != nil {
			innerErr = plat.AutoDetectInterfaceControl(int32(fd))
			return
		}
		if netHandle != 0 {
			_ = C.bind_fd_to_net(C.uint64_t(netHandle), C.int(fd))
		}
	}); err != nil {
		return err
	}
	return innerErr
}

func init() {
	if os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			servers := getResolverDnsList()
			dialProto := "udp"
			if strings.HasPrefix(network, "tcp") {
				dialProto = "tcp"
			}
			var lastErr error
			for _, host := range servers {
				dialCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				d := &net.Dialer{
					Timeout: 1500 * time.Millisecond,
					Control: protectActiveSocketControl,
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

func normalizeDnsServers(dns []string) []string {
	seen := make(map[string]struct{}, len(dns)+3)
	out := make([]string, 0, len(dns)+3)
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
	for _, raw := range dns {
		add(raw)
	}
	for _, fb := range []string{"77.88.8.8", "8.8.8.8", "1.1.1.1"} {
		add(fb)
	}
	return out
}

func getResolverDnsList() []string {
	resolverMu.RLock()
	out := make([]string, len(activeResolverDnsList))
	copy(out, activeResolverDnsList)
	resolverMu.RUnlock()
	if len(out) == 0 {
		return []string{"77.88.8.8", "8.8.8.8", "1.1.1.1"}
	}
	return out
}

func updateGoResolver(dns []string) {
	list := normalizeDnsServers(dns)
	resolverMu.Lock()
	activeResolverDnsList = list
	resolverMu.Unlock()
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

type ambiLocalDNS struct {
	plat *ambiPlatform
}

func (l *ambiLocalDNS) Raw() bool {
	return true
}

func (l *ambiLocalDNS) Lookup(_ *libbox.ExchangeContext, _ string, _ string) error {
	return errors.New("raw mode only")
}

func (l *ambiLocalDNS) Exchange(ctx *libbox.ExchangeContext, message []byte) error {
	if len(message) < 12 {
		return errors.New("dns message too short")
	}
	servers := getResolverDnsList()
	resp, err := exchangeRawDNS(context.Background(), servers, message, l.plat.AutoDetectInterfaceControl)
	if err != nil {
		return err
	}
	ctx.RawSuccess(resp)
	return nil
}

func extractDnsQuestionName(pkt []byte) (string, int, bool) {
	if len(pkt) < 12 {
		return "", 0, false
	}
	off := 12
	var labels []string
	for jumps := 0; jumps < 32; jumps++ {
		if off >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[off])
		if l == 0 {
			return strings.ToLower(strings.Join(labels, ".")), off + 1, true
		}
		if (l & 0xC0) != 0 {
			return "", 0, false
		}
		if off+1+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off+1:off+1+l]))
		off += 1 + l
	}
	return "", 0, false
}

func skipDnsWireName(pkt []byte, off int) (int, bool) {
	n := len(pkt)
	for jumps := 0; jumps < 32; jumps++ {
		if off >= n {
			return 0, false
		}
		l := int(pkt[off])
		if l == 0 {
			return off + 1, true
		}
		if (l & 0xC0) == 0xC0 {
			if off+1 >= n {
				return 0, false
			}
			return off + 2, true
		}
		if (l & 0xC0) != 0 {
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

func isLocalOrLanQname(qname string) bool {
	if qname == "" || !strings.Contains(qname, ".") {
		return true
	}
	for _, sfx := range []string{".local", ".lan", ".home", ".internal", ".arpa", ".localhost"} {
		if strings.HasSuffix(qname, sfx) {
			return true
		}
	}
	return false
}

func isSinkholeIPv4Bytes(raw [4]byte) bool {
	addr := netip.AddrFrom4(raw)
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return true
	}
	// CGNAT 100.64.0.0/10 frequently used by ISP/TSPU sinkholes
	if raw[0] == 100 && raw[1] >= 64 && raw[1] <= 127 {
		return true
	}
	return false
}

// isSinkholeDnsReply returns true when a public FQDN query receives an A-record answer
// where all returned IPv4 addresses fall inside sinkhole/private/CGNAT ranges.
func isSinkholeDnsReply(query, resp []byte) bool {
	qname, _, ok := extractDnsQuestionName(query)
	if !ok || isLocalOrLanQname(qname) {
		return false
	}
	if len(resp) < 12 || (resp[3]&0x0F) != 0 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	if an == 0 {
		return false
	}
	off := 12
	for i := 0; i < qd; i++ {
		nextOff, ok := skipDnsWireName(resp, off)
		if !ok || nextOff+4 > len(resp) {
			return false
		}
		off = nextOff + 4
	}
	seenA := 0
	sinkholedA := 0
	for i := 0; i < an; i++ {
		nextOff, ok := skipDnsWireName(resp, off)
		if !ok || nextOff+10 > len(resp) {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(resp[nextOff+2 : nextOff+4])
		rdLen := int(binary.BigEndian.Uint16(resp[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		if rdataOff+rdLen > len(resp) {
			break
		}
		if rrType == 1 && rrClass == 1 && rdLen == 4 {
			seenA++
			var ip4 [4]byte
			copy(ip4[:], resp[rdataOff:rdataOff+4])
			if isSinkholeIPv4Bytes(ip4) {
				sinkholedA++
			}
		}
		off = rdataOff + rdLen
	}
	return seenA > 0 && sinkholedA == seenA
}

func getDnsQuestionType(pkt []byte) (uint16, bool) {
	if len(pkt) < 12 || binary.BigEndian.Uint16(pkt[4:6]) == 0 {
		return 0, false
	}
	_, endOff, ok := extractDnsQuestionName(pkt)
	if !ok || endOff+4 > len(pkt) {
		return 0, false
	}
	return binary.BigEndian.Uint16(pkt[endOff : endOff+2]), true
}

func isAddressQueryType(pkt []byte) bool {
	qtype, ok := getDnsQuestionType(pkt)
	if !ok {
		return false
	}
	return qtype == 1 || qtype == 28
}

func getPooledDohClient(netHandle uint64, protectFn func(fd int32) error) *http.Client {
	dohPoolMu.Lock()
	defer dohPoolMu.Unlock()
	if dohPoolClient != nil && dohPoolNetHandle == netHandle {
		return dohPoolClient
	}
	if dohPoolTransport != nil {
		dohPoolTransport.CloseIdleConnections()
	}
	dialer := &net.Dialer{Timeout: 1600 * time.Millisecond}
	if protectFn != nil {
		dialer.Control = func(_, _ string, c syscall.RawConn) error {
			var innerErr error
			if err := c.Control(func(fd uintptr) {
				innerErr = protectActiveSocketControlFd(int32(fd))
			}); err != nil {
				return err
			}
			return innerErr
		}
	}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          6,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   1600 * time.Millisecond,
		ResponseHeaderTimeout: 1800 * time.Millisecond,
	}
	dohPoolNetHandle = netHandle
	dohPoolTransport = tr
	dohPoolClient = &http.Client{Transport: tr}
	return dohPoolClient
}

func protectActiveSocketControlFd(fd int32) error {
	svcMu.Lock()
	plat := activePlat
	netHandle := cachedIface.netHandle
	svcMu.Unlock()
	if plat != nil {
		return plat.AutoDetectInterfaceControl(fd)
	}
	if netHandle != 0 {
		_ = C.bind_fd_to_net(C.uint64_t(netHandle), C.int(fd))
	}
	return nil
}

var (
	reSingboxAnsiEsc    = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	reSingboxProxyUri   = regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ss|shadowsocks|hysteria2|hy2|tuic|anytls|socks5|socks)://[^\s"'<>]+`)
	reSingboxAuthHeader = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[^\s"',;\}]+`)
	reSingboxSecretKv   = regexp.MustCompile(`(?i)\b(password|pass|passwd|username|user|secret|token|auth|uuid|pbk|sid|key)(["']?\s*[:=]\s*)(?:"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|\[[^\]]*\]|[^\s,;}\])&]+)`)
	reSingboxUuidVal    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

func sanitizeLogLine(line string) string {
	s := reSingboxAnsiEsc.ReplaceAllString(line, "")
	s = reSingboxProxyUri.ReplaceAllString(s, "[REDACTED_PROXY_URI]")
	s = reSingboxAuthHeader.ReplaceAllString(s, "$1 [REDACTED]")
	s = reSingboxSecretKv.ReplaceAllString(s, "$1$2[REDACTED]")
	s = reSingboxUuidVal.ReplaceAllString(s, "[REDACTED_UUID]")
	return s
}

func exchangeProtectedDoH(
	ctx context.Context,
	message []byte,
	protectFn func(fd int32) error,
) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	svcMu.Lock()
	netHandle := cachedIface.netHandle
	svcMu.Unlock()
	client := getPooledDohClient(netHandle, protectFn)

	dohCtx, cancelDoh := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancelDoh()

	queryEndpoint := func(ep string) ([]byte, error) {
		reqCtx, cancel := context.WithTimeout(dohCtx, 1800*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, ep, bytes.NewReader(message))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK || len(body) < 12 {
			return nil, fmt.Errorf("doh %s status=%d", ep, resp.StatusCode)
		}
		if body[0] != message[0] || body[1] != message[1] {
			body[0] = message[0]
			body[1] = message[1]
		}
		if isSinkholeDnsReply(message, body) {
			return nil, fmt.Errorf("doh %s returned sinkhole", ep)
		}
		return body, nil
	}

	type dohResult struct {
		body []byte
		err  error
	}

	// Prefer foreign DoH concurrently first for anti-censorship integrity, hedging Yandex DoH
	// after 500ms (or immediately if both foreign endpoints fail) so total DoH stays bounded.
	foreignEps := []string{
		"https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query",
	}
	yandexEp := "https://77.88.8.8/dns-query"

	resCh := make(chan dohResult, len(foreignEps)+1)
	foreignDone := make(chan struct{})
	var foreignWg sync.WaitGroup
	for _, ep := range foreignEps {
		foreignWg.Add(1)
		go func(target string) {
			defer foreignWg.Done()
			body, err := queryEndpoint(target)
			resCh <- dohResult{body: body, err: err}
		}(ep)
	}
	go func() {
		foreignWg.Wait()
		close(foreignDone)
	}()

	go func() {
		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-dohCtx.Done():
			resCh <- dohResult{err: dohCtx.Err()}
			return
		case <-foreignDone:
			if dohCtx.Err() != nil {
				resCh <- dohResult{err: dohCtx.Err()}
				return
			}
		case <-timer.C:
		}
		body, err := queryEndpoint(yandexEp)
		resCh <- dohResult{body: body, err: err}
	}()

	total := len(foreignEps) + 1
	var lastErr error
	for i := 0; i < total; i++ {
		select {
		case r := <-resCh:
			if r.err == nil && len(r.body) >= 12 {
				return r.body, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
		case <-dohCtx.Done():
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, dohCtx.Err()
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all protected DoH fallbacks failed")
}

func exchangeRawDNS(
	parentCtx context.Context,
	servers []string,
	message []byte,
	protectFn func(fd int32) error,
) ([]byte, error) {
	ctx, cancelAll := context.WithTimeout(parentCtx, 5000*time.Millisecond)
	defer cancelAll()
	// Reserve at least ~2.8s out of 5s for protected DoH fallback so slow/blackholed UDP servers
	// never starve DoH.
	plainCtx, cancelPlain := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancelPlain()
	retryEmptyOrNx := isAddressQueryType(message)
	makeDialer := func(timeout time.Duration) *net.Dialer {
		d := &net.Dialer{Timeout: timeout}
		if protectFn != nil {
			d.Control = func(_, _ string, c syscall.RawConn) error {
				var innerErr error
				if err := c.Control(func(fd uintptr) {
					innerErr = protectFn(int32(fd))
				}); err != nil {
					return err
				}
				return innerErr
			}
		}
		return d
	}

	cappedDeadline := func(subCtx context.Context, maxDur time.Duration) time.Time {
		dl := time.Now().Add(maxDur)
		if ctxDl, ok := subCtx.Deadline(); ok && ctxDl.Before(dl) {
			return ctxDl
		}
		return dl
	}

	exchangeUDP := func(server string) ([]byte, bool, error) {
		dialCtx, cancel := context.WithTimeout(plainCtx, 900*time.Millisecond)
		defer cancel()
		conn, err := makeDialer(900*time.Millisecond).DialContext(dialCtx, "udp", net.JoinHostPort(server, "53"))
		if err != nil {
			return nil, false, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(cappedDeadline(dialCtx, 900*time.Millisecond))
		if _, err := conn.Write(message); err != nil {
			return nil, false, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false, err
		}
		if n < 12 || buf[0] != message[0] || buf[1] != message[1] {
			return nil, false, errors.New("invalid dns udp response")
		}
		truncated := (buf[2] & 0x02) != 0
		return buf[:n], truncated, nil
	}

	exchangeTCP := func(server string) ([]byte, error) {
		dialCtx, cancel := context.WithTimeout(plainCtx, 1200*time.Millisecond)
		defer cancel()
		conn, err := makeDialer(1200*time.Millisecond).DialContext(dialCtx, "tcp", net.JoinHostPort(server, "53"))
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(cappedDeadline(dialCtx, 1200*time.Millisecond))
		pkt := make([]byte, 2+len(message))
		binary.BigEndian.PutUint16(pkt[:2], uint16(len(message)))
		copy(pkt[2:], message)
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 65535 {
			return nil, errors.New("invalid dns tcp response length")
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		if resp[0] != message[0] || resp[1] != message[1] {
			return nil, errors.New("dns tcp transaction id mismatch")
		}
		return resp, nil
	}

	var lastErr error
	var lastValidResp []byte
	for _, server := range servers {
		if plainCtx.Err() != nil {
			break
		}
		resp, truncated, err := exchangeUDP(server)
		if err != nil || truncated {
			// Only retry over TCP:53 when the UDP answer was truncated (TC=1) or failed with a
			// non-timeout error; avoid burning TCP timeouts against UDP-blackholed carrier resolvers.
			isUdpTimeout := false
			if err != nil {
				var netErr net.Error
				isUdpTimeout = errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) || (errors.As(err, &netErr) && netErr.Timeout())
			}
			if truncated || (!isUdpTimeout && plainCtx.Err() == nil) {
				tcpResp, tcpErr := exchangeTCP(server)
				if tcpErr != nil {
					if err != nil {
						lastErr = err
					} else {
						lastErr = tcpErr
					}
					continue
				}
				resp = tcpResp
			} else {
				lastErr = err
				continue
			}
		}
		rcode := resp[3] & 0x0f
		ancount := binary.BigEndian.Uint16(resp[6:8])
		if rcode == 0 && ancount > 0 && isSinkholeDnsReply(message, resp) {
			// ISP/TSPU sinkhole IP returned for public FQDN: discard and try next resolver / DoH.
			lastErr = fmt.Errorf("dns server %s returned sinkhole IP", server)
			continue
		}
		if rcode == 0 || rcode == 3 {
			if lastValidResp == nil {
				lastValidResp = resp
			}
			// Only retry NODATA/NXDOMAIN across remaining resolvers / DoH for A/AAAA lookups.
			// HTTPS/SVCB/TXT/PTR/SRV queries legitimately return NODATA from the first resolver.
			if (rcode == 0 && ancount > 0) || !retryEmptyOrNx {
				return resp, nil
			}
			lastErr = fmt.Errorf("dns server %s returned rcode=%d ancount=%d", server, rcode, ancount)
			continue
		}
		// SERVFAIL / REFUSED / other error: try next upstream DNS server.
		lastErr = fmt.Errorf("dns server %s returned rcode %d", server, rcode)
	}
	// If plain UDP/TCP DNS failed, returned sinkhole IPs, or only gave NXDOMAIN/empty answers,
	// try encrypted DoH over the protected physical socket before returning a degraded reply.
	if dohResp, dohErr := exchangeProtectedDoH(ctx, message, protectFn); dohErr == nil {
		return dohResp, nil
	}
	if lastValidResp != nil {
		return lastValidResp, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all local dns servers failed")
}

func (p *ambiPlatform) LocalDNSTransport() libbox.LocalDNSTransport {
	return &ambiLocalDNS{plat: p}
}

func (p *ambiPlatform) UsePlatformAutoDetectInterfaceControl() bool {
	return true
}

func (p *ambiPlatform) AutoDetectInterfaceControl(fd int32) error {
	p.mu.Lock()
	isVpn := p.isVpnMode
	netHandle := p.iface.netHandle
	p.mu.Unlock()
	if !isVpn {
		// Scan-only or local proxy mode without an active VpnService instance:
		// bind only outbound sockets to the active physical network so local 127.0.0.1
		// listeners and bridge dials remain untouched.
		if netHandle != 0 {
			_ = C.bind_fd_to_net(C.uint64_t(netHandle), C.int(fd))
		}
		return nil
	}
	if C.call_protect_socket(C.int(fd)) == 0 {
		return errors.New("VpnService.protect failed")
	}
	return nil
}

func (p *ambiPlatform) OpenTun(_ libbox.TunOptions) (int32, error) {
	p.mu.Lock()
	fd := p.tunFd
	if fd >= 0 && !p.tunTaken {
		p.tunTaken = true
	} else {
		fd = -1
	}
	p.mu.Unlock()
	if fd < 0 {
		return -1, errors.New("tun file descriptor is not provided")
	}
	return fd, nil
}

func (p *ambiPlatform) WriteLog(message string) {
	line := sanitizeLogLine(strings.TrimRight(message, "\r\n"))
	if line == "" {
		return
	}
	c := C.CString(line)
	C.log_android(4, c)
	C.free(unsafe.Pointer(c))

	p.mu.Lock()
	f := p.logFile
	if f != nil {
		entry := line + "\n"
		if p.logBytes >= maxSingboxLogBytes && p.logPath != "" {
			_ = f.Close()
			_ = os.Rename(p.logPath, p.logPath+".old")
			nf, err := os.OpenFile(p.logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err == nil {
				p.logFile = nf
				f = nf
				p.logBytes = 0
			} else {
				p.logFile = nil
				f = nil
			}
		}
		if f != nil {
			n, _ := f.WriteString(entry)
			p.logBytes += int64(n)
		}
	}
	p.mu.Unlock()
}

func (p *ambiPlatform) UseProcFS() bool {
	return false
}

func (p *ambiPlatform) FindConnectionOwner(
	ipProtocol int32,
	sourceAddress string,
	sourcePort int32,
	destinationAddress string,
	destinationPort int32,
) (int32, error) {
	cSrc := C.CString(sourceAddress)
	cDst := C.CString(destinationAddress)
	defer C.free(unsafe.Pointer(cSrc))
	defer C.free(unsafe.Pointer(cDst))

	uid := int32(C.call_find_owner(
		C.int(ipProtocol),
		cSrc,
		C.int(sourcePort),
		cDst,
		C.int(destinationPort),
	))
	if uid < 0 {
		return 0, errors.New("connection owner not found")
	}
	return uid, nil
}

func (p *ambiPlatform) PackageNameByUid(uid int32) (string, error) {
	cPkg := C.call_pkg_by_uid(C.int(uid))
	if cPkg == nil {
		return "", fmt.Errorf("package not found for uid %d", uid)
	}
	defer C.free(unsafe.Pointer(cPkg))
	return C.GoString(cPkg), nil
}

func (p *ambiPlatform) UIDByPackageName(_ string) (int32, error) {
	return -1, errors.New("UIDByPackageName unused on Android")
}

func (p *ambiPlatform) StartDefaultInterfaceMonitor(listener libbox.InterfaceUpdateListener) error {
	p.mu.Lock()
	p.ifListener = listener
	snap := p.iface
	p.mu.Unlock()
	if listener != nil && snap.name != "" {
		listener.UpdateDefaultInterface(snap.name, snap.index, snap.metered, false)
	}
	return nil
}

func (p *ambiPlatform) CloseDefaultInterfaceMonitor(_ libbox.InterfaceUpdateListener) error {
	p.mu.Lock()
	p.ifListener = nil
	p.mu.Unlock()
	return nil
}

func (p *ambiPlatform) GetInterfaces() (libbox.NetworkInterfaceIterator, error) {
	p.mu.Lock()
	snap := p.iface
	p.mu.Unlock()

	if snap.name == "" {
		snap.name = "wlan0"
	}
	if snap.index <= 0 {
		snap.index = 1
	}
	if len(snap.cidrs) == 0 {
		snap.cidrs = []string{"192.168.1.2/24"}
	}

	flags := int32(net.FlagUp | net.FlagRunning | net.FlagMulticast)
	ifaceType := libbox.InterfaceTypeWIFI
	if strings.HasPrefix(snap.name, "rmnet") || strings.HasPrefix(snap.name, "ccmni") {
		ifaceType = libbox.InterfaceTypeCellular
	}

	entry := &libbox.NetworkInterface{
		Index:     snap.index,
		MTU:       1500,
		Name:      snap.name,
		Addresses: &stringIter{vals: snap.cidrs},
		Flags:     flags,
		Type:      ifaceType,
		DNSServer: &stringIter{vals: snap.dns},
		Metered:   snap.metered,
	}
	return &netIfIter{vals: []*libbox.NetworkInterface{entry}}, nil
}

func (p *ambiPlatform) UnderNetworkExtension() bool {
	return false
}

func (p *ambiPlatform) IncludeAllNetworks() bool {
	return false
}

func (p *ambiPlatform) ReadWIFIState() *libbox.WIFIState {
	return nil
}

func (p *ambiPlatform) SystemCertificates() libbox.StringIterator {
	return &stringIter{}
}

func (p *ambiPlatform) ClearDNSCache() {}

func (p *ambiPlatform) SendNotification(_ *libbox.Notification) error {
	return nil
}

func parseValidCidrs(csv string) []string {
	var out []string
	for _, part := range strings.Split(csv, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if _, err := netip.ParsePrefix(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func parseCsvNonEmpty(csv string) []string {
	var out []string
	for _, part := range strings.Split(csv, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeInitBytes
func Java_com_ambi_vpn_engine_NativeSingbox_nativeInitBytes(
	env *C.JNIEnv,
	clazz C.jclass,
	jWorkingDir C.jbyteArray,
	jTempDir C.jbyteArray,
) C.jbyteArray {
	C.init_jni_bridge(env)
	workDir := goBytesString(env, jWorkingDir)
	tempDir := goBytesString(env, jTempDir)

	err := libbox.Setup(&libbox.SetupOptions{
		BasePath:        workDir,
		WorkingPath:     workDir,
		TempPath:        tempDir,
		FixAndroidStack: true,
	})
	if err != nil {
		return jBytesString(env, "ERR:"+err.Error())
	}
	return jBytesString(env, Cconst.Version)
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeUpdateDefaultInterfaceBytes
func Java_com_ambi_vpn_engine_NativeSingbox_nativeUpdateDefaultInterfaceBytes(
	env *C.JNIEnv,
	clazz C.jclass,
	jIfName C.jbyteArray,
	jIfIndex C.jint,
	jCidrsCsv C.jbyteArray,
	jDnsCsv C.jbyteArray,
	jMetered C.jboolean,
	jNetHandle C.jlong,
) {
	ifName := strings.TrimSpace(goBytesString(env, jIfName))
	ifIndex := int32(jIfIndex)
	cidrs := parseValidCidrs(goBytesString(env, jCidrsCsv))
	dns := parseCsvNonEmpty(goBytesString(env, jDnsCsv))
	metered := jMetered == C.JNI_TRUE
	var netHandle uint64
	if jNetHandle > 0 {
		netHandle = uint64(jNetHandle)
	}

	updateGoResolver(dns)

	snap := ifaceSnapshot{
		name:      ifName,
		index:     ifIndex,
		cidrs:     cidrs,
		dns:       dns,
		metered:   metered,
		netHandle: netHandle,
	}

	svcMu.Lock()
	prev := cachedIface
	cachedIface = snap
	plat := activePlat
	svc := activeSvc
	svcMu.Unlock()

	netChanged := (prev.name != "" && snap.name != "" && prev.name != snap.name) ||
		(prev.netHandle != 0 && snap.netHandle != 0 && prev.netHandle != snap.netHandle)

	if plat != nil {
		plat.mu.Lock()
		plat.iface = snap
		listener := plat.ifListener
		plat.mu.Unlock()
		if listener != nil {
			listener.UpdateDefaultInterface(ifName, ifIndex, metered, false)
		}
		if netChanged && svc != nil {
			go func(targetSvc *libbox.BoxService) {
				opMu.Lock()
				defer opMu.Unlock()
				svcMu.Lock()
				stillActive := activeSvc == targetSvc
				svcMu.Unlock()
				if stillActive {
					targetSvc.ResetNetwork()
				}
			}(svc)
		}
	}
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeStartBytes
func Java_com_ambi_vpn_engine_NativeSingbox_nativeStartBytes(
	env *C.JNIEnv,
	clazz C.jclass,
	jConfigJson C.jbyteArray,
	jTunFd C.jint,
	jLogPath C.jbyteArray,
) C.jbyteArray {
	opMu.Lock()
	defer opMu.Unlock()

	C.init_jni_bridge(env)
	cfgJson := goBytesString(env, jConfigJson)
	rawTunFd := int(jTunFd)
	logPath := strings.TrimSpace(goBytesString(env, jLogPath))

	stopActiveSingboxLocked()

	// Duplicate TUN fd for the duration of svc.Start(); libbox internally calls dup() inside OpenTun
	// without closing the returned fd, so we MUST close our temporary dupFd as soon as Start() returns
	// to avoid leaking an open /dev/tun fd across reconnects.
	tunFd := int32(-1)
	if rawTunFd >= 0 {
		dupFd, err := syscall.Dup(rawTunFd)
		if err != nil {
			return jBytesString(env, "dup tun fd failed: "+err.Error())
		}
		syscall.CloseOnExec(dupFd)
		defer func(fd int) {
			_ = syscall.Close(fd)
		}(dupFd)
		tunFd = int32(dupFd)
	}

	var logFile *os.File
	if logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err == nil {
			logFile = f
		}
	}

	svcMu.Lock()
	snap := cachedIface
	svcMu.Unlock()

	plat := &ambiPlatform{
		isVpnMode: rawTunFd >= 0,
		tunFd:     tunFd,
		logFile:   logFile,
		logPath:   logPath,
		iface:     snap,
	}

	// Publish activePlat BEFORE svc.Start() so early outbound dials call VpnService.protect().
	svcMu.Lock()
	activePlat = plat
	svcMu.Unlock()

	cleanupOnFail := func() {
		svcMu.Lock()
		if activePlat == plat {
			activePlat = nil
		}
		svcMu.Unlock()
		plat.mu.Lock()
		plat.tunFd = -1
		f := plat.logFile
		plat.logFile = nil
		plat.mu.Unlock()
		if f != nil {
			_ = f.Close()
		}
	}

	svc, err := libbox.NewService(cfgJson, plat)
	if err != nil {
		cleanupOnFail()
		return jBytesString(env, err.Error())
	}
	if err := svc.Start(); err != nil {
		_ = svc.Close()
		cleanupOnFail()
		return jBytesString(env, err.Error())
	}
	plat.mu.Lock()
	plat.tunFd = -1
	plat.mu.Unlock()

	svcMu.Lock()
	activeSvc = svc
	activePlat = plat
	svcMu.Unlock()

	return jBytesString(env, "")
}

func stopActiveSingboxLocked() string {
	svcMu.Lock()
	svc := activeSvc
	plat := activePlat
	activeSvc = nil
	activePlat = nil
	svcMu.Unlock()

	var errStr string
	if svc != nil {
		if err := svc.Close(); err != nil {
			errStr = err.Error()
		}
	}
	if plat != nil {
		plat.mu.Lock()
		f := plat.logFile
		plat.logFile = nil
		plat.ifListener = nil
		plat.tunFd = -1
		plat.mu.Unlock()
		if f != nil {
			_ = f.Close()
		}
	}
	dohPoolMu.Lock()
	if dohPoolTransport != nil {
		dohPoolTransport.CloseIdleConnections()
		dohPoolTransport = nil
		dohPoolClient = nil
		dohPoolNetHandle = 0
	}
	dohPoolMu.Unlock()
	debug.FreeOSMemory()
	return errStr
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeStopBytes
func Java_com_ambi_vpn_engine_NativeSingbox_nativeStopBytes(env *C.JNIEnv, clazz C.jclass) C.jbyteArray {
	opMu.Lock()
	defer opMu.Unlock()
	return jBytesString(env, stopActiveSingboxLocked())
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeIsRunning
func Java_com_ambi_vpn_engine_NativeSingbox_nativeIsRunning(env *C.JNIEnv, clazz C.jclass) C.jboolean {
	svcMu.Lock()
	running := activeSvc != nil
	svcMu.Unlock()
	if running {
		return C.JNI_TRUE
	}
	return C.JNI_FALSE
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeVersionBytes
func Java_com_ambi_vpn_engine_NativeSingbox_nativeVersionBytes(env *C.JNIEnv, clazz C.jclass) C.jbyteArray {
	return jBytesString(env, Cconst.Version)
}

func main() {}
