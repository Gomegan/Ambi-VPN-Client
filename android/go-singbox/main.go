package main

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include <android/log.h>

#cgo LDFLAGS: -llog

static JavaVM *g_jvm = NULL;
static jclass g_cls = NULL;
static jmethodID g_mid_protect = NULL;
static jmethodID g_mid_find_owner = NULL;
static jmethodID g_mid_pkg_by_uid = NULL;

static void log_android(int prio, const char *msg) {
	__android_log_print(prio, "AMBI_SINGBOX", "%s", msg ? msg : "");
}

static void init_jni_bridge(JNIEnv *env) {
	if (g_jvm == NULL) {
		(*env)->GetJavaVM(env, &g_jvm);
	}
	jclass local_cls = (*env)->FindClass(env, "com/ambi/vpn/engine/NativeSingbox");
	if ((*env)->ExceptionCheck(env) || local_cls == NULL) {
		(*env)->ExceptionClear(env);
		return;
	}
	if (g_cls != NULL) {
		(*env)->DeleteGlobalRef(env, g_cls);
		g_cls = NULL;
	}
	g_cls = (jclass)(*env)->NewGlobalRef(env, local_cls);
	(*env)->DeleteLocalRef(env, local_cls);
	g_mid_protect = (*env)->GetStaticMethodID(env, g_cls, "onProtectSocket", "(I)Z");
	g_mid_find_owner = (*env)->GetStaticMethodID(
		env, g_cls, "onFindConnectionOwner", "(ILjava/lang/String;ILjava/lang/String;I)I");
	g_mid_pkg_by_uid = (*env)->GetStaticMethodID(
		env, g_cls, "onPackageNameByUid", "(I)Ljava/lang/String;");
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
	}
}

static JNIEnv* attach_jni_env(int *did_attach) {
	*did_attach = 0;
	if (g_jvm == NULL || g_cls == NULL) {
		return NULL;
	}
	JNIEnv *env = NULL;
	jint rc = (*g_jvm)->GetEnv(g_jvm, (void**)&env, JNI_VERSION_1_6);
	if (rc == JNI_EDETACHED) {
		if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) != JNI_OK) {
			return NULL;
		}
		*did_attach = 1;
	} else if (rc != JNI_OK) {
		return NULL;
	}
	return env;
}

static void detach_jni_env(int did_attach) {
	if (did_attach && g_jvm != NULL) {
		(*g_jvm)->DetachCurrentThread(g_jvm);
	}
}

static int call_protect_socket(int fd) {
	if (g_mid_protect == NULL) {
		return 1;
	}
	int did_attach = 0;
	JNIEnv *env = attach_jni_env(&did_attach);
	if (env == NULL) {
		return 0;
	}
	jboolean ok = (*env)->CallStaticBooleanMethod(env, g_cls, g_mid_protect, (jint)fd);
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		ok = JNI_FALSE;
	}
	detach_jni_env(did_attach);
	return ok == JNI_TRUE ? 1 : 0;
}

static int call_find_owner(int proto, const char *src_ip, int src_port, const char *dst_ip, int dst_port) {
	if (g_mid_find_owner == NULL) {
		return -1;
	}
	int did_attach = 0;
	JNIEnv *env = attach_jni_env(&did_attach);
	if (env == NULL) {
		return -1;
	}
	jstring jsrc = (*env)->NewStringUTF(env, src_ip ? src_ip : "");
	jstring jdst = (*env)->NewStringUTF(env, dst_ip ? dst_ip : "");
	jint uid = -1;
	if (jsrc != NULL && jdst != NULL) {
		uid = (*env)->CallStaticIntMethod(
			env, g_cls, g_mid_find_owner, (jint)proto, jsrc, (jint)src_port, jdst, (jint)dst_port);
	}
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		uid = -1;
	}
	if (jsrc != NULL) (*env)->DeleteLocalRef(env, jsrc);
	if (jdst != NULL) (*env)->DeleteLocalRef(env, jdst);
	detach_jni_env(did_attach);
	return (int)uid;
}

static char* call_pkg_by_uid(int uid) {
	if (g_mid_pkg_by_uid == NULL) {
		return NULL;
	}
	int did_attach = 0;
	JNIEnv *env = attach_jni_env(&did_attach);
	if (env == NULL) {
		return NULL;
	}
	jstring jpkg = (jstring)(*env)->CallStaticObjectMethod(env, g_cls, g_mid_pkg_by_uid, (jint)uid);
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
	detach_jni_env(did_attach);
	return out;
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
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync"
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
	name    string
	index   int32
	cidrs   []string
	dns     []string
	metered bool
}

type ambiPlatform struct {
	mu         sync.Mutex
	tunFd      int32
	logFile    *os.File
	ifListener libbox.InterfaceUpdateListener
	iface      ifaceSnapshot
}

var (
	svcMu             sync.Mutex
	activeSvc         *libbox.BoxService
	activePlat        *ambiPlatform
	resolverMu        sync.RWMutex
	activeResolverDns = "77.88.8.8"
	cachedIface       = ifaceSnapshot{
		name:    "wlan0",
		index:   1,
		cidrs:   []string{"192.168.1.2/24"},
		dns:     []string{"77.88.8.8"},
		metered: false,
	}
)

func init() {
	if os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			resolverMu.RLock()
			dnsHost := activeResolverDns
			resolverMu.RUnlock()
			if dnsHost == "" {
				dnsHost = "77.88.8.8"
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(dnsHost, "53"))
		},
	}
}

func updateGoResolver(dns []string) {
	chosen := ""
	for _, raw := range dns {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err == nil && ip.Is4() && !ip.IsLoopback() && !ip.IsUnspecified() {
			chosen = ip.String()
			break
		}
	}
	if chosen == "" {
		chosen = "77.88.8.8"
	}
	resolverMu.Lock()
	activeResolverDns = chosen
	resolverMu.Unlock()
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

func (p *ambiPlatform) LocalDNSTransport() libbox.LocalDNSTransport {
	return nil
}

func (p *ambiPlatform) UsePlatformAutoDetectInterfaceControl() bool {
	return true
}

func (p *ambiPlatform) AutoDetectInterfaceControl(fd int32) error {
	p.mu.Lock()
	tunFd := p.tunFd
	p.mu.Unlock()
	if tunFd < 0 {
		// Scan-only or local proxy mode without an active VpnService instance.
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
	p.mu.Unlock()
	if fd < 0 {
		return -1, errors.New("tun file descriptor is not provided")
	}
	return fd, nil
}

func (p *ambiPlatform) WriteLog(message string) {
	line := strings.TrimRight(message, "\r\n")
	if line == "" {
		return
	}
	c := C.CString(line)
	C.log_android(4, c)
	C.free(unsafe.Pointer(c))

	p.mu.Lock()
	f := p.logFile
	if f != nil {
		_, _ = f.WriteString(line + "\n")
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

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeInit
func Java_com_ambi_vpn_engine_NativeSingbox_nativeInit(
	env *C.JNIEnv,
	clazz C.jclass,
	jWorkingDir C.jstring,
	jTempDir C.jstring,
) C.jstring {
	C.init_jni_bridge(env)
	workDir := goString(env, jWorkingDir)
	tempDir := goString(env, jTempDir)

	err := libbox.Setup(&libbox.SetupOptions{
		BasePath:        workDir,
		WorkingPath:     workDir,
		TempPath:        tempDir,
		FixAndroidStack: true,
	})
	if err != nil {
		return jString(env, "ERR:"+err.Error())
	}
	return jString(env, Cconst.Version)
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeUpdateDefaultInterface
func Java_com_ambi_vpn_engine_NativeSingbox_nativeUpdateDefaultInterface(
	env *C.JNIEnv,
	clazz C.jclass,
	jIfName C.jstring,
	jIfIndex C.jint,
	jCidrsCsv C.jstring,
	jDnsCsv C.jstring,
	jMetered C.jboolean,
) {
	ifName := strings.TrimSpace(goString(env, jIfName))
	ifIndex := int32(jIfIndex)
	cidrs := parseValidCidrs(goString(env, jCidrsCsv))
	dns := parseCsvNonEmpty(goString(env, jDnsCsv))
	metered := jMetered == C.JNI_TRUE

	updateGoResolver(dns)

	svcMu.Lock()
	cachedIface = ifaceSnapshot{
		name:    ifName,
		index:   ifIndex,
		cidrs:   cidrs,
		dns:     dns,
		metered: metered,
	}
	plat := activePlat
	svcMu.Unlock()

	if plat != nil {
		plat.mu.Lock()
		plat.iface = cachedIface
		listener := plat.ifListener
		plat.mu.Unlock()
		if listener != nil {
			listener.UpdateDefaultInterface(ifName, ifIndex, metered, false)
		}
	}
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeStart
func Java_com_ambi_vpn_engine_NativeSingbox_nativeStart(
	env *C.JNIEnv,
	clazz C.jclass,
	jConfigJson C.jstring,
	jTunFd C.jint,
	jLogPath C.jstring,
) C.jstring {
	C.init_jni_bridge(env)
	cfgJson := goString(env, jConfigJson)
	tunFd := int32(jTunFd)
	logPath := strings.TrimSpace(goString(env, jLogPath))

	stopActiveSingbox()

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
		tunFd:   tunFd,
		logFile: logFile,
		iface:   snap,
	}

	svc, err := libbox.NewService(cfgJson, plat)
	if err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return jString(env, err.Error())
	}
	if err := svc.Start(); err != nil {
		_ = svc.Close()
		if logFile != nil {
			_ = logFile.Close()
		}
		return jString(env, err.Error())
	}

	svcMu.Lock()
	activeSvc = svc
	activePlat = plat
	svcMu.Unlock()

	return jString(env, "")
}

func stopActiveSingbox() string {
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
		plat.mu.Unlock()
		if f != nil {
			_ = f.Close()
		}
	}
	debug.FreeOSMemory()
	return errStr
}

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeStop
func Java_com_ambi_vpn_engine_NativeSingbox_nativeStop(env *C.JNIEnv, clazz C.jclass) C.jstring {
	return jString(env, stopActiveSingbox())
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

//export Java_com_ambi_vpn_engine_NativeSingbox_nativeVersion
func Java_com_ambi_vpn_engine_NativeSingbox_nativeVersion(env *C.JNIEnv, clazz C.jclass) C.jstring {
	return jString(env, Cconst.Version)
}

func main() {}
