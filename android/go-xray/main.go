package main

/*
#include <jni.h>
#include <stdlib.h>
#include <android/log.h>

#cgo LDFLAGS: -llog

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
	"net"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/core"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	_ "golang.org/x/crypto/x509roots/fallback"
)

func init() {
	if os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
	}
}

var (
	xrayMu       sync.Mutex
	xrayInstance *core.Instance
)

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

func applyAndroidResolver(fallbackDns string) {
	dnsHost := strings.TrimSpace(fallbackDns)
	if dnsHost == "" {
		dnsHost = "77.88.8.8"
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(dnsHost, "53"))
		},
	}
}

func injectErrorLogPath(cfgJson string, logPath string) string {
	cleanPath := strings.TrimSpace(logPath)
	if cleanPath == "" {
		return cfgJson
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(cfgJson), &root); err != nil {
		return cfgJson
	}
	logMap, ok := root["log"].(map[string]any)
	if !ok || logMap == nil {
		logMap = make(map[string]any)
	}
	logMap["error"] = cleanPath
	root["log"] = logMap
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
		if err := inst.Close(); err != nil {
			debug.FreeOSMemory()
			return err.Error()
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
) C.jstring {
	cfgJson := goString(env, jConfigJson)
	logPath := goString(env, jLogPath)
	fallbackDns := goString(env, jFallbackDns)

	stopActiveXray()
	applyAndroidResolver(fallbackDns)
	patchedCfg := injectErrorLogPath(cfgJson, logPath)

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
