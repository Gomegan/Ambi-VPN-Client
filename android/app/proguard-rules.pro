# Rust FFI JNI bridge (libambi_core.so)
-keep class com.ambi.vpn.core.AmbiCoreBridge {
    public native <methods>;
    *;
}

# Keep all FFI @Serializable models and request envelopes intact
-keep class com.ambi.vpn.core.** { *; }

# Go sing-box JNI exports + Cgo reverse-JNI callbacks (libsingbox_jni.so)
-keep class com.ambi.vpn.engine.NativeSingbox {
    public native <methods>;
    public static boolean onProtectSocket(int);
    public static int onFindConnectionOwner(int, java.lang.String, int, java.lang.String, int);
    public static java.lang.String onPackageNameByUid(int);
    *;
}
-keep class com.ambi.vpn.engine.NativeSingbox$PlatformBridgeCallbacks { *; }

# Go Xray JNI exports (libxray_jni.so)
-keep class com.ambi.vpn.engine.NativeXray {
    public native <methods>;
    *;
}

# kotlinx.serialization runtime rules
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.ambi.vpn.**$$serializer { *; }
-keepclassmembers class com.ambi.vpn.** {
    *** Companion;
}
-keepclasseswithmembers class com.ambi.vpn.** {
    kotlinx.serialization.KSerializer serializer(...);
}
