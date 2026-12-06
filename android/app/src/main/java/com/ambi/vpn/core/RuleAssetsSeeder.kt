package com.ambi.vpn.core

import android.annotation.SuppressLint
import android.content.Context
import android.provider.Settings
import java.io.File
import java.security.MessageDigest
import java.util.UUID

/**
 * Seeds bundled RF `.srs` rule-set databases from `assets/rules/` on first install
 * without clobbering newer files downloaded by the user via `update_geo_rules`.
 */
object RuleAssetsSeeder {
    private val BUNDLED_RULE_FILES = listOf(
        "geoip-ru.srs",
        "geosite-category-ru.srs",
    )
    private const val MIN_VALID_SRS_BYTES = 512L

    fun ensureBundledRulesSeeded(context: Context): File {
        val dataRoot = context.filesDir
        val rulesDir = File(dataRoot, "rules")
        if (!rulesDir.exists()) {
            rulesDir.mkdirs()
        }

        for (fileName in BUNDLED_RULE_FILES) {
            val target = File(rulesDir, fileName)
            if (target.isFile && target.length() >= MIN_VALID_SRS_BYTES) {
                continue
            }
            val tmp = File(rulesDir, "$fileName.seed.tmp")
            try {
                context.assets.open("rules/$fileName").use { input ->
                    tmp.outputStream().use { output ->
                        input.copyTo(output)
                    }
                }
                if (tmp.length() >= MIN_VALID_SRS_BYTES) {
                    if (target.exists()) {
                        target.delete()
                    }
                    if (!tmp.renameTo(target)) {
                        tmp.copyTo(target, overwrite = true)
                        tmp.delete()
                    }
                } else {
                    tmp.delete()
                }
            } catch (_: Throwable) {
                tmp.delete()
            }
        }
        return dataRoot
    }

    @SuppressLint("HardwareIds")
    fun computeDefaultDeviceHwid(context: Context): String {
        val rawId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrNull()?.trim().orEmpty()
        val seed = if (rawId.isNotEmpty() && rawId != "9774d56d682e549c") {
            "ambi-android:$rawId"
        } else {
            "ambi-android:${UUID.randomUUID()}"
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray(Charsets.UTF_8))
        return digest.take(12).joinToString("") { "%02x".format(it) }
    }
}
