package com.ambi.vpn.core

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.ambi.vpn.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.URL
import java.security.MessageDigest

data class AndroidUpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val assetName: String,
    val downloadUrl: String,
    val expectedSha256: String,
)

object AppUpdater {
    private const val OWNER = "Gomegan"
    private const val REPO = "Ambi-VPN-Client"
    private const val PREFS_NAME = "ambi_updater_prefs"
    private const val KEY_PENDING_APK = "pending_apk_path"

    private val SAFE_ASSET_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{1,150}$")

    fun isSafeAssetName(name: String): Boolean {
        val trimmed = name.trim()
        if (!SAFE_ASSET_REGEX.matches(trimmed)) return false
        if (trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\')) return false
        return true
    }

    /**
     * Restricts initial APK download URLs strictly to this repository's
     * `https://github.com/Gomegan/Ambi-VPN-Client/releases/download/<tag>/<asset>`.
     */
    fun isAllowedDownloadUrl(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        val low = trimmed.lowercase()
        if (low.contains("..") || low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains('\\')) {
            return false
        }
        val url = runCatching { URL(trimmed) }.getOrNull() ?: return false
        if (!url.protocol.equals("https", ignoreCase = true)) return false
        if (!url.userInfo.isNullOrEmpty()) return false
        if (url.port != -1 && url.port != 443) return false
        val host = url.host?.lowercase().orEmpty()
        if (host != "github.com") return false
        val prefix = "/$OWNER/$REPO/releases/download/".lowercase()
        val pathLow = url.path.lowercase()
        if (!pathLow.startsWith(prefix)) return false
        val parts = pathLow.removePrefix(prefix).split('/')
        return parts.size == 2 && parts[0].isNotBlank() && parts[1].isNotBlank()
    }

    /**
     * Delegates release metadata lookup, SHA256SUMS parsing, and Ed25519 signature verification
     * directly to `rf-vpn-core` (single source of truth shared with Windows).
     */
    suspend fun checkForUpdate(mixedPort: Int?): AndroidUpdateInfo? = withContext(Dispatchers.IO) {
        val useActiveProxy = mixedPort != null && mixedPort > 0
        val dto = AmbiCoreBridge.checkForUpdate(
            currentVersion = BuildConfig.VERSION_NAME,
            useActiveProxy = useActiveProxy,
        ) ?: return@withContext null

        val sha = dto.expectedSha256?.trim().orEmpty()
        if (!isSafeAssetName(dto.assetName) ||
            !isAllowedDownloadUrl(dto.downloadUrl) ||
            sha.length != 64 ||
            !sha.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
        ) {
            error("Получены некорректные или неподписанные метаданные обновления")
        }
        AndroidUpdateInfo(
            currentVersion = dto.currentVersion.ifBlank { BuildConfig.VERSION_NAME },
            latestVersion = dto.latestVersion,
            assetName = dto.assetName,
            downloadUrl = dto.downloadUrl,
            expectedSha256 = sha.lowercase(),
        )
    }

    private fun extractCertSha256Set(pkgInfo: PackageInfo): Set<String> {
        // Strictly compare active APK signers (`apkContentsSigners`) instead of historical rotated certs.
        val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.signingInfo?.apkContentsSigners
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.signatures
        } ?: return emptySet()
        val md = MessageDigest.getInstance("SHA-256")
        return sigs.map { sig ->
            md.reset()
            md.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    @Suppress("DEPRECATION")
    private fun verifyDownloadedApk(context: Context, apkFile: File) {
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        val archiveInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
        } ?: error("Скачанный файл не является корректным APK")

        if (archiveInfo.packageName != context.packageName) {
            error("APK не совпадает с идентификатором приложения Ambi")
        }

        val installedInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageInfo(context.packageName, flags)
        }

        val archiveCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            archiveInfo.longVersionCode
        } else {
            archiveInfo.versionCode.toLong()
        }
        val installedCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            installedInfo.longVersionCode
        } else {
            installedInfo.versionCode.toLong()
        }
        if (archiveCode <= installedCode) {
            error("Обнаружена попытка отката или повторной установки версии APK (versionCode=$archiveCode <= $installedCode)")
        }

        val installedCerts = extractCertSha256Set(installedInfo)
        val archiveCerts = extractCertSha256Set(archiveInfo)
        if (installedCerts.isEmpty() || archiveCerts.isEmpty() || installedCerts != archiveCerts) {
            error("Подпись загруженного APK не совпадает с текущей установленной версией Ambi")
        }
    }

    suspend fun downloadApk(context: Context, info: AndroidUpdateInfo, mixedPort: Int?): File =
        withContext(Dispatchers.IO) {
            require(isSafeAssetName(info.assetName)) { "Недопустимое имя файла обновления" }
            require(isAllowedDownloadUrl(info.downloadUrl)) { "Недопустимый URL обновления" }
            val expectedSha = info.expectedSha256.trim()
            require(expectedSha.length == 64 && expectedSha.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
                "Отсутствует контрольная сумма SHA-256 обновления"
            }

            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            dir.listFiles()?.forEach { f ->
                if (f.isFile && f.name != info.assetName) {
                    runCatching { f.delete() }
                }
            }

            val target = File(dir, info.assetName)
            val canonicalDir = dir.canonicalFile
            require(target.canonicalFile.parentFile == canonicalDir) {
                "Недопустимый путь сохранения обновления"
            }
            val tmp = File(dir, "${info.assetName}.tmp")
            val useActiveProxy = mixedPort != null && mixedPort > 0
            val actualSha = try {
                AmbiCoreBridge.updaterDownloadFile(
                    url = info.downloadUrl,
                    currentVersion = BuildConfig.VERSION_NAME,
                    destPath = tmp.absolutePath,
                    useActiveProxy = useActiveProxy,
                )
            } catch (t: Throwable) {
                tmp.delete()
                throw t
            }

            if (!actualSha.equals(expectedSha, ignoreCase = true)) {
                tmp.delete()
                error("Контрольная сумма APK не совпала")
            }

            runCatching { verifyDownloadedApk(context, tmp) }.onFailure { err ->
                tmp.delete()
                throw err
            }

            if (target.exists()) target.delete()
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            target
        }

    fun consumePendingApk(context: Context): File? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val path = prefs.getString(KEY_PENDING_APK, null) ?: return null
        prefs.edit().remove(KEY_PENDING_APK).apply()
        val updatesDir = File(context.cacheDir, "updates").canonicalFile
        val candidate = runCatching { File(path).canonicalFile }.getOrNull() ?: return null
        if (candidate.parentFile != updatesDir || !candidate.isFile) {
            return null
        }
        return candidate
    }

    suspend fun launchApkInstaller(context: Context, apkFile: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_PENDING_APK, apkFile.absolutePath)
                .apply()
            val permIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(permIntent)
            return
        }
        withContext(Dispatchers.IO) {
            verifyDownloadedApk(context, apkFile)
        }
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile,
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(installIntent)
    }
}
