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
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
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
    private const val LATEST_API_URL =
        "https://api.github.com/repos/$OWNER/$REPO/releases/latest"
    private const val LATEST_WEB_URL =
        "https://github.com/$OWNER/$REPO/releases/latest"

    private const val PREFS_NAME = "ambi_updater_prefs"
    private const val KEY_PENDING_APK = "pending_apk_path"

    private val ALLOWED_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    )

    private val SAFE_ASSET_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{1,150}$")
    private val SAFE_TAG_REGEX = Regex("^[vV]?[0-9]+\\.[0-9]+(\\.[0-9]+)?$")

    fun isSafeAssetName(name: String): Boolean {
        val trimmed = name.trim()
        if (!SAFE_ASSET_REGEX.matches(trimmed)) return false
        if (trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\')) return false
        return true
    }

    fun isAllowedDownloadUrl(rawUrl: String): Boolean {
        val url = runCatching { URL(rawUrl.trim()) }.getOrNull() ?: return false
        if (!url.protocol.equals("https", ignoreCase = true)) return false
        if (!url.userInfo.isNullOrEmpty()) return false
        if (url.port != -1 && url.port != 443) return false
        val host = url.host?.lowercase().orEmpty()
        if (host !in ALLOWED_HOSTS) return false
        if (host == "github.com") {
            val prefix = "/$OWNER/$REPO/releases/download/".lowercase()
            if (!url.path.lowercase().startsWith(prefix)) return false
        }
        return true
    }

    fun isNewerVersion(current: String, latest: String): Boolean {
        val cur = parseSemver(current) ?: return false
        val lat = parseSemver(latest) ?: return false
        for (i in 0..2) {
            if (lat[i] > cur[i]) return true
            if (lat[i] < cur[i]) return false
        }
        return false
    }

    private fun parseSemver(raw: String): List<Long>? {
        val trimmed = raw.trim().trimStart('v', 'V')
        if (trimmed.contains('-')) return null
        val clean = trimmed.substringBefore('+').trim()
        if (clean.isEmpty()) return null
        val parts = clean.split('.')
        if (parts.size > 3) return null
        val nums = parts.map { it.toLongOrNull() ?: return null }
        return listOf(
            nums.getOrElse(0) { 0L },
            nums.getOrElse(1) { 0L },
            nums.getOrElse(2) { 0L },
        )
    }

    private fun isMatchingAndroidApk(name: String): Boolean {
        if (!isSafeAssetName(name)) return false
        val low = name.lowercase()
        return low.startsWith("ambi-") && low.endsWith("-arm64-v8a.apk")
    }

    private fun isFallbackAndroidApk(name: String): Boolean {
        if (!isSafeAssetName(name)) return false
        val low = name.lowercase()
        return low.startsWith("ambi-") && low.endsWith(".apk")
    }

    suspend fun checkForUpdate(mixedPort: Int?): AndroidUpdateInfo? = withContext(Dispatchers.IO) {
        val apiResult = runCatching {
            fetchTextWithFallback(
                urlStr = LATEST_API_URL,
                mixedPort = mixedPort,
                accept = "application/vnd.github+json",
            )
        }
        val body = apiResult.getOrElse { apiErr ->
            return@withContext runCatching { checkForUpdateViaWeb(mixedPort) }.getOrElse {
                val msg = apiErr.message.orEmpty()
                if (msg.contains("403") || msg.contains("429")) {
                    error("GitHub временно ограничил запросы. Повторите чуть позже.")
                } else {
                    throw apiErr
                }
            }
        }
        val obj = JSONObject(body)
        if (obj.optBoolean("draft", false) || obj.optBoolean("prerelease", false)) {
            return@withContext null
        }
        val tag = obj.optString("tag_name", "").trim()
        if (!SAFE_TAG_REGEX.matches(tag)) return@withContext null
        val latestVer = tag.trimStart('v', 'V')
        if (!isNewerVersion(BuildConfig.VERSION_NAME, latestVer)) {
            return@withContext null
        }

        val assets = obj.optJSONArray("assets") ?: return@withContext null
        var apkName: String? = null
        var apkUrl: String? = null
        val sumUrls = mutableListOf<String>()

        for (i in 0 until assets.length()) {
            val a = assets.optJSONObject(i) ?: continue
            val name = a.optString("name", "")
            val url = a.optString("browser_download_url", "")
            val low = name.lowercase()
            if (isMatchingAndroidApk(name)) {
                apkName = name
                apkUrl = url
            } else if (apkName == null && isFallbackAndroidApk(name)) {
                apkName = name
                apkUrl = url
            } else if (low == "sha256sums-android.txt" || low == "sha256sums.txt") {
                if (isAllowedDownloadUrl(url)) sumUrls.add(url)
            }
        }

        buildUpdateInfo(
            latestVer = latestVer,
            apkName = apkName,
            apkUrl = apkUrl,
            sumsUrls = sumUrls,
            mixedPort = mixedPort,
        )
    }

    private fun checkForUpdateViaWeb(mixedPort: Int?): AndroidUpdateInfo? {
        val finalUrl = resolveFinalUrlWithFallback(LATEST_WEB_URL, mixedPort)
        val tag = extractReleaseTagFromWebUrl(finalUrl) ?: return null
        if (!SAFE_TAG_REGEX.matches(tag)) return null
        val latestVer = tag.trimStart('v', 'V')
        if (!isNewerVersion(BuildConfig.VERSION_NAME, latestVer)) {
            return null
        }

        val expandedUrl = "https://github.com/$OWNER/$REPO/releases/expanded_assets/$tag"
        val html = fetchTextWithFallback(expandedUrl, mixedPort, "text/html")
        val assets = parseExpandedAssetsHtml(html, tag)

        var apkName: String? = null
        var apkUrl: String? = null
        val sumUrls = mutableListOf<String>()
        for ((name, url) in assets) {
            val low = name.lowercase()
            if (isMatchingAndroidApk(name)) {
                apkName = name
                apkUrl = url
            } else if (apkName == null && isFallbackAndroidApk(name)) {
                apkName = name
                apkUrl = url
            } else if (low == "sha256sums-android.txt" || low == "sha256sums.txt") {
                if (isAllowedDownloadUrl(url)) sumUrls.add(url)
            }
        }

        return buildUpdateInfo(
            latestVer = latestVer,
            apkName = apkName,
            apkUrl = apkUrl,
            sumsUrls = sumUrls,
            mixedPort = mixedPort,
        )
    }

    private fun buildUpdateInfo(
        latestVer: String,
        apkName: String?,
        apkUrl: String?,
        sumsUrls: List<String>,
        mixedPort: Int?,
    ): AndroidUpdateInfo? {
        if (apkName.isNullOrBlank() || !isSafeAssetName(apkName) || apkUrl.isNullOrBlank() || !isAllowedDownloadUrl(apkUrl)) {
            return null
        }

        // Fail-closed: require a matching SHA-256 entry from SHA256SUMS-android.txt or SHA256SUMS.txt
        var expectedSha: String? = null
        for (sumsUrl in sumsUrls) {
            val parsed = runCatching {
                val sums = fetchTextWithFallback(sumsUrl, mixedPort, null)
                parseSha256Sums(sums, apkName)
            }.getOrNull()
            if (!parsed.isNullOrBlank()) {
                expectedSha = parsed
                break
            }
        }
        val verifiedSha = expectedSha
            ?: error("В релизе отсутствует контрольная сумма SHA-256 для $apkName — установка заблокирована")

        return AndroidUpdateInfo(
            currentVersion = BuildConfig.VERSION_NAME,
            latestVersion = latestVer,
            assetName = apkName,
            downloadUrl = apkUrl,
            expectedSha256 = verifiedSha,
        )
    }

    private fun extractReleaseTagFromWebUrl(finalUrl: String): String? {
        val marker = "/releases/tag/"
        val pos = finalUrl.indexOf(marker)
        if (pos < 0) return null
        val raw = finalUrl.substring(pos + marker.length)
        val tag = raw.split('?', '#', '/').firstOrNull()?.trim().orEmpty()
        return tag.takeIf { it.isNotEmpty() && SAFE_TAG_REGEX.matches(it) }
    }

    private fun parseExpandedAssetsHtml(html: String, tag: String): List<Pair<String, String>> {
        val needle = "/$OWNER/$REPO/releases/download/$tag/"
        val out = mutableListOf<Pair<String, String>>()
        val seen = HashSet<String>()
        var idx = 0
        while (true) {
            val pos = html.indexOf(needle, idx)
            if (pos < 0) break
            val start = pos + needle.length
            var end = start
            while (end < html.length && html[end] !in charArrayOf('"', '\'', '<', ' ', '?')) {
                end++
            }
            val filename = html.substring(start, end).trim()
            if (isSafeAssetName(filename) && seen.add(filename)) {
                out.add(filename to "https://github.com$needle$filename")
            }
            idx = end
        }
        return out
    }

    private fun resolveFinalUrlWithFallback(urlStr: String, mixedPort: Int?): String {
        val useActiveProxy = mixedPort != null && mixedPort > 0
        return runBlocking {
            AmbiCoreBridge.updaterResolveLatestUrl(
                url = urlStr,
                currentVersion = BuildConfig.VERSION_NAME,
                useActiveProxy = useActiveProxy,
            )
        }
    }

    private fun extractCertSha256Set(pkgInfo: PackageInfo): Set<String> {
        val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val si = pkgInfo.signingInfo ?: return emptySet()
            if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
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
        if (archiveCode < installedCode) {
            error("Обнаружена попытка отката на более старую версию APK")
        }

        val installedCerts = extractCertSha256Set(installedInfo)
        val archiveCerts = extractCertSha256Set(archiveInfo)
        if (installedCerts.isEmpty() || archiveCerts.isEmpty() || installedCerts.intersect(archiveCerts).isEmpty()) {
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
            // Clean stale APKs from previous updates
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
        val f = File(path)
        return if (f.isFile) f else null
    }

    fun launchApkInstaller(context: Context, apkFile: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            // Persist downloaded verified APK across Android 11+ permission restart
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
        verifyDownloadedApk(context, apkFile)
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

    private fun parseSha256Sums(text: String, filename: String): String? {
        for (line in text.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            val idx = trimmed.indexOfFirst { it.isWhitespace() }
            if (idx <= 0) continue
            val hash = trimmed.substring(0, idx).trim()
            val name = trimmed.substring(idx).trim().trimStart('*').trim()
            if (hash.length == 64 &&
                hash.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' } &&
                name.equals(filename, ignoreCase = true)
            ) {
                return hash.lowercase()
            }
        }
        return null
    }

    private fun fetchTextWithFallback(urlStr: String, mixedPort: Int?, accept: String?): String {
        val useActiveProxy = mixedPort != null && mixedPort > 0
        return runBlocking {
            AmbiCoreBridge.updaterFetchText(
                url = urlStr,
                currentVersion = BuildConfig.VERSION_NAME,
                accept = accept,
                useActiveProxy = useActiveProxy,
            )
        }
    }
}
