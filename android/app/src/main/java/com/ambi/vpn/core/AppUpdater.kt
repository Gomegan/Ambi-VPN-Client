package com.ambi.vpn.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.ambi.vpn.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest

data class AndroidUpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val assetName: String,
    val downloadUrl: String,
    val expectedSha256: String?,
)

object AppUpdater {
    private const val OWNER = "Gomegan"
    private const val REPO = "Ambi-VPN-Client"
    private const val LATEST_API_URL =
        "https://api.github.com/repos/$OWNER/$REPO/releases/latest"
    private const val LATEST_WEB_URL =
        "https://github.com/$OWNER/$REPO/releases/latest"

    private val ALLOWED_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    )

    private val ALLOWED_METADATA_HOSTS = ALLOWED_HOSTS + "api.github.com"

    /**
     * When the VPN tunnel (or ephemeral core proxy) is listening on `mixedPort`,
     * route checks and APK downloads through VPN first so the app's own self-exclusion
     * (`addDisallowedApplication`) never forces updates over an unproxied carrier link.
     */
    internal fun proxyAttemptOrder(mixedPort: Int?): List<Int?> =
        if (mixedPort != null && mixedPort > 0) listOf(mixedPort, null) else listOf(null)

    fun isAllowedDownloadUrl(rawUrl: String): Boolean {
        val uri = runCatching { Uri.parse(rawUrl.trim()) }.getOrNull() ?: return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        val host = uri.host?.lowercase().orEmpty()
        return host in ALLOWED_HOSTS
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
        val clean = raw.trim().trimStart('v', 'V').substringBefore('-').substringBefore('+').trim()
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
        val latestVer = obj.optString("tag_name", "").trim().trimStart('v', 'V')
        if (!isNewerVersion(BuildConfig.VERSION_NAME, latestVer)) {
            return@withContext null
        }

        val assets = obj.optJSONArray("assets") ?: return@withContext null
        var apkName: String? = null
        var apkUrl: String? = null
        var sumsUrl: String? = null

        for (i in 0 until assets.length()) {
            val a = assets.optJSONObject(i) ?: continue
            val name = a.optString("name", "")
            val url = a.optString("browser_download_url", "")
            val low = name.lowercase()
            if (low.startsWith("ambi-") && low.endsWith(".apk")) {
                apkName = name
                apkUrl = url
            } else if (low == "sha256sums.txt") {
                sumsUrl = url
            }
        }

        buildUpdateInfo(
            latestVer = latestVer,
            apkName = apkName,
            apkUrl = apkUrl,
            sumsUrl = sumsUrl,
            mixedPort = mixedPort,
        )
    }

    private fun checkForUpdateViaWeb(mixedPort: Int?): AndroidUpdateInfo? {
        val finalUrl = resolveFinalUrlWithFallback(LATEST_WEB_URL, mixedPort)
        val tag = extractReleaseTagFromWebUrl(finalUrl) ?: return null
        val latestVer = tag.trim().trimStart('v', 'V')
        if (!isNewerVersion(BuildConfig.VERSION_NAME, latestVer)) {
            return null
        }

        val expandedUrl = "https://github.com/$OWNER/$REPO/releases/expanded_assets/$tag"
        val html = fetchTextWithFallback(expandedUrl, mixedPort, "text/html")
        val assets = parseExpandedAssetsHtml(html, tag)

        var apkName: String? = null
        var apkUrl: String? = null
        var sumsUrl: String? = null
        for ((name, url) in assets) {
            val low = name.lowercase()
            if (apkName == null && low.startsWith("ambi-") && low.endsWith(".apk")) {
                apkName = name
                apkUrl = url
            } else if (sumsUrl == null && low == "sha256sums.txt") {
                sumsUrl = url
            }
        }

        return buildUpdateInfo(
            latestVer = latestVer,
            apkName = apkName,
            apkUrl = apkUrl,
            sumsUrl = sumsUrl,
            mixedPort = mixedPort,
        )
    }

    private fun buildUpdateInfo(
        latestVer: String,
        apkName: String?,
        apkUrl: String?,
        sumsUrl: String?,
        mixedPort: Int?,
    ): AndroidUpdateInfo? {
        if (apkName.isNullOrBlank() || apkUrl.isNullOrBlank() || !isAllowedDownloadUrl(apkUrl)) {
            return null
        }

        var expectedSha: String? = null
        if (!sumsUrl.isNullOrBlank() && isAllowedDownloadUrl(sumsUrl)) {
            runCatching {
                val sums = fetchTextWithFallback(sumsUrl, mixedPort, null)
                expectedSha = parseSha256Sums(sums, apkName)
            }
        }

        return AndroidUpdateInfo(
            currentVersion = BuildConfig.VERSION_NAME,
            latestVersion = latestVer,
            assetName = apkName,
            downloadUrl = apkUrl,
            expectedSha256 = expectedSha,
        )
    }

    private fun extractReleaseTagFromWebUrl(finalUrl: String): String? {
        val marker = "/releases/tag/"
        val pos = finalUrl.indexOf(marker)
        if (pos < 0) return null
        val raw = finalUrl.substring(pos + marker.length)
        val tag = raw.split('?', '#', '/').firstOrNull()?.trim().orEmpty()
        return tag.takeIf { it.isNotEmpty() }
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
            if (filename.isNotEmpty() && !filename.contains('/') && seen.add(filename)) {
                out.add(filename to "https://github.com$needle$filename")
            }
            idx = end
        }
        return out
    }

    private fun openRawConnection(url: URL, proxyPort: Int?): HttpURLConnection {
        return if (proxyPort != null) {
            val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort))
            url.openConnection(proxy) as HttpURLConnection
        } else {
            url.openConnection(Proxy.NO_PROXY) as HttpURLConnection
        }
    }

    private fun openFollowingAllowedRedirects(
        urlStr: String,
        proxyPort: Int?,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        accept: String?,
        allowedHosts: Set<String>,
    ): Pair<String, HttpURLConnection> {
        var currentUrl = urlStr
        repeat(8) {
            val url = URL(currentUrl)
            var conn: HttpURLConnection? = null
            var keepOpen = false
            try {
                conn = openRawConnection(url, proxyPort)
                conn.instanceFollowRedirects = false
                conn.connectTimeout = connectTimeoutMs
                conn.readTimeout = readTimeoutMs
                conn.setRequestProperty("User-Agent", "Ambi-Android/${BuildConfig.VERSION_NAME}")
                if (accept != null) {
                    conn.setRequestProperty("Accept", accept)
                }
                val code = conn.responseCode
                if (code in 300..399) {
                    val loc = conn.getHeaderField("Location")?.trim().orEmpty()
                    if (loc.isEmpty()) error("HTTP $code")
                    val resolved = URL(url, loc)
                    val hostLow = resolved.host?.lowercase().orEmpty()
                    if (!resolved.protocol.equals("https", ignoreCase = true) || hostLow !in allowedHosts) {
                        error("Недопустимый redirect host")
                    }
                    currentUrl = resolved.toString()
                } else if (code in 200..299) {
                    keepOpen = true
                    return currentUrl to conn
                } else {
                    error("HTTP $code")
                }
            } finally {
                if (!keepOpen) {
                    runCatching { conn?.disconnect() }
                }
            }
        }
        error("Слишком много перенаправлений")
    }

    private fun resolveFinalUrlWithFallback(urlStr: String, mixedPort: Int?): String {
        var lastErr: Throwable? = null
        for (port in proxyAttemptOrder(mixedPort)) {
            try {
                val (finalUrl, conn) = openFollowingAllowedRedirects(
                    urlStr = urlStr,
                    proxyPort = port,
                    connectTimeoutMs = 10_000,
                    readTimeoutMs = 15_000,
                    accept = "text/html",
                    allowedHosts = setOf("github.com"),
                )
                runCatching { conn.disconnect() }
                return finalUrl
            } catch (t: Throwable) {
                lastErr = t
            }
        }
        throw lastErr ?: IllegalStateException("Не удалось подключиться к GitHub")
    }

    suspend fun downloadApk(context: Context, info: AndroidUpdateInfo, mixedPort: Int?): File =
        withContext(Dispatchers.IO) {
            require(isAllowedDownloadUrl(info.downloadUrl)) { "Недопустимый URL обновления" }
            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            val target = File(dir, info.assetName)
            val tmp = File(dir, "${info.assetName}.tmp")

            var actualSha: String? = null
            var lastErr: Throwable? = null
            for (port in proxyAttemptOrder(mixedPort)) {
                tmp.delete()
                try {
                    actualSha = downloadStream(info.downloadUrl, tmp, port)
                    break
                } catch (t: Throwable) {
                    lastErr = t
                }
            }
            if (actualSha == null) {
                tmp.delete()
                throw lastErr ?: IllegalStateException("Не удалось загрузить обновление")
            }

            if (!info.expectedSha256.isNullOrBlank() &&
                !actualSha.equals(info.expectedSha256, ignoreCase = true)
            ) {
                tmp.delete()
                error("Контрольная сумма APK не совпала")
            }

            if (target.exists()) target.delete()
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            target
        }

    fun launchApkInstaller(context: Context, apkFile: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val permIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(permIntent)
            return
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

    private fun parseSha256Sums(text: String, filename: String): String? {
        for (line in text.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            val idx = trimmed.indexOfFirst { it.isWhitespace() }
            if (idx <= 0) continue
            val hash = trimmed.substring(0, idx).trim()
            val name = trimmed.substring(idx).trim().trimStart('*').trim()
            if (hash.length == 64 && name.equals(filename, ignoreCase = true)) {
                return hash.lowercase()
            }
        }
        return null
    }

    private fun fetchTextWithFallback(urlStr: String, mixedPort: Int?, accept: String?): String {
        var lastErr: Throwable? = null
        for (port in proxyAttemptOrder(mixedPort)) {
            var conn: HttpURLConnection? = null
            try {
                conn = openFollowingAllowedRedirects(
                    urlStr = urlStr,
                    proxyPort = port,
                    connectTimeoutMs = 10_000,
                    readTimeoutMs = 15_000,
                    accept = accept,
                    allowedHosts = ALLOWED_METADATA_HOSTS,
                ).second
                return conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            } catch (t: Throwable) {
                lastErr = t
            } finally {
                runCatching { conn?.disconnect() }
            }
        }
        throw lastErr ?: IllegalStateException("Не удалось проверить обновления")
    }

    private fun downloadStream(urlStr: String, outFile: File, proxyPort: Int?): String {
        var conn: HttpURLConnection? = null
        try {
            conn = openFollowingAllowedRedirects(
                urlStr = urlStr,
                proxyPort = proxyPort,
                connectTimeoutMs = 12_000,
                readTimeoutMs = 60_000,
                accept = null,
                allowedHosts = ALLOWED_HOSTS,
            ).second
            val digest = MessageDigest.getInstance("SHA-256")
            conn.inputStream.use { input ->
                outFile.outputStream().use { output ->
                    val buf = ByteArray(16 * 1024)
                    while (true) {
                        val read = input.read(buf)
                        if (read < 0) break
                        if (read == 0) continue
                        digest.update(buf, 0, read)
                        output.write(buf, 0, read)
                    }
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        } finally {
            runCatching { conn?.disconnect() }
        }
    }
}
