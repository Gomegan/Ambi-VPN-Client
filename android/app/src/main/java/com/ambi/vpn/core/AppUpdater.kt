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
    private const val LATEST_API_URL =
        "https://api.github.com/repos/Gomegan/Ambi-VPN-Client/releases/latest"

    private val ALLOWED_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    )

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
        val body = fetchTextWithFallback(
            urlStr = LATEST_API_URL,
            mixedPort = mixedPort,
            accept = "application/vnd.github+json",
        )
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

        if (apkName.isNullOrBlank() || apkUrl.isNullOrBlank() || !isAllowedDownloadUrl(apkUrl)) {
            return@withContext null
        }

        var expectedSha: String? = null
        if (!sumsUrl.isNullOrBlank() && isAllowedDownloadUrl(sumsUrl)) {
            runCatching {
                val sums = fetchTextWithFallback(sumsUrl, mixedPort, null)
                expectedSha = parseSha256Sums(sums, apkName)
            }
        }

        AndroidUpdateInfo(
            currentVersion = BuildConfig.VERSION_NAME,
            latestVersion = latestVer,
            assetName = apkName,
            downloadUrl = apkUrl,
            expectedSha256 = expectedSha,
        )
    }

    suspend fun downloadApk(context: Context, info: AndroidUpdateInfo, mixedPort: Int?): File =
        withContext(Dispatchers.IO) {
            require(isAllowedDownloadUrl(info.downloadUrl)) { "Недопустимый URL обновления" }
            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            val target = File(dir, info.assetName)
            val tmp = File(dir, "${info.assetName}.tmp")
            tmp.delete()

            val actualSha = runCatching {
                downloadStream(info.downloadUrl, tmp, null)
            }.getOrElse { firstErr ->
                if (mixedPort != null && mixedPort > 0) {
                    tmp.delete()
                    downloadStream(info.downloadUrl, tmp, mixedPort)
                } else {
                    tmp.delete()
                    throw firstErr
                }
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
        val attempts = if (mixedPort != null && mixedPort > 0) listOf(null, mixedPort) else listOf(null)
        var lastErr: Throwable? = null
        for (port in attempts) {
            var conn: HttpURLConnection? = null
            try {
                val url = URL(urlStr)
                conn = if (port != null) {
                    val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
                    url.openConnection(proxy) as HttpURLConnection
                } else {
                    url.openConnection(Proxy.NO_PROXY) as HttpURLConnection
                }
                conn.connectTimeout = 8_000
                conn.readTimeout = 12_000
                conn.setRequestProperty("User-Agent", "Ambi-Android/${BuildConfig.VERSION_NAME}")
                if (accept != null) {
                    conn.setRequestProperty("Accept", accept)
                }
                val code = conn.responseCode
                if (code !in 200..299) {
                    error("HTTP $code")
                }
                return conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            } catch (t: Throwable) {
                lastErr = t
            } finally {
                runCatching { conn?.disconnect() }
            }
        }
        throw lastErr ?: IllegalStateException("Не удалось проверить обновления")
    }

    private fun downloadStream(urlStr: String, outFile: File, socksPort: Int?): String {
        var conn: HttpURLConnection? = null
        try {
            val url = URL(urlStr)
            conn = if (socksPort != null) {
                val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
                url.openConnection(proxy) as HttpURLConnection
            } else {
                url.openConnection(Proxy.NO_PROXY) as HttpURLConnection
            }
            conn.instanceFollowRedirects = true
            conn.connectTimeout = 10_000
            conn.readTimeout = 60_000
            conn.setRequestProperty("User-Agent", "Ambi-Android/${BuildConfig.VERSION_NAME}")
            val code = conn.responseCode
            if (code !in 200..299) {
                error("HTTP $code")
            }
            val digest = MessageDigest.getInstance("SHA-256")
            conn.inputStream.use { input ->
                outFile.outputStream().use { output ->
                    val buf = ByteArray(16 * 1024)
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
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
