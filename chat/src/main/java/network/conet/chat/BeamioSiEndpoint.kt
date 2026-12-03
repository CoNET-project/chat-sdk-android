package network.conet.chat

import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Locale

/** The chain supplies a DNS label or a qualified SI hostname, never an authority or URL. */
object BeamioSiEndpoint {
    private const val SUFFIX = ".conet.network"
    private val LABEL = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

    fun host(nodeDomain: String): String? {
        val lower = nodeDomain.lowercase(Locale.ROOT)
        val prefix = if ('.' in nodeDomain) {
            if (!lower.endsWith(SUFFIX)) return null
            nodeDomain.dropLast(SUFFIX.length)
        } else nodeDomain
        val labels = prefix.split('.')
        if (labels.any { !LABEL.matches(it) || it.startsWith("xn--", ignoreCase = true) }) return null
        return (prefix.lowercase(Locale.ROOT) + SUFFIX).takeIf { it.length <= 253 }
    }

    fun postUrl(nodeDomain: String): String? =
        host(nodeDomain)?.let { parse("https://$it/post", "/post")?.toString() }

    fun parsePostUrl(raw: String): URL? = parse(raw, "/post")?.toURL()

    internal fun probeUrl(nodeDomain: String): URL? =
        host(nodeDomain)?.let { parse("https://$it/", "/")?.toURL() }

    fun openRegistryRpc(raw: String): HttpURLConnection? =
        parse(raw, "", "/")?.toURL()?.let { it.openConnection() as HttpURLConnection }
            ?.apply { instanceFollowRedirects = false }

    private fun parse(raw: String, vararg paths: String): URI? {
        val uri = runCatching { URI(raw).parseServerAuthority() }.getOrNull() ?: return null
        val hostname = uri.host ?: return null
        val canonical = host(hostname) ?: return null
        val originMatches = uri.scheme.equals("https", ignoreCase = true) &&
            hostname.equals(canonical, ignoreCase = true) && uri.rawAuthority == hostname
        if (!originMatches || uri.rawPath !in paths || uri.rawQuery != null || uri.rawFragment != null) return null
        return URI("https", canonical, uri.rawPath, null)
    }

    /** Common SDK POST/SSE entry. HTTP 3xx is returned to the caller as a failed request. */
    internal fun openPost(raw: String, connect: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }):
        HttpURLConnection? = parsePostUrl(raw)?.let(connect)?.apply { instanceFollowRedirects = false }
}
