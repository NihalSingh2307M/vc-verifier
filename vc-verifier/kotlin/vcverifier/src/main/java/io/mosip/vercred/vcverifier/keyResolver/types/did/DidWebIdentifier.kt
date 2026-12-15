package io.mosip.vercred.vcverifier.keyResolver.types.did

import java.net.URI

private const val HTTPS_SCHEME = "https"
private const val DEFAULT_HTTPS_PORT = 443
private const val ENCODED_COLON = "%3A"
internal const val DID_WEB_PREFIX = "did:web:"

internal object DidWebIdentifier {

    // Method-specific id per the did:web spec: host[%3Aport] followed by ":"-joined path segments.
    fun fromIssuer(issuer: URI): String {
        require(issuer.scheme.equals(HTTPS_SCHEME, ignoreCase = true)) { "did:web requires an https issuer" }
        val host = issuer.host
        require(!host.isNullOrBlank()) { "Issuer has no valid host" }
        require(issuer.rawUserInfo == null && issuer.rawQuery == null && issuer.rawFragment == null) {
            "Issuer must not contain user info, query or fragment"
        }

        val authority = buildString {
            append(host.lowercase().replace(":", ENCODED_COLON))
            if (issuer.port != -1 && issuer.port != DEFAULT_HTTPS_PORT) append(ENCODED_COLON).append(issuer.port)
        }
        val pathSegments = issuer.rawPath.orEmpty()
            .split('/')
            .filter { it.isNotEmpty() }
            .map { it.replace(":", ENCODED_COLON) }

        return DID_WEB_PREFIX + (listOf(authority) + pathSegments).joinToString(":")
    }
}