package io.mosip.vercred.vcverifier.keyResolver.types.did

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.URI

class DidWebIdentifierTest {

    @Test
    fun `should build did web from a bare host`() {
        assertEquals("did:web:example.com", DidWebIdentifier.fromIssuer(URI("https://example.com")))
    }

    @Test
    fun `should ignore a trailing slash and lowercase the host`() {
        assertEquals("did:web:example.com", DidWebIdentifier.fromIssuer(URI("https://Example.COM/")))
    }

    @Test
    fun `should percent encode a non default port`() {
        assertEquals("did:web:example.com%3A8443", DidWebIdentifier.fromIssuer(URI("https://example.com:8443")))
    }

    @Test
    fun `should drop the default https port`() {
        assertEquals("did:web:example.com", DidWebIdentifier.fromIssuer(URI("https://example.com:443")))
    }

    @Test
    fun `should join path segments with colons`() {
        assertEquals(
            "did:web:example.com%3A3000:v1:certify",
            DidWebIdentifier.fromIssuer(URI("https://example.com:3000/v1/certify/"))
        )
    }

    @Test
    fun `should reject a non https issuer`() {
        assertThrows<IllegalArgumentException> { DidWebIdentifier.fromIssuer(URI("http://example.com")) }
    }

    @Test
    fun `should reject an issuer with user info query or fragment`() {
        assertThrows<IllegalArgumentException> { DidWebIdentifier.fromIssuer(URI("https://user@example.com")) }
        assertThrows<IllegalArgumentException> { DidWebIdentifier.fromIssuer(URI("https://example.com?a=b")) }
        assertThrows<IllegalArgumentException> { DidWebIdentifier.fromIssuer(URI("https://example.com#frag")) }
    }
}