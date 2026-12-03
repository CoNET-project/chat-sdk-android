package network.conet.chat

import com.sun.net.httpserver.HttpServer
import org.junit.Assert.*
import org.junit.Test
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URI
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class BeamioSiEndpointTest {
    @Test fun normalizesAsciiCaseAndRequiresARealSubdomain() {
        assertEquals("https://3ebc8623b5ff7be7.conet.network/post", BeamioSiCipherPost.postUrl("3EBC8623B5FF7BE7"))
        assertEquals("https://entry.conet.network/post", BeamioSiCipherPost.postUrl("Entry.CoNET.Network"))
        assertEquals("https://entry.conet.network/post",
            BeamioSiEndpoint.parsePostUrl("HTTPS://ENTRY.CONET.NETWORK/post")?.toExternalForm())

        listOf("outside.example/collect?", "outside.example", "entry@outside.example", "entry:443",
            "entry.conet.network:443", "entry.conet.network.", "entry.conet.network.outside.example",
            "entry..conet.network", "conet.network", "127.0.0.1", "[::1]", "ｅntry",
            "xn--bcher-kva", "İ", "entry%2foutside", "entry\\outside", " entry", "-entry", "x".repeat(64)).forEach {
            assertNull(it, BeamioSiCipherPost.postUrl(it))
        }
    }

    @Test fun parsesAuthorityAndOriginBeforeTappingTheNetwork() {
        val urls = listOf(
            "https://outside.example/collect?.conet.network/post",
            "https://entry.conet.network@outside.example/post",
            "https://outside.example@entry.conet.network/post",
            "https://entry.conet.network:443/post", "https://entry.conet.network:/post",
            "http://entry.conet.network/post", "https://entry.conet.network/post?x=1",
            "https://entry.conet.network/post#fragment", "https://entry.conet.network/%70ost",
            "https://entry%2e conet.network/post", "https://全集.conet.network/post",
        )
        for (url in urls) {
            assertNull(url, BeamioSiEndpoint.openPost(url) { error("Invalid origin opened a connection") })
        }
        assertEquals(BeamioOwnRouteCheck.ChainRoute.Error("invalid_rpc_origin"),
            BeamioOwnRouteCheck.readChainRoute("https://outside.example/collect?", "0x" + "11".repeat(20)))
    }

    @Test fun sharedSseRefusesAnOutsideOriginWithoutOpening() {
        val closed = CountDownLatch(1)
        var reason: String? = null
        BeamioSiCipherPost.postSse("https://outside.example/collect?", "test",
            onOpen = { error("Unexpected open") }, onEvent = { error("Unexpected SSE") },
            onClosed = { reason = it; closed.countDown() })
        assertTrue(closed.await(2, TimeUnit.SECONDS))
        assertEquals("invalid_si_endpoint", reason)
    }

    @Test fun returnsRedirectWithoutSendingToAnotherOrigin() {
        val outsideHits = AtomicInteger()
        val outside = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val entry = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        outside.createContext("/collect") { request ->
            outsideHits.incrementAndGet()
            request.sendResponseHeaders(204, -1)
            request.close()
        }
        try {
            outside.start()
            for (status in listOf(301, 302, 303, 307, 308)) {
                entry.createContext("/$status") { request ->
                    request.requestBody.use { it.readBytes() }
                    request.responseHeaders.add("Location", "http://127.0.0.1:${outside.address.port}/collect")
                    request.sendResponseHeaders(status, -1)
                    request.close()
                }
            }
            entry.start()
            for (status in listOf(301, 302, 303, 307, 308)) {
                val connection = checkNotNull(BeamioSiEndpoint.openPost("https://entry.conet.network/post") {
                    assertEquals("entry.conet.network", it.host)
                    URI("http://127.0.0.1:${entry.address.port}/$status").toURL().openConnection() as HttpURLConnection
                })
                try {
                    connection.requestMethod = "POST"
                    connection.doOutput = true
                    connection.outputStream.use { it.write(byteArrayOf(1)) }
                    assertEquals(status, connection.responseCode)
                } finally { connection.disconnect() }
            }
            assertEquals(0, outsideHits.get())
        } finally {
            entry.stop(0)
            outside.stop(0)
        }
    }
}
