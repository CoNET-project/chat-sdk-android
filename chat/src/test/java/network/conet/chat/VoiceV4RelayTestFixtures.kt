package network.conet.chat

import org.json.JSONObject
import org.junit.rules.ExternalResource
import java.util.Base64

/**
 * Installs the voice-v4 conformance export's synthetic infrastructure node table and
 * test-only mailbox key exclusion set for plain JVM unit tests that lack an Android Context.
 */
object VoiceV4RelayTestFixtures {
    private val loader = requireNotNull(VoiceV4RelayTestFixtures::class.java.classLoader)

    private fun readJson(relPath: String): JSONObject =
        JSONObject(requireNotNull(loader.getResourceAsStream("voice-v4/$relPath")).use { it.readBytes().toString(Charsets.UTF_8) })

    val nodes: List<BeamioChatPgpStore.SiNode> by lazy {
        val rows = readJson("vectors/wire/infra-node-table.json").getJSONArray("rows")
        (0 until rows.length()).map { i ->
            val r = rows.getJSONObject(i).getJSONObject("row")
            val armor = String(Base64.getDecoder().decode(r.getString("PGP")), Charsets.UTF_8)
            BeamioChatPgpStore.SiNode(
                ip = r.getString("ip_addr"),
                domain = r.getString("PGPKey"),
                region = r.getString("region"),
                armoredPublicKey = armor,
            )
        }
    }

    val mailboxKeyIds: Set<String> by lazy {
        val mb = readJson("fixtures/test-only-relay-pgp.json").getJSONArray("mailbox")
        (0 until mb.length()).map { mb.getJSONObject(it).getString("keyID").uppercase() }.toSet()
    }

    fun install() {
        BeamioGuardianNodeWatch.relayNodeLoader = { nodes }
        BeamioGuardianNodeWatch.relayRefreshOnce = {}
        BeamioGuardianNodeWatch.mailboxKeyLoader = { _, _ -> mailboxKeyIds }
    }

    fun clear() {
        BeamioGuardianNodeWatch.relayNodeLoader = null
        BeamioGuardianNodeWatch.relayRefreshOnce = null
        BeamioGuardianNodeWatch.mailboxKeyLoader = null
        BeamioGuardianNodeWatch.clearPeerRoutes()
    }

    fun rule(): ExternalResource = object : ExternalResource() {
        override fun before() = install()
        override fun after() = clear()
    }
}
