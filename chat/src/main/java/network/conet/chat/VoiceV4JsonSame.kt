package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject

/** Compares the complete signed JSON tree without depending on object key insertion order. */
internal object VoiceV4JsonSame {
    fun check(a: Any?, b: Any?): Boolean = when {
        a is JSONObject && b is JSONObject -> {
            val keys = a.keys().asSequence().toSet()
            keys == b.keys().asSequence().toSet() && keys.all { check(a.opt(it), b.opt(it)) }
        }
        a is JSONArray && b is JSONArray -> a.length() == b.length() && (0 until a.length()).all { check(a.opt(it), b.opt(it)) }
        a == null || b == null -> a == b
        a is Number && b is Number -> a.javaClass == b.javaClass && a == b
        else -> a.javaClass == b.javaClass && a == b
    }
}
