package network.conet.chat.nativekey

import android.util.Log

/**
 * The log of a failure that a guard catches in the call-key judgement and in the reject preparation. The line names what failed and the exception's
 * class, never its message, cause or stack, so no key, armor or session content can reach the log through it. [line] is pure, so a test can read the
 * text without the Android log.
 */
internal object GuardFailureLog {
    const val TAG = "BeamioConetChat"

    /** `<what>: <exception class simple name>`, and nothing else. */
    fun line(what: String, e: Throwable): String = "$what: ${e.javaClass.simpleName}"

    /** Writes [line] at warning level. */
    fun warn(what: String, e: Throwable) {
        Log.w(TAG, line(what, e))
    }
}
