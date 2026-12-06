package network.conet.chat.passcode

/**
 * Shared format checks for incoming-call ids and EOAs (used by [IncomingCallRegistry.bind]).
 * Formerly on PasscodeUnlockEntry; unlock bridge commands are removed (D91 cont.5).
 */
internal object CallIdFormat {
    private val EOA_RE = Regex("^0x[0-9a-f]{40}$")
    private val CALL_ID_RE = Regex("^[A-Za-z0-9_-]{8,128}$")

    fun isEoa(value: String): Boolean = EOA_RE.matches(value.lowercase())

    fun isCallId(value: String): Boolean = CALL_ID_RE.matches(value)
}
