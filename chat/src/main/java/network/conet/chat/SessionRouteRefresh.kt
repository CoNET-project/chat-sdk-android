package network.conet.chat

/** Safe, account-bound adoption of a route whose registration/readback has already been verified. */
internal object SessionRouteRefresh {
    fun verifiedRouteForSession(
        sessionEoa: String,
        activeSessionEoa: String,
        registeredEoa: String,
        routeArmor: String?,
    ): String? {
        if (sessionEoa.isBlank() || activeSessionEoa.isBlank() || registeredEoa.isBlank()) return null
        if (!sessionEoa.equals(activeSessionEoa, ignoreCase = true)) return null
        if (!sessionEoa.equals(registeredEoa, ignoreCase = true)) return null
        return routeArmor?.takeIf { it.contains("BEGIN PGP PUBLIC KEY BLOCK") }
    }

    enum class FailureStage(val wire: String) {
        MISSING_OWN_ROUTE("missing_own_route"),
        WALLET_SIGN("wallet_sign"),
        ROUTE_ENCRYPTION("route_encryption"),
        NO_ENTRY_KEY("no_entry_key"),
        ENTRY_WRAP("entry_wrap"),
        SSE_OPEN("sse_open"),
        OTHER("other"),
    }

    class StageFailure(val stage: FailureStage, cause: Throwable) : Exception(cause.message ?: stage.wire, cause)

    fun failureStage(error: Throwable): FailureStage = when (error) {
        is StageFailure -> error.stage
        else -> when (error.message) {
            "missing_own_route" -> FailureStage.MISSING_OWN_ROUTE
            "no_entry_key" -> FailureStage.NO_ENTRY_KEY
            else -> FailureStage.OTHER
        }
    }
}
