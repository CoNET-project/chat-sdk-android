package network.conet.chat.nativekey

// Test-only resets of state in the formal Sources. They were removed from main (J147, T class, chat-sdk-android B15).
// Each one reaches the state through an internal member marked @VisibleForTesting in main. Production code never calls these.

internal fun NativeWalletVault.Companion.resetLaunchForTests() {
    windowAutoUsed.set(false)
}

internal fun MnemonicPreread.resetForTests() = synchronized(lock) {
    acceptedSeq = 0L
    latestSeq = 0L
    cached = null
    inFlight = false
}

internal fun PublicIdentitySnapshot.resetForTests() {
    map.clear()
    nowMs = { System.currentTimeMillis() }
}

internal fun KpgpUpgradeTrigger.resetForTests() {
    ran.set(false)
    inFlight.clear()
    settled.clear()
    retryAtMs.clear()
    attempts.clear()
}

internal fun NativeAccountCreateHost.resetForTests() = synchronized(this) {
    pageReqId = null
    resultSeen = false
    completed.clear()
    queryKey = null
}

internal fun NativeWallet.installVaultForTest(vault: NativeWalletVault?) {
    synchronized(this) { instance = vault }
}

internal fun PwaEmptySignal.resetForTests() = synchronized(lock) {
    lastSeq = 0L
    lastState = null
}

internal fun AccountRegisterCommand.Flight.resetForTests() = inFlight.clear()

internal fun VaultWarmUp.resetForTests() {
    identityPending.clear()
}

internal fun IdentityRegisterFlight.resetForTests() = synchronized(this) {
    inFlight.clear()
}

internal fun FirstIdentityRegistered.resetForTests() = routeOf.clear()

internal fun FirstIdentityCoordinator.Companion.resetAttemptsForTests() {
    attempts.clear()
    silentSince.clear()
    pendingSent.clear()
}

internal fun FirstIdentityEvents.resetForTests() {
    synchronized(monitor) {
        terminal.clear()
        pending.clear()
        activeAccount = null
    }
}
