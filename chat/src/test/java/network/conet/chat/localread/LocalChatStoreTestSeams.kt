package network.conet.chat.localread

// Test-only meta write for the schema and version tests. Moved out of main (J147, T class, chat-sdk-android B15).
// It uses the internal members lock and setMeta of LocalChatStore, which main marks @VisibleForTesting.
internal fun LocalChatStore.setMetaForTest(k: String, v: String) = synchronized(lock) { setMeta(k, v) }
