package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.FutureTask

/** K2: one confirmation in flight or one armed retry per armorHash; retries go through the main thread; nothing after cancelAll. */
class StoredAckRetryTest {
    private class Harness {
        val posts = ArrayList<Pair<String, (Boolean) -> Unit>>()
        val timers = ArrayList<Pair<Long, Runnable>>()
        val futures = ArrayList<FutureTask<Unit>>()
        val mainQueue = ArrayList<Runnable>()
        val tracker = StoredAckRetry(
            schedule = { delay, task ->
                timers.add(delay to task)
                FutureTask<Unit>(Runnable {}, Unit).also { futures.add(it) }
            },
            onMain = { mainQueue.add(it) },
            post = { hash, done -> posts.add(hash to done) },
        )
    }

    @Test fun confirmWhileInFlightPostsOnce() {
        val h = Harness()
        h.tracker.confirm("a")
        h.tracker.confirm("a")
        assertEquals(1, h.posts.size)
    }

    @Test fun successSchedulesNothingAndALaterRedeliveryConfirmsAgain() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(true)
        assertTrue(h.timers.isEmpty())
        h.tracker.confirm("a")
        assertEquals(2, h.posts.size)
    }

    @Test fun failureArmsOneRetryAndAFurtherConfirmDoesNotDuplicateIt() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(false)
        assertEquals(1, h.timers.size)
        assertEquals(30_000L, h.timers[0].first)
        h.tracker.confirm("a")
        assertEquals(1, h.posts.size)
        assertEquals(1, h.timers.size)
    }

    @Test fun timerHopsToTheMainThreadBeforePosting() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(false)
        h.timers[0].second.run()
        assertEquals(1, h.mainQueue.size)
        assertEquals(1, h.posts.size)
        h.mainQueue[0].run()
        assertEquals(2, h.posts.size)
    }

    @Test fun retryDelayDoublesAcrossFailures() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(false)
        h.timers[0].second.run(); h.mainQueue[0].run()
        h.posts[1].second(false)
        assertEquals(60_000L, h.timers[1].first)
    }

    @Test fun cancelAllStopsArmedRetryAndLaterConfirms() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(false)
        h.tracker.cancelAll()
        assertTrue(h.futures[0].isCancelled)
        h.tracker.confirm("a")
        assertEquals(1, h.posts.size)
    }

    @Test fun answerThatArrivesAfterCancelAllSchedulesNothing() {
        val h = Harness()
        h.tracker.confirm("a")
        h.tracker.cancelAll()
        h.posts[0].second(false)
        assertTrue(h.timers.isEmpty())
    }

    // K8: a handshake or a page re-attach retries an armed confirmation at once; one in flight is not repeated;
    // an immediate attempt that fails keeps the backoff level; after cancelAll nothing is sent.
    @Test fun retryNowSendsAnArmedConfirmationAtOnceAndCancelsItsTimer() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(false)
        h.tracker.retryNow()
        assertEquals(2, h.posts.size)
        assertTrue(h.futures[0].isCancelled)
    }

    @Test fun retryNowDoesNotRepeatAnInFlightConfirmation() {
        val h = Harness()
        h.tracker.confirm("a")
        h.tracker.retryNow()
        assertEquals(1, h.posts.size)
    }

    @Test fun aFailedImmediateRetryKeepsTheBackoffLevel() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(false)
        h.tracker.retryNow()
        h.posts[1].second(false)
        assertEquals(30_000L, h.timers[1].first)
    }

    @Test fun retryNowAfterCancelAllDoesNothing() {
        val h = Harness()
        h.tracker.confirm("a")
        h.posts[0].second(false)
        h.tracker.cancelAll()
        h.tracker.retryNow()
        assertEquals(1, h.posts.size)
    }
}
