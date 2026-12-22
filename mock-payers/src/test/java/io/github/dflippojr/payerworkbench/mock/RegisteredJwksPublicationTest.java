package io.github.dflippojr.payerworkbench.mock;

import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.ISSUER;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.jwt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Only the issuer's current fetch, finished inside its deadline, ever writes the cached key set. */
class RegisteredJwksPublicationTest {

    private static final Duration DEADLINE = Duration.ofSeconds(30);
    private static final Duration WITHIN = Duration.ofSeconds(10);

    private final KeyPair oldKey = TestKeys.rsa();
    private final KeyPair newKey = TestKeys.rsa();
    private final JwksFetchControls controls = new JwksFetchControls();
    private final CountDownLatch resume = new CountDownLatch(1);

    @AfterEach
    void release() {
        resume.countDown();
        controls.close();
    }

    @Test
    void lateFetchNeverReplacesANewerKeySet() {
        assertTimeoutPreemptively(WITHIN, () -> {
            RegisteredJwks verifier = controls.verifier(controls.options(DEADLINE));
            controls.publish("kid-old", oldKey).publish("kid-new", newKey);

            // Fetch A starts and loses to its deadline before any response arrives.
            Caller callerA = start(verifier, "kid-old", oldKey);
            CompletableFuture<Throwable> a = callerA.outcome();
            CompletableFuture<RegisteredJwks.Fetched> exchangeA = controls.nextRequest();
            // Only the deadline timer may abandon A: had the caller read the clock after it moved, its own wait would
            // time out at once and cancel the exchange a second time.
            awaitParkedInAwait(callerA.thread());
            controls.advance(DEADLINE.plusSeconds(1));
            controls.nextTimer().run();
            assertTrue(a.get(5, TimeUnit.SECONDS) instanceof MockPayer.HttpError, "fetch A should have timed out");
            assertEquals(1, controls.cancels.get(), "the deadline abandons the exchange");

            // The client drops kid-old; fetch B sees that and publishes.
            controls.unpublish("kid-old");
            controls.advance(Duration.ofMinutes(2));
            CompletableFuture<Throwable> b = attempt(verifier, "kid-new", newKey);
            CompletableFuture<RegisteredJwks.Fetched> exchangeB = controls.nextRequest();
            String setB = controls.json();
            CompletableFuture.runAsync(() -> exchangeB.complete(new RegisteredJwks.Fetched(200, setB))).get(5, TimeUnit.SECONDS);
            assertEquals(null, b.get(5, TimeUnit.SECONDS));

            // A's response finally arrives, still carrying kid-old.
            controls.publish("kid-old", oldKey);
            String setA = controls.json();
            controls.unpublish("kid-old");
            exchangeA.complete(new RegisteredJwks.Fetched(200, setA));
            controls.parser.awaitIdle();

            assertEquals(List.of("kid-new"), verifier.cachedKeyIds(ISSUER));
            int sends = controls.sends.get();
            verifier.verify(jwt("kid-new", newKey), ISSUER, "kid-new");
            assertEquals(sends, controls.sends.get(), "kid-new is served from the cached set");
            controls.autoReply = true;
            MockPayer.HttpError dropped = assertThrows(MockPayer.HttpError.class,
                    () -> verifier.verify(jwt("kid-old", oldKey), ISSUER, "kid-old"));
            assertEquals("No public key with kid 'kid-old' in the JWKS for iss 'client'", dropped.getMessage());
        });
    }

    @Test
    void fetchPausedBeforePublicationThatLosesItsDeadlineNeverPublishes() {
        assertTimeoutPreemptively(WITHIN, () -> {
            CountDownLatch pausedA = new CountDownLatch(1);
            AtomicInteger publications = new AtomicInteger();
            RegisteredJwks verifier = controls.verifier(controls.options(DEADLINE).beforePublish(issuer -> {
                if (publications.incrementAndGet() == 1) {
                    pausedA.countDown();
                    try {
                        resume.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }));
            controls.publish("kid-old", oldKey).publish("kid-new", newKey);

            // Fetch A's response arrives and is parsed, then A pauses just before publishing.
            CompletableFuture<Throwable> a = attempt(verifier, "kid-old", oldKey);
            CompletableFuture<RegisteredJwks.Fetched> exchangeA = controls.nextRequest();
            String setA = controls.json();
            CompletableFuture<Void> answeredA = CompletableFuture.runAsync(
                    () -> exchangeA.complete(new RegisteredJwks.Fetched(200, setA)));
            assertTrue(pausedA.await(5, TimeUnit.SECONDS), "fetch A never reached publication");

            // A's deadline passes while it is paused.
            controls.advance(DEADLINE.plusSeconds(1));
            controls.nextTimer().run();
            assertTrue(a.get(5, TimeUnit.SECONDS) instanceof MockPayer.HttpError, "fetch A should have timed out");

            // Fetch B, after the client dropped kid-old, publishes.
            controls.unpublish("kid-old");
            controls.advance(Duration.ofMinutes(2));
            CompletableFuture<Throwable> b = attempt(verifier, "kid-new", newKey);
            CompletableFuture<RegisteredJwks.Fetched> exchangeB = controls.nextRequest();
            String setB = controls.json();
            CompletableFuture.runAsync(() -> exchangeB.complete(new RegisteredJwks.Fetched(200, setB)));
            assertEquals(null, b.get(5, TimeUnit.SECONDS));

            // A resumes.
            resume.countDown();
            answeredA.get(5, TimeUnit.SECONDS);
            controls.parser.awaitIdle();

            assertEquals(List.of("kid-new"), verifier.cachedKeyIds(ISSUER));
            controls.autoReply = true;
            assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-old", oldKey), ISSUER, "kid-old"));
        });
    }

    @Test
    void parseExecutorThatRefusesWorkFailsTheFetchAtOnce() {
        controls.publish("kid-a", oldKey).autoReply = true;
        RegisteredJwks verifier = controls.verifier(controls.options(DEADLINE).parseExecutor(task -> {
            throw new java.util.concurrent.RejectedExecutionException("full");
        }));
        MockPayer.HttpError error = assertTimeoutPreemptively(WITHIN,
                () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-a", oldKey), ISSUER, "kid-a")));
        assertEquals("Could not fetch JWKS for iss 'client' from " + JwksFetchControls.URL
                + ": too many key sets waiting to be parsed", error.getMessage());
        assertEquals(List.of(), verifier.cachedKeyIds(ISSUER));
    }

    @Test
    void unregisteredIssuerIsRejectedWithoutAFetch() {
        RegisteredJwks verifier = controls.verifier(controls.options(DEADLINE));
        MockPayer.HttpError error = assertThrows(MockPayer.HttpError.class,
                () -> verifier.verify(jwt("kid-a", oldKey), "someone-else", "kid-a"));
        assertEquals("No JWKS URL is registered for iss 'someone-else'", error.getMessage());
        assertEquals(0, controls.sends.get());
    }

    /** Verifies on another thread; completes with the rejection, or null when the JWT verified. */
    static CompletableFuture<Throwable> attempt(RegisteredJwks verifier, String keyId, KeyPair key) {
        return start(verifier, keyId, key).outcome();
    }

    /** A verification running on its own thread. */
    record Caller(Thread thread, CompletableFuture<Throwable> outcome) {}

    /** Like {@link #attempt}, and also hands back the caller's thread. */
    static Caller start(RegisteredJwks verifier, String keyId, KeyPair key) {
        CompletableFuture<Throwable> outcome = new CompletableFuture<>();
        Thread thread = new Thread(() -> {
            try {
                verifier.verify(jwt(keyId, key), ISSUER, keyId);
                outcome.complete(null);
            } catch (Throwable t) {
                outcome.complete(t);
            }
        }, "jwks-caller");
        thread.setDaemon(true);
        thread.start();
        return new Caller(thread, outcome);
    }

    /**
     * Returns once the caller is parked in {@code RegisteredJwks.await}: it has then already read the clock and waits
     * for the fetch's result for the time that was left, so moving the clock no longer changes what it does.
     */
    static void awaitParkedInAwait(Thread caller) throws InterruptedException {
        long until = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (!parkedInAwait(caller)) {
            assertTrue(caller.isAlive(), "the caller ended before it waited for the fetch");
            assertTrue(System.nanoTime() - until < 0, "the caller never waited for the fetch");
            TimeUnit.MILLISECONDS.sleep(1);
        }
    }

    /**
     * True when the caller is parked inside the {@code CompletableFuture} wait that {@code RegisteredJwks.await} called.
     * The clock is read to compute that wait's timeout, so a {@code CompletableFuture} frame above {@code await} means
     * the read is done.
     */
    private static boolean parkedInAwait(Thread caller) {
        StackTraceElement[] frames = caller.getStackTrace();
        boolean inFuture = false;
        for (StackTraceElement frame : frames) {
            if (frame.getClassName().equals(RegisteredJwks.class.getName()) && frame.getMethodName().equals("await")) {
                return inFuture && caller.getState() == Thread.State.TIMED_WAITING;
            }
            inFuture |= frame.getClassName().equals(CompletableFuture.class.getName());
        }
        return false;
    }
}
