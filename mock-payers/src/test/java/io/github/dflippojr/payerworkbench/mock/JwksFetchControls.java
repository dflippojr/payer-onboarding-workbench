package io.github.dflippojr.payerworkbench.mock;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** Controllable JWKS plumbing for {@link RegisteredJwks} tests: no network, no sleeps, time moved by hand. */
final class JwksFetchControls implements AutoCloseable {

    static final String ISSUER = "client";
    static final URI URL = URI.create("http://jwks.test/jwks.json");
    private static final Duration WAIT = Duration.ofSeconds(5);

    /** The verifier's clock, in nanoseconds; tests move it. */
    final AtomicLong nanos = new AtomicLong();
    /** Requests sent while {@link #autoReply} is off, oldest first; complete them to answer. */
    final BlockingQueue<CompletableFuture<RegisteredJwks.Fetched>> pending = new LinkedBlockingQueue<>();
    /** Deadline timers armed and not yet run. */
    final BlockingQueue<Runnable> timers = new LinkedBlockingQueue<>();
    final AtomicInteger sends = new AtomicInteger();
    final AtomicInteger cancels = new AtomicInteger();
    final IdleTrackingExecutor parser = new IdleTrackingExecutor();
    private final Map<String, KeyPair> published = new LinkedHashMap<>();
    /** When set, every request is answered at once with the published keys (an already-completed exchange). */
    volatile boolean autoReply;
    /** The status of those immediate answers. */
    volatile int autoStatus = 200;

    RegisteredJwks.Options options(Duration deadline) {
        return new RegisteredJwks.Options()
                .deadline(deadline)
                .nanoClock(nanos::get)
                .scheduler((delay, task) -> timers.add(task))
                .parseExecutor(parser)
                .transport((url, timeout, maxBodyBytes) -> {
                    sends.incrementAndGet();
                    if (autoReply) {
                        return CompletableFuture.completedFuture(new RegisteredJwks.Fetched(autoStatus, json()));
                    }
                    // A response already on its way: cancelling it is recorded, but it can still arrive.
                    CompletableFuture<RegisteredJwks.Fetched> exchange = new CompletableFuture<>() {
                        @Override
                        public boolean cancel(boolean mayInterruptIfRunning) {
                            cancels.incrementAndGet();
                            return false;
                        }
                    };
                    pending.add(exchange);
                    return exchange;
                });
    }

    RegisteredJwks verifier(RegisteredJwks.Options options) {
        return new RegisteredJwks(Map.of(ISSUER, URL),
                message -> new MockPayer.HttpError(401, "invalid_client", message), options);
    }

    synchronized JwksFetchControls publish(String keyId, KeyPair keyPair) {
        published.put(keyId, keyPair);
        return this;
    }

    synchronized JwksFetchControls unpublish(String keyId) {
        published.remove(keyId);
        return this;
    }

    /** The published keys as a JWK Set document. */
    synchronized String json() {
        List<JWK> keys = new ArrayList<>();
        published.forEach((kid, pair) -> keys.add(new RSAKey.Builder((RSAPublicKey) pair.getPublic()).keyID(kid).build()));
        return new JWKSet(keys).toString();
    }

    CompletableFuture<RegisteredJwks.Fetched> nextRequest() throws InterruptedException {
        CompletableFuture<RegisteredJwks.Fetched> exchange = pending.poll(WAIT.toMillis(), TimeUnit.MILLISECONDS);
        assertNotNull(exchange, "no request was sent");
        return exchange;
    }

    Runnable nextTimer() throws InterruptedException {
        Runnable timer = timers.poll(WAIT.toMillis(), TimeUnit.MILLISECONDS);
        assertNotNull(timer, "no deadline timer was armed");
        return timer;
    }

    void advance(Duration by) {
        nanos.addAndGet(by.toNanos());
    }

    static SignedJWT jwt(String keyId, KeyPair keyPair) throws JOSEException {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS384).keyID(keyId).build(),
                new JWTClaimsSet.Builder().issuer(ISSUER).subject(ISSUER).build());
        jwt.sign(new RSASSASigner((RSAPrivateKey) keyPair.getPrivate()));
        return jwt;
    }

    @Override
    public void close() {
        parser.pool.shutdownNow();
    }

    /** Runs tasks on two threads and can wait, without polling, until none is queued or running. */
    static final class IdleTrackingExecutor implements Executor {
        final ExecutorService pool = Executors.newFixedThreadPool(2, task -> {
            Thread thread = new Thread(task, "test-jwks-parse");
            thread.setDaemon(true);
            return thread;
        });
        private int busy;

        @Override
        public void execute(Runnable task) {
            synchronized (this) {
                busy++;
            }
            pool.execute(() -> {
                try {
                    task.run();
                } finally {
                    synchronized (this) {
                        busy--;
                        notifyAll();
                    }
                }
            });
        }

        synchronized void awaitIdle() throws InterruptedException {
            long until = System.nanoTime() + WAIT.toNanos();
            while (busy > 0) {
                long left = until - System.nanoTime();
                assertTrue(left > 0, "parse tasks still running");
                TimeUnit.NANOSECONDS.timedWait(this, left);
            }
        }
    }
}
