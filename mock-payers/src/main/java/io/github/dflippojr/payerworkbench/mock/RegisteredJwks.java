package io.github.dflippojr.payerworkbench.mock;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.AsymmetricJWK;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Verifies against registered URLs only; untrusted JWT jku headers are never followed.
 *
 * <p>One deadline covers each whole JWKS exchange: connect, headers and body. Callers for the same issuer share one
 * in-flight fetch and wait for it no longer than that deadline, and a caller whose key is already in the cached set
 * never waits on a refresh.
 */
final class RegisteredJwks {

    /** Largest JWK Set response body read. */
    static final int MAX_BODY_BYTES = 256 * 1024;
    /** Most keys accepted in one JWK Set. */
    static final int MAX_KEYS = 64;
    /** Largest key accepted, in bits (an RSA modulus, an EC curve). */
    static final int MAX_KEY_BITS = 8192;

    /** Parses fetched key sets off the callers' threads; small and bounded, its threads never keep the JVM alive. */
    private static final Executor SHARED_PARSE_EXECUTOR = parseExecutor();

    /** Sends one JWKS request; the returned future is cancelled when the fetch runs out of time. */
    interface Transport {
        CompletableFuture<Fetched> send(URI url, Duration timeout, int maxBodyBytes);
    }

    /** One JWKS response: its status and, for a 200, its body. */
    record Fetched(int status, String body) {
    }

    /** Runs a task once after a delay. */
    interface Scheduler {
        void schedule(Duration delay, Runnable task);
    }

    /** Timing, limits and plumbing; the defaults are the production values. */
    static final class Options {
        Duration deadline = Duration.ofSeconds(5);
        Duration missRefreshInterval = Duration.ofSeconds(30);
        Duration failureBackoff = Duration.ofSeconds(1);
        Duration maxFailureBackoff = Duration.ofMinutes(1);
        Duration maxAge = Duration.ofMinutes(5);
        int maxBodyBytes = MAX_BODY_BYTES;
        int maxKeys = MAX_KEYS;
        int maxKeyBits = MAX_KEY_BITS;
        LongSupplier nanoClock = System::nanoTime;
        Scheduler scheduler = (delay, task) ->
                CompletableFuture.delayedExecutor(delay.toNanos(), TimeUnit.NANOSECONDS).execute(task);
        Executor parseExecutor = SHARED_PARSE_EXECUTOR;
        Transport transport;
        /** Runs after a fetched set is parsed and before it is published; a test seam. */
        Consumer<String> beforePublish = issuer -> { };

        Options deadline(Duration value) { deadline = value; return this; }
        Options missRefreshInterval(Duration value) { missRefreshInterval = value; return this; }
        Options failureBackoff(Duration first, Duration max) { failureBackoff = first; maxFailureBackoff = max; return this; }
        Options maxAge(Duration value) { maxAge = value; return this; }
        Options nanoClock(LongSupplier value) { nanoClock = value; return this; }
        Options scheduler(Scheduler value) { scheduler = value; return this; }
        Options parseExecutor(Executor value) { parseExecutor = value; return this; }
        Options transport(Transport value) { transport = value; return this; }
        Options beforePublish(Consumer<String> value) { beforePublish = value; return this; }
    }

    private final Map<String, URI> jwksUrls;
    private final Map<String, JWKSet> jwksCache = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<JWKSet>> inFlight = new ConcurrentHashMap<>();
    private final Duration fetchDeadline;
    private final Scheduler scheduler;
    private final Transport transport;
    private final Consumer<String> beforePublish;
    private final int maxBodyBytes;
    private final Function<String, MockPayer.HttpError> rejected;

    RegisteredJwks(Map<String, URI> urls, Function<String, MockPayer.HttpError> rejected) {
        this(urls, rejected, new Options());
    }

    RegisteredJwks(Map<String, URI> urls, Function<String, MockPayer.HttpError> rejected, Options options) {
        this.jwksUrls = Map.copyOf(urls);
        this.rejected = rejected;
        this.fetchDeadline = options.deadline;
        this.scheduler = Objects.requireNonNull(options.scheduler, "scheduler");
        this.beforePublish = Objects.requireNonNull(options.beforePublish, "beforePublish");
        this.maxBodyBytes = options.maxBodyBytes;
        this.transport = options.transport != null ? options.transport : httpTransport(options.deadline);
    }

    private MockPayer.HttpError rejected(String message) { return rejected.apply(message); }

    void verify(SignedJWT jwt, String issuer, String keyId) {
        JWKSet cached = jwksCache.get(issuer);
        JWK key = cached == null ? null : cached.getKeyByKeyId(keyId);
        if (key == null) {
            // Not fetched yet, or the client may have rotated keys since we cached its JWKS.
            key = fetchShared(issuer).getKeyByKeyId(keyId);
        }
        if (!(key instanceof AsymmetricJWK asymmetric)) {
            throw rejected("No public key with kid '" + keyId + "' in the JWKS for iss '" + issuer + "'");
        }
        try {
            if (!jwt.verify(new DefaultJWSVerifierFactory().createJWSVerifier(jwt.getHeader(), asymmetric.toPublicKey()))) {
                throw rejected("JWT signature does not verify against kid '" + keyId + "'");
            }
        } catch (JOSEException e) {
            throw rejected("JWT signature could not be checked with kid '" + keyId + "': " + e.getMessage());
        }
    }

    /** The kids in the issuer's cached key set, in order; empty when none is cached. */
    List<String> cachedKeyIds(String issuer) {
        JWKSet cached = jwksCache.get(issuer);
        return cached == null ? List.of() : cached.getKeys().stream().map(JWK::getKeyID).toList();
    }

    /** Joins the issuer's in-flight fetch, or starts one, and waits for it no longer than the fetch deadline. */
    private JWKSet fetchShared(String issuer) {
        CompletableFuture<JWKSet> started = new CompletableFuture<>();
        CompletableFuture<JWKSet> fetch = inFlight.putIfAbsent(issuer, started);
        if (fetch == null) {
            fetch = started;
            started.whenComplete((jwks, failure) -> inFlight.remove(issuer, started));
            try {
                startFetch(issuer, started);
            } catch (RuntimeException e) {
                // A request that cannot even be sent must not leave a fetch for later callers to wait on.
                started.completeExceptionally(e);
            }
        }
        try {
            return fetch.get(fetchDeadline.toNanos(), TimeUnit.NANOSECONDS);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof MockPayer.HttpError error) {
                throw error;
            }
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + jwksUrls.get(issuer) + ": "
                    + e.getCause().getMessage());
        } catch (TimeoutException e) {
            throw timedOut(issuer);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw rejected("Interrupted fetching JWKS for iss '" + issuer + "'");
        }
    }

    /**
     * Sends the request and completes {@code result} with the parsed key set, caching it first. At the deadline the
     * exchange is cancelled and {@code result} fails, whether the response is still on its headers or its body.
     */
    private void startFetch(String issuer, CompletableFuture<JWKSet> result) {
        URI url = jwksUrls.get(issuer);
        CompletableFuture<Fetched> exchange = transport.send(url, fetchDeadline, maxBodyBytes);
        scheduler.schedule(fetchDeadline, () -> {
            if (result.completeExceptionally(timedOut(issuer))) {
                exchange.cancel(true);
            }
        });
        exchange.whenComplete((response, failure) -> {
            try {
                result.complete(parse(issuer, url, response, failure));
            } catch (RuntimeException e) {
                result.completeExceptionally(e);
            }
        });
    }

    private JWKSet parse(String issuer, URI url, Fetched response, Throwable failure) {
        if (failure != null) {
            Throwable cause = failure instanceof CompletionException && failure.getCause() != null
                    ? failure.getCause() : failure;
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + url + ": " + cause.getMessage());
        }
        if (response.status() != 200) {
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + url
                    + ": HTTP " + response.status());
        }
        try {
            JWKSet jwks = JWKSet.parse(response.body());
            beforePublish.accept(issuer);
            jwksCache.put(issuer, jwks);
            return jwks;
        } catch (ParseException e) {
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + url + ": " + e.getMessage());
        }
    }

    private MockPayer.HttpError timedOut(String issuer) {
        return rejected("Could not fetch JWKS for iss '" + issuer + "' from " + jwksUrls.get(issuer)
                + ": no complete response within " + fetchDeadline.toMillis() + " ms");
    }

    /**
     * Sends with the JDK client. Cancelling the returned future cancels the exchange itself, so a response still
     * streaming its body is abandoned too.
     */
    private static Transport httpTransport(Duration connectTimeout) {
        HttpClient client = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
        return (url, timeout, maxBodyBytes) -> {
            CompletableFuture<HttpResponse<String>> exchange = client.sendAsync(
                    HttpRequest.newBuilder(url).timeout(timeout).GET().build(), HttpResponse.BodyHandlers.ofString());
            CompletableFuture<Fetched> fetched = exchange.thenApply(r -> new Fetched(r.statusCode(), r.body()));
            fetched.whenComplete((response, failure) -> {
                if (failure instanceof CancellationException) {
                    exchange.cancel(true);
                }
            });
            return fetched;
        };
    }

    private static Executor parseExecutor() {
        ThreadPoolExecutor executor = new ThreadPoolExecutor(2, 2, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(64),
                task -> {
                    Thread thread = new Thread(task, "jwks-parse");
                    thread.setDaemon(true);
                    return thread;
                });
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }
}
