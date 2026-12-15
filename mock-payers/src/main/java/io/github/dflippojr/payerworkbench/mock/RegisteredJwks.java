package io.github.dflippojr.payerworkbench.mock;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.AsymmetricJWK;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Verifies against registered URLs only; untrusted JWT jku headers are never followed.
 *
 * <p>A JWKS fetch is bounded in time, size and rate, and only the issuer's current fetch publishes:
 * <ul>
 *   <li>One deadline, fixed when the fetch starts, covers the whole exchange: connect, headers and body. Callers for
 *       the same issuer share the fetch in flight and wait only for the time left on it; a caller whose key is in the
 *       cached set never waits.</li>
 *   <li>A fetch publishes only while it is still the issuer's current fetch and before its deadline, decided in one
 *       step under the issuer's lock; a fetch that lost writes nothing. Parsing runs on a small bounded executor,
 *       never on a caller's thread.</li>
 *   <li>A 200 body is read up to {@link #MAX_BODY_BYTES}, and any other status fails the fetch with that status
 *       without reading its body; a set's key count and key sizes are limited.</li>
 *   <li>Refreshes for unknown kids are spaced by an interval, failed fetches back off, and a cached set is used for
 *       at most its maximum age.</li>
 * </ul>
 */
final class RegisteredJwks {

    /** Largest JWK Set response body read. */
    static final int MAX_BODY_BYTES = 256 * 1024;
    /** Most keys accepted in one JWK Set. */
    static final int MAX_KEYS = 64;
    /** Largest key accepted, in bits (an RSA modulus, an EC curve). */
    static final int MAX_KEY_BITS = 8192;
    /** Largest RSA public exponent accepted, in bits; real keys use 17 (65537) or fewer. */
    static final int MAX_EXPONENT_BITS = 64;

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

    /** One entry per registered issuer, made up front, so an unregistered {@code iss} never creates any state. */
    private final Map<String, IssuerKeys> issuers;
    private final Duration fetchDeadline;
    private final long missRefreshIntervalNanos;
    private final long maxAgeNanos;
    private final long failureBackoffNanos;
    private final long maxFailureBackoffNanos;
    private final LongSupplier nanoClock;
    private final Scheduler scheduler;
    private final Executor parseExecutor;
    private final Transport transport;
    private final Consumer<String> beforePublish;
    private final int maxBodyBytes;
    private final int maxKeys;
    private final int maxKeyBits;
    private final Function<String, MockPayer.HttpError> rejected;

    RegisteredJwks(Map<String, URI> urls, Function<String, MockPayer.HttpError> rejected) {
        this(urls, rejected, new Options());
    }

    RegisteredJwks(Map<String, URI> urls, Function<String, MockPayer.HttpError> rejected, Options options) {
        Map<String, IssuerKeys> byIssuer = new HashMap<>();
        urls.forEach((issuer, url) -> byIssuer.put(issuer, new IssuerKeys(issuer, url)));
        this.issuers = Map.copyOf(byIssuer);
        this.rejected = rejected;
        this.fetchDeadline = options.deadline;
        this.missRefreshIntervalNanos = options.missRefreshInterval.toNanos();
        this.maxAgeNanos = options.maxAge.toNanos();
        this.failureBackoffNanos = options.failureBackoff.toNanos();
        this.maxFailureBackoffNanos = options.maxFailureBackoff.toNanos();
        this.nanoClock = Objects.requireNonNull(options.nanoClock, "nanoClock");
        this.scheduler = Objects.requireNonNull(options.scheduler, "scheduler");
        this.parseExecutor = Objects.requireNonNull(options.parseExecutor, "parseExecutor");
        this.beforePublish = Objects.requireNonNull(options.beforePublish, "beforePublish");
        this.maxBodyBytes = options.maxBodyBytes;
        this.maxKeys = options.maxKeys;
        this.maxKeyBits = options.maxKeyBits;
        this.transport = options.transport != null ? options.transport : httpTransport(options.deadline);
    }

    private MockPayer.HttpError rejected(String message) { return rejected.apply(message); }

    void verify(SignedJWT jwt, String issuer, String keyId) {
        IssuerKeys state = issuers.get(issuer);
        if (state == null) {
            throw rejected("No JWKS URL is registered for iss '" + issuer + "'");
        }
        JWK key = lookup(state, keyId);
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
        IssuerKeys state = issuers.get(issuer);
        synchronized (state) {
            return state.keys == null ? List.of() : state.keys.getKeys().stream().map(JWK::getKeyID).toList();
        }
    }

    /**
     * The key from the cached set, or else from the issuer's fetch in flight, joined or started here; null when the
     * cached set lacks the kid and no refresh is allowed yet.
     *
     * <p>A kid missing from a cached set (the client may have rotated keys) refreshes it at most once per
     * {@code missRefreshInterval}; the first such refresh after the set was fetched is always allowed. After a failed
     * fetch no new one starts until a backoff that doubles with each consecutive failure has passed: meanwhile a kid
     * missing from a cached set is simply not found, and with no set the last failure is repeated. A set older than
     * {@code maxAge} counts as no set: the next lookup fetches it again and fails if that fetch fails.
     */
    private JWK lookup(IssuerKeys state, String keyId) {
        Fetch fetch;
        boolean start = false;
        synchronized (state) {
            long now = nanoClock.getAsLong();
            boolean fresh = state.keys != null && now - state.fetchedAt < maxAgeNanos;
            JWK cached = fresh ? state.keys.getKeyByKeyId(keyId) : null;
            if (cached != null) {
                return cached;
            }
            fetch = state.current;
            if (fetch == null) {
                boolean miss = fresh;
                if (state.lastFailure != null && now - state.retryAt < 0) {
                    if (miss) {
                        return null;
                    }
                    throw rejected(state.lastFailure);
                }
                if (miss && state.missRefreshed && now - state.lastMissRefreshAt < missRefreshIntervalNanos) {
                    return null;
                }
                if (miss) {
                    state.missRefreshed = true;
                    state.lastMissRefreshAt = now;
                }
                fetch = new Fetch(now + fetchDeadline.toNanos());
                state.current = fetch;
                start = true;
            }
        }
        if (start) {
            startFetch(state, fetch);
        }
        return await(state, fetch).getKeyByKeyId(keyId);
    }

    /** Waits for the fetch until its deadline, which is fixed when the fetch starts: a late joiner gets the time left. */
    private JWKSet await(IssuerKeys state, Fetch fetch) {
        try {
            return fetch.result.get(Math.max(0, fetch.deadlineAt - nanoClock.getAsLong()), TimeUnit.NANOSECONDS);
        } catch (ExecutionException e) {
            // Every fetch fails with a rejection; each caller gets its own copy of it.
            throw rejected(e.getCause().getMessage());
        } catch (TimeoutException e) {
            expire(state, fetch);
            throw timedOut(state);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw rejected("Interrupted fetching JWKS for iss '" + state.issuer + "'");
        }
    }

    /**
     * Sends the request and arms the deadline for the time left on it. The exchange is attached under the issuer's
     * monitor: if the fetch already ended (a joiner reached its deadline while it was sending), the exchange is
     * cancelled at once instead. The response is parsed on the parse executor, never on a caller's thread, even when
     * the exchange has already completed by the time it is registered here.
     */
    private void startFetch(IssuerKeys state, Fetch fetch) {
        synchronized (state) {
            if (state.current != fetch) {
                return;
            }
        }
        long left = fetch.deadlineAt - nanoClock.getAsLong();
        if (left <= 0) {
            expire(state, fetch);
            return;
        }
        CompletableFuture<Fetched> exchange;
        try {
            exchange = transport.send(state.url, Duration.ofNanos(left), maxBodyBytes);
        } catch (RuntimeException e) {
            // A request that cannot even be sent must not leave a fetch for later callers to wait on.
            settle(state, fetch, null, fetchFailed(state, e));
            return;
        }
        boolean attached;
        synchronized (state) {
            attached = state.current == fetch;
            if (attached) {
                fetch.exchange = exchange;
            }
        }
        if (!attached) {
            exchange.cancel(true);
            return;
        }
        try {
            scheduler.schedule(Duration.ofNanos(Math.max(0, fetch.deadlineAt - nanoClock.getAsLong())),
                    () -> expire(state, fetch));
        } catch (RuntimeException e) {
            settle(state, fetch, null, fetchFailed(state, e));
            exchange.cancel(true);
            return;
        }
        exchange.whenComplete((response, failure) -> {
            try {
                parseExecutor.execute(() -> finish(state, fetch, response, failure));
            } catch (RejectedExecutionException e) {
                settle(state, fetch, null, rejected(prefix(state) + "too many key sets waiting to be parsed"));
            }
        });
    }

    /** Parses the response, which has no side effects, then offers the result for publication. */
    private void finish(IssuerKeys state, Fetch fetch, Fetched response, Throwable failure) {
        JWKSet parsed = null;
        MockPayer.HttpError error = null;
        try {
            parsed = parse(state, response, failure);
            beforePublish.accept(state.issuer);
        } catch (MockPayer.HttpError e) {
            error = e;
        }
        settle(state, fetch, parsed, error);
    }

    /** At the deadline the fetch fails, unless it already settled, and its exchange is abandoned. */
    private void expire(IssuerKeys state, Fetch fetch) {
        settle(state, fetch, null, timedOut(state));
        CompletableFuture<Fetched> exchange = fetch.exchange;
        if (exchange != null && !exchange.isDone()) {
            exchange.cancel(true);
        }
    }

    /**
     * Decides a fetch exactly once. It publishes only while it is still the issuer's current fetch and before its
     * deadline, both checked in the one step that writes the cache. The set is cached before any waiter wakes.
     */
    private void settle(IssuerKeys state, Fetch fetch, JWKSet parsed, MockPayer.HttpError failure) {
        MockPayer.HttpError error = failure;
        synchronized (state) {
            if (state.current != fetch) {
                return;
            }
            state.current = null;
            long now = nanoClock.getAsLong();
            if (error == null && now - fetch.deadlineAt >= 0) {
                error = timedOut(state);
            }
            if (error == null) {
                state.keys = parsed;
                state.fetchedAt = now;
                state.lastFailure = null;
                state.failures = 0;
            } else {
                state.lastFailure = error.getMessage();
                state.failures++;
                state.retryAt = now + backoff(state.failures);
            }
        }
        if (error == null) {
            fetch.result.complete(parsed);
        } else {
            fetch.result.completeExceptionally(error);
        }
    }

    /** The pause after the given number of consecutive failures: the first backoff, doubled each time, capped. */
    private long backoff(int failures) {
        long pause = failureBackoffNanos;
        for (int i = 1; i < failures && pause < maxFailureBackoffNanos; i++) {
            pause *= 2;
        }
        return Math.min(pause, maxFailureBackoffNanos);
    }

    private JWKSet parse(IssuerKeys state, Fetched response, Throwable failure) {
        if (failure != null) {
            throw fetchFailed(state, failure instanceof CompletionException && failure.getCause() != null
                    ? failure.getCause() : failure);
        }
        if (response.status() != 200) {
            throw rejected(prefix(state) + "HTTP " + response.status());
        }
        JWKSet jwks;
        try {
            jwks = JWKSet.parse(response.body());
        } catch (ParseException e) {
            throw fetchFailed(state, e);
        }
        List<JWK> keys = jwks.getKeys();
        if (keys.size() > maxKeys) {
            throw rejected(prefix(state) + "the JWK Set has " + keys.size() + " keys, more than " + maxKeys);
        }
        for (JWK key : keys) {
            if (key.size() > maxKeyBits) {
                throw rejected(prefix(state) + "key '" + key.getKeyID() + "' is " + key.size() + " bits, more than "
                        + maxKeyBits);
            }
            if (key instanceof RSAKey rsa) {
                int exponentBits = rsa.getPublicExponent().decodeToBigInteger().bitLength();
                if (exponentBits > MAX_EXPONENT_BITS) {
                    throw rejected(prefix(state) + "key '" + key.getKeyID() + "' has a " + exponentBits
                            + "-bit public exponent, more than " + MAX_EXPONENT_BITS);
                }
            }
        }
        return jwks;
    }

    private static String prefix(IssuerKeys state) {
        return "Could not fetch JWKS for iss '" + state.issuer + "' from " + state.url + ": ";
    }

    private MockPayer.HttpError fetchFailed(IssuerKeys state, Throwable cause) {
        return rejected(prefix(state) + reason(cause));
    }

    /** The cause's message, or its class name when it has none. */
    private static String reason(Throwable cause) {
        String message = cause.getMessage();
        return message == null || message.isBlank() ? cause.getClass().getSimpleName() : message;
    }

    private MockPayer.HttpError timedOut(IssuerKeys state) {
        return rejected(prefix(state) + "no complete response within " + fetchDeadline.toMillis() + " ms");
    }

    /** One fetch: its deadline, fixed when it starts, and the result every caller waiting on it shares. */
    private static final class Fetch {
        final long deadlineAt;
        final CompletableFuture<JWKSet> result = new CompletableFuture<>();
        volatile CompletableFuture<Fetched> exchange;

        Fetch(long deadlineAt) {
            this.deadlineAt = deadlineAt;
        }
    }

    /**
     * One issuer's cached key set and its fetch in flight. The fields are guarded by this object's monitor, held only
     * to read or change them, never across a request or a wait.
     */
    private static final class IssuerKeys {
        final String issuer;
        final URI url;
        JWKSet keys;
        /** When {@link #keys} was published. */
        long fetchedAt;
        /** The issuer's current fetch: the only one that may publish, and only before its deadline. */
        Fetch current;
        /** Whether a refresh for a missing kid has started, and when the latest one did. */
        boolean missRefreshed;
        long lastMissRefreshAt;
        /** The latest fetch's failure message, null after a success; no fetch starts again before {@code retryAt}. */
        String lastFailure;
        int failures;
        long retryAt;

        IssuerKeys(String issuer, URI url) {
            this.issuer = issuer;
            this.url = url;
        }
    }

    /**
     * Sends with the JDK client. A 200 body is read only up to {@code maxBodyBytes}. Any other status completes as soon
     * as its headers arrive: its body is not read at all, so neither its size nor a body that never finishes can hold
     * the fetch. Cancelling the returned future cancels the exchange itself, so a response still streaming its
     * body is abandoned too.
     *
     * <p>The status is recorded when the headers arrive, and a status other than 200 decides the outcome whether the
     * exchange then completes or fails. Over HTTP/2, not reading the body resets the stream, and the client may fail
     * the exchange for that reset before it completes it with the response; the status still stands.
     */
    private static Transport httpTransport(Duration connectTimeout) {
        HttpClient client = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
        return (url, timeout, maxBodyBytes) -> {
            AtomicInteger status = new AtomicInteger();
            CompletableFuture<HttpResponse<String>> exchange = client.sendAsync(
                    HttpRequest.newBuilder(url).timeout(timeout).GET().build(),
                    info -> {
                        status.set(info.statusCode());
                        return info.statusCode() == 200
                                ? new CappedBody(maxBodyBytes,
                                        info.headers().firstValueAsLong("Content-Length").orElse(-1))
                                : new UnreadBody();
                    });
            CompletableFuture<Fetched> fetched = exchange.handle((response, failure) -> {
                int known = status.get();
                if (known != 0 && known != 200) {
                    return new Fetched(known, null);
                }
                if (failure != null) {
                    throw failure instanceof CompletionException completion
                            ? completion
                            : new CompletionException(failure);
                }
                return new Fetched(response.statusCode(), response.body());
            });
            fetched.whenComplete((response, failure) -> {
                if (failure instanceof CancellationException) {
                    exchange.cancel(true);
                }
            });
            return fetched;
        };
    }

    /** Reads no body: the subscription is cancelled at once and the body is null from the start. */
    static final class UnreadBody implements HttpResponse.BodySubscriber<String> {
        private static final CompletableFuture<String> NONE = CompletableFuture.completedFuture(null);

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            subscription.cancel();
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            // Nothing is requested, so nothing arrives.
        }

        @Override
        public void onError(Throwable throwable) {
            // The body is already complete; a failure after the cancel changes nothing.
        }

        @Override
        public void onComplete() {
            // The body is already complete.
        }

        @Override
        public CompletionStage<String> getBody() {
            return NONE;
        }
    }

    /**
     * Collects a body of at most {@code cap} bytes. A declared length over the cap fails before any of the body is
     * read; otherwise the bytes are counted as they arrive, chunked or not, and the read is cancelled as soon as the
     * count passes the cap.
     */
    static final class CappedBody implements HttpResponse.BodySubscriber<String> {
        private final int cap;
        private final long declaredLength;
        private final CompletableFuture<String> body = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private Flow.Subscription subscription;

        CappedBody(int cap, long declaredLength) {
            this.cap = cap;
            this.declaredLength = declaredLength;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            if (declaredLength > cap) {
                tooLarge();
            } else {
                subscription.request(Long.MAX_VALUE);
            }
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            for (ByteBuffer item : items) {
                if (body.isDone()) {
                    return;
                }
                if (item.remaining() > cap - bytes.size()) {
                    tooLarge();
                    return;
                }
                byte[] chunk = new byte[item.remaining()];
                item.get(chunk);
                bytes.writeBytes(chunk);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            body.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            body.complete(bytes.toString(StandardCharsets.UTF_8));
        }

        @Override
        public CompletionStage<String> getBody() {
            return body;
        }

        private void tooLarge() {
            subscription.cancel();
            body.completeExceptionally(new IOException("response body is larger than " + cap + " bytes"));
        }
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
