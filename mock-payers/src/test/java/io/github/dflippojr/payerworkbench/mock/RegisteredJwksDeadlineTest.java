package io.github.dflippojr.payerworkbench.mock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * One deadline covers the whole JWKS exchange (connect, headers and body), and callers for the same issuer never wait
 * on a slow fetch past that deadline.
 */
class RegisteredJwksDeadlineTest {

    private static final String ISSUER = "client";
    private static final Duration DEADLINE = Duration.ofMillis(500);
    /** Generous bound for "finished within the deadline", so a loaded CI host does not flake. */
    private static final Duration WITHIN_DEADLINE = Duration.ofSeconds(4);

    private final KeyPair keyA = TestKeys.rsa();
    private final KeyPair keyB = TestKeys.rsa();
    private SlowJwksServer server;
    private ExecutorService pool;

    @AfterEach
    void stop() throws IOException {
        if (pool != null) {
            pool.shutdownNow();
        }
        if (server != null) {
            server.close();
        }
    }

    @Test
    void bodyThatStallsAfterHeadersEndsWithinTheDeadline() throws IOException {
        server = new SlowJwksServer(jwks("kid-a", keyA));
        server.stall = true;
        RegisteredJwks verifier = verifier(DEADLINE);

        MockPayer.HttpError error = assertTimeoutPreemptively(WITHIN_DEADLINE,
                () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a")));
        assertTrue(error.getMessage().startsWith("Could not fetch JWKS for iss 'client' from " + server.url()),
                error.getMessage());
    }

    @Test
    void concurrentSameIssuerCallersAllFinishWithinTheDeadline() throws Exception {
        server = new SlowJwksServer(jwks("kid-a", keyA));
        server.stall = true;
        // Long enough that every caller has joined the first fetch before it times out, even on a busy host.
        RegisteredJwks verifier = verifier(Duration.ofSeconds(2));
        int callers = 4;
        pool = Executors.newFixedThreadPool(callers);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Throwable>> results = new ArrayList<>();
        for (int i = 0; i < callers; i++) {
            boolean first = i == 0;
            results.add(pool.submit(() -> {
                if (!first) {
                    start.await();
                }
                try {
                    verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
                    return null;
                } catch (Throwable t) {
                    return t;
                }
            }));
        }

        server.awaitRequests(1);
        start.countDown();
        long deadline = System.nanoTime() + WITHIN_DEADLINE.toNanos();
        for (Future<Throwable> result : results) {
            Throwable outcome = result.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            assertTrue(outcome instanceof MockPayer.HttpError, String.valueOf(outcome));
        }
        // The callers shared one fetch rather than each opening its own.
        assertEquals(1, server.requests.get());
    }

    @Test
    void cachedKeyIsServedWhileARotationFetchIsSlow() throws Exception {
        server = new SlowJwksServer(jwks("kid-a", keyA));
        RegisteredJwks verifier = verifier(Duration.ofSeconds(3));
        verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
        assertEquals(1, server.requests.get());

        server.stall = true;
        pool = Executors.newSingleThreadExecutor();
        Future<Throwable> rotation = pool.submit(() -> {
            try {
                verifier.verify(jwt("kid-b", keyB), ISSUER, "kid-b");
                return null;
            } catch (Throwable t) {
                return t;
            }
        });
        server.awaitRequests(2);

        // kid-a is still in the cached key set, so it verifies without waiting on the slow refresh.
        assertTimeoutPreemptively(Duration.ofSeconds(1), () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a"));
        assertTrue(rotation.get(WITHIN_DEADLINE.toMillis() + 3000, TimeUnit.MILLISECONDS) instanceof MockPayer.HttpError);
    }

    @Test
    void fetchAfterATimedOutFetchStartsAfresh() throws Exception {
        server = new SlowJwksServer(jwks("kid-a", keyA));
        server.stall = true;
        AtomicLong nanos = new AtomicLong();
        RegisteredJwks verifier = new RegisteredJwks(Map.of(ISSUER, server.url()),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(DEADLINE).nanoClock(nanos::get));
        assertTimeoutPreemptively(WITHIN_DEADLINE,
                () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a")));

        // Past any retry pause after the failed fetch.
        nanos.addAndGet(Duration.ofMinutes(2).toNanos());
        server.stall = false;
        assertTimeoutPreemptively(WITHIN_DEADLINE, () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a"));
        assertEquals(2, server.requests.get());
    }

    @Test
    void refusedConnectionIsReportedAsAFetchFailure() throws IOException {
        int port;
        try (ServerSocket closed = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = closed.getLocalPort();
        }
        URI url = URI.create("http://127.0.0.1:" + port + "/jwks.json");
        RegisteredJwks verifier = new RegisteredJwks(Map.of(ISSUER, url),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(Duration.ofSeconds(30)));
        MockPayer.HttpError error = assertTimeoutPreemptively(Duration.ofSeconds(10),
                () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a")));
        assertTrue(error.getMessage().startsWith("Could not fetch JWKS for iss 'client' from " + url + ": "),
                error.getMessage());
    }

    @Test
    void requestThatCannotBeSentFailsFastEveryTime() {
        RegisteredJwks verifier = new RegisteredJwks(Map.of(ISSUER, URI.create("ftp://127.0.0.1/jwks.json")),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(Duration.ofSeconds(30)));
        for (int attempt = 0; attempt < 2; attempt++) {
            MockPayer.HttpError error = assertTimeoutPreemptively(Duration.ofSeconds(5),
                    () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a")));
            assertTrue(error.getMessage().startsWith("Could not fetch JWKS for iss 'client' from ftp://127.0.0.1/jwks.json: "),
                    error.getMessage());
        }
    }

    @Test
    void alreadyCompletedExchangeWithABlockedParserStillEndsEveryCallerAtTheDeadline() {
        try (JwksFetchControls controls = new JwksFetchControls()) {
            CountDownLatch parsing = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            controls.publish("kid-a", keyA).autoReply = true;
            RegisteredJwks.Options options = controls.options(DEADLINE).nanoClock(System::nanoTime)
                    .scheduler(new RegisteredJwks.Options().scheduler)
                    .beforePublish(issuer -> {
                        parsing.countDown();
                        try {
                            release.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    });
            RegisteredJwks verifier = controls.verifier(options);
            try {
                assertTimeoutPreemptively(WITHIN_DEADLINE.plusSeconds(4), () -> {
                    List<java.util.concurrent.CompletableFuture<Throwable>> callers = new ArrayList<>();
                    callers.add(RegisteredJwksPublicationTest.attempt(verifier, "kid-a", keyA));
                    assertTrue(parsing.await(5, TimeUnit.SECONDS), "the response was never parsed");
                    for (int i = 0; i < 3; i++) {
                        callers.add(RegisteredJwksPublicationTest.attempt(verifier, "kid-a", keyA));
                    }
                    for (java.util.concurrent.CompletableFuture<Throwable> caller : callers) {
                        Throwable outcome = caller.get(WITHIN_DEADLINE.toMillis(), TimeUnit.MILLISECONDS);
                        assertTrue(outcome instanceof MockPayer.HttpError
                                && outcome.getMessage().endsWith(": no complete response within 500 ms"),
                                String.valueOf(outcome));
                    }
                    assertEquals(1, controls.sends.get(), "the callers shared one fetch");
                });
            } finally {
                release.countDown();
            }
            assertTimeoutPreemptively(WITHIN_DEADLINE, controls.parser::awaitIdle);
            assertEquals(List.of(), verifier.cachedKeyIds(ISSUER), "a parse that finished after the deadline publishes nothing");
        }
    }

    @Test
    void exchangeThatArrivesAfterAJoinerEndedTheFetchIsCancelledAtOnce() {
        try (JwksFetchControls controls = new JwksFetchControls()) {
            controls.publish("kid-a", keyA);
            CountDownLatch sending = new CountDownLatch(1);
            CountDownLatch releaseSend = new CountDownLatch(1);
            AtomicInteger calls = new AtomicInteger();
            RegisteredJwks.Options options = controls.options(Duration.ofSeconds(5))
                    .failureBackoff(Duration.ofSeconds(1), Duration.ofSeconds(1));
            RegisteredJwks.Transport stub = options.transport;
            options.transport((url, timeout, maxBodyBytes) -> {
                if (calls.incrementAndGet() == 1) {
                    // Fetch A is held inside its send, before its exchange exists.
                    sending.countDown();
                    try {
                        releaseSend.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                return stub.send(url, timeout, maxBodyBytes);
            });
            RegisteredJwks verifier = controls.verifier(options);
            try {
                assertTimeoutPreemptively(WITHIN_DEADLINE, () -> {
                    java.util.concurrent.CompletableFuture<Throwable> a =
                            RegisteredJwksPublicationTest.attempt(verifier, "kid-a", keyA);
                    assertTrue(sending.await(5, TimeUnit.SECONDS), "fetch A never started sending");

                    // A joiner finds A's deadline already passed and ends it while A is still sending.
                    controls.advance(Duration.ofSeconds(6));
                    MockPayer.HttpError joiner = assertThrows(MockPayer.HttpError.class,
                            () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a"));
                    assertTrue(joiner.getMessage().endsWith(": no complete response within 5000 ms"), joiner.getMessage());

                    // After the backoff fetch B starts, and its exchange is still open.
                    controls.advance(Duration.ofSeconds(1));
                    java.util.concurrent.CompletableFuture<Throwable> b =
                            RegisteredJwksPublicationTest.attempt(verifier, "kid-a", keyA);
                    controls.nextRequest();
                    assertEquals(1, controls.timers.size(), "B armed its deadline");

                    // A's send returns: its exchange is abandoned at once and no new deadline is armed for it.
                    releaseSend.countDown();
                    assertTrue(a.get(5, TimeUnit.SECONDS) instanceof MockPayer.HttpError);
                    assertEquals(1, controls.cancels.get(), "A's late exchange is cancelled");
                    assertEquals(1, controls.timers.size(), "no deadline timer for A");
                    assertEquals(false, b.isDone(), "B is untouched");
                });
            } finally {
                releaseSend.countDown();
            }
        }
    }

    @Test
    void callerJoiningLateWaitsOnlyForTheTimeLeftOnTheSharedFetch() {
        try (JwksFetchControls controls = new JwksFetchControls()) {
            controls.publish("kid-a", keyA);
            RegisteredJwks verifier = controls.verifier(controls.options(Duration.ofSeconds(30)));
            assertTimeoutPreemptively(WITHIN_DEADLINE.plusSeconds(4), () -> {
                java.util.concurrent.CompletableFuture<Throwable> first =
                        RegisteredJwksPublicationTest.attempt(verifier, "kid-a", keyA);
                controls.nextRequest();
                controls.advance(Duration.ofMillis(29_900));

                // 100 ms of the 30 s deadline are left, so the joiner gives up after about 100 ms, and so does the fetch.
                java.util.concurrent.CompletableFuture<Throwable> joiner =
                        RegisteredJwksPublicationTest.attempt(verifier, "kid-a", keyA);
                for (java.util.concurrent.CompletableFuture<Throwable> caller : List.of(joiner, first)) {
                    Throwable outcome = caller.get(WITHIN_DEADLINE.toMillis(), TimeUnit.MILLISECONDS);
                    assertTrue(outcome instanceof MockPayer.HttpError
                            && outcome.getMessage().endsWith(": no complete response within 30000 ms"),
                            String.valueOf(outcome));
                }
                assertEquals(1, controls.sends.get(), "the late caller joined the fetch in flight");
            });
        }
    }

    private RegisteredJwks verifier(Duration deadline) {
        return new RegisteredJwks(Map.of(ISSUER, server.url()),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(deadline));
    }

    private static String jwks(String keyId, KeyPair keyPair) {
        return new JWKSet(new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).keyID(keyId).build()).toString();
    }

    private static SignedJWT jwt(String keyId, KeyPair keyPair) throws JOSEException {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS384).keyID(keyId).build(),
                new JWTClaimsSet.Builder().issuer(ISSUER).subject(ISSUER).build());
        jwt.sign(new RSASSASigner((RSAPrivateKey) keyPair.getPrivate()));
        return jwt;
    }

    /**
     * A loopback JWKS endpoint. While {@link #stall} is set it sends the response headers and the first byte of the
     * body, then sends nothing more until it is closed.
     */
    private static final class SlowJwksServer implements AutoCloseable {

        private final ServerSocket socket;
        private final byte[] body;
        private final CountDownLatch closed = new CountDownLatch(1);
        private final AtomicInteger requests = new AtomicInteger();
        private final List<Socket> connections = new ArrayList<>();
        volatile boolean stall;

        SlowJwksServer(String json) throws IOException {
            this.body = json.getBytes(StandardCharsets.UTF_8);
            this.socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread acceptor = new Thread(this::acceptLoop, "slow-jwks-accept");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        URI url() {
            return URI.create("http://127.0.0.1:" + socket.getLocalPort() + "/jwks.json");
        }

        void awaitRequests(int count) throws InterruptedException {
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (requests.get() < count && System.nanoTime() < until) {
                Thread.sleep(10);
            }
            assertTrue(requests.get() >= count, "requests seen: " + requests.get());
        }

        private void acceptLoop() {
            while (!socket.isClosed()) {
                try {
                    Socket connection = socket.accept();
                    synchronized (connections) {
                        connections.add(connection);
                    }
                    Thread handler = new Thread(() -> handle(connection), "slow-jwks-conn");
                    handler.setDaemon(true);
                    handler.start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket connection) {
            try (connection) {
                readRequestHead(connection.getInputStream());
                requests.incrementAndGet();
                OutputStream out = connection.getOutputStream();
                String head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + body.length
                        + "\r\nConnection: close\r\n\r\n";
                out.write(head.getBytes(StandardCharsets.US_ASCII));
                if (stall) {
                    out.write(body, 0, 1);
                    out.flush();
                    closed.await();
                } else {
                    out.write(body);
                    out.flush();
                }
            } catch (IOException | InterruptedException e) {
                // The client gave up or the server closed; either way this connection is done.
            }
        }

        private static void readRequestHead(InputStream in) throws IOException {
            int matched = 0;
            byte[] end = {'\r', '\n', '\r', '\n'};
            int b;
            while (matched < end.length && (b = in.read()) != -1) {
                matched = b == end[matched] ? matched + 1 : (b == '\r' ? 1 : 0);
            }
        }

        @Override
        public void close() throws IOException {
            closed.countDown();
            socket.close();
            synchronized (connections) {
                for (Socket connection : connections) {
                    connection.close();
                }
            }
        }
    }
}
