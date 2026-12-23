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
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A response other than 200 fails the fetch with its status as soon as its headers arrive: its body is not read, so a
 * large body is not downloaded and a body that never finishes does not hold the fetch until its deadline. The
 * connection is released at once, never kept for the next request with the body still on it.
 */
class RegisteredJwksErrorResponseTest {

    private static final String ISSUER = "client";
    /** Far longer than a status-only failure takes, so reaching it means the body was waited on. */
    private static final Duration DEADLINE = Duration.ofSeconds(3);
    private static final Duration WITHIN = Duration.ofSeconds(10);
    /** Declared length of the large error body: far past the body cap and any loopback socket buffering. */
    private static final long LARGE_BODY = 64L * 1024 * 1024;
    /** Most body bytes the server may get written once the client stops reading: the cap plus socket buffers. */
    private static final long WRITTEN_BOUND = 16L * 1024 * 1024;

    private final KeyPair key = TestKeys.rsa();
    private ErrorServer server;

    @AfterEach
    void stop() throws IOException {
        if (server != null) {
            server.close();
        }
    }

    @Test
    void errorResponseWithABodyLargerThanTheCapIsNotDownloaded() throws Exception {
        server = new ErrorServer(503, LARGE_BODY, false);
        RegisteredJwks verifier = verifier();

        assertFailsWithStatus(verifier, 503);

        assertTrue(server.finished.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS), "the server stopped writing");
        assertTrue(server.written.get() < WRITTEN_BOUND,
                "body bytes written before the client stopped reading: " + server.written.get());
    }

    @Test
    void errorResponseWhoseBodyStallsFailsWithItsStatusBeforeTheDeadline() throws Exception {
        server = new ErrorServer(503, 1024, true);
        RegisteredJwks verifier = verifier();

        assertFailsWithStatus(verifier, 503);
        assertConnectionReleased(server);
    }

    @Test
    void notFoundWhoseBodyStallsFailsWithItsStatusBeforeTheDeadline() throws Exception {
        server = new ErrorServer(404, 1024, true);
        RegisteredJwks verifier = verifier();

        assertFailsWithStatus(verifier, 404);
        assertConnectionReleased(server);
    }

    @Test
    void connectionOfAnErrorResponseIsNotKeptForTheNextFetch() throws Exception {
        try (KeepAliveServer endpoint = new KeepAliveServer(500, okResponseWithTheKey())) {
            RegisteredJwks verifier = new RegisteredJwks(Map.of(ISSUER, endpoint.url()),
                    message -> new MockPayer.HttpError(401, "invalid_client", message),
                    new RegisteredJwks.Options().deadline(DEADLINE)
                            .failureBackoff(Duration.ofMillis(1), Duration.ofMillis(1)));

            assertFailsWithStatus(verifier, endpoint.url(), 500);
            Thread.sleep(50);
            assertFailsWithStatus(verifier, endpoint.url(), 500);

            assertEquals(2, endpoint.connections.get(), "connections opened, one per fetch");
            assertEquals(2, endpoint.requests.get(), "requests answered");
            assertTrue(endpoint.released.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS),
                    "the client closed both connections");
        }
    }

    /** The fetch fails with exactly the status, well before the deadline, and caches nothing. */
    private void assertFailsWithStatus(RegisteredJwks verifier, int status) {
        assertFailsWithStatus(verifier, server.url(), status);
    }

    private void assertFailsWithStatus(RegisteredJwks verifier, URI url, int status) {
        long started = System.nanoTime();
        MockPayer.HttpError error = assertTimeoutPreemptively(WITHIN,
                () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt(), ISSUER, "kid-a")));
        long elapsed = System.nanoTime() - started;
        assertEquals("Could not fetch JWKS for iss 'client' from " + url + ": HTTP " + status, error.getMessage());
        assertTrue(elapsed < DEADLINE.toNanos(), "failed after " + Duration.ofNanos(elapsed).toMillis() + " ms");
        assertEquals(List.of(), verifier.cachedKeyIds(ISSUER));
    }

    /** The client closed the stalled connection well before the deadline, without waiting for the rest of the body. */
    private static void assertConnectionReleased(ErrorServer server) throws InterruptedException {
        assertTrue(server.released.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS), "the client closed the connection");
        long after = server.releasedAt - server.headersSentAt;
        assertTrue(after < DEADLINE.toNanos(), "closed " + Duration.ofNanos(after).toMillis() + " ms after the headers");
    }

    /** A whole 200 response whose key set holds the key the JWT is signed with. */
    private String okResponseWithTheKey() {
        String jwks = new JWKSet(new RSAKey.Builder((RSAPublicKey) key.getPublic()).keyID("kid-a").build()).toString();
        return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + jwks.getBytes(StandardCharsets.UTF_8).length + "\r\n\r\n" + jwks;
    }

    private RegisteredJwks verifier() {
        return new RegisteredJwks(Map.of(ISSUER, server.url()),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(DEADLINE));
    }

    private SignedJWT jwt() throws JOSEException {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS384).keyID("kid-a").build(),
                new JWTClaimsSet.Builder().issuer(ISSUER).subject(ISSUER).build());
        jwt.sign(new RSASSASigner((RSAPrivateKey) key.getPrivate()));
        return jwt;
    }

    /**
     * A loopback endpoint that answers every request with one status and a body of a declared length. When
     * {@code stall} is set it sends the headers and the first body byte, then nothing more, and waits for the client
     * to close the connection; otherwise it writes the whole body and counts the bytes it got written before the
     * client stopped reading.
     */
    private static final class ErrorServer implements AutoCloseable {

        private static final byte[] CHUNK = new byte[64 * 1024];

        private final ServerSocket socket;
        private final int status;
        private final long length;
        private final boolean stall;
        private final List<Socket> connections = new ArrayList<>();
        final AtomicLong written = new AtomicLong();
        final CountDownLatch finished = new CountDownLatch(1);
        /** When a stalled response's headers were sent and when the client closed its connection, from nanoTime. */
        volatile long headersSentAt;
        volatile long releasedAt;
        final CountDownLatch released = new CountDownLatch(1);

        ErrorServer(int status, long length, boolean stall) throws IOException {
            this.status = status;
            this.length = length;
            this.stall = stall;
            this.socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread acceptor = new Thread(this::acceptLoop, "error-jwks-accept");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        URI url() {
            return URI.create("http://127.0.0.1:" + socket.getLocalPort() + "/jwks.json");
        }

        private void acceptLoop() {
            while (!socket.isClosed()) {
                try {
                    Socket connection = socket.accept();
                    synchronized (connections) {
                        connections.add(connection);
                    }
                    Thread handler = new Thread(() -> handle(connection), "error-jwks-conn");
                    handler.setDaemon(true);
                    handler.start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket connection) {
            try (connection) {
                InputStream in = connection.getInputStream();
                readRequestHead(in);
                OutputStream out = connection.getOutputStream();
                String head = "HTTP/1.1 " + status + " Error\r\nContent-Type: text/plain\r\nContent-Length: " + length
                        + "\r\nConnection: close\r\n\r\n";
                out.write(head.getBytes(StandardCharsets.US_ASCII));
                if (stall) {
                    out.write('x');
                    out.flush();
                    headersSentAt = System.nanoTime();
                    awaitClientClose(in);
                    return;
                }
                while (written.get() < length) {
                    int size = (int) Math.min(CHUNK.length, length - written.get());
                    out.write(CHUNK, 0, size);
                    written.addAndGet(size);
                }
                out.flush();
            } catch (IOException e) {
                // The client stopped reading or the server closed; either way this connection is done.
            } finally {
                finished.countDown();
            }
        }

        /** Reads until the client closes or resets the connection, then records when. */
        private void awaitClientClose(InputStream in) {
            try {
                while (in.read() != -1) {
                    // The client sends nothing more on this connection.
                }
            } catch (IOException e) {
                // A reset or the endpoint's own close also ends it.
            }
            releasedAt = System.nanoTime();
            released.countDown();
        }

        /** Reads one request head; false when the connection ended first. */
        static boolean readRequestHead(InputStream in) throws IOException {
            int matched = 0;
            byte[] end = {'\r', '\n', '\r', '\n'};
            int b;
            while (matched < end.length && (b = in.read()) != -1) {
                matched = b == end[matched] ? matched + 1 : (b == '\r' ? 1 : 0);
            }
            return matched == end.length;
        }

        @Override
        public void close() throws IOException {
            socket.close();
            synchronized (connections) {
                for (Socket connection : connections) {
                    connection.close();
                }
            }
        }
    }

    /**
     * A loopback endpoint that keeps each connection open for further requests and answers each with a status and a
     * body that is itself a whole 200 response. A client that kept the connection with the body unread would take
     * that body as the next response. It counts connections and requests, and when the client closed each connection.
     */
    private static final class KeepAliveServer implements AutoCloseable {

        private final ServerSocket socket;
        private final byte[] response;
        private final List<Socket> open = new ArrayList<>();
        final AtomicInteger connections = new AtomicInteger();
        final AtomicInteger requests = new AtomicInteger();
        /** Counted down each time the client closes a connection; two fetches, so two closes. */
        final CountDownLatch released = new CountDownLatch(2);

        KeepAliveServer(int status, String body) throws IOException {
            byte[] bytes = body.getBytes(StandardCharsets.US_ASCII);
            String head = "HTTP/1.1 " + status + " Error\r\nContent-Type: text/plain\r\nContent-Length: "
                    + bytes.length + "\r\n\r\n";
            this.response = (head + body).getBytes(StandardCharsets.US_ASCII);
            this.socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread acceptor = new Thread(this::acceptLoop, "keep-alive-jwks-accept");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        URI url() {
            return URI.create("http://127.0.0.1:" + socket.getLocalPort() + "/jwks.json");
        }

        private void acceptLoop() {
            while (!socket.isClosed()) {
                try {
                    Socket connection = socket.accept();
                    connections.incrementAndGet();
                    synchronized (open) {
                        open.add(connection);
                    }
                    Thread handler = new Thread(() -> serve(connection), "keep-alive-jwks-conn");
                    handler.setDaemon(true);
                    handler.start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void serve(Socket connection) {
            try (connection) {
                InputStream in = connection.getInputStream();
                OutputStream out = connection.getOutputStream();
                while (ErrorServer.readRequestHead(in)) {
                    requests.incrementAndGet();
                    out.write(response);
                    out.flush();
                }
                released.countDown();
            } catch (IOException e) {
                // A reset by the client also releases the connection; the endpoint's own close is after the checks.
                released.countDown();
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
            synchronized (open) {
                for (Socket connection : open) {
                    connection.close();
                }
            }
        }
    }
}
