package io.github.dflippojr.payerworkbench.mock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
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
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A response other than 200 fails the fetch with its status as soon as its headers arrive: its body is not read, so a
 * large body is not downloaded and a body that never finishes does not hold the fetch until its deadline.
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
    }

    @Test
    void notFoundWhoseBodyStallsFailsWithItsStatusBeforeTheDeadline() throws Exception {
        server = new ErrorServer(404, 1024, true);
        RegisteredJwks verifier = verifier();

        assertFailsWithStatus(verifier, 404);
    }

    /** The fetch fails with exactly the status, well before the deadline, and caches nothing. */
    private void assertFailsWithStatus(RegisteredJwks verifier, int status) {
        long started = System.nanoTime();
        MockPayer.HttpError error = assertTimeoutPreemptively(WITHIN,
                () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt(), ISSUER, "kid-a")));
        long elapsed = System.nanoTime() - started;
        assertEquals("Could not fetch JWKS for iss 'client' from " + server.url() + ": HTTP " + status,
                error.getMessage());
        assertTrue(elapsed < DEADLINE.toNanos(), "failed after " + Duration.ofNanos(elapsed).toMillis() + " ms");
        assertEquals(List.of(), verifier.cachedKeyIds(ISSUER));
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
     * {@code stall} is set it sends the headers and the first body byte, then nothing more until it is closed;
     * otherwise it writes the whole body and counts the bytes it got written before the client stopped reading.
     */
    private static final class ErrorServer implements AutoCloseable {

        private static final byte[] CHUNK = new byte[64 * 1024];

        private final ServerSocket socket;
        private final int status;
        private final long length;
        private final boolean stall;
        private final CountDownLatch closed = new CountDownLatch(1);
        private final List<Socket> connections = new ArrayList<>();
        final AtomicLong written = new AtomicLong();
        final CountDownLatch finished = new CountDownLatch(1);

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
                readRequestHead(connection.getInputStream());
                OutputStream out = connection.getOutputStream();
                String head = "HTTP/1.1 " + status + " Error\r\nContent-Type: text/plain\r\nContent-Length: " + length
                        + "\r\nConnection: close\r\n\r\n";
                out.write(head.getBytes(StandardCharsets.US_ASCII));
                if (stall) {
                    out.write('x');
                    out.flush();
                    closed.await();
                    return;
                }
                while (written.get() < length) {
                    int size = (int) Math.min(CHUNK.length, length - written.get());
                    out.write(CHUNK, 0, size);
                    written.addAndGet(size);
                }
                out.flush();
            } catch (IOException | InterruptedException e) {
                // The client stopped reading or the server closed; either way this connection is done.
            } finally {
                finished.countDown();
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
