package io.github.dflippojr.payerworkbench.mock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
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
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * Over HTTP/2 (an h2c upgrade on loopback) a response other than 200 fails the fetch with its status, as over
 * HTTP/1.1: not reading its body must not turn the outcome into a failure of the stream. Each run uses a fresh
 * verifier and endpoint, so every run makes its own request; the outcomes of all runs are counted and checked
 * together.
 */
class RegisteredJwksHttp2ErrorResponseTest {

    private static final String ISSUER = "client";
    private static final Duration DEADLINE = Duration.ofSeconds(3);
    private static final Duration WITHIN = Duration.ofSeconds(10);
    /** Runs per case: enough that an outcome which depends on thread timing shows up. */
    private static final int RUNS = 60;

    private final KeyPair key = TestKeys.rsa();

    @Test
    void errorResponseWhoseBodyEndsFailsWithItsStatusOverHttp2() throws Exception {
        assertEveryRunFailsWithStatus(true);
    }

    @Test
    void errorResponseWhoseBodyStallsFailsWithItsStatusOverHttp2() throws Exception {
        assertEveryRunFailsWithStatus(false);
    }

    private void assertEveryRunFailsWithStatus(boolean bodyEnds) throws Exception {
        Map<String, Integer> outcomes = new TreeMap<>();
        for (int run = 0; run < RUNS; run++) {
            try (H2cErrorServer server = new H2cErrorServer(500, bodyEnds)) {
                outcomes.merge(fetchOnce(server), 1, Integer::sum);
                assertTrue(server.prefaceRead.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS), "the server answered");
                assertTrue(server.upgradeRequested, "the request asked for h2c");
                assertTrue(server.prefaceReceived, "the client spoke HTTP/2 after the upgrade");
            }
        }
        assertEquals(Map.of("HTTP 500", RUNS), outcomes, "outcomes over " + RUNS + " runs");
    }

    /** One fetch through a fresh verifier: its failure text after the URL, or a note when it took the deadline. */
    private String fetchOnce(H2cErrorServer server) throws JOSEException {
        RegisteredJwks verifier = new RegisteredJwks(Map.of(ISSUER, server.url()),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(DEADLINE));
        SignedJWT jwt = jwt();
        long started = System.nanoTime();
        String outcome;
        try {
            verifier.verify(jwt, ISSUER, "kid-a");
            outcome = "accepted";
        } catch (MockPayer.HttpError e) {
            String prefix = "Could not fetch JWKS for iss 'client' from " + server.url() + ": ";
            outcome = e.getMessage().startsWith(prefix) ? e.getMessage().substring(prefix.length()) : e.getMessage();
        }
        if (System.nanoTime() - started >= DEADLINE.toNanos()) {
            outcome += " (at the deadline)";
        }
        return outcome;
    }

    private SignedJWT jwt() throws JOSEException {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS384).keyID("kid-a").build(),
                new JWTClaimsSet.Builder().issuer(ISSUER).subject(ISSUER).build());
        jwt.sign(new RSASSASigner((RSAPrivateKey) key.getPrivate()));
        return jwt;
    }

    /**
     * A loopback endpoint for one connection that accepts an h2c upgrade and answers stream 1 with a status and one
     * DATA frame, ending the stream or leaving it open. It then reads the client's frames until the client resets
     * stream 1, sends GOAWAY or closes.
     */
    static final class H2cErrorServer implements AutoCloseable {

        private static final byte[] PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        private static final int DATA = 0;
        private static final int HEADERS = 1;
        private static final int RST_STREAM = 3;
        private static final int SETTINGS = 4;
        private static final int GOAWAY = 7;
        private static final int END_STREAM = 0x1;
        private static final int ACK = 0x1;
        private static final int END_HEADERS = 0x4;

        private final ServerSocket socket;
        private final int status;
        private final boolean bodyEnds;
        private volatile Socket connection;
        volatile boolean upgradeRequested;
        volatile boolean prefaceReceived;
        /** When the client reset stream 1, from {@link System#nanoTime()}; 0 when it did not. */
        volatile long resetAt;
        volatile long headersSentAt;
        /** Counted down once the client's first bytes after the upgrade were read, or the connection ended. */
        final CountDownLatch prefaceRead = new CountDownLatch(1);
        final CountDownLatch released = new CountDownLatch(1);

        H2cErrorServer(int status, boolean bodyEnds) throws IOException {
            this.status = status;
            this.bodyEnds = bodyEnds;
            this.socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread handler = new Thread(this::serve, "h2c-error-jwks");
            handler.setDaemon(true);
            handler.start();
        }

        URI url() {
            return URI.create("http://127.0.0.1:" + socket.getLocalPort() + "/jwks.json");
        }

        private void serve() {
            try (Socket accepted = socket.accept()) {
                connection = accepted;
                InputStream in = accepted.getInputStream();
                OutputStream out = accepted.getOutputStream();
                String head = readRequestHead(in).toLowerCase(Locale.ROOT);
                upgradeRequested = head.contains("\r\nupgrade: h2c\r\n");
                out.write(("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.write(frame(SETTINGS, 0, 0, new byte[0]));
                out.write(frame(HEADERS, END_HEADERS, 1, statusHeader()));
                out.write(frame(DATA, bodyEnds ? END_STREAM : 0, 1, "unavailable".getBytes(StandardCharsets.US_ASCII)));
                out.flush();
                headersSentAt = System.nanoTime();
                prefaceReceived = Arrays.equals(PREFACE, in.readNBytes(PREFACE.length));
                prefaceRead.countDown();
                readFramesUntilReleased(new DataInputStream(in), out);
            } catch (IOException e) {
                // The client closed the connection or the endpoint was closed; either ends it.
            } finally {
                prefaceRead.countDown();
                released.countDown();
            }
        }

        private void readFramesUntilReleased(DataInputStream in, OutputStream out) throws IOException {
            while (true) {
                int length = (in.readUnsignedByte() << 16) | (in.readUnsignedByte() << 8) | in.readUnsignedByte();
                int type = in.readUnsignedByte();
                int flags = in.readUnsignedByte();
                int stream = in.readInt() & 0x7fffffff;
                in.readNBytes(length);
                if (type == SETTINGS && (flags & ACK) == 0) {
                    out.write(frame(SETTINGS, ACK, 0, new byte[0]));
                    out.flush();
                }
                if (type == RST_STREAM && stream == 1) {
                    resetAt = System.nanoTime();
                    return;
                }
                if (type == GOAWAY) {
                    return;
                }
            }
        }

        /** HPACK for {@code :status}: an indexed field for the statuses in the static table, else a literal. */
        private byte[] statusHeader() {
            return switch (status) {
                case 200 -> new byte[] {(byte) 0x88};
                case 404 -> new byte[] {(byte) 0x8d};
                case 500 -> new byte[] {(byte) 0x8e};
                default -> {
                    ByteArrayOutputStream literal = new ByteArrayOutputStream();
                    literal.write(0x08);
                    literal.write(3);
                    literal.writeBytes(Integer.toString(status).getBytes(StandardCharsets.US_ASCII));
                    yield literal.toByteArray();
                }
            };
        }

        private static String readRequestHead(InputStream in) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0;
            byte[] end = {'\r', '\n', '\r', '\n'};
            int b;
            while (matched < end.length && (b = in.read()) != -1) {
                head.write(b);
                matched = b == end[matched] ? matched + 1 : (b == '\r' ? 1 : 0);
            }
            return head.toString(StandardCharsets.US_ASCII);
        }

        private static byte[] frame(int type, int flags, int stream, byte[] payload) {
            byte[] frame = new byte[9 + payload.length];
            frame[0] = (byte) (payload.length >> 16);
            frame[1] = (byte) (payload.length >> 8);
            frame[2] = (byte) payload.length;
            frame[3] = (byte) type;
            frame[4] = (byte) flags;
            frame[5] = (byte) (stream >> 24);
            frame[6] = (byte) (stream >> 16);
            frame[7] = (byte) (stream >> 8);
            frame[8] = (byte) stream;
            System.arraycopy(payload, 0, frame, 9, payload.length);
            return frame;
        }

        @Override
        public void close() throws IOException {
            socket.close();
            Socket accepted = connection;
            if (accepted != null) {
                accepted.close();
            }
        }
    }
}
