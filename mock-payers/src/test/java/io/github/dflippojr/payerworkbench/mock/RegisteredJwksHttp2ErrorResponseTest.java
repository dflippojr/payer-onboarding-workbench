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
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * Over HTTP/2 (an h2c upgrade on loopback) a response other than 200 fails the fetch with its status, as over
 * HTTP/1.1: not reading its body must not turn the outcome into a failure of the stream. Each run uses a fresh
 * verifier and endpoint, so every run makes its own request; the outcomes of all runs are counted and checked
 * together.
 *
 * <p>No body is read: given a body larger than half the stream's flow-control window, which a client reading it
 * must open again, the client resets the stream instead and never opens the window. A stream left open is reset at
 * once rather than at the deadline. Over HTTP/2 the client keeps the connection for later requests, so release is
 * checked per stream: a later fetch is a new stream and gets its own status.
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

    @Test
    void errorResponseWithABodyOverHalfTheStreamWindowIsNotReadOverHttp2() throws Exception {
        try (H2cErrorServer server = H2cErrorServer.withBodyOverHalfTheWindow(500)) {
            assertEquals("HTTP 500", fetchOnce(verifier(server, Duration.ofSeconds(1)), server));

            assertTrue(server.firstStreamSettled.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS),
                    "the client reset stream 1 or opened its window");
            assertTrue(server.streamWindow > 0, "the client advertised a stream window");
            assertEquals(Set.of(), server.windowUpdatedStreams(), "streams whose body the client read");
            assertEquals(Set.of(1), server.awaitResets(1), "streams the client reset");
            assertTrue(server.bodyWritten < server.bodyPlanned,
                    "body bytes written " + server.bodyWritten + " of " + server.bodyPlanned);
        }
    }

    @Test
    void aFetchAfterAnErrorResponseUsesANewStreamAndFailsWithItsStatusOverHttp2() throws Exception {
        try (H2cErrorServer server = new H2cErrorServer(503, false)) {
            RegisteredJwks verifier = verifier(server, Duration.ofMillis(1));

            assertEquals("HTTP 503", fetchOnce(verifier, server));
            assertTrue(server.firstStreamReset.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS),
                    "the client reset the first stream");
            Thread.sleep(50);
            assertEquals("HTTP 503", fetchOnce(verifier, server));

            List<Integer> streams = server.answeredStreams();
            assertEquals(2, streams.size(), "streams answered: " + streams);
            assertEquals(2, new HashSet<>(streams).size(), "each fetch had its own stream: " + streams);
            assertEquals(new HashSet<>(streams), server.awaitResets(streams.size()), "every stream answered was reset");
        }
    }

    private void assertEveryRunFailsWithStatus(boolean bodyEnds) throws Exception {
        Map<String, Integer> outcomes = new TreeMap<>();
        for (int run = 0; run < RUNS; run++) {
            try (H2cErrorServer server = new H2cErrorServer(500, bodyEnds)) {
                outcomes.merge(fetchOnce(verifier(server, Duration.ofSeconds(1)), server), 1, Integer::sum);
                assertTrue(server.prefaceRead.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS), "the server answered");
                assertTrue(server.upgradeRequested, "the request asked for h2c");
                assertTrue(server.prefaceReceived, "the client spoke HTTP/2 after the upgrade");
                if (!bodyEnds) {
                    assertTrue(server.firstStreamReset.await(WITHIN.toMillis(), TimeUnit.MILLISECONDS),
                            "the client reset the stream it did not read");
                    long resetAfter = server.resetAt - server.headersSentAt;
                    assertTrue(resetAfter < DEADLINE.toNanos(),
                            "stream reset " + Duration.ofNanos(resetAfter).toMillis() + " ms after the headers");
                }
            }
        }
        assertEquals(Map.of("HTTP 500", RUNS), outcomes, "outcomes over " + RUNS + " runs");
    }

    private static RegisteredJwks verifier(H2cErrorServer server, Duration failureBackoff) {
        return new RegisteredJwks(Map.of(ISSUER, server.url()),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(DEADLINE).failureBackoff(failureBackoff, failureBackoff));
    }

    /** One fetch: its failure text after the URL, or a note when it took the deadline. */
    private String fetchOnce(RegisteredJwks verifier, H2cErrorServer server) throws JOSEException {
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
     * A loopback endpoint for one connection that accepts an h2c upgrade and answers stream 1, and every later stream
     * the client opens, with a status and one DATA frame, ending the stream or leaving it open. It reads the client's
     * frames until the client closes or the endpoint is closed, and records the streams it answered, the streams the
     * client reset and the streams whose flow-control window the client opened.
     *
     * <p>{@link #withBodyOverHalfTheWindow} instead answers stream 1 with a body of three quarters of the stream window
     * the client advertises, in frames of the default maximum size, and stops writing once the client resets the
     * stream. A client that reads that much must send a WINDOW_UPDATE for the stream.
     */
    private static final class H2cErrorServer implements AutoCloseable {

        private static final byte[] PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        private static final int DATA = 0;
        private static final int HEADERS = 1;
        private static final int RST_STREAM = 3;
        private static final int SETTINGS = 4;
        private static final int WINDOW_UPDATE = 8;
        private static final int END_STREAM = 0x1;
        private static final int ACK = 0x1;
        private static final int END_HEADERS = 0x4;
        private static final int SETTINGS_INITIAL_WINDOW_SIZE = 0x4;
        private static final int DEFAULT_WINDOW = 65_535;
        private static final int MAX_FRAME = 16_384;

        private final ServerSocket socket;
        private final int status;
        private final boolean bodyEnds;
        private final boolean bodyOverHalfTheWindow;
        private volatile Socket connection;
        private final List<Integer> answered = new CopyOnWriteArrayList<>();
        private final Set<Integer> reset = ConcurrentHashMap.newKeySet();
        private final Set<Integer> windowUpdated = ConcurrentHashMap.newKeySet();
        volatile boolean upgradeRequested;
        volatile boolean prefaceReceived;
        /** When the headers on stream 1 were sent and when the client reset it, from {@link System#nanoTime()}. */
        volatile long headersSentAt;
        volatile long resetAt;
        /** Counted down once the client's first bytes after the upgrade were read, or the connection ended. */
        final CountDownLatch prefaceRead = new CountDownLatch(1);
        final CountDownLatch firstStreamReset = new CountDownLatch(1);
        /** Counted down when the client resets stream 1 or opens its window, whichever comes first. */
        final CountDownLatch firstStreamSettled = new CountDownLatch(1);
        /** The client's advertised stream window, and the body bytes planned and written, for the large body. */
        volatile int streamWindow;
        volatile long bodyPlanned;
        volatile long bodyWritten;

        H2cErrorServer(int status, boolean bodyEnds) throws IOException {
            this(status, bodyEnds, false);
        }

        static H2cErrorServer withBodyOverHalfTheWindow(int status) throws IOException {
            return new H2cErrorServer(status, true, true);
        }

        private H2cErrorServer(int status, boolean bodyEnds, boolean bodyOverHalfTheWindow) throws IOException {
            this.status = status;
            this.bodyEnds = bodyEnds;
            this.bodyOverHalfTheWindow = bodyOverHalfTheWindow;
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
                headersSentAt = System.nanoTime();
                if (bodyOverHalfTheWindow) {
                    answered.add(1);
                    write(out, frame(HEADERS, END_HEADERS, 1, statusHeader()));
                } else {
                    answer(out, 1);
                }
                prefaceReceived = Arrays.equals(PREFACE, in.readNBytes(PREFACE.length));
                prefaceRead.countDown();
                DataInputStream frames = new DataInputStream(in);
                if (bodyOverHalfTheWindow) {
                    writeBodyOverHalfTheWindow(frames, out);
                }
                readFrames(frames, out);
            } catch (IOException e) {
                // The client closed the connection or the endpoint was closed; either ends it.
            } finally {
                prefaceRead.countDown();
            }
        }

        private void answer(OutputStream out, int stream) throws IOException {
            answered.add(stream);
            write(out, frame(HEADERS, END_HEADERS, stream, statusHeader()),
                    frame(DATA, bodyEnds ? END_STREAM : 0, stream, "unavailable".getBytes(StandardCharsets.US_ASCII)));
        }

        /**
         * Reads the client's frames up to its SETTINGS, then writes three quarters of the stream window it advertised
         * while another thread reads the client's frames, until the body is written or the client resets stream 1.
         */
        private void writeBodyOverHalfTheWindow(DataInputStream in, OutputStream out) throws IOException {
            int window = 0;
            while (window == 0) {
                window = readFrame(in, out);
            }
            streamWindow = window;
            bodyPlanned = window * 3L / 4;
            Thread reader = new Thread(() -> {
                try {
                    readFrames(in, out);
                } catch (IOException e) {
                    // The client closed the connection or the endpoint was closed.
                }
            }, "h2c-error-jwks-frames");
            reader.setDaemon(true);
            reader.start();
            byte[] chunk = new byte[MAX_FRAME];
            long written = 0;
            while (written < bodyPlanned && !reset.contains(1)) {
                int size = (int) Math.min(MAX_FRAME, bodyPlanned - written);
                boolean last = written + size == bodyPlanned;
                write(out, frame(DATA, last ? END_STREAM : 0, 1, Arrays.copyOf(chunk, size)));
                written += size;
                bodyWritten = written;
            }
        }

        private void readFrames(DataInputStream in, OutputStream out) throws IOException {
            while (true) {
                readFrame(in, out);
            }
        }

        /** Reads and handles one frame; for the client's own SETTINGS, returns the stream window it sets, else 0. */
        private int readFrame(DataInputStream in, OutputStream out) throws IOException {
            int length = (in.readUnsignedByte() << 16) | (in.readUnsignedByte() << 8) | in.readUnsignedByte();
            int type = in.readUnsignedByte();
            int flags = in.readUnsignedByte();
            int stream = in.readInt() & 0x7fffffff;
            byte[] payload = in.readNBytes(length);
            if (type == SETTINGS && (flags & ACK) == 0) {
                write(out, frame(SETTINGS, ACK, 0, new byte[0]));
                return initialWindow(payload);
            } else if (type == HEADERS && stream > 1) {
                answer(out, stream);
            } else if (type == WINDOW_UPDATE && stream != 0) {
                windowUpdated.add(stream);
                if (stream == 1) {
                    firstStreamSettled.countDown();
                }
            } else if (type == RST_STREAM) {
                reset.add(stream);
                if (stream == 1) {
                    resetAt = System.nanoTime();
                    firstStreamReset.countDown();
                    firstStreamSettled.countDown();
                }
            }
            return 0;
        }

        /** The SETTINGS_INITIAL_WINDOW_SIZE in a SETTINGS payload, or the protocol default when it is not set. */
        private static int initialWindow(byte[] payload) {
            int window = DEFAULT_WINDOW;
            for (int at = 0; at + 6 <= payload.length; at += 6) {
                int id = ((payload[at] & 0xff) << 8) | (payload[at + 1] & 0xff);
                if (id == SETTINGS_INITIAL_WINDOW_SIZE) {
                    window = ((payload[at + 2] & 0xff) << 24) | ((payload[at + 3] & 0xff) << 16)
                            | ((payload[at + 4] & 0xff) << 8) | (payload[at + 5] & 0xff);
                }
            }
            return window;
        }

        /** Writes whole frames; the body writer and the frame reader share the connection. */
        private static void write(OutputStream out, byte[]... frames) throws IOException {
            synchronized (out) {
                for (byte[] frame : frames) {
                    out.write(frame);
                }
                out.flush();
            }
        }

        List<Integer> answeredStreams() {
            return List.copyOf(answered);
        }

        /** The streams the client reset, once there are {@code count} of them or {@link #WITHIN} has passed. */
        Set<Integer> awaitResets(int count) throws InterruptedException {
            long until = System.nanoTime() + WITHIN.toNanos();
            while (reset.size() < count && System.nanoTime() < until) {
                Thread.sleep(5);
            }
            return Set.copyOf(reset);
        }

        /** Streams whose window the client opened, which it does only as it reads their body. */
        Set<Integer> windowUpdatedStreams() {
            return Set.copyOf(windowUpdated);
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
