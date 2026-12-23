package io.github.dflippojr.payerworkbench.mock;

import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.ISSUER;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.jwt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** A JWK Set response is read up to a size cap, and a set with too many or too large keys is refused. */
class RegisteredJwksLimitsTest {

    private static final Duration WITHIN = Duration.ofSeconds(10);
    private static final int CAP = RegisteredJwks.MAX_BODY_BYTES;

    private final KeyPair keyA = TestKeys.rsa();
    private final KeyPair keyB = TestKeys.rsa();
    private HttpServer server;
    private volatile int status = 200;
    private volatile byte[] body;
    private volatile boolean chunked;
    private RegisteredJwks verifier;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/jwks.json", exchange -> {
            try (exchange) {
                byte[] bytes = body;
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(status, chunked ? 0 : bytes.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    for (int at = 0; at < bytes.length; at += 8192) {
                        out.write(bytes, at, Math.min(8192, bytes.length - at));
                    }
                }
            } catch (IOException e) {
                // The client stopped reading.
            }
        });
        server.start();
        URI url = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/jwks.json");
        verifier = new RegisteredJwks(Map.of(ISSUER, url),
                message -> new MockPayer.HttpError(401, "invalid_client", message),
                new RegisteredJwks.Options().deadline(Duration.ofSeconds(5)));
        // The first set holds kid-a only, so every later test fetch is a refresh for kid-b.
        serve(set(rsa("kid-a", keyA)));
        verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @ParameterizedTest(name = "chunked={0}")
    @ValueSource(booleans = {false, true})
    void bodyOfExactlyTheCapIsAccepted(boolean chunkedBody) {
        chunked = chunkedBody;
        serve(padded(set(rsa("kid-a", keyA), rsa("kid-b", keyB)), CAP));
        assertTimeoutPreemptively(WITHIN, () -> verifier.verify(jwt("kid-b", keyB), ISSUER, "kid-b"));
        assertEquals(List.of("kid-a", "kid-b"), verifier.cachedKeyIds(ISSUER));
    }

    @ParameterizedTest(name = "chunked={0}")
    @ValueSource(booleans = {false, true})
    void bodyOverTheCapIsRefusedAndTheCachedSetStays(boolean chunkedBody) {
        chunked = chunkedBody;
        serve(padded(set(rsa("kid-a", keyA), rsa("kid-b", keyB)), CAP + 1));
        assertRefused("response body is larger than " + CAP + " bytes");
    }

    @Test
    void errorResponseWithABodyOverTheCapReportsOnlyItsStatus() {
        status = 503;
        body = new byte[4 * CAP];
        assertRefused("HTTP 503");
    }

    @Test
    void setWithMoreKeysThanTheLimitIsRefused() {
        List<JWK> keys = new ArrayList<>();
        keys.add(rsa("kid-b", keyB));
        for (int i = 1; i < RegisteredJwks.MAX_KEYS + 1; i++) {
            keys.add(rsa("extra-" + i, keyA));
        }
        serve(new JWKSet(keys).toString());
        assertRefused("the JWK Set has " + (RegisteredJwks.MAX_KEYS + 1) + " keys, more than " + RegisteredJwks.MAX_KEYS);
    }

    @Test
    void setWithExactlyTheKeyLimitIsAccepted() {
        List<JWK> keys = new ArrayList<>();
        keys.add(rsa("kid-b", keyB));
        for (int i = 1; i < RegisteredJwks.MAX_KEYS; i++) {
            keys.add(rsa("extra-" + i, keyA));
        }
        serve(new JWKSet(keys).toString());
        assertTimeoutPreemptively(WITHIN, () -> verifier.verify(jwt("kid-b", keyB), ISSUER, "kid-b"));
    }

    @Test
    void keyLargerThanTheLimitIsRefused() {
        int bits = RegisteredJwks.MAX_KEY_BITS + 8;
        serve(set(rsa("kid-b", keyB), handMadeRsa("big", modulus(bits), new byte[]{1, 0, 1})));
        assertRefused("key 'big' is " + bits + " bits, more than " + RegisteredJwks.MAX_KEY_BITS);
    }

    @Test
    void keyWithAnOversizedPublicExponentIsRefused() {
        byte[] exponent = new byte[9];
        Arrays.fill(exponent, (byte) 0x01);
        exponent[0] = (byte) 0x81;
        serve(set(rsa("kid-b", keyB), handMadeRsa("wide-e", modulus(2048), exponent)));
        assertRefused("key 'wide-e' has a 72-bit public exponent, more than 64");
    }

    private void assertRefused(String reason) {
        MockPayer.HttpError error = assertTimeoutPreemptively(WITHIN,
                () -> assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-b", keyB), ISSUER, "kid-b")));
        assertEquals("Could not fetch JWKS for iss 'client' from http://127.0.0.1:" + server.getAddress().getPort()
                + "/jwks.json: " + reason, error.getMessage());
        // The set cached before is untouched and still verifies.
        assertEquals(List.of("kid-a"), verifier.cachedKeyIds(ISSUER));
        assertTimeoutPreemptively(WITHIN, () -> verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a"));
    }

    private void serve(String json) {
        body = json.getBytes(StandardCharsets.UTF_8);
    }

    private static String set(JWK... keys) {
        return new JWKSet(List.of(keys)).toString();
    }

    /** The JSON with spaces after its opening brace, so that it is exactly {@code size} bytes long. */
    private static String padded(String json, int size) {
        return "{" + " ".repeat(size - json.length()) + json.substring(1);
    }

    private static RSAKey rsa(String keyId, KeyPair keyPair) {
        return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).keyID(keyId).build();
    }

    /** An RSA public JWK from raw parts, so no large key has to be generated. */
    private static RSAKey handMadeRsa(String keyId, byte[] modulus, byte[] exponent) {
        return new RSAKey.Builder(Base64URL.encode(modulus), Base64URL.encode(exponent)).keyID(keyId).build();
    }

    /** An odd number with exactly {@code bits} bits; not a real modulus, which a size check need not care about. */
    private static byte[] modulus(int bits) {
        byte[] bytes = new byte[bits / 8];
        Arrays.fill(bytes, (byte) 0x5b);
        bytes[0] = (byte) 0xc3;
        bytes[bytes.length - 1] |= 1;
        return bytes;
    }
}
