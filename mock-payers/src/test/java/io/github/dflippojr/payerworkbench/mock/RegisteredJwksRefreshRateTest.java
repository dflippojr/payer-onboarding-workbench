package io.github.dflippojr.payerworkbench.mock;

import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.ISSUER;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.URL;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.jwt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * Refreshes for unknown kids are spaced by a minimum interval and failed fetches back off, while keys already in the
 * cached set keep verifying. The clock is moved by hand.
 */
class RegisteredJwksRefreshRateTest {

    private static final Duration INTERVAL = Duration.ofSeconds(30);
    private static final Duration WITHIN = Duration.ofSeconds(10);

    private final KeyPair keyA = TestKeys.rsa();
    private final KeyPair keyB = TestKeys.rsa();
    private final JwksFetchControls controls = new JwksFetchControls();
    private final RegisteredJwks verifier = controls.verifier(controls.options(Duration.ofSeconds(5))
            .missRefreshInterval(INTERVAL).failureBackoff(Duration.ofSeconds(1), Duration.ofSeconds(8)));

    RegisteredJwksRefreshRateTest() {
        controls.publish("kid-a", keyA).autoReply = true;
    }

    @AfterEach
    void stop() {
        controls.close();
    }

    @Test
    void manyDistinctUnknownKidsCauseABoundedNumberOfFetches() {
        within(() -> {
            verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
            for (int i = 0; i < 50; i++) {
                String kid = "unknown-" + i;
                MockPayer.HttpError error = assertThrows(MockPayer.HttpError.class,
                        () -> verifier.verify(jwt(kid, keyB), ISSUER, kid));
                assertEquals("No public key with kid '" + kid + "' in the JWKS for iss 'client'", error.getMessage());
            }
            assertEquals(2, controls.sends.get(), "the first fill and one refresh, not one fetch per kid");
            verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
            assertEquals(2, controls.sends.get(), "a cached key needs no fetch");
        });
    }

    @Test
    void rotatedKeyBecomesUsableOnceTheIntervalHasPassed() {
        within(() -> {
            verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
            assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("probe", keyB), ISSUER, "probe"));
            assertEquals(2, controls.sends.get());

            controls.publish("kid-b", keyB);
            controls.advance(INTERVAL.minusSeconds(1));
            assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-b", keyB), ISSUER, "kid-b"));
            assertEquals(2, controls.sends.get(), "a refresh inside the interval is refused without a fetch");

            controls.advance(Duration.ofSeconds(1));
            verifier.verify(jwt("kid-b", keyB), ISSUER, "kid-b");
            assertEquals(3, controls.sends.get());
        });
    }

    @Test
    void failedFetchesBackOffAndKeepTheirMessage() {
        within(() -> {
            controls.autoStatus = 503;
            String failed = "Could not fetch JWKS for iss 'client' from " + URL + ": HTTP 503";
            assertEquals(failed, refusal("kid-a"));
            assertEquals(1, controls.sends.get());
            assertEquals(failed, refusal("kid-a"), "inside the backoff the last failure is repeated");
            assertEquals(1, controls.sends.get(), "without a fetch");

            controls.advance(Duration.ofSeconds(1));
            assertEquals(failed, refusal("kid-a"));
            assertEquals(2, controls.sends.get());
            controls.advance(Duration.ofSeconds(1));
            assertEquals(failed, refusal("kid-a"));
            assertEquals(2, controls.sends.get(), "the second failure doubled the backoff to 2 s");

            controls.autoStatus = 200;
            controls.advance(Duration.ofSeconds(1));
            verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
            assertEquals(3, controls.sends.get());
        });
    }

    @Test
    void cachedKeysKeepVerifyingWhileTheEndpointFails() {
        within(() -> {
            verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
            controls.autoStatus = 503;
            assertTrue(refusal("kid-b").endsWith(": HTTP 503"));
            assertEquals(2, controls.sends.get());
            controls.advance(Duration.ofSeconds(1));
            assertEquals("No public key with kid 'kid-b' in the JWKS for iss 'client'", refusal("kid-b"),
                    "past the backoff but inside the interval, the cached set answers");
            assertEquals(2, controls.sends.get());
            controls.advance(INTERVAL.minusSeconds(1));
            assertTrue(refusal("kid-b").endsWith(": HTTP 503"), "the interval has passed, so it fetches again");
            assertEquals(3, controls.sends.get());
            verifier.verify(jwt("kid-a", keyA), ISSUER, "kid-a");
            assertEquals(3, controls.sends.get());
        });
    }

    private String refusal(String kid) {
        return assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt(kid, kid.equals("kid-a") ? keyA : keyB), ISSUER, kid))
                .getMessage();
    }

    private static void within(Executable test) {
        assertTimeoutPreemptively(WITHIN, test);
    }
}
