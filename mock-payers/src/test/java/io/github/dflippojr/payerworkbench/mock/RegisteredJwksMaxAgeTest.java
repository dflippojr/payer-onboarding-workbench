package io.github.dflippojr.payerworkbench.mock;

import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.ISSUER;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.URL;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.jwt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.security.KeyPair;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** A cached key set is used for at most its maximum age; after that the next lookup fetches it again. */
class RegisteredJwksMaxAgeTest {

    private static final Duration MAX_AGE = Duration.ofMinutes(5);
    private static final Duration WITHIN = Duration.ofSeconds(10);

    private final KeyPair oldKey = TestKeys.rsa();
    private final KeyPair newKey = TestKeys.rsa();
    private final JwksFetchControls controls = new JwksFetchControls();
    private final RegisteredJwks verifier = controls.verifier(controls.options(Duration.ofSeconds(5)).maxAge(MAX_AGE));

    RegisteredJwksMaxAgeTest() {
        controls.publish("kid-old", oldKey).publish("kid-new", newKey).autoReply = true;
    }

    @AfterEach
    void stop() {
        controls.close();
    }

    @Test
    void keyDroppedByTheClientStopsVerifyingOnceTheCachedSetIsTooOld() {
        assertTimeoutPreemptively(WITHIN, () -> {
            verifier.verify(jwt("kid-old", oldKey), ISSUER, "kid-old");
            controls.unpublish("kid-old");

            controls.advance(MAX_AGE.minusSeconds(1));
            verifier.verify(jwt("kid-old", oldKey), ISSUER, "kid-old");
            assertEquals(1, controls.sends.get(), "a set younger than its maximum age is used as is");

            controls.advance(Duration.ofSeconds(1));
            MockPayer.HttpError dropped = assertThrows(MockPayer.HttpError.class,
                    () -> verifier.verify(jwt("kid-old", oldKey), ISSUER, "kid-old"));
            assertEquals("No public key with kid 'kid-old' in the JWKS for iss 'client'", dropped.getMessage());
            assertEquals(2, controls.sends.get());
            verifier.verify(jwt("kid-new", newKey), ISSUER, "kid-new");
            assertEquals(2, controls.sends.get());
        });
    }

    @Test
    void tooOldSetWhoseRefreshFailsIsNotUsed() {
        assertTimeoutPreemptively(WITHIN, () -> {
            verifier.verify(jwt("kid-old", oldKey), ISSUER, "kid-old");
            controls.autoStatus = 503;
            controls.advance(MAX_AGE);
            MockPayer.HttpError error = assertThrows(MockPayer.HttpError.class,
                    () -> verifier.verify(jwt("kid-old", oldKey), ISSUER, "kid-old"));
            assertEquals("Could not fetch JWKS for iss 'client' from " + URL + ": HTTP 503", error.getMessage());
        });
    }
}
