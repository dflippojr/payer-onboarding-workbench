package io.github.dflippojr.payerworkbench.mock;

import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.ISSUER;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.URL;
import static io.github.dflippojr.payerworkbench.mock.JwksFetchControls.jwt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.ConnectException;
import java.security.KeyPair;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** A fetch failure whose cause carries no message is still reported with a reason, never as ": null". */
class RegisteredJwksFailureMessageTest {

    private final KeyPair key = TestKeys.rsa();
    private final JwksFetchControls controls = new JwksFetchControls();

    @AfterEach
    void stop() {
        controls.close();
    }

    @Test
    void exchangeFailingWithoutAMessageNamesTheFailure() {
        RegisteredJwks verifier = controls.verifier(controls.options(Duration.ofSeconds(5))
                .transport((url, timeout, maxBodyBytes) -> CompletableFuture.failedFuture(new ConnectException())));
        assertEquals("Could not fetch JWKS for iss 'client' from " + URL + ": ConnectException", refusal(verifier));
    }

    @Test
    void requestThatCannotBeSentWithoutAMessageNamesTheFailure() {
        RegisteredJwks verifier = controls.verifier(controls.options(Duration.ofSeconds(5))
                .transport((url, timeout, maxBodyBytes) -> {
                    throw new IllegalStateException();
                }));
        assertEquals("Could not fetch JWKS for iss 'client' from " + URL + ": IllegalStateException", refusal(verifier));
    }

    @Test
    void blankMessageCountsAsNone() {
        RegisteredJwks verifier = controls.verifier(controls.options(Duration.ofSeconds(5))
                .transport((url, timeout, maxBodyBytes) -> CompletableFuture.failedFuture(new ConnectException(" "))));
        assertEquals("Could not fetch JWKS for iss 'client' from " + URL + ": ConnectException", refusal(verifier));
    }

    private String refusal(RegisteredJwks verifier) {
        return assertThrows(MockPayer.HttpError.class, () -> verifier.verify(jwt("kid-a", key), ISSUER, "kid-a"))
                .getMessage();
    }
}
