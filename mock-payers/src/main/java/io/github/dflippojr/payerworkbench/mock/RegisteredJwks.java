package io.github.dflippojr.payerworkbench.mock;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.AsymmetricJWK;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;

/**
 * Verifies against registered URLs only; untrusted JWT jku headers are never followed.
 *
 * <p>One deadline covers each whole JWKS exchange: connect, headers and body. Callers for the same issuer share one
 * in-flight fetch and wait for it no longer than that deadline, and a caller whose key is already in the cached set
 * never waits on a refresh.
 */
final class RegisteredJwks {
    private final Map<String, URI> jwksUrls;
    private final Map<String, JWKSet> jwksCache = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<JWKSet>> inFlight = new ConcurrentHashMap<>();
    private final HttpClient httpClient;
    private final Duration fetchDeadline;
    private final Function<String, MockPayer.HttpError> rejected;

    RegisteredJwks(Map<String, URI> urls, Function<String, MockPayer.HttpError> rejected) {
        this(urls, rejected, Duration.ofSeconds(5));
    }

    RegisteredJwks(Map<String, URI> urls, Function<String, MockPayer.HttpError> rejected, Duration fetchDeadline) {
        this.jwksUrls = Map.copyOf(urls);
        this.rejected = rejected;
        this.fetchDeadline = fetchDeadline;
        this.httpClient = HttpClient.newBuilder().connectTimeout(fetchDeadline).build();
    }
    private MockPayer.HttpError rejected(String message) { return rejected.apply(message); }
    void verify(SignedJWT jwt, String issuer, String keyId) {
        JWKSet cached = jwksCache.get(issuer);
        JWK key = cached == null ? null : cached.getKeyByKeyId(keyId);
        if (key == null) {
            // Not fetched yet, or the client may have rotated keys since we cached its JWKS.
            key = fetchShared(issuer).getKeyByKeyId(keyId);
        }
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

    /** Joins the issuer's in-flight fetch, or starts one, and waits for it no longer than the fetch deadline. */
    private JWKSet fetchShared(String issuer) {
        CompletableFuture<JWKSet> started = new CompletableFuture<>();
        CompletableFuture<JWKSet> fetch = inFlight.putIfAbsent(issuer, started);
        if (fetch == null) {
            fetch = started;
            started.whenComplete((jwks, failure) -> inFlight.remove(issuer, started));
            try {
                startFetch(issuer, started);
            } catch (RuntimeException e) {
                // A request that cannot even be sent must not leave a fetch for later callers to wait on.
                started.completeExceptionally(e);
            }
        }
        try {
            return fetch.get(fetchDeadline.toNanos(), TimeUnit.NANOSECONDS);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof MockPayer.HttpError error) {
                throw error;
            }
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + jwksUrls.get(issuer) + ": "
                    + e.getCause().getMessage());
        } catch (TimeoutException e) {
            throw timedOut(issuer);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw rejected("Interrupted fetching JWKS for iss '" + issuer + "'");
        }
    }

    /**
     * Sends the request and completes {@code result} with the parsed key set, caching it first. At the deadline the
     * exchange is cancelled and {@code result} fails, whether the response is still on its headers or its body.
     */
    private void startFetch(String issuer, CompletableFuture<JWKSet> result) {
        URI url = jwksUrls.get(issuer);
        CompletableFuture<HttpResponse<String>> exchange = httpClient.sendAsync(
                HttpRequest.newBuilder(url).timeout(fetchDeadline).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        CompletableFuture.delayedExecutor(fetchDeadline.toNanos(), TimeUnit.NANOSECONDS).execute(() -> {
            if (result.completeExceptionally(timedOut(issuer))) {
                exchange.cancel(true);
            }
        });
        exchange.whenComplete((response, failure) -> {
            try {
                result.complete(parse(issuer, url, response, failure));
            } catch (RuntimeException e) {
                result.completeExceptionally(e);
            }
        });
    }

    private JWKSet parse(String issuer, URI url, HttpResponse<String> response, Throwable failure) {
        if (failure != null) {
            Throwable cause = failure instanceof CompletionException && failure.getCause() != null
                    ? failure.getCause() : failure;
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + url + ": " + cause.getMessage());
        }
        if (response.statusCode() != 200) {
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + url
                    + ": HTTP " + response.statusCode());
        }
        try {
            JWKSet jwks = JWKSet.parse(response.body());
            jwksCache.put(issuer, jwks);
            return jwks;
        } catch (ParseException e) {
            throw rejected("Could not fetch JWKS for iss '" + issuer + "' from " + url + ": " + e.getMessage());
        }
    }

    private MockPayer.HttpError timedOut(String issuer) {
        return rejected("Could not fetch JWKS for iss '" + issuer + "' from " + jwksUrls.get(issuer)
                + ": no complete response within " + fetchDeadline.toMillis() + " ms");
    }
}
