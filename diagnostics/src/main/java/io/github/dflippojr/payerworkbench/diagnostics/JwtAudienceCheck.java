package io.github.dflippojr.payerworkbench.diagnostics;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dflippojr.payerworkbench.core.DiagnosticCheck;
import io.github.dflippojr.payerworkbench.core.Finding;
import io.github.dflippojr.payerworkbench.core.HookResponse;
import io.github.dflippojr.payerworkbench.core.HttpExchange;
import io.github.dflippojr.payerworkbench.core.JwtClaims;
import io.github.dflippojr.payerworkbench.core.RunObservations;
import io.github.dflippojr.payerworkbench.core.Severity;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code auth.jwt-audience}: a request carrying a JWT was rejected and the JWT's
 * {@code aud} claim is not exactly the URL it was sent to (a trailing slash, a
 * missing or extra {@code /r4} path segment, a different host). Payers compare
 * {@code aud} as an exact string.
 *
 * <p>Only a CDS Hooks client JWT is examined. It travels as a bearer token, which
 * {@code Redactor} masks whole, so its claims come from {@link HookResponse#clientJwt()}.
 * A {@code client_assertion} in a token request is masked whole too, so this check
 * leaves it to {@code auth.client-assertion}, which checks its {@code aud}. When a hook
 * call's {@code aud} already is the service URL, a 401 whose error is about the
 * audience means the payer validates against some other URL; that FAILs too.
 */
public final class JwtAudienceCheck implements DiagnosticCheck {

    public static final String CHECK_ID = "auth.jwt-audience";

    private static final Pattern CITES_AUDIENCE = Pattern.compile("\\baud\\b|audience");
    private static final Pattern URL = Pattern.compile("https?://[^\\s'\"<>,\\[\\]]+");
    private static final List<String> ERROR_FIELDS = List.of("error", "error_description");

    @Override
    public String id() {
        return CHECK_ID;
    }

    @Override
    public List<Finding> evaluate(RunObservations obs) {
        List<Finding> findings = new ArrayList<>();
        List<String> verified = new ArrayList<>();
        CappedLines notJudged = new CappedLines();
        for (HookResponse hook : obs.hookResponses()) {
            JwtClaims jwt = hook.clientJwt();
            if (jwt == null || jwt.aud().isEmpty()) {
                continue;
            }
            HttpExchange exchange = hook.exchange();
            String target = Support.withoutQuery(exchange.url());
            if (!jwt.aud().contains(target)) {
                mismatch(exchange, jwt.aud(), target, "the CDS Hooks client JWT sent as its bearer token",
                        exchange.status() == 401).ifPresent(findings::add);
            } else if (exchange.status() == 401 && citesAudience(exchange)) {
                findings.add(otherAudienceExpected(exchange, jwt, target));
            } else if (exchange.status() == 401 && reasonMasked(exchange)) {
                notJudged.add(Support.describe(exchange));
            } else if (Support.isSuccess(exchange.status())) {
                verified.add(target);
            }
        }
        if (!notJudged.isEmpty()) {
            findings.add(Masked.notJudged(CHECK_ID, "JWT audience",
                    "The payer rejected a hook call whose JWT names the URL it was sent to, and its reason may name "
                            + "the audience where it was masked.",
                    notJudged.join("\n")));
        }
        if (findings.isEmpty() && !verified.isEmpty()) {
            findings.add(new Finding(CHECK_ID, Severity.PASS, "JWT audience matches the target URL",
                    "Every JWT the workbench could inspect named exactly the URL it was sent to as its audience.",
                    "verified: " + String.join(", ", verified.stream().distinct().toList()), null));
        }
        return findings;
    }

    /**
     * Whether this check FAILs the hook call, so {@code response.schema} need not
     * report the same 401 again.
     */
    static boolean explains(HookResponse hook) {
        JwtClaims jwt = hook.clientJwt();
        HttpExchange exchange = hook.exchange();
        if (jwt == null || jwt.aud().isEmpty() || exchange.status() != 401) {
            return false;
        }
        return !jwt.aud().contains(Support.withoutQuery(exchange.url())) || citesAudience(exchange);
    }

    private static Optional<Finding> mismatch(HttpExchange exchange, List<String> auds, String target, String carrier,
            boolean rejected) {
        String aud = auds.get(0);
        String evidence = Support.describe(exchange) + "\nJWT aud: " + String.join(", ", auds)
                + "\nrequest URL: " + target;
        if (rejected) {
            return Optional.of(new Finding(CHECK_ID, Severity.FAIL, "JWT audience does not match the URL it was sent to",
                    "The request was rejected, and " + carrier + " names a different audience (the aud claim, "
                            + "which says which server the token is meant for) than the URL it was sent to: "
                            + difference(aud, target) + ". Servers compare aud character for character, so even "
                            + "a trailing slash makes it invalid.",
                    evidence,
                    "Set the JWT aud to exactly " + target + " (copy it from the URL the request goes to, not "
                            + "from the base URL in the connection record), then retry."));
        }
        if (Support.isSuccess(exchange.status())) {
            return Optional.of(new Finding(CHECK_ID, Severity.INFO, "Payer accepted a JWT whose audience differs from the URL",
                    "This payer accepted the JWT even though its aud claim (the server the token is meant for) "
                            + "is not exactly the URL it was sent to: " + difference(aud, target) + ". A stricter "
                            + "environment of the same payer may reject it.",
                    evidence,
                    "Set the JWT aud to exactly " + target + " so the integration does not depend on lenient "
                            + "validation."));
        }
        return Optional.empty();
    }

    private static Finding otherAudienceExpected(HttpExchange exchange, JwtClaims jwt, String target) {
        Optional<String> named = urlNamedByPayer(exchange, target);
        String evidence = Support.describe(exchange) + "\nJWT aud: " + String.join(", ", jwt.aud())
                + "\nrequest URL: " + target + named.map(url -> "\nURL named in the payer's error: " + url).orElse("");
        return new Finding(CHECK_ID, Severity.FAIL, "Payer expects a different JWT audience",
                "The hook call was rejected with 401 and the payer's error is about the audience (the aud claim, "
                        + "which says which server the token is meant for). The CDS Hooks client JWT already names "
                        + "exactly the URL it was sent to, so the payer checks aud against some other URL"
                        + named.map(url -> ", apparently " + url).orElse("") + ". Payers usually do this when "
                        + "they validate against their public URL behind a gateway, or against another "
                        + "environment's URL.",
                evidence,
                "Ask the payer which exact URL they expect as aud for this service. If the service is published "
                        + "at that URL, point the connection's base URL there so calls and aud both use it; "
                        + "otherwise ask the payer to accept " + target + ".");
    }

    /** The first URL in the payer's error that is not the URL the request went to. */
    private static Optional<String> urlNamedByPayer(HttpExchange exchange, String target) {
        Matcher m = URL.matcher(errorText(exchange));
        while (m.find()) {
            if (!m.group().equals(target)) {
                return Optional.of(m.group());
            }
        }
        return Optional.empty();
    }

    private static boolean citesAudience(HttpExchange exchange) {
        return CITES_AUDIENCE.matcher(Support.lower(errorText(exchange))).find();
    }

    /**
     * What the payer gave as its reason: the {@code error} and {@code error_description} strings of a JSON body
     * (the whole body when it is not JSON), then the same auth-params of {@code WWW-Authenticate}. Claims the
     * payer echoes back, such as the token's own {@code aud}, are not its reason and stay out.
     */
    private static String errorText(HttpExchange exchange) {
        List<String> said = new ArrayList<>();
        String body = exchange.responseBody() == null ? "" : exchange.responseBody();
        Optional<JsonNode> json = Support.parseJson(body);
        if (json.isPresent()) {
            for (String name : ERROR_FIELDS) {
                JsonNode value = json.get().path(name);
                if (value.isTextual()) {
                    said.add(value.asText());
                }
            }
        } else {
            said.add(body);
        }
        List<AuthChallenge> challenges = AuthChallenge.parse(challenge(exchange));
        for (String name : ERROR_FIELDS) {
            AuthChallenge.param(challenges, name).ifPresent(said::add);
        }
        return String.join("\n", said);
    }

    /** Whether the reason may name the audience where it was masked, or in a description the mask took with it. */
    private static boolean reasonMasked(HttpExchange exchange) {
        String challenge = challenge(exchange);
        return Masked.mayHideWords(errorText(exchange)) || Masked.toTheEnd(challenge)
                && AuthChallenge.param(AuthChallenge.parse(challenge), "error_description")
                        .filter(description -> !description.isBlank()).isEmpty();
    }

    private static String challenge(HttpExchange exchange) {
        return Support.header(exchange.responseHeaders(), "WWW-Authenticate").orElse("");
    }

    /** Plain-language description of how {@code aud} differs from {@code target}. */
    static String difference(String aud, String target) {
        if (aud.equalsIgnoreCase(target)) {
            return "they differ only in upper/lower case";
        }
        if (stripSlash(aud).equals(stripSlash(target))) {
            return aud.endsWith("/") ? "aud has a trailing slash the URL lacks" : "the URL has a trailing slash aud lacks";
        }
        try {
            URI a = URI.create(aud);
            URI t = URI.create(target);
            if (a.getScheme() != null && !a.getScheme().equalsIgnoreCase(t.getScheme())) {
                return "aud uses " + a.getScheme() + " but the URL uses " + t.getScheme();
            }
            if (a.getHost() != null && !a.getHost().equalsIgnoreCase(t.getHost())) {
                return "aud names host " + a.getHost() + " but the request went to " + t.getHost();
            }
            if (a.getPort() != t.getPort()) {
                int ap = effectivePort(a);
                int tp = effectivePort(t);
                if (ap != tp) {
                    return "aud names " + portName(ap) + " but the request went to " + portName(tp);
                }
                return a.getPort() != -1
                        ? "aud writes the default port :" + ap + " explicitly, which the URL leaves out"
                        : "the URL writes the default port :" + tp + " explicitly, which aud leaves out";
            }
            String ap = stripSlash(nullToEmpty(a.getPath()));
            String tp = stripSlash(nullToEmpty(t.getPath()));
            String extra = segmentDifference(tp, ap);
            if (extra != null) {
                return "aud lacks the path segment " + extra + " that the URL has";
            }
            extra = segmentDifference(ap, tp);
            if (extra != null) {
                return "aud has the extra path segment " + extra + " that the URL lacks";
            }
            return "aud path " + (ap.isEmpty() ? "/" : ap) + " differs from the URL path " + (tp.isEmpty() ? "/" : tp);
        } catch (IllegalArgumentException e) {
            return "aud is \"" + aud + "\"";
        }
    }

    /** The explicit port, else the scheme's default (443 for https, 80 for http), else -1. */
    private static int effectivePort(URI uri) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        if ("https".equalsIgnoreCase(uri.getScheme())) {
            return 443;
        }
        return "http".equalsIgnoreCase(uri.getScheme()) ? 80 : -1;
    }

    private static String portName(int port) {
        return port == -1 ? "no port" : "port " + port;
    }

    /** If {@code longer} is {@code shorter} with path segments inserted at one place, those segments. */
    private static String segmentDifference(String longer, String shorter) {
        List<String> l = segments(longer);
        List<String> s = segments(shorter);
        int k = l.size() - s.size();
        if (k <= 0) {
            return null;
        }
        for (int i = 0; i <= s.size(); i++) {
            if (l.subList(0, i).equals(s.subList(0, i)) && l.subList(i + k, l.size()).equals(s.subList(i, s.size()))) {
                return "/" + String.join("/", l.subList(i, i + k));
            }
        }
        return null;
    }

    private static List<String> segments(String path) {
        return Arrays.stream(path.split("/")).filter(seg -> !seg.isEmpty()).toList();
    }

    private static String stripSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
