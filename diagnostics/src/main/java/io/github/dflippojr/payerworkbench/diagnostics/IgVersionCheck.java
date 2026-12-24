package io.github.dflippojr.payerworkbench.diagnostics;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dflippojr.payerworkbench.core.DiagnosticCheck;
import io.github.dflippojr.payerworkbench.core.Finding;
import io.github.dflippojr.payerworkbench.core.HookResponse;
import io.github.dflippojr.payerworkbench.core.HttpExchange;
import io.github.dflippojr.payerworkbench.core.RunObservations;
import io.github.dflippojr.payerworkbench.core.Severity;
import io.github.dflippojr.payerworkbench.core.TextLimit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code ig.version}: the CRD implementation guide version the payer reports
 * matches the connection record's {@code igVersion}.
 *
 * <p>CDS Hooks has no standard field for this, so the payer's version is read from,
 * in order: an {@code extension} entry in the discovery document (top level or per
 * service) whose key contains {@code igVersion}, {@code ig-version} or
 * {@code ig_version}; then a versioned Da Vinci CRD canonical URL
 * ({@code http://hl7.org/fhir/us/davinci-crd/...|2.0.1}) in a hook response.
 */
public final class IgVersionCheck implements DiagnosticCheck {

    public static final String CHECK_ID = "ig.version";

    private static final Pattern VERSION_KEY = Pattern.compile("(?i)ig[-_.]?version");
    /** A CRD canonical URL, with its version as the group when it has one. */
    private static final Pattern CANONICAL = Pattern.compile(
            "hl7\\.org/fhir/us/davinci-crd/[^\"|\\s]*+(?:\\|([0-9][0-9A-Za-z.\\-]*))?");
    private static final Pattern BUILD = Pattern.compile("\\+.*");
    private static final Pattern PRE_RELEASE = Pattern.compile("-");

    @Override
    public String id() {
        return CHECK_ID;
    }

    @Override
    public List<Finding> evaluate(RunObservations obs) {
        Optional<Observed> observed = fromDiscovery(obs.discovery()).or(() -> fromHookResponses(obs));
        String expected = obs.connection().igVersion();
        if (observed.isEmpty()) {
            if (obs.discovery() == null || !Support.isSuccess(obs.discovery().status())) {
                return List.of();
            }
            if (discoveryMasked(obs) || obs.hookResponses().stream()
                    .anyMatch(hook -> Masked.mayHideWords(hook.exchange().responseBody()))) {
                return List.of(Masked.notJudged(CHECK_ID, "CRD IG version",
                        "What could be read of the answers does not say which version of the CRD implementation guide "
                                + "the payer follows, and a masked part may say it.",
                        null));
            }
            return List.of(new Finding(CHECK_ID, Severity.INFO, "Payer does not report its CRD IG version",
                    "Neither discovery nor the hook responses say which version of the CRD implementation guide "
                            + "(the Da Vinci spec that defines request and response shapes) the payer follows, so "
                            + "the workbench cannot confirm it matches " + (expected == null ? "the connection record"
                            : "the connection record's " + expected) + ".",
                    null,
                    "Confirm the CRD version with the payer's onboarding contact and record it as igVersion on "
                            + "the connection record."));
        }
        Observed o = observed.get();
        String shown = TextLimit.cut(o.version());
        String evidence = "payer: " + shown + " (from " + TextLimit.cut(o.source()) + "); connection record igVersion: "
                + (expected == null ? "(not set)" : expected);
        if (expected == null || expected.isBlank()) {
            return List.of(new Finding(CHECK_ID, Severity.INFO, "Connection record has no igVersion",
                    "The payer reports CRD implementation guide version " + shown + ", but the connection "
                            + "record does not say which version this integration targets, so a later change on "
                            + "either side would go unnoticed.",
                    evidence, "Set igVersion to " + shown + " on the connection record."));
        }
        String want = normalize(expected);
        String got = normalize(o.version());
        if (want.equals(got)) {
            if (discoveryMasked(obs)) {
                return List.of(Masked.notJudged(CHECK_ID, "CRD IG version",
                        "A hook response names the version the connection record expects, but which version discovery "
                                + "names, which is read first, is not known.",
                        evidence));
            }
            return List.of(new Finding(CHECK_ID, Severity.PASS, "CRD IG version matches (" + shown + ")",
                    "The payer follows the CRD implementation guide version the connection record expects.",
                    evidence, null));
        }
        boolean majorDiffers = !major(want).equals(major(got));
        return List.of(new Finding(CHECK_ID, majorDiffers ? Severity.FAIL : Severity.WARN,
                "CRD IG version mismatch: payer " + shown + ", record " + expected,
                "The payer follows a different version of the CRD implementation guide (the Da Vinci spec that "
                        + "defines request and response shapes) than the connection record expects. "
                        + difference(want, got, majorDiffers),
                evidence,
                "Confirm with the payer which version they will run in production; then either update the "
                        + "connection record's igVersion to " + shown + " and re-test, or ask the payer for an "
                        + "endpoint on " + expected + "."));
    }

    private static String difference(String want, String got, boolean majorDiffers) {
        if (majorDiffers) {
            return "Major versions differ, so fields and response formats are likely incompatible.";
        }
        if (!numeric(want).equals(numeric(got))) {
            return "Minor or patch versions differ, so some fields or code systems may have changed.";
        }
        if (preReleaseStart(want) < want.length() && preReleaseStart(got) < got.length()) {
            return "Both sides are pre-releases of the same version but with different pre-release labels, and "
                    + "pre-releases can differ from each other in fields and code systems.";
        }
        return "One side is a pre-release (ballot) of the CRD IG and the other is the release, and a ballot can "
                + "differ from the published IG in fields and code systems.";
    }

    /** Whether nothing is left of a discovery answer that {@link #fromDiscovery} would read. */
    private static boolean discoveryMasked(RunObservations obs) {
        return obs.discovery() != null && obs.discovery().status() == 200
                && Masked.whole(obs.discovery().responseBody());
    }

    /**
     * Whether this check would FAIL against {@code expected} if it could read the originals: {@code discovery}, which
     * is read first, and then the hook {@code answer}. A version that the {@code recorded} discovery answer still
     * names is left to the check.
     */
    static boolean fails(HttpExchange recorded, JsonNode discovery, JsonNode answer, String expected) {
        if (expected == null || expected.isBlank() || fromDiscovery(recorded).isPresent()) {
            return false;
        }
        Optional<String> named = recorded == null || recorded.status() != 200 || discovery == null
                ? Optional.empty() : inDocument(discovery).map(Observed::version);
        // Written anew, as a recorded body is, so the answer's own spelling of a character does not matter.
        return named.or(() -> versionIn(answer.toString()))
                .filter(version -> !major(normalize(expected)).equals(major(normalize(version)))).isPresent();
    }

    /** The version of the first CRD canonical URL in {@code text} that has one. */
    private static Optional<String> versionIn(String text) {
        Matcher m = CANONICAL.matcher(text);
        while (m.find()) {
            if (m.group(1) != null) {
                return Optional.of(m.group(1));
            }
        }
        return Optional.empty();
    }

    private static Optional<Observed> fromDiscovery(HttpExchange discovery) {
        if (discovery == null || discovery.status() != 200) {
            return Optional.empty();
        }
        return Support.parseJson(discovery.responseBody()).flatMap(IgVersionCheck::inDocument);
    }

    private static Optional<Observed> inDocument(JsonNode discovery) {
        Optional<Observed> top = versionIn(discovery.path("extension"), "discovery extension");
        if (top.isPresent()) {
            return top;
        }
        for (JsonNode service : discovery.path("services")) {
            Optional<Observed> v = versionIn(service.path("extension"),
                    "discovery extension on service " + service.path("id").asText("(no id)"));
            if (v.isPresent()) {
                return v;
            }
        }
        return Optional.empty();
    }

    private static Optional<Observed> versionIn(JsonNode extension, String source) {
        for (Map.Entry<String, JsonNode> e : extension.properties()) {
            if (VERSION_KEY.matcher(e.getKey()).find() && e.getValue().isTextual()
                    && !e.getValue().asText().isBlank()) {
                return Optional.of(new Observed(e.getValue().asText().strip(), source + " \"" + e.getKey() + "\""));
            }
        }
        return Optional.empty();
    }

    private static Optional<Observed> fromHookResponses(RunObservations obs) {
        for (HookResponse hook : obs.hookResponses()) {
            String body = hook.exchange().responseBody();
            if (body == null) {
                continue;
            }
            Optional<String> version = versionIn(body);
            if (version.isPresent()) {
                return Optional.of(new Observed(version.get(), "versioned profile in " + hook.serviceId() + " response"));
            }
        }
        return Optional.empty();
    }

    /**
     * Strips a leading {@code v}, any build metadata ({@code +x}, which semver gives no
     * precedence) and trailing {@code .0} components of the numeric part, keeping the major
     * and any pre-release suffix: {@code 2.0.0} and {@code 2.0} become {@code 2},
     * {@code 2.1.0-ballot} becomes {@code 2.1-ballot}, {@code 2.0.1+20240101} becomes {@code 2.0.1}.
     */
    private static String normalize(String version) {
        String v = version.strip();
        if (v.startsWith("v") || v.startsWith("V")) {
            v = v.substring(1);
        }
        v = BUILD.matcher(v).replaceFirst("");
        int suffix = preReleaseStart(v);
        int end = suffix;
        while (v.startsWith(".0", end - 2)) {
            end -= 2;
        }
        return v.substring(0, end) + v.substring(suffix);
    }

    private static String major(String version) {
        return numeric(version).split("\\.", 2)[0];
    }

    private static String numeric(String version) {
        return version.substring(0, preReleaseStart(version));
    }

    /** Where a pre-release ({@code -ballot}) suffix starts, or the length if none. */
    private static int preReleaseStart(String version) {
        Matcher m = PRE_RELEASE.matcher(version);
        return m.find() ? m.start() : version.length();
    }

    private record Observed(String version, String source) {
    }
}
