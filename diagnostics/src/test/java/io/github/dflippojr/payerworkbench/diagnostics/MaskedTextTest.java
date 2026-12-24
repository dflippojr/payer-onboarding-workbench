package io.github.dflippojr.payerworkbench.diagnostics;

import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.NOW;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.ORDER_SIGN_URL;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.TOKEN_URL;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.assertOnly;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.assertionClaims;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.discovery;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.headers;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.healthy;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.hook;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.orderSign;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.resource;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.token;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.tokenError;
import static io.github.dflippojr.payerworkbench.diagnostics.Fixtures.unreachable;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.management.ThreadMXBean;
import io.github.dflippojr.payerworkbench.core.DiagnosticCheck;
import io.github.dflippojr.payerworkbench.core.Finding;
import io.github.dflippojr.payerworkbench.core.HookResponse;
import io.github.dflippojr.payerworkbench.core.HttpExchange;
import io.github.dflippojr.payerworkbench.core.Redactor;
import io.github.dflippojr.payerworkbench.core.Severity;
import java.lang.management.ManagementFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A check whose result depends on a text that was masked says that it could not judge it. A mask that cannot change
 * the result leaves it as it was. The answers here carry the mask itself, as a recorded exchange does.
 */
class MaskedTextTest {

    private static final String MASK = Redactor.MASK;
    private static final String NOT_JUDGED = "could not be judged, the text was masked";
    private static final DiagnosticCheck CLOCK = new ClockSkewCheck(Duration.ofSeconds(60));
    private static final DiagnosticCheck AUDIENCE = new JwtAudienceCheck();
    private static final DiagnosticCheck LATENCY = new LatencyCheck(Duration.ofSeconds(5), Duration.ofSeconds(10));

    /** The finding is an INFO that says the text could not be judged, in words of its own, not in a mask. */
    private static Finding assertNotJudged(Finding f) {
        assertEquals(Severity.INFO, f.severity(), f::toString);
        assertTrue(f.title().endsWith(NOT_JUDGED), f::title);
        assertFalse((f.title() + f.explanation() + f.suggestedFix()).contains(MASK), f::toString);
        return f;
    }

    private static Finding assertOnlyNotJudged(List<Finding> findings) {
        return assertNotJudged(assertOnly(findings));
    }

    private static String reason(String description) {
        return "{\"error\":\"invalid_token\",\"error_description\":\"" + description + "\"}";
    }

    private static HookResponse verifiedCall() {
        return orderSign(hook(200, resource("order-sign-healthy.json"), 800), ORDER_SIGN_URL);
    }

    private static HookResponse call(int status, String body) {
        return orderSign(hook(status, body, 300), ORDER_SIGN_URL);
    }

    private static HookResponse challenged(String header, String body) {
        return orderSign(new HttpExchange("POST", ORDER_SIGN_URL, 401, Duration.ofMillis(300), Map.of(), null,
                headers("WWW-Authenticate", header), body, null), ORDER_SIGN_URL);
    }

    private static List<Finding> evaluate(DiagnosticCheck check, HookResponse... hooks) {
        var run = healthy();
        run.hooks = new ArrayList<>(List.of(hooks));
        return check.evaluate(run.build());
    }

    @Nested
    class Rejections {

        /** Each reason with the words the check looks for behind the mask, and the same reason in plain words. */
        static Stream<Object[]> maskedReasons() {
            return Stream.of(
                    new Object[] {CLOCK, reason("rejected: " + MASK), reason("rejected: token not yet valid")},
                    new Object[] {CLOCK, MASK, "token not yet valid"},
                    new Object[] {CLOCK, "{\"errors\":{\"detail\":\"" + MASK + "\"}}",
                            "{\"errors\":{\"detail\":\"issued in the future\"}}"},
                    new Object[] {AUDIENCE, reason("rejected: " + MASK), reason("rejected: wrong audience")},
                    new Object[] {AUDIENCE, MASK, "wrong audience"});
        }

        @ParameterizedTest
        @MethodSource("maskedReasons")
        void aMaskedReasonIsNotJudgedEvenBesideAVerifiedCall(DiagnosticCheck check, String masked, String plain) {
            assertOnly(evaluate(check, verifiedCall(), call(401, plain)), Severity.FAIL);
            assertOnlyNotJudged(evaluate(check, verifiedCall(), call(401, masked)));
        }

        @ParameterizedTest
        @MethodSource("maskedReasons")
        void aMaskedReasonIsNotJudgedInALoneRejection(DiagnosticCheck check, String masked, String plain) {
            assertOnly(evaluate(check, call(401, plain)), Severity.FAIL);
            Finding f = assertOnlyNotJudged(evaluate(check, call(401, masked)));
            assertTrue(f.evidence().contains("HTTP 401"), f::evidence);
        }

        @ParameterizedTest
        @MethodSource("maskedReasons")
        void theReasonFoundBesideAMaskIsStillReported(DiagnosticCheck check) {
            String both = reason("clock skew, wrong audience: " + MASK);
            assertOnly(evaluate(check, verifiedCall(), call(401, both)), Severity.FAIL);
        }

        @Test
        void severalMaskedReasonsMakeOneFinding() {
            for (DiagnosticCheck check : List.of(CLOCK, AUDIENCE)) {
                assertOnlyNotJudged(evaluate(check, call(401, MASK), call(401, reason(MASK))));
            }
        }

        @Test
        void aFailureInAnotherCallIsReportedBesideTheMaskedOne() {
            for (DiagnosticCheck check : List.of(CLOCK, AUDIENCE)) {
                List<Finding> findings = evaluate(check, call(401, reason("clock skew, wrong audience")), call(401, MASK));
                assertEquals(2, findings.size(), findings::toString);
                assertEquals(Severity.FAIL, findings.get(0).severity());
                assertNotJudged(findings.get(1));
            }
        }

        /** Nothing the check looks for can stand behind these masks, or the call was not rejected. */
        @Test
        void aMaskThatCannotHideTheReasonChangesNothing() {
            String signature = reason("no key for eyJhbGci.eyJpc3Mi." + MASK);
            String accepted = "{\"cards\":[],\"note\":\"" + MASK + "\"}";
            for (DiagnosticCheck check : List.of(CLOCK, AUDIENCE)) {
                assertOnly(evaluate(check, verifiedCall(), call(401, signature)), Severity.PASS);
                assertOnly(evaluate(check, verifiedCall(), call(200, accepted)), Severity.PASS);
                assertOnly(evaluate(check, verifiedCall(), call(500, MASK)), Severity.PASS);
                assertEquals(List.of(), evaluate(check, call(401, reason("no such client"))));
            }
        }

        @Test
        void aMaskOutsideTheReasonLeavesTheAudienceJudged() {
            assertOnly(evaluate(AUDIENCE, verifiedCall(), call(401,
                    "{\"error\":\"invalid_token\",\"detail\":\"" + MASK + "\"}")), Severity.PASS);
            assertOnly(evaluate(AUDIENCE, verifiedCall(), challenged("Bearer x=" + MASK + ", error=\"invalid_token\"",
                    reason("expired"))), Severity.PASS);
        }

        @Test
        void aMaskBehindAReadableDescriptionLeavesTheAudienceJudged() {
            assertOnly(evaluate(AUDIENCE, verifiedCall(), challenged(
                    "Bearer error=\"invalid_token\", error_description=\"expired\", x=" + MASK, null)), Severity.PASS);
            assertOnlyNotJudged(evaluate(AUDIENCE, verifiedCall(), challenged(
                    "Bearer error=\"invalid_token\", error_description=\"\", x=" + MASK, null)));
        }

        /** The evidence is the call as the report shows it, and nothing more. */
        @Test
        void theEvidenceOfAMaskedReasonIsTheCallOnly() {
            HookResponse masked = challenged("Bearer error_description=\"" + MASK + "\"", null);
            assertEquals("POST " + ORDER_SIGN_URL + " -> HTTP 401 in 300 ms",
                    assertOnlyNotJudged(evaluate(AUDIENCE, masked)).evidence());
        }

        @ParameterizedTest
        @ValueSource(strings = {"Bearer error=\"invalid_token\", error_description=\"rejected: " + MASK + "\"",
                "Bearer realm=\"x: " + MASK, MASK})
        void aMaskedChallengeIsNotJudged(String header) {
            assertOnlyNotJudged(evaluate(AUDIENCE, verifiedCall(), challenged(header, reason("no"))));
        }

        /** The status alone decides that the credential was rejected; only the reason is unknown. */
        @Test
        void theRejectionItselfIsStillAFailureInOneCheckOnly() {
            for (String body : List.of(MASK, reason("rejected: " + MASK))) {
                var run = healthy();
                run.hooks = new ArrayList<>(List.of(call(401, body)));
                List<Finding> fails = new DiagnosticEngine().run(run.build()).stream()
                        .filter(f -> f.severity() == Severity.FAIL).toList();
                assertEquals(HookRejectedCheck.CHECK_ID, assertOnly(fails).checkId());
            }
        }

        @Test
        void aRejectionWhoseReasonWasMaskedDoesNotSayThatThereWasNone() {
            for (HookResponse masked : List.of(call(401, MASK), challenged(MASK, null))) {
                Finding f = assertOnly(evaluate(new HookRejectedCheck(), masked), Severity.FAIL);
                assertTrue(f.explanation().contains("Reason: could not be read, the text was masked."), f::explanation);
            }
            for (HookResponse none : List.of(call(401, "{}"), challenged("Bearer", null), call(401, null))) {
                Finding f = assertOnly(evaluate(new HookRejectedCheck(), none), Severity.FAIL);
                assertTrue(f.explanation().contains("Reason: payer supplied no reason."), f::explanation);
            }
        }
    }

    @Nested
    class ClientAssertions {

        private final DiagnosticCheck check = new ClientAssertionCheck();

        /** A refused token request whose assertion was issued {@code offset} seconds from the payer's clock. */
        private List<Finding> refused(long offset, String error, String description) {
            var run = healthy();
            run.token = token(400, "grant_type=client_credentials", "{}", NOW);
            run.tokenResponse = tokenError(error, description);
            run.clientAssertion = assertionClaims(TOKEN_URL, NOW.plusSeconds(offset), NOW.plusSeconds(offset + 300));
            return check.evaluate(run.build());
        }

        @Test
        void aMaskedReasonIsNotJudgedWhenTheAssertionTimesAreOff() {
            assertOnly(refused(400, "invalid_request", "rejected: iat"), Severity.FAIL);
            assertOnlyNotJudged(refused(400, "invalid_request", "rejected: " + MASK));
            assertOnlyNotJudged(refused(-400, "rejected: " + MASK, null));
        }

        @Test
        void aMaskThatCannotChangeTheResultChangesNothing() {
            assertEquals(List.of(), refused(0, "invalid_request", "rejected: " + MASK));
            assertEquals(List.of(), refused(400, "invalid_scope", "no such scope"));
            assertOnly(refused(400, "invalid_request", "rejected: iat " + MASK), Severity.FAIL);
            assertOnly(refused(400, "invalid_client", MASK), Severity.FAIL);
        }

        @Test
        void anIssuedTokenIsAcceptedWhateverTheTimes() {
            var run = healthy();
            run.clientAssertion = assertionClaims(TOKEN_URL, NOW.plusSeconds(400), NOW.plusSeconds(700));
            assertOnly(check.evaluate(run.build()), Severity.PASS);
        }
    }

    @Nested
    class WholeAnswers {

        @ParameterizedTest
        @ValueSource(strings = {MASK, " \n" + MASK + "\n"})
        void aDiscoveryAnswerMaskedWholeIsNotJudged(String body) {
            var run = healthy();
            run.discovery = discovery(200, body);
            for (DiagnosticCheck check : List.of(new DiscoveryReachableCheck(),
                    new DiscoveryServicesCheck(Set.of("order-sign")), new DiscoveryPrefetchKeysCheck())) {
                Finding f = assertOnlyNotJudged(check.evaluate(run.build()));
                assertTrue(f.evidence().contains("HTTP 200"), f::evidence);
            }
        }

        @Test
        void anotherStatusOrAnotherBodyIsJudgedAsBefore() {
            var run = healthy();
            run.discovery = discovery(500, MASK);
            assertOnly(new DiscoveryReachableCheck().evaluate(run.build()), Severity.FAIL);
            assertEquals(List.of(), new DiscoveryServicesCheck(Set.of()).evaluate(run.build()));
            assertEquals(List.of(), new DiscoveryPrefetchKeysCheck().evaluate(run.build()));
            for (String body : List.of("<html>" + MASK + "</html>", "", "\"" + MASK + "\"")) {
                run.discovery = discovery(200, body);
                assertOnly(new DiscoveryReachableCheck().evaluate(run.build()), Severity.FAIL);
                assertEquals(List.of(), new DiscoveryServicesCheck(Set.of()).evaluate(run.build()));
                assertEquals(List.of(), new DiscoveryPrefetchKeysCheck().evaluate(run.build()));
            }
        }

        @Test
        void aMaskInsideAHealthyDiscoveryAnswerChangesNothing() {
            var plain = healthy();
            var masked = healthy();
            masked.discovery = discovery(200, noted(resource("discovery-healthy.json")));
            assertEquals(outcomes(plain), outcomes(masked));
        }

        @Test
        void theIgVersionIsNotJudgedWhenAnAnswerThatMayNameItWasMasked() {
            var check = new IgVersionCheck();
            var run = healthy().hookBody("{\"cards\":[]}");
            run.discovery = discovery(200, MASK);
            assertOnlyNotJudged(check.evaluate(run.build()));

            run = healthy().hookBody(MASK);
            run.discovery = discovery(200, "{\"services\":[]}");
            assertOnlyNotJudged(check.evaluate(run.build()));

            run = healthy().hookBody("{\"cards\":[],\"note\":\"see " + MASK + "\"}");
            run.discovery = discovery(200, "{\"services\":[]}");
            assertOnlyNotJudged(check.evaluate(run.build()));

            run = healthy().hookBody("{\"cards\":[],\"note\":\"eyJhbGci.eyJpc3Mi." + MASK + "\"}");
            run.discovery = discovery(200, "{\"services\":[],\"note\":\"" + MASK + "\"}");
            Finding f = assertOnly(check.evaluate(run.build()), Severity.INFO);
            assertEquals("Payer does not report its CRD IG version", f.title());
        }

        /** Discovery is read first, so a version found after it proves neither a match nor a mismatch. */
        @Test
        void anIgVersionFoundInAnotherAnswerIsNotJudgedWhenDiscoveryWasMasked() {
            for (String named : List.of("2.0.1", "2.1.0", "1.0.0")) {
                Finding found = assertOnlyNotJudged(igVersion(MASK, named));
                assertTrue(found.evidence().contains("payer: " + named), found::evidence);
            }
            assertOnly(igVersion("{\"services\":[]}", "2.0.1"), Severity.PASS);
            assertOnly(igVersion(500, MASK, "2.0.1"), Severity.PASS);
        }

        private static List<Finding> igVersion(String discovery, String inHookAnswer) {
            return igVersion(200, discovery, inHookAnswer);
        }

        private static List<Finding> igVersion(int status, String discovery, String inHookAnswer) {
            var run = healthy().hookBody("{\"cards\":[],\"note\":"
                    + "\"http://hl7.org/fhir/us/davinci-crd/StructureDefinition/profile-x|" + inHookAnswer + "\"}");
            run.discovery = discovery(status, discovery);
            return new IgVersionCheck().evaluate(run.build());
        }

        @Test
        void aHookAnswerMaskedWholeIsNotJudged() {
            for (DiagnosticCheck check : List.of(new ResponseSchemaCheck(), new CoverageLocationCheck(),
                    new CoverageInformationCheck())) {
                assertOnlyNotJudged(evaluate(check, call(200, MASK)));
                assertOnlyNotJudged(evaluate(check, call(200, covered(COVERAGE)), call(200, MASK)));
                assertOnly(evaluate(check, call(200, covered(COVERAGE))), Severity.PASS);
            }
        }

        @Test
        void aProblemInAnotherAnswerIsReportedBesideTheMaskedOne() {
            String invalid = covered(COVERAGE).replace("ServiceRequest", "Patient").replace("\"covered\",\"valueCode\":"
                    + "\"covered\"", "\"covered\",\"valueCode\":\"x\"").replace("\"cards\":[]", "\"cards\":[{}]");
            for (DiagnosticCheck check : List.of(new ResponseSchemaCheck(), new CoverageLocationCheck(),
                    new CoverageInformationCheck())) {
                List<Finding> findings = evaluate(check, call(200, invalid), call(200, MASK));
                assertEquals(2, findings.size(), findings::toString);
                assertEquals(Severity.FAIL, findings.get(0).severity());
                assertNotJudged(findings.get(1));
            }
        }

        @Test
        void aRefusedCallMaskedWholeIsNoCoverageToJudge() {
            assertEquals(List.of(), evaluate(new CoverageLocationCheck(), call(500, MASK)));
            assertEquals(List.of(), evaluate(new CoverageInformationCheck(), call(500, MASK)));
            assertOnly(evaluate(new ResponseSchemaCheck(), call(500, MASK)), Severity.FAIL);
        }

        @Test
        void aMaskInsideAHealthyHookAnswerChangesNothing() {
            assertEquals(outcomes(healthy()), outcomes(healthy().hookBody(noted(resource("order-sign-healthy.json")))));
        }

        /** {@code json}, an object, with a masked member no check reads. */
        private static String noted(String json) {
            return json.replaceFirst("\\{", "{\"note\":\"see " + MASK + " here\",");
        }

        private static List<String> outcomes(Fixtures.Run run) {
            return new DiagnosticEngine().run(run.build()).stream()
                    .map(f -> f.checkId() + " " + f.severity() + " " + f.title()).toList();
        }
    }

    private static final String COVERAGE = "Coverage/1";

    /** A response with one conformant coverage-information extension whose coverage is {@code reference}. */
    private static String covered(String reference) {
        return "{\"cards\":[],\"systemActions\":[{\"type\":\"update\",\"description\":\"d\",\"resource\":"
                + "{\"resourceType\":\"ServiceRequest\",\"id\":\"1\",\"extension\":[{\"url\":\""
                + CoverageLocationCheck.COVERAGE_INFORMATION_URL + "\",\"extension\":["
                + "{\"url\":\"coverage\",\"valueReference\":{\"reference\":\"" + reference + "\"}},"
                + "{\"url\":\"covered\",\"valueCode\":\"covered\"},"
                + "{\"url\":\"date\",\"valueDate\":\"2026-10-01\"},"
                + "{\"url\":\"coverage-assertion-id\",\"valueString\":\"a1\"}]}]}}]}";
    }

    @Nested
    class Fields {

        private Finding summary(Severity severity, String summary) {
            return assertOnly(evaluate(new ResponseSchemaCheck(), call(200, "{\"cards\":[{\"summary\":\"" + summary
                    + "\",\"indicator\":\"info\",\"source\":{\"label\":\"x " + MASK + "\"}}]}")), severity);
        }

        @Test
        void theLengthOfAMaskedSummaryIsNotJudged() {
            assertEquals("crd-order-sign (sample sample-order-sign-1): the length of cards[0].summary (limit 140)",
                    assertNotJudged(summary(Severity.INFO, "note " + MASK)).evidence());
            assertNotJudged(summary(Severity.INFO, "note eyJhbGci.eyJpc3Mi." + MASK));
            // The mask is no part of the length: 140 characters are left, or 141.
            assertNotJudged(summary(Severity.INFO, "a".repeat(70) + MASK + "a".repeat(70)));
            Finding over = summary(Severity.WARN, "a".repeat(70) + MASK + "a".repeat(71));
            assertTrue(over.evidence().contains("cards[0].summary is at least 141 characters (limit 140)"),
                    over::evidence);
        }

        @Test
        void aSummaryWithoutAMaskIsJudgedAsBefore() {
            summary(Severity.PASS, "a".repeat(140));
            Finding over = summary(Severity.WARN, "a".repeat(141));
            assertTrue(over.evidence().contains("cards[0].summary is 141 characters (limit 140)"), over::evidence);
        }

        @Test
        void aMaskedCoverageReferenceIsNotJudged() {
            var check = new CoverageInformationCheck();
            assertOnly(evaluate(check, call(200, covered("Patient/1"))), Severity.FAIL);
            assertEquals("ServiceRequest/1 at crd-order-sign: systemActions[0].resource.extension[0]: the coverage reference",
                    assertOnlyNotJudged(evaluate(check, call(200, covered("x/" + MASK)))).evidence());

            // Another violation keeps its severity, whatever its own text holds.
            for (String code : List.of("x", MASK)) {
                List<Finding> both = evaluate(check, call(200, covered("x/" + MASK)
                        .replace("\"valueCode\":\"covered\"", "\"valueCode\":\"" + code + "\"")));
                assertEquals(2, both.size(), both::toString);
                assertEquals(Severity.FAIL, both.get(0).severity());
                assertNotJudged(both.get(1));
            }
        }

        @ParameterizedTest
        @ValueSource(strings = {MASK, "Coverage/" + MASK, "Coverage/a.b." + MASK, "https://h.test/fhir/Coverage/" + MASK,
                "https://h.test/fhir?x=" + MASK, "https://h.test/api/FHIR/R4/" + MASK, "https://h.test/Payer/x=" + MASK,
                "https://h.test/Patient/Tenant/" + MASK + "/Coverage/" + MASK, "Patient/1/Coverage/" + MASK,
                "Coverage/1/_history/" + MASK})
        void aReferenceThatMayNameACoverageIsNotJudged(String reference) {
            assertOnlyNotJudged(evaluate(new CoverageInformationCheck(), call(200, covered(reference))));
        }

        @ParameterizedTest
        @ValueSource(strings = {"Patient/1", "Patient/1?x=" + MASK, "Patient/1 " + MASK, "Patient/" + MASK,
                "https://h.test/fhir/MedicationRequest/1?x=" + MASK, "Coverage/1?x=" + MASK})
        void aVisiblyWrongReferenceIsStillAFailure(String reference) {
            assertOnly(evaluate(new CoverageInformationCheck(), call(200, covered(reference))), Severity.FAIL);
        }

        /** These violations are about the value's form or type, not about a reference that was masked. */
        @ParameterizedTest
        @ValueSource(strings = {"\"value" + MASK + "\":{}", "\"valueReference\":{\"type\":\"x " + MASK + "\"}"})
        void anotherProblemWithTheCoverageIsStillAFailure(String value) {
            String answer = covered(COVERAGE).replace("\"valueReference\":{\"reference\":\"" + COVERAGE + "\"}", value);
            assertOnly(evaluate(new CoverageInformationCheck(), call(200, answer)), Severity.FAIL);
        }

        @Test
        void anExtensionThatWasNotJudgedIsNotCalledConformantBesideAnotherProblem() {
            String bad = covered(COVERAGE).replace("\"valueCode\":\"covered\"", "\"valueCode\":\"x\"");
            List<Finding> both = evaluate(new CoverageInformationCheck(), call(200, covered("x/" + MASK)),
                    call(200, bad));
            assertEquals(2, both.size(), both::toString);
            assertEquals(Severity.FAIL, both.get(0).severity());
            assertFalse(both.get(0).evidence().contains("conformant"), both.get(0)::evidence);
            assertNotJudged(both.get(1));
        }
    }

    /** The rules a run asks about the original of an answer that was masked whole. */
    @Nested
    class OriginalAnswers {

        private static List<String> brokenBy(String answer) {
            return HookAnswerRules.brokenBy(Support.parseJson(answer).orElseThrow());
        }

        @Test
        void aValidAnswerBreaksNoRule() {
            assertEquals(List.of(), brokenBy("{\"cards\":[]}"));
            assertEquals(List.of(), brokenBy(covered(COVERAGE)));
            assertEquals("1 response(s), 2 card(s) checked", assertOnly(evaluate(new ResponseSchemaCheck(), call(200,
                    "{\"cards\":[" + CARD + "," + CARD + "]}")), Severity.PASS).evidence());
        }

        @Test
        void anAnswerThatACheckWouldOnlyWarnAboutBreaksNoRule() {
            String legacyName = covered(COVERAGE).replace("coverage-assertion-id", "identifier");
            assertOnly(evaluate(new CoverageInformationCheck(), call(200, legacyName)), Severity.WARN);
            assertEquals(List.of(), brokenBy(legacyName));
            assertEquals(List.of(), brokenBy("{\"cards\":[" + CARD.replace("\"s\"", "\"" + "x".repeat(141) + "\"") + "]}"));
        }

        @Test
        void eachBrokenRuleIsNamedByItsCheckOnly() {
            assertEquals(List.of("response.schema"), brokenBy("{}"));
            assertEquals(List.of("response.coverage-information"), brokenBy(covered("Patient/1")));
            assertEquals(List.of("response.coverage-location"),
                    brokenBy(covered(COVERAGE).replace("ServiceRequest", "Patient")));
        }

        /** The rules walk an answer as the payer sent it, so their work must not grow with how it is nested. */
        @ParameterizedTest
        @MethodSource("walkingRules")
        void aDeepAnswerIsJudgedInBoundedMemory(Predicate<JsonNode> rule) {
            JsonNode healthy = nested(300, "k".repeat(200), "{}");
            ThreadMXBean threads = (ThreadMXBean) ManagementFactory.getThreadMXBean();
            rule.test(healthy);
            long before = threads.getCurrentThreadAllocatedBytes();
            boolean fails = rule.test(healthy);
            long allocated = threads.getCurrentThreadAllocatedBytes() - before;

            assertFalse(fails);
            assertTrue(allocated < 1_000_000, "allocated " + allocated + " bytes");
        }

        @ParameterizedTest
        @MethodSource("walkingRules")
        void aDeepAnswerIsJudgedWithoutRecursion(Predicate<JsonNode> rule) {
            String broken = "{\"url\":\"" + CoverageLocationCheck.COVERAGE_INFORMATION_URL + "\"}";
            try {
                assertFalse(rule.test(nested(20_000, "k", "{}")));
                assertTrue(rule.test(nested(20_000, "k", broken)));
            } catch (StackOverflowError e) {
                fail("the rule ran out of stack");
            }
        }

        static Stream<Named<Predicate<JsonNode>>> walkingRules() {
            return Stream.of(Named.of(CoverageLocationCheck.CHECK_ID, CoverageLocationCheck::fails),
                    Named.of(CoverageInformationCheck.CHECK_ID, CoverageInformationCheck::fails));
        }

        /** An answer whose one resource holds {@code innermost} under {@code levels} objects. */
        private static JsonNode nested(int levels, String key, String innermost) {
            JsonNode node = Support.parseJson(innermost).orElseThrow();
            for (int i = 0; i < levels; i++) {
                node = JsonNodeFactory.instance.objectNode().set(key, node);
            }
            ObjectNode answer = JsonNodeFactory.instance.objectNode();
            answer.putArray("systemActions").addObject().set("resource", node);
            return answer;
        }

        /** The rules and the checks agree on which answers are a FAIL. */
        @Test
        void theRulesFailWhatTheChecksFail() {
            String info = "{\"url\":\"" + CoverageLocationCheck.COVERAGE_INFORMATION_URL + "\"}";
            List<String> answers = new ArrayList<>(ConformanceCorpus.items().stream()
                    .map(item -> item.body().toString()).toList());
            for (String type : List.of("ServiceRequest", "Patient")) {
                for (String fields : List.of("\"extension\":[" + info + "]", "\"extension\":" + info,
                        "\"extension\":[{\"extension\":[" + info + "]}]", "\"item\":[{\"extension\":[" + info + "]}]",
                        "\"url\":\"" + CoverageLocationCheck.COVERAGE_INFORMATION_URL + "\"")) {
                    String resource = "{\"resourceType\":\"" + type + "\"," + fields + "}";
                    answers.add(inAction(resource));
                    answers.add(inAction("[" + resource + "]"));
                }
            }
            // One allowed extension that holds another.
            answers.add(covered(COVERAGE).replace("{\"url\":\"covered\"", info + ",{\"url\":\"covered\""));
            for (String answer : answers) {
                HookResponse call = call(200, answer);
                List<String> failing = Stream.of(new ResponseSchemaCheck(), new CoverageLocationCheck(),
                                new CoverageInformationCheck())
                        .filter(check -> evaluate(check, call).stream().anyMatch(f -> f.severity() == Severity.FAIL))
                        .map(DiagnosticCheck::id).toList();
                assertEquals(failing, brokenBy(answer), answer);
            }
            for (String discovery : List.of("{\"services\":[]}", "{\"extension\":{\"igVersion\":\"2.0.1\"}}",
                    "{\"services\":[{\"id\":\"a\",\"extension\":{\"ig-version\":\"v2.0\"}}]}",
                    "{\"extension\":{\"igVersion\":\"1.0.0\"}}", "{\"extension\":{\"igVersion\":\"2.1.0\"}}")) {
                for (String profile : List.of("p|1.0.0", "p|2.0.1", "p|2.1.0-ballot", "p|v1", "p", "p\\u007c1.0.0",
                        "p\\/q|1.0.0", "\\u002fp|1.0.0", "p|x http://hl7.org/fhir/us/davinci-crd/q|1.0.0",
                        "p http://hl7.org/fhir/us/davinci-crd/q|1.0.0|2.0.1")) {
                    String answer = "{\"cards\":[],\"x\":\"http:\\/\\/hl7.org/fhir/us/davinci-crd/" + profile + "\"}";
                    var run = healthy().hookBody(answer);
                    run.discovery = discovery(200, discovery);
                    List<String> failing = new IgVersionCheck().evaluate(run.build()).stream()
                            .filter(f -> f.severity() == Severity.FAIL).map(Finding::checkId).toList();
                    assertEquals(failing, HookAnswerRules.brokenBy(json(answer), discovery(200, MASK), json(discovery),
                            "2.0.1"), discovery + answer);
                }
            }
        }

        private static String inAction(String resource) {
            return "{\"cards\":[],\"systemActions\":[{\"type\":\"update\",\"description\":\"d\",\"resource\":" + resource + "}]}";
        }

        @Test
        void onlyAnotherMajorCrdVersionBreaksTheVersionRule() {
            JsonNode silent = json("{\"services\":[]}");
            assertEquals(List.of("ig.version"), brokenBy("1.0.0", silent, "2.0.1"));
            assertEquals(List.of("ig.version"), brokenBy("1.0.0", null, "2.0.1"));
            assertEquals(List.of(), brokenBy("2.1.0", silent, "2.0.1"));
            assertEquals(List.of(), brokenBy("1.0.0", silent, null));
            assertEquals(List.of(), brokenBy("1.0.0", silent, " "));
            // Discovery is read first, and the check judges what it names.
            assertEquals(List.of(), brokenBy("1.0.0",
                    json("{\"services\":[],\"extension\":{\"igVersion\":\"2.0.1\"}}"), "2.0.1"));
            assertEquals(List.of(), HookAnswerRules.brokenBy(json("{\"cards\":[]}"), null, null, "2.0.1"));
            // A version the recorded answer still names is the check's to judge, and only a 200 answer is read.
            String wrong = "{\"extension\":{\"igVersion\":\"1.0.0\"}}";
            assertEquals(List.of(), HookAnswerRules.brokenBy(json("{\"cards\":[]}"), discovery(200, wrong), json(wrong),
                    "2.0.1"));
            assertEquals(List.of(), HookAnswerRules.brokenBy(json("{\"cards\":[]}"), discovery(500, MASK), json(wrong),
                    "2.0.1"));
        }

        /** A readable hook answer is the checks' to judge, but not the version beside a masked discovery answer. */
        @Test
        void besideAReadableHookAnswerOnlyTheVersionRuleIsAskedAndOnlyWhenDiscoveryWasMasked() {
            JsonNode silent = json("{\"services\":[]}");
            JsonNode wrong = json("{\"extension\":{\"igVersion\":\"1.0.0\"}}");
            JsonNode noCards = json("{}");
            assertEquals(List.of("ig.version"),
                    HookAnswerRules.brokenByMaskedDiscovery(noCards, discovery(200, MASK), wrong, "2.0.1"));
            assertEquals(List.of(),
                    HookAnswerRules.brokenByMaskedDiscovery(noCards, discovery(200, MASK), silent, "2.0.1"));
            assertEquals(List.of(), HookAnswerRules.brokenByMaskedDiscovery(noCards, discovery(200, "{\"services\":[]}"),
                    wrong, "2.0.1"));
            assertEquals(List.of(), HookAnswerRules.brokenByMaskedDiscovery(noCards, null, wrong, "2.0.1"));
        }

        /** The version rule writes the answer anew, which must work at any depth that can be read. */
        @Test
        void theDeepestReadableAnswerIsJudged() {
            String answer = "{\"cards\":[],\"x\":" + "[".repeat(999) + "\"hl7.org/fhir/us/davinci-crd/p|1.0.0\""
                    + "]".repeat(999) + "}";
            assertEquals(List.of("ig.version"), HookAnswerRules.brokenBy(json(answer), null, null, "2.0.1"));
        }

        private static JsonNode json(String text) {
            return Support.parseJson(text).orElseThrow();
        }

        private static List<String> brokenBy(String named, JsonNode discovery, String recorded) {
            String body = "{\"cards\":[],\"x\":\"http:\\/\\/hl7.org\\/fhir\\/us\\/davinci-crd\\/p|" + named + "\"}";
            return HookAnswerRules.brokenBy(json(body), discovery(200, MASK), discovery, recorded);
        }

        private static final String CARD = "{\"summary\":\"s\",\"indicator\":\"info\",\"source\":{\"label\":\"x\"}}";
    }

    @Nested
    class TransportErrors {

        private HookResponse failed(String error) {
            return orderSign(unreachable("POST", ORDER_SIGN_URL, error));
        }

        @Test
        void aMaskedTransportErrorIsNotJudged() {
            for (DiagnosticCheck check : List.of(LATENCY, new TlsHandshakeCheck())) {
                assertOnlyNotJudged(evaluate(check, failed("IOException: " + MASK)));
                assertOnlyNotJudged(evaluate(check, verifiedCall(), failed("IOException: " + MASK)));
            }
        }

        @Test
        void theCauseNamedBesideAMaskIsStillReported() {
            assertOnly(evaluate(LATENCY, failed("request timed out: " + MASK)), Severity.FAIL);
            assertOnly(evaluate(new TlsHandshakeCheck(), failed("PKIX path building failed: " + MASK)), Severity.FAIL);
        }

        @Test
        void aCauseTheOtherCheckReportsIsNotCalledUnknown() {
            assertEquals(List.of(), evaluate(LATENCY, failed("PKIX path building failed: " + MASK)));
            assertOnly(evaluate(new TlsHandshakeCheck(), verifiedCall(), failed("request timed out: " + MASK)),
                    Severity.PASS);
        }

        @ParameterizedTest
        @ValueSource(strings = {"ConnectException: Connection refused; x: ", "UnresolvedAddressException: null; x: ",
                "UnknownHostException: h.test; x: ", "NoRouteToHostException: No route to host; x: "})
        void anotherCauseNamedBesideAMaskLeavesBothJudged(String error) {
            assertOnly(evaluate(LATENCY, verifiedCall(), failed(error + MASK)), Severity.PASS);
            assertOnly(evaluate(new TlsHandshakeCheck(), verifiedCall(), failed(error + MASK)), Severity.PASS);
        }

        @Test
        void anErrorWithoutAMaskIsJudgedAsBefore() {
            assertOnly(evaluate(LATENCY, verifiedCall(), failed("Connection refused")), Severity.PASS);
            assertOnly(evaluate(new TlsHandshakeCheck(), verifiedCall(), failed("Connection refused")), Severity.PASS);
        }
    }
}
