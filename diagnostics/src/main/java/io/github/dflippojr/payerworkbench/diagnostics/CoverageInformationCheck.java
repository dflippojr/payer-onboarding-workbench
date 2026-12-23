package io.github.dflippojr.payerworkbench.diagnostics;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dflippojr.fhircrdrouter.client.crd.CoverageInformationValidator;
import io.github.dflippojr.payerworkbench.core.DiagnosticCheck;
import io.github.dflippojr.payerworkbench.core.Finding;
import io.github.dflippojr.payerworkbench.core.HookResponse;
import io.github.dflippojr.payerworkbench.core.RunObservations;
import io.github.dflippojr.payerworkbench.core.Severity;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Validates every coverage-information extension in action resources using the router's CRD 2.2.1 rules. */
public final class CoverageInformationCheck implements DiagnosticCheck {

    public static final String CHECK_ID = "response.coverage-information";

    private record Result(String location, List<CoverageInformationValidator.Violation> violations) { }

    /** How the validator's message about a reference to something else than a Coverage starts; the reference follows. */
    private static final String NOT_A_COVERAGE = "coverage must reference a Coverage (Coverage/[id]), got: ";
    /** A path segment that may be a resource type; {@link FhirResourceTypes} says whether it is one. */
    private static final Pattern SEGMENT = Pattern.compile("(?<![^/])([A-Za-z]++)/");
    /** What may follow {@code Coverage/}, with any part of it missing. */
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9\\-.]*+(/_history/[A-Za-z0-9\\-.]*+)?");

    @Override
    public String id() {
        return CHECK_ID;
    }

    @Override
    public List<Finding> evaluate(RunObservations obs) {
        List<Result> results = new ArrayList<>();
        CappedLines notJudged = new CappedLines();
        for (HookResponse hook : obs.hookResponses()) {
            if (!Support.isSuccess(hook.exchange().status())) {
                continue;
            }
            if (Masked.whole(hook.exchange().responseBody())) {
                notJudged.add(hook.serviceId() + ": the whole answer");
                continue;
            }
            JsonNode json = Support.parseJson(hook.exchange().responseBody()).orElse(null);
            if (json == null) {
                continue;
            }
            collectResponse(json, hook.serviceId(), results);
        }
        List<Result> judged = new ArrayList<>();
        for (Result result : results) {
            List<CoverageInformationValidator.Violation> violations = new ArrayList<>(result.violations());
            if (violations.removeIf(CoverageInformationCheck::judgesAMaskedReference)) {
                notJudged.add(result.location() + ": the coverage reference");
                if (violations.isEmpty()) {
                    continue;
                }
            }
            judged.add(new Result(result.location(), violations));
        }
        List<Finding> findings = new ArrayList<>();
        if (!judged.isEmpty()) {
            findings.add(finding(judged));
        }
        if (!notJudged.isEmpty()) {
            findings.removeIf(f -> f.severity() == Severity.PASS);
            findings.add(Masked.notJudged(CHECK_ID, "Part of the coverage information",
                    "Whether the texts listed in the evidence follow the CRD 2.2.1 profile is not known.",
                    notJudged.join("\n")));
        }
        return findings;
    }

    /** Whether the validator finds an ERROR in the coverage information of {@code answer}. */
    static boolean fails(JsonNode answer) {
        return HookAnswerRules.anyResource(answer, resource -> HookAnswerRules.anyNode(List.of(resource),
                node -> CoverageLocationCheck.isCoverageInfo(node) && CoverageInformationValidator.validate(node).stream()
                        .anyMatch(violation -> violation.severity() == CoverageInformationValidator.Severity.ERROR)));
    }

    /**
     * Whether the validator refused a coverage reference, which its message quotes, that may have been right before it
     * was masked. Every other value it judges must be a fixed code or a date, which a masked value could not have been.
     */
    private static boolean judgesAMaskedReference(CoverageInformationValidator.Violation violation) {
        return violation.message().startsWith(NOT_A_COVERAGE)
                && mayNameACoverage(violation.message().substring(NOT_A_COVERAGE.length()));
    }

    /**
     * Whether what is left of a masked reference leaves open that it named a Coverage: it shows no resource type, or
     * it shows Coverage and after it nothing that an id could not hold.
     */
    private static boolean mayNameACoverage(String reference) {
        if (!Masked.in(reference)) {
            return false;
        }
        String type = null;
        int end = 0;
        for (Matcher m = SEGMENT.matcher(reference); m.find(); ) {
            if (FhirResourceTypes.R4.contains(m.group(1))) {
                type = m.group(1);
                end = m.end();
            }
        }
        return type == null
                || type.equals("Coverage") && ID.matcher(Masked.visible(reference.substring(end))).matches();
    }

    private static void collectResponse(JsonNode json, String serviceId, List<Result> results) {
        String prefix = serviceId + ": ";
        collectActions(json.path("systemActions"), prefix + "systemActions", results);
        JsonNode cards = json.path("cards");
        for (int c = 0; cards.isArray() && c < cards.size(); c++) {
            JsonNode suggestions = cards.get(c).path("suggestions");
            for (int s = 0; suggestions.isArray() && s < suggestions.size(); s++) {
                collectActions(suggestions.get(s).path("actions"),
                        prefix + "cards[" + c + "].suggestions[" + s + "].actions", results);
            }
        }
    }

    private static Finding finding(List<Result> results) {
        Severity severity = Severity.PASS;
        CappedLines evidence = new CappedLines();
        for (Result result : results) {
            if (result.violations().isEmpty()) {
                evidence.add(result.location() + ": conformant");
            }
            for (var violation : result.violations()) {
                Severity mapped = violation.severity() == CoverageInformationValidator.Severity.ERROR
                        ? Severity.FAIL : Severity.WARN;
                if (mapped.compareTo(severity) > 0) {
                    severity = mapped;
                }
                evidence.add(result.location() + ": " + violation.severity() + " "
                        + violation.path() + " - " + violation.message());
            }
        }
        return new Finding(CHECK_ID, severity, "Coverage information content: " + severity,
                "The router validator checked each coverage-information extension against Da Vinci CRD 2.2.1. "
                        + "Errors fail the check; compatibility warnings, including the legacy identifier name, warn.",
                evidence.join("\n"), severity == Severity.PASS ? null
                        : "Ask the payer to correct the listed extension fields to match the CRD 2.2.1 profile.");
    }

    private static void collectActions(JsonNode actions, String path, List<Result> results) {
        for (int i = 0; actions.isArray() && i < actions.size(); i++) {
            collect(actions.get(i).path("resource"), path + "[" + i + "].resource", "unknown resource", results);
        }
    }

    private static void collect(JsonNode node, String path, String resource, List<Result> results) {
        if (node.isObject()) {
            String owner = node.hasNonNull("resourceType")
                    ? node.path("resourceType").asText() + "/" + node.path("id").asText("(no id)") : resource;
            if (CoverageLocationCheck.COVERAGE_INFORMATION_URL.equals(node.path("url").asText())) {
                results.add(new Result(owner + " at " + path, CoverageInformationValidator.validate(node)));
            }
            node.fields().forEachRemaining(field ->
                    collect(field.getValue(), path + "." + field.getKey(), owner, results));
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                collect(node.get(i), path + "[" + i + "]", resource, results);
            }
        }
    }
}
