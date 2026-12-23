package io.github.dflippojr.payerworkbench.diagnostics;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dflippojr.payerworkbench.core.DiagnosticCheck;
import io.github.dflippojr.payerworkbench.core.Finding;
import io.github.dflippojr.payerworkbench.core.HookResponse;
import io.github.dflippojr.payerworkbench.core.HttpExchange;
import io.github.dflippojr.payerworkbench.core.RunObservations;
import io.github.dflippojr.payerworkbench.core.Severity;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * {@code response.schema}: each hook call returned HTTP 2xx with a CDS Hooks
 * response whose cards have the required fields ({@code summary},
 * {@code indicator}, {@code source.label}) and a valid {@code indicator}
 * ({@code info}, {@code warning} or {@code critical}). A card with suggestions also needs a
 * {@code selectionBehavior} of {@code at-most-one} or {@code any} (CDS Hooks 2.0 Card; HL7 tools invariant
 * {@code cds-resp-6}). {@code systemActions}, and a card's {@code suggestions} and each suggestion's
 * {@code actions}, when present, must be lists. Each suggestion must be a CDS Hooks 2.0 Suggestion: an object
 * with a {@code label}. Each action, in either list, must be a CDS Hooks 2.0 Action:
 * an object with a {@code type} of {@code create}, {@code update} or {@code delete}, a {@code description}
 * (HL7 tools invariant {@code cds-resp-5} for suggestions) and, for create and update, a {@code resource}
 * object. A delete without a {@code resourceId}, or with a {@code resource}, only warns: the spec says
 * SHOULD, and the tools invariant {@code cds-resp-2} is a warning. Authentication and throttling errors
 * that dedicated checks explain are left to those checks.
 */
public final class ResponseSchemaCheck implements DiagnosticCheck {

    public static final String CHECK_ID = "response.schema";

    static final Set<String> INDICATORS = Set.of("info", "warning", "critical");
    static final Set<String> SELECTION_BEHAVIORS = Set.of("at-most-one", "any");
    static final Set<String> ACTION_TYPES = Set.of("create", "update", "delete");
    static final int MAX_SUMMARY = 140;

    @Override
    public String id() {
        return CHECK_ID;
    }

    @Override
    public List<Finding> evaluate(RunObservations obs) {
        List<Finding> findings = new ArrayList<>();
        CappedLines notJudged = new CappedLines();
        int cardCount = 0;
        int okCalls = 0;
        for (HookResponse hook : obs.hookResponses()) {
            HttpExchange exchange = hook.exchange();
            String label = hook.serviceId() + (hook.sampleId() == null ? "" : " (sample " + hook.sampleId() + ")");
            if (!exchange.responded()) {
                // Transport failures are reported by tls.handshake and perf.latency.
                continue;
            }
            if (JwtAudienceCheck.explains(hook) || HookRejectedCheck.explains(hook) || RateLimitCheck.explains(hook)) {
                // Authentication and throttling have dedicated findings.
                continue;
            }
            if (!Support.isSuccess(exchange.status())) {
                findings.add(new Finding(CHECK_ID, Severity.FAIL, "Hook call to " + label + " returned HTTP " + exchange.status(),
                        "The payer answered the hook call with an error status instead of a CDS Hooks response, "
                                + "so there are no cards (the messages a payer shows the clinician) to check.",
                        Support.describe(exchange),
                        "Compare the request (hook, context and prefetch) with the payer's onboarding "
                                + "guide; the response body usually names the field it rejected."));
                continue;
            }
            if (Masked.whole(exchange.responseBody())) {
                notJudged.add(label + ": the whole answer");
                continue;
            }
            Optional<JsonNode> json = Support.parseJson(exchange.responseBody());
            if (json.isEmpty() || !json.get().isObject()) {
                findings.add(fail(label, "response body is not a JSON object", exchange));
                continue;
            }
            CappedLines problems = new CappedLines();
            CappedLines warnings = new CappedLines();
            validate(json.get(), problems, warnings);
            JsonNode cards = json.get().path("cards");
            for (int i = 0; cards.isArray() && i < cards.size(); i++) {
                cardCount++;
                if (summaryLengthUnknown(cards.get(i).path("summary").asText())) {
                    notJudged.add(label + ": the length of cards[" + i + "].summary (limit " + MAX_SUMMARY + ")");
                }
            }
            if (!problems.isEmpty()) {
                findings.add(fail(label, problems.join("\n"), exchange));
            } else if (!warnings.isEmpty()) {
                findings.add(new Finding(CHECK_ID, Severity.WARN, "Cards from " + label + " bend the CDS Hooks rules",
                        "The response is usable, but some cards or actions break CDS Hooks recommendations that "
                                + "EHRs rely on when displaying or applying them, so cards may be truncated or shown "
                                + "oddly, and a delete without a resourceId may not be applied.",
                        warnings.join("\n") + "\n" + Support.describe(exchange),
                        "Ask the payer to fix the listed fields; the library will still parse the cards."));
            } else {
                okCalls++;
            }
        }
        if (!notJudged.isEmpty()) {
            findings.add(Masked.notJudged(CHECK_ID, "Part of the hook responses",
                    "Whether the texts listed in the evidence follow the CDS Hooks card format is not known.",
                    notJudged.join("\n")));
        }
        if (findings.isEmpty() && okCalls > 0) {
            findings.add(new Finding(CHECK_ID, Severity.PASS, "Hook responses are well-formed",
                    "Every hook response was valid CDS Hooks JSON, and every card had a summary, a valid "
                            + "indicator, a source label and, when it offered suggestions, a selection behavior; "
                            + "every suggestion had a label, and every action had a type, a description and the "
                            + "resource it acts on.",
                    okCalls + " response(s), " + cardCount + " card(s) checked", null));
        }
        return findings;
    }

    /** Whether {@code answer}, a JSON object, breaks a rule this check FAILs. */
    static boolean fails(JsonNode answer) {
        CappedLines problems = new CappedLines();
        validate(answer, problems, new CappedLines());
        return !problems.isEmpty();
    }

    private static void validate(JsonNode answer, CappedLines problems, CappedLines warnings) {
        JsonNode cards = answer.path("cards");
        if (!cards.isArray()) {
            problems.add("missing required \"cards\" array (send [] when there is nothing to say)");
        }
        for (int i = 0; cards.isArray() && i < cards.size(); i++) {
            validateCard(cards.get(i), "cards[" + i + "]", problems, warnings);
        }
        JsonNode actions = answer.path("systemActions");
        if (actions.isArray()) {
            validateActions(actions, "systemActions", problems, warnings);
        } else if (isPresent(actions)) {
            problems.add("\"systemActions\" is not an array");
        }
    }

    /** Whether a masked summary may be over the limit or not: what is left of it is within. */
    private static boolean summaryLengthUnknown(String summary) {
        return Masked.in(summary) && Masked.visibleLength(summary) <= MAX_SUMMARY;
    }

    private static void validateCard(JsonNode card, String path, CappedLines problems, CappedLines warnings) {
        if (!card.isObject()) {
            problems.add(path + " is not a JSON object");
            return;
        }
        JsonNode summary = card.get("summary");
        if (summary == null || !summary.isTextual() || summary.asText().isBlank()) {
            problems.add(path + ".summary is missing");
        } else if (Masked.visibleLength(summary.asText()) > MAX_SUMMARY) {
            warnings.add(path + ".summary is " + (Masked.in(summary.asText()) ? "at least " : "")
                    + Masked.visibleLength(summary.asText()) + " characters (limit " + MAX_SUMMARY + ")");
        }
        JsonNode indicator = card.get("indicator");
        if (indicator == null || !indicator.isTextual()) {
            problems.add(path + ".indicator is missing");
        } else if (!INDICATORS.contains(indicator.asText())) {
            problems.add(path + ".indicator is \"" + indicator.asText() + "\" (must be info, warning or critical)");
        }
        JsonNode source = card.get("source");
        if (source == null || !source.isObject()) {
            problems.add(path + ".source is missing");
        } else if (!source.path("label").isTextual() || source.path("label").asText().isBlank()) {
            problems.add(path + ".source.label is missing");
        }
        JsonNode suggestions = card.path("suggestions");
        if (isPresent(suggestions) && !suggestions.isArray()) {
            problems.add(path + ".suggestions is not an array");
        } else if (suggestions.isArray()) {
            for (int s = 0; s < suggestions.size(); s++) {
                validateSuggestion(suggestions.get(s), path + ".suggestions[" + s + "]", problems, warnings);
            }
        }
        // A JSON null is an absent value: the CRD reference server writes every unset field as null.
        JsonNode behavior = card.path("selectionBehavior");
        boolean absent = behavior.isMissingNode() || behavior.isNull();
        if (!absent && !SELECTION_BEHAVIORS.contains(behavior.asText())) {
            problems.add(path + ".selectionBehavior is \"" + behavior.asText() + "\" (must be at-most-one or any)");
        } else if (absent && card.path("suggestions").isArray() && !card.path("suggestions").isEmpty()) {
            problems.add(path + ".selectionBehavior is missing (required when the card has suggestions)");
        }
    }

    /** A CDS Hooks 2.0 Suggestion: an object with a {@code label} and, when present, a list of actions. */
    private static void validateSuggestion(JsonNode suggestion, String path, CappedLines problems, CappedLines warnings) {
        if (!suggestion.isObject()) {
            problems.add(path + " is not a JSON object");
            return;
        }
        JsonNode label = suggestion.path("label");
        if (!label.isTextual() || label.asText().isBlank()) {
            problems.add(path + ".label is missing");
        }
        JsonNode actions = suggestion.path("actions");
        if (isPresent(actions) && !actions.isArray()) {
            problems.add(path + ".actions is not an array");
        } else if (actions.isArray()) {
            validateActions(actions, path + ".actions", problems, warnings);
        }
    }

    /** Each element of {@code actions} is a CDS Hooks 2.0 Action; {@code path} names the list. */
    private static void validateActions(JsonNode actions, String path, CappedLines problems, CappedLines warnings) {
        for (int i = 0; i < actions.size(); i++) {
            JsonNode action = actions.get(i);
            String at = path + "[" + i + "]";
            if (!action.isObject()) {
                problems.add(at + " is not a JSON object");
                continue;
            }
            JsonNode type = action.path("type");
            if (!type.isTextual()) {
                problems.add(at + ".type is missing");
            } else if (!ACTION_TYPES.contains(type.asText())) {
                problems.add(at + ".type is \"" + type.asText() + "\" (must be create, update or delete)");
            }
            JsonNode description = action.path("description");
            if (!description.isTextual() || description.asText().isBlank()) {
                problems.add(at + ".description is missing");
            }
            JsonNode resource = action.path("resource");
            if (type.asText().equals("delete")) {
                JsonNode resourceId = action.path("resourceId");
                if (!resourceId.isTextual() || resourceId.asText().isBlank()) {
                    warnings.add(at + ".resourceId is missing (should be sent for delete)");
                }
                if (isPresent(resource)) {
                    warnings.add(at + ".resource is sent with delete (send resourceId instead)");
                }
            } else if (isPresent(resource) && !resource.isObject()) {
                problems.add(at + ".resource is not a JSON object");
            } else if (!isPresent(resource) && ACTION_TYPES.contains(type.asText())) {
                problems.add(at + ".resource is missing (required for " + type.asText() + ")");
            }
        }
    }

    /** False for a missing node or a JSON null, which CDS Hooks reads as an absent value. */
    private static boolean isPresent(JsonNode node) {
        return !node.isMissingNode() && !node.isNull();
    }

    private static Finding fail(String label, String problems, HttpExchange exchange) {
        return new Finding(CHECK_ID, Severity.FAIL, "Invalid CDS Hooks response from " + label,
                "The response does not follow the CDS Hooks card format. Each card (a message the payer wants "
                        + "shown to the clinician) needs a summary, an indicator of info, warning or critical, "
                        + "and a source label naming the payer, and a card with suggestions needs a selection "
                        + "behavior (at-most-one or any). Each suggestion needs a label, the text on the button "
                        + "the clinician presses. Each action (CDS Hooks 2.0 Action, in systemActions or a "
                        + "suggestion) needs a type of create, update or delete, a description, and for create "
                        + "or update the resource itself. EHRs may drop or refuse cards and actions that lack them.",
                problems + "\n" + Support.describe(exchange),
                "Send the payer the listed problems; until fixed, expect these cards to be dropped. If the payer "
                        + "uses another indicator word (e.g. \"hard-stop\"), ask them to map it to critical.");
    }
}
