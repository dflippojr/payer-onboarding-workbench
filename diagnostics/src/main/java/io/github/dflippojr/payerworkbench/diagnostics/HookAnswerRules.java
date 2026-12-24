package io.github.dflippojr.payerworkbench.diagnostics;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.dflippojr.payerworkbench.core.HttpExchange;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.List;
import java.util.function.Predicate;

/**
 * Judges a run's answers as the payer sent them, where a recorded copy was masked whole and so says nothing. The
 * result names only checks, never a text of the answer, so it can be shown. The original may be nested deeper than any
 * recorded copy, so the rules build no paths, do not recurse and stop at the first hit.
 */
public final class HookAnswerRules {

    private HookAnswerRules() {
    }

    /** The ids of the content checks that would FAIL {@code answer}, a JSON object; empty when none would. */
    public static List<String> brokenBy(JsonNode answer) {
        List<String> broken = new ArrayList<>();
        if (ResponseSchemaCheck.fails(answer)) {
            broken.add(ResponseSchemaCheck.CHECK_ID);
        }
        if (CoverageLocationCheck.fails(answer)) {
            broken.add(CoverageLocationCheck.CHECK_ID);
        }
        if (CoverageInformationCheck.fails(answer)) {
            broken.add(CoverageInformationCheck.CHECK_ID);
        }
        return broken;
    }

    /**
     * {@link #brokenBy(JsonNode)}, and {@code ig.version} when that check would FAIL the CRD version against
     * {@code igVersion}, the connection record's. {@code discovery} is the discovery answer as the payer sent it, or
     * null when it is not JSON; a version it names is read first. {@code recorded} is the exchange the check reads.
     */
    public static List<String> brokenBy(JsonNode answer, HttpExchange recorded, JsonNode discovery, String igVersion) {
        List<String> broken = brokenBy(answer);
        if (IgVersionCheck.fails(recorded, discovery, answer, igVersion)) {
            broken.add(IgVersionCheck.CHECK_ID);
        }
        return broken;
    }

    /**
     * The ids of the checks that cannot judge a run because its {@code recorded} discovery answer was masked whole, and
     * would FAIL it by the originals, as in {@link #brokenBy(JsonNode, HttpExchange, JsonNode, String)}: for a run whose
     * hook {@code answer} the checks read themselves. Empty when discovery was not masked whole.
     */
    public static List<String> brokenByMaskedDiscovery(JsonNode answer, HttpExchange recorded, JsonNode discovery,
            String igVersion) {
        return IgVersionCheck.discoveryMasked(recorded) && IgVersionCheck.fails(recorded, discovery, answer, igVersion)
                ? List.of(IgVersionCheck.CHECK_ID) : List.of();
    }

    /** Whether {@code test} holds for the resource of any action in {@code answer}. */
    static boolean anyResource(JsonNode answer, Predicate<JsonNode> test) {
        if (anyAction(answer.path("systemActions"), test)) {
            return true;
        }
        for (JsonNode card : array(answer.path("cards"))) {
            for (JsonNode suggestion : array(card.path("suggestions"))) {
                if (anyAction(suggestion.path("actions"), test)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean anyAction(JsonNode actions, Predicate<JsonNode> test) {
        for (JsonNode action : array(actions)) {
            if (test.test(action.path("resource"))) {
                return true;
            }
        }
        return false;
    }

    private static Iterable<JsonNode> array(JsonNode node) {
        return node.isArray() ? node : List.of();
    }

    /** Whether {@code test} holds for any of {@code roots} or a node at any depth under them. */
    static boolean anyNode(Collection<JsonNode> roots, Predicate<JsonNode> test) {
        Deque<JsonNode> open = new ArrayDeque<>(roots);
        while (!open.isEmpty()) {
            JsonNode node = open.pop();
            if (test.test(node)) {
                return true;
            }
            node.forEach(open::push);
        }
        return false;
    }
}
