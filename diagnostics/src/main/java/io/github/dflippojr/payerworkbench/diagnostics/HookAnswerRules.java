package io.github.dflippojr.payerworkbench.diagnostics;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;

/**
 * Judges a hook answer as the payer sent it, for a run whose recorded copy was masked whole and so says nothing. The
 * result names only checks, never a text of the answer, so it can be shown.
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
}
