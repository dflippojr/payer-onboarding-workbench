package io.github.dflippojr.payerworkbench.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.List;
import org.junit.jupiter.api.Test;

class RunAttemptRulesTest {

    /** A step's summary repeats an exception's message, so none may leave the rules that read an original answer. */
    @Test
    void anExceptionOfTheRulesDoesNotLeaveThem() {
        ObjectNode failing = new ObjectNode(JsonNodeFactory.instance) {
            @Override
            public JsonNode path(String name) {
                throw new IllegalStateException("text of the answer");
            }
        };

        assertNull(RunAttempt.brokenRules(failing, "{}", null, null));
        assertEquals(List.of("response.schema"),
                RunAttempt.brokenRules(JsonNodeFactory.instance.objectNode(), "{}", null, null));
    }
}
