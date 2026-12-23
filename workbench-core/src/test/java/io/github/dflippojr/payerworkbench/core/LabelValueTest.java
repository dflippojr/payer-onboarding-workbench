package io.github.dflippojr.payerworkbench.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/**
 * A label and its value in two values of a list or a member: a string or a member name that ends in a secret key with
 * nothing behind it, and the value beside it, the next item of the list or the member's own value. That one value is
 * masked if it is a number or a string that is not blank, the mask or plain prose words. The pairs go to a committed
 * scanner grid, where replay/test/leaks.test.mjs holds the check to the same rule. All inputs are synthetic.
 */
class LabelValueTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** What every value to mask holds one of. */
    private static final List<String> NEEDLES = List.of("7731905512", "tok3n-synth");

    /** Strings that end in a secret key with nothing behind it: blank, only quotes or backslashes, or only once decoded. */
    private static final List<String> LABELS = List.of("Password:", "client_secret: ", "row 7 id_token:", "'api_key':",
            "Secret :\u00A0", "password:\n", "secret: see below, access_token:", "password: \\", "password: \"", "\"password:\"",
            "p\\u0061ssword:", "p\\u0061ssword: \\", "password:\\n", "password\\u003a \\\\");

    /** Strings that do not: no key, a key inside a longer name, or a key that has a value of its own. */
    private static final List<String> NOT_LABELS = List.of("Username:", "the password", "Password hint:", "passwords:",
            "my-password-x:", "password: " + Redactor.MASK, "password: read on", "password:x");

    /** Values that may be a credential. */
    private static final List<Object> SECRET_VALUES = List.of(7731905512L, -7731905512L, "tok3n-synth.42", " tok3n-synth ",
            "read the tok3n-synth", "read\ntok3n-synth", "\"tok3n-synth\"", "Bearer tok3n-synth.42",
            "{\"a\":\"tok3n-synth.42\"}", "tok3n-synth:");

    /** Values that hold none: blank, the mask or plain prose words. */
    private static final List<Object> KEPT_VALUES = List.of("required", "Must be set by you.",
            "", "  ", " required\n", Redactor.MASK);

    /** Values the rule does not read: no string and no number. */
    private static List<Object> leftOut() {
        return Arrays.asList(true, false, null, List.of("7731905512"), Map.of("a", 7731905512L));
    }

    private static List<Object> list(Object... items) {
        return new ArrayList<>(Arrays.asList(items));
    }

    private static Map<String, Object> member(String name, Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(name, value);
        return out;
    }

    /** The places a label and its value stand in: siblings in a list, also a row of a table, and a member. */
    private static List<Object> places(String label, Object value) {
        return List.of(list(label, value), list(1, label, value, "line line"), member("rows", list(list("a", 2), list(label, value))),
                member(label, value), list(member("form", member(label, value)), 3));
    }

    /** {@code tree} alone, or beside a string that JSON writes with an escape. */
    private static Object beside(Object tree, boolean escape) {
        Map<String, Object> out = member("t", tree);
        out.put("text", escape ? "one\ntwo" : "line line");
        return out;
    }

    /** A JSON text in each carrier: as it is, held in a JSON string once and twice, and inside prose. */
    private static List<String> carriers(String json) {
        String held = JSON.writeValueAsString(Map.of("body", json));
        return List.of(json, held, JSON.writeValueAsString(Map.of("note", held)), "got " + json + " end");
    }

    /** {@code label} as it comes back on its own. */
    private static String own(String label) {
        return String.valueOf(((List<?>) Redactor.redactTree(List.of(label))).get(0));
    }

    private static void assertNoneWrong(List<String> wrong, int rows) {
        assertEquals(List.of(), wrong.subList(0, Math.min(5, wrong.size())), () -> wrong.size() + " of " + rows + " wrong");
    }

    @Test
    void masksTheOneValueBesideALabelAndWritesTheGrid() throws Exception {
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = new ArrayList<>();
        int trees = 0;
        for (String label : LABELS) {
            for (Object value : SECRET_VALUES) {
                List<Object> inputs = places(label, value);
                List<Object> outputs = places(own(label), Redactor.MASK);
                for (int place = 0; place < inputs.size(); place++) {
                    for (boolean escape : new boolean[] {false, true}) {
                        Object tree = beside(inputs.get(place), escape);
                        Object expected = beside(outputs.get(place), escape);
                        trees++;
                        Object out = Redactor.redactTree(tree);
                        if (!expected.equals(out) || !out.equals(Redactor.redactTree(out))) {
                            wrong.add("tree " + JSON.writeValueAsString(List.of(tree, out)));
                        }
                        List<String> texts = carriers(JSON.writeValueAsString(tree));
                        List<String> expectedTexts = carriers(JSON.writeValueAsString(expected));
                        for (int i = 0; i < texts.size(); i++) {
                            String text = Redactor.redact(texts.get(i));
                            pairs.add(new String[] {texts.get(i), text});
                            if (!expectedTexts.get(i).equals(text) || !text.equals(Redactor.redact(text))
                                    || NEEDLES.stream().anyMatch(text::contains)) {
                                wrong.add("text " + JSON.writeValueAsString(List.of(texts.get(i), text)));
                            }
                        }
                    }
                }
            }
        }
        assertEquals(14 * 10 * 5 * 2, trees);
        assertNoneWrong(wrong, trees + pairs.size());
        RedactorTest.assertScannerGrid("label-value-grid", pairs);
    }

    @Test
    void keepsAProseValueBesideALabelAndAnyValueBesideAStringThatIsNone() {
        List<String> wrong = new ArrayList<>();
        int rows = 0;
        for (boolean labels : new boolean[] {true, false}) {
            for (String label : labels ? LABELS : NOT_LABELS) {
                for (Object value : labels ? KEPT_VALUES : List.<Object>of(7731905512L, "tok3n-synth.42", "required")) {
                    List<Object> inputs = places(label, value);
                    List<Object> outputs = places(own(label), value);
                    for (int place = 0; place < inputs.size(); place++) {
                        Object tree = beside(inputs.get(place), true);
                        Object expected = beside(outputs.get(place), true);
                        rows++;
                        if (!expected.equals(Redactor.redactTree(tree))) {
                            wrong.add(JSON.writeValueAsString(List.of(tree, Redactor.redactTree(tree))));
                        }
                    }
                }
            }
        }
        assertNoneWrong(wrong, rows);
    }

    @Test
    void readsNoValueThatIsNeitherAStringNorANumber() {
        // The rule reads a string or a number; the other rules read any other value, among them the one for a key that
        // ends its string.
        for (Object value : leftOut()) {
            for (Object tree : places("Password:", value)) {
                Object plain = beside(tree, false);
                assertEquals(plain, Redactor.redactTree(plain));
            }
        }
        for (Object value : List.of(true, false, List.of(7731905512L))) {
            for (Object tree : places("Password:", value)) {
                String text = JSON.writeValueAsString(beside(tree, true));
                assertEquals(Redactor.MASK, Redactor.redact(text), text);
            }
        }
    }

    @Test
    void readsOnlyTheNextValue() {
        // Two labels in a row: the second is the first one's value and still a label of its own.
        assertEquals(List.of("password:", Redactor.MASK, Redactor.MASK, "tok3n-synth"),
                Redactor.redactTree(List.of("password:", "secret:", 7731905512L, "tok3n-synth")));
        // The rule reads one value, the one right beside the label.
        assertEquals("{\"a\":\"password:\",\"b\":\"x-1\"}", Redactor.redact("{\"a\":\"password:\",\"b\":\"x-1\"}"));
        assertEquals("[\"password:\",\"\",\"x-1\"]", Redactor.redact("[\"password:\",\"\",\"x-1\"]"));
    }

    @Test
    void aKeyBlockOpenedInAMaskedValueStillMasksTheWholeText() {
        String opens = JSON.writeValueAsString(List.of("-----BEGIN PRIVATE KEY-----"));
        assertEquals(Redactor.MASK, Redactor.redact(JSON.writeValueAsString(List.of("password:", opens, "FAKEBODY"))));
    }

    @Test
    void aTokenWhoseClaimsHoldALabelAndItsValueIsMaskedWhole() {
        String claims = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"r\":[\"password:\",\"tok3n-synth.42\"]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals("sent " + Redactor.MASK, Redactor.redact("sent eyJhbGciOiJub25lIn0." + claims + ".c2ln"));
    }

    @Test
    void readsLabelsInLinearTime() {
        List<String> small = shapes(2_000);
        List<String> large = shapes(16_000);
        List<String> tooSlow = List.of();
        for (int attempt = 0; attempt < 3; attempt++) {
            tooSlow = RedactorTest.growthBeyondLinear(small, large, String::length, Redactor::redact);
            if (tooSlow.isEmpty()) {
                return;
            }
        }
        assertEquals(List.of(), tooSlow);
    }

    private static List<String> shapes(int n) {
        String quoted = JSON.writeValueAsString("password: " + "\\\"".repeat(n));
        return List.of("[" + "\"password:\",\"tok3n-1\",".repeat(n) + "0]",
                "[" + "\"password:\",".repeat(n) + "0]",
                "[\"password:" + " ".repeat(8 * n) + "\",7]",
                "[\"" + "password ".repeat(n) + ":\",7]",
                "[\"" + "password: x ".repeat(n) + ":\",7]",
                "[" + quoted + ",7]",
                "[\"password:\",\"" + "word ".repeat(4 * n) + "\"]",
                "[\"password:\",\"" + " ".repeat(8 * n) + "x\"]");
    }

    @Test
    void readsTheSameSeparatorsBehindAKeyAsTheKeyPatternDoes() {
        java.util.regex.Pattern separator = java.util.regex.Pattern.compile("[" + Redactor.SEPARATOR_CHARACTERS + "]");
        for (int c = 0; c <= Character.MAX_CODE_POINT; c++) {
            if (separator.matcher(Character.toString(c)).matches()) {
                assertTrue(Redactor.endsInAKey("password:" + Character.toString(c)), Integer.toHexString(c));
            }
        }
        assertFalse(Redactor.endsInAKey("password:\u00B7"));
    }

    @Test
    void readsAStringThatStillDecodesAfterTheLastLevelAsALabel() {
        // Each level decodes one backslash of the chain, so the chain's length is the number of levels.
        String atTheBound = "x \\" + "u005c".repeat(JsonRedaction.MAX_KEY_LEVELS);
        String past = atTheBound + "u005c";
        assertFalse(Redactor.endsInAKey(atTheBound));
        assertTrue(Redactor.endsInAKey(past));
        assertEquals(Redactor.MASK, Redactor.redact(JSON.writeValueAsString(List.of(past, "tok3n-synth.42"))));
        assertEquals(Redactor.MASK, Redactor.redactTree(List.of(past, "tok3n-synth.42")));
    }
}
