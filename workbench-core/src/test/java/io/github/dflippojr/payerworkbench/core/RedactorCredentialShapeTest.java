package io.github.dflippojr.payerworkbench.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/**
 * Credential shapes the text rules read as the plain shape they spell: a scheme credential after any separator class
 * character, a form secret whose key is percent-encoded, a secret key in prose written YAML-style or single-quoted, and
 * key armor in any letter case. Each test pins the exact output in three carriers (plain text, a JSON string value, and
 * JSON held in a JSON string) and writes the pairs to a committed scanner grid, where replay/test/leaks.test.mjs checks
 * that the check flags every input and accepts every output. All inputs are synthetic.
 */
class RedactorCredentialShapeTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** The line breaks {@code \R} reads: no separator after {@code Token} or {@code DPoP}, which are ordinary words. */
    private static final String LINE_BREAKS = "\n\u000B\f\r\u0085\u2028\u2029";

    /** The secret field names in the spellings a payer sends, every one a name {@link Redactor#isSecretField} accepts. */
    private static final List<String> NAMES = List.of("client_secret", "access_token", "refresh_token", "id_token",
            "password", "api_key", "private_key", "secret", "client_assertion", "assertion", "clientSecret", "api-key");

    /** The characters of the shared separator class, generated from their Unicode categories. */
    private static List<Integer> separatorClass() {
        List<Integer> separators = new ArrayList<>();
        for (int c = 0; c <= Character.MAX_CODE_POINT; c++) {
            int type = Character.getType(c);
            if (Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85 || type == Character.FORMAT
                    || type == Character.CONTROL) {
                separators.add(c);
            }
        }
        assertEquals(254, separators.size());
        return separators;
    }

    /** {@code text} in each carrier: as it is, as a JSON string value, and as that JSON held in a JSON string. */
    private static List<String> carriers(String text) {
        String json = JSON.writeValueAsString(Map.of("note", text));
        return List.of(text, json, JSON.writeValueAsString(Map.of("body", json)));
    }

    /**
     * Runs every input through the Redactor in every carrier, asserting each output equals the expected plain output in
     * the same carrier ({@link Canonical#of}), and returns the pairs for the grid.
     */
    private static List<String[]> judged(List<String[]> plainCases, List<String> wrong) {
        List<String[]> pairs = new ArrayList<>();
        for (String[] plainCase : plainCases) {
            List<String> inputs = carriers(plainCase[0]);
            List<String> expected = carriers(plainCase[1]);
            for (int i = 0; i < inputs.size(); i++) {
                String out = Redactor.redact(inputs.get(i));
                pairs.add(new String[] {inputs.get(i), out});
                if (!Canonical.of(expected.get(i)).equals(out)) {
                    wrong.add(JSON.writeValueAsString(List.of(inputs.get(i), out)));
                }
            }
        }
        return pairs;
    }

    private static void assertNoneWrong(List<String> wrong, int rows) {
        assertEquals(List.of(), wrong, () -> wrong.size() + " of " + rows + " outputs are not the expected one, first: "
                + wrong.subList(0, Math.min(5, wrong.size())));
    }

    @Test
    void masksASchemeCredentialAfterAnySeparatorClassCharacterAndWritesTheGrid() throws Exception {
        // A credential after its scheme is one whichever separator class character stands between them: a no-break
        // space, any other Unicode space, a format or a control character reads as a space does. After Token and DPoP,
        // which are ordinary words too, a line break still separates nothing. The output is the one the same text
        // gives with a plain space.
        List<String[]> cases = new ArrayList<>();
        for (int separator : separatorClass()) {
            String sep = new String(Character.toChars(separator));
            for (String[] scheme : new String[][] {{"Bearer", "synth-t0ken.Sep42"}, {"Basic", "c3ludGg6czNwNHI0dDBy"},
                    {"Token", "synth-t0ken.Sep43"}, {"DPoP", "synth-t0ken.Sep44"}}) {
                boolean word = scheme[0].equals("Token") || scheme[0].equals("DPoP");
                if (word && LINE_BREAKS.indexOf(separator) >= 0) {
                    continue;
                }
                cases.add(new String[] {"sent " + scheme[0] + sep + scheme[1] + " to the payer",
                        "sent " + scheme[0] + " " + Redactor.MASK + " to the payer"});
            }
        }
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        assertNoneWrong(wrong, pairs.size());
        assertEquals((254 * 2 + 247 * 2) * 3, pairs.size());
        RedactorTest.assertScannerGrid("scheme-separator-class-grid", pairs);
    }

    /** {@code name} with the characters {@code which} selects spelled as percent escapes, hex digits in {@code hexCase}. */
    private static String encoded(String name, java.util.function.IntPredicate which, UnaryOperator<String> hexCase) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            out.append(which.test(i) ? hexCase.apply(String.format("%%%02x", (int) c)) : String.valueOf(c));
        }
        return out.toString();
    }

    @Test
    void masksAFormSecretWhoseKeyIsPercentEncodedAndWritesTheGrid() throws Exception {
        // A form or query key is the name its percent escapes spell: one letter, a separator, every character, either
        // hex case, a capital spelled as one, and KELVIN SIGN as its UTF-8 escapes. The key stays as spelled and its
        // value is the mask, as for a key spelled plainly.
        String value = "f0rmS3cret-synth.42";
        List<String> keys = new ArrayList<>();
        for (String name : NAMES) {
            int separator = Math.max(name.indexOf('_'), name.indexOf('-'));
            for (UnaryOperator<String> hexCase : List.<UnaryOperator<String>>of(s -> s.toLowerCase(Locale.ROOT),
                    s -> s.toUpperCase(Locale.ROOT))) {
                keys.add(encoded(name, i -> i == 0, hexCase));
                keys.add(encoded(name, i -> i == name.length() - 1, hexCase));
                keys.add(encoded(name, i -> true, hexCase));
                if (separator >= 0) {
                    keys.add(encoded(name, i -> i == separator, hexCase));
                }
                keys.add(encoded(name.toUpperCase(Locale.ROOT), i -> i == 1, hexCase));
            }
            if (name.indexOf('k') >= 0) {
                keys.add(name.replace("k", "%E2%84%AA"));
                keys.add(name.replace("k", "%e2%84%aa"));
            }
        }
        List<String[]> cases = new ArrayList<>();
        for (String key : keys) {
            cases.add(new String[] {key + "=" + value, key + "=" + Redactor.MASK});
            cases.add(new String[] {"grant_type=client_credentials&" + key + "=" + value + "&scope=read",
                    "grant_type=client_credentials&" + key + "=" + Redactor.MASK + "&scope=read"});
            cases.add(new String[] {"GET https://payer.example/token?" + key + "=" + value + " 200",
                    "GET https://payer.example/token?" + key + "=" + Redactor.MASK + " 200"});
        }
        // What the escapes spell decides: a letter before the key makes a name that is no secret one, and so does a
        // letter after it; an escaped separator before the key is a separator.
        for (String kept : List.of("x%63lient_secret=" + value, "client%5Fsecretx=" + value, "a=1%26%63lient_secret=" + value)) {
            cases.add(new String[] {kept, kept});
        }
        cases.add(new String[] {"%5Fclient_secret=" + value, "%5Fclient_secret=" + Redactor.MASK});
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        assertNoneWrong(wrong, pairs.size());
        assertEquals(1128, pairs.size());
        RedactorTest.assertScannerGrid("encoded-form-key-grid", pairs);
    }

    @Test
    void masksASecretKeyInProseWrittenYamlStyleOrSingleQuotedAndWritesTheGrid() throws Exception {
        // A secret name used as a key in prose, bare (YAML-style) or between single quotes, whatever quotes its value:
        // the rest of the line after its colon is the value, masked whole. Between the name and its colon any separator
        // class character reads as a space does.
        String value = "pr0s3Key-synth.42";
        List<String[]> cases = new ArrayList<>();
        for (String name : NAMES) {
            for (String quote : List.of("", "'")) {
                String key = quote + name + quote;
                for (String spelled : List.of(value, "'" + value + "'", "\"" + value + "\"", value + " and more")) {
                    cases.add(new String[] {key + ": " + spelled, key + ": " + Redactor.MASK});
                    cases.add(new String[] {"config " + key + ":\t" + spelled + "\nnext: line",
                            "config " + key + ":\t" + Redactor.MASK + "\nnext: line"});
                    // After a brace, a single quote is a JSON-looking start that does not read, masked to the end.
                    cases.add(new String[] {"settings {" + key + ": " + spelled,
                            quote.isEmpty() ? "settings {" + key + ": " + Redactor.MASK : "settings " + Redactor.MASK});
                }
            }
        }
        for (int separator : separatorClass()) {
            String sep = new String(Character.toChars(separator));
            for (String quote : List.of("", "'")) {
                String key = quote + "client_secret" + quote + sep;
                cases.add(new String[] {"config " + key + ": " + value, "config " + key + ": " + Redactor.MASK});
            }
        }
        // Prose after the colon is no credential: all-letter words, as after a scheme.
        for (String kept : List.of("client_secret: see the docs", "Rotate the client secret: once a year.",
                "password: (none)", "password:", "'api_key': " + Redactor.MASK)) {
            cases.add(new String[] {kept, kept.equals("password: (none)") ? "password: " + Redactor.MASK : kept});
        }
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        assertNoneWrong(wrong, pairs.size());
        assertEquals((NAMES.size() * 2 * 4 * 3 + 254 * 2 + 5) * 3, pairs.size());
        RedactorTest.assertScannerGrid("prose-key-grid", pairs);
    }

    @Test
    void masksASecondSecretKeyOnALineWhoseFirstValueIsAlreadyMaskedAndWritesTheGrid() throws Exception {
        // A value that is already the mask keeps only the mask itself: the rest of its line is read again, so a second
        // secret key there is masked, after any terminator of the mask (a separator class character, a quote, a comma,
        // a semicolon, a closing bracket or a backslash).
        String value = "pr0s3Key-synth.42";
        String mask = Redactor.MASK;
        List<String[]> cases = new ArrayList<>();
        for (String first : List.of("client_secret: ", "'client_secret': ")) {
            for (String after : List.of(mask + " ", mask + "\u00A0", mask + "\t", "'" + mask + "' ", "'" + mask + "', ",
                    "\"" + mask + "\" ", mask + ", ", mask + "; ", mask + ") ", mask + "] ", mask + "} ", mask + "\\ ")) {
                for (String second : List.of("password: ", "'password': ")) {
                    cases.add(new String[] {first + after + second + value, first + after + second + mask});
                    cases.add(new String[] {first + after + second + "'" + value + "'", first + after + second + mask});
                }
            }
        }
        // The Redactor's own mask of a key block, then a second key on the line.
        cases.add(new String[] {"private_key: -----BEGIN PRIVATE KEY----- k3yM4t3r14l-synth-0004 -----END PRIVATE KEY-----"
                + " password: " + value, "private_key: " + mask + " password: " + mask});
        // A masked value with nothing but blank or prose after it stays as it is.
        for (String kept : List.of("client_secret: " + mask, "client_secret: " + mask + "  ",
                "client_secret: " + mask + ", see the docs", "'client_secret': '" + mask + "', 'password': '" + mask + "'")) {
            cases.add(new String[] {kept, kept});
        }
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        assertNoneWrong(wrong, pairs.size());
        assertEquals((2 * 12 * 2 * 2 + 1 + 4) * 3, pairs.size());
        RedactorTest.assertScannerGrid("prose-key-after-mask-grid", pairs);
    }

    @Test
    void masksWhatFollowsAMaskedProseValueOnItsLineUnlessItIsProseAndWritesTheGrid() throws Exception {
        // What follows a prose key's masked value on its line, after the mask's terminators and up to the next secret
        // key, is judged as a value is: blank or prose words are kept, anything else is masked with the value.
        String value = "pr0s3Key-synth.42";
        String mask = Redactor.MASK;
        List<String[]> cases = new ArrayList<>();
        for (String first : List.of("client_secret: ", "'client_secret': ")) {
            for (String after : List.of(mask + " ", "'" + mask + "' ", "\"" + mask + "\" ", mask + ", ", mask + "; ",
                    mask + ") ", mask + "\u00A0")) {
                for (String tail : List.of(value, "'" + value + "'", "\"" + value + "\"", "see " + value)) {
                    cases.add(new String[] {first + after + tail, first + mask});
                    cases.add(new String[] {first + after + tail + " password: " + value,
                            first + mask + " password: " + mask});
                    cases.add(new String[] {"config " + first + after + tail + "\nnext line",
                            "config " + first + mask + "\nnext line"});
                }
            }
        }
        // Blank or prose after the mask, to the line's end or the next key, stays as it is.
        for (String kept : List.of("client_secret: " + mask + " see the docs", "client_secret: " + mask + ", see the docs.",
                "client_secret: " + mask + ")", "client_secret: " + mask + "\nnext line",
                "'client_secret': '" + mask + "', 'password': '" + mask + "'")) {
            cases.add(new String[] {kept, kept});
        }
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        assertNoneWrong(wrong, pairs.size());
        assertEquals((2 * 7 * 4 * 3 + 5) * 3, pairs.size());
        RedactorTest.assertScannerGrid("prose-key-mask-tail-grid", pairs);
    }

    @Test
    void masksWhatFollowsAMaskedProseValueToItsLineEndUnlessAStringClosesThereAndWritesTheGrid() throws Exception {
        // A quote and JSON punctuation after a masked prose value end nothing in prose: no string is open there, so
        // what follows is judged to the line's end, as an unmasked value is. The mask may be the input's own or one an
        // earlier rule wrote right after the colon (a token whose payload names a secret, a private key block). Where
        // the line is JSON that reads, the string really closes at its quote and the rest of the document is kept.
        String token = "pr0s3Key-synth.42";
        String mask = Redactor.MASK;
        String jwt = "eyJhbGciOiJub25lIn0.eyJwYXNzd29yZCI6InN5bnRoUHctMDAwMSJ9.c2ln";
        String pem = "-----BEGIN PRIVATE KEY----- k3yM4t3r14l-synth-0005 -----END PRIVATE KEY-----";
        List<String[]> cases = new ArrayList<>();
        for (String source : List.of(mask, jwt, pem)) {
            for (String quote : List.of("\"", "\\\"", "'\"")) {
                for (String punctuation : List.of(",", ":", "}", "]", " , ")) {
                    String after = "password: " + source + quote + punctuation;
                    cases.add(new String[] {after + token, "password: " + mask});
                    // A second key is judged on its own, unless the mask would join it: then the line is masked.
                    cases.add(new String[] {after + "api_key: " + token, punctuation.equals(":") ? "password: " + mask
                            : "password: " + mask + quote + punctuation + "api_key: " + mask});
                }
            }
        }
        // A quoted value closes its own quote; what follows it is still prose, judged to the line's end.
        cases.add(new String[] {"password: \"" + mask + "\" x\"," + token, "password: " + mask});
        cases.add(new String[] {"password: \"" + mask + "\", \"b\": \"" + token + "\"", "password: " + mask});
        // A mask right before the next key would join the key's name: the rest of the line is masked with it.
        for (String joined : List.of(";x;api_key: ", " x1:api_key: ", " t0k;_api_key: ")) {
            cases.add(new String[] {"password: " + mask + joined + token, "password: " + mask});
        }
        // JSON that reads: the string closes at its quote, and the rest of the document is kept.
        for (String kept : List.of("{\"note\":\"password: " + mask + "\",\"b\":\"" + token + "\"}",
                "[\"password: " + mask + "\",\"" + token + "\"]",
                "{\"a\":{\"note\":\"password: " + mask + "\"},\"b\":\"" + token + "\"}")) {
            cases.add(new String[] {kept, kept});
        }
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        for (String[] pair : pairs) {
            if (!Redactor.redact(pair[1]).equals(pair[1])) {
                wrong.add("not stable: " + JSON.writeValueAsString(pair));
            }
        }
        assertNoneWrong(wrong, pairs.size());
        assertEquals((3 * 3 * 5 * 2 + 2 + 3 + 3) * 3, pairs.size());
        RedactorTest.assertScannerGrid("prose-key-mask-quote-grid", pairs);
    }

    @Test
    void masksASecretKeyInProseWhoseNameSpellsSWithTheLongSAndWritesTheGrid() throws Exception {
        // U+017F LATIN SMALL LETTER LONG S folds to s in Unicode, as the check's reading of a prose key folds it: a
        // secret name with any s spelled so is the name, and its value is masked. A long s before a name is no letter of
        // a longer name, so the key still starts there.
        String value = "pr0s3Key-synth.42";
        String mask = Redactor.MASK;
        String longS = "\u017F";
        java.util.Set<String> names = new java.util.LinkedHashSet<>();
        for (String name : List.of("client_secret", "access_token", "refresh_token", "password", "secret",
                "client_assertion", "assertion")) {
            for (int at = name.indexOf('s'); at >= 0; at = name.indexOf('s', at + 1)) {
                names.add(name.substring(0, at) + longS + name.substring(at + 1));
            }
            names.add(name.replace("s", longS));
        }
        assertEquals(15, names.size());
        List<String[]> cases = new ArrayList<>();
        for (String name : names) {
            cases.add(new String[] {name + ": " + value, name + ": " + mask});
            cases.add(new String[] {"'" + name + "': '" + value + "'", "'" + name + "': " + mask});
        }
        cases.add(new String[] {longS + "password: " + value, longS + "password: " + mask});
        cases.add(new String[] {"x" + longS + "password: " + value, "x" + longS + "password: " + mask});
        // Object-literal spelling, which the check also reads as a key start.
        cases.add(new String[] {"{pa" + longS + longS + "word: \"" + value + "\"}", "{pa" + longS + longS + "word: " + mask});
        cases.add(new String[] {"Rotate the pa" + longS + longS + "word: once a year.",
                "Rotate the pa" + longS + longS + "word: once a year."});
        // Only the name folds: a key still starts after a JSON escape letter in either case.
        for (char escape : "NRTBF".toCharArray()) {
            cases.add(new String[] {"x\\" + escape + "password: " + value, "x\\" + escape + "password: " + mask});
            cases.add(new String[] {"x\\" + escape + "'client_secret': '" + value + "'",
                    "x\\" + escape + "'client_secret': " + mask});
        }
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        assertNoneWrong(wrong, pairs.size());
        assertEquals((15 * 2 + 4 + 10) * 3, pairs.size());
        RedactorTest.assertScannerGrid("prose-key-long-s-grid", pairs);
    }

    /** The credentials of the prose key end grid all start so; none of its other words does. */
    private static final String END_TOKEN = "gr1d-Synth.";

    /** A JSON array of a number and {@code text}: JSON that reads, though its start does not look like JSON. */
    private static String listed(String text) {
        return "[0," + JSON.writeValueAsString(text) + "]";
    }

    /**
     * {@code text} in each carrier its line may sit in one level up: plain; in a JSON string that reads, alone, held in
     * JSON again and embedded in prose; in JSON that reads but is not redacted on the tree (its neighbour repeats a name,
     * its quotes are escaped, it is past the level bound); and behind a JSON-looking start that does not read.
     */
    private static List<String> endCarriers(String text) {
        List<String> all = new ArrayList<>(carriers(text));
        String json = all.get(1);
        all.add("body " + json + " end");
        all.add("body [0," + JSON.writeValueAsString(text) + ",{\"id\":7,\"id\":8}] end");
        all.add("body " + escaped(listed(text)) + " end");
        String nested = listed(text) + " end";
        for (int level = 0; level < JsonRedaction.MAX_LEVELS; level++) {
            nested = JSON.writeValueAsString(Map.of("n", nested));
        }
        all.add(nested);
        all.add("{\"x\" " + json);
        return all;
    }

    /** {@code text} with JSON's own escapes, as it stands between the quotes of a JSON string. */
    private static String escaped(String text) {
        String quoted = JSON.writeValueAsString(text);
        return quoted.substring(1, quoted.length() - 1);
    }

    /**
     * The crossed grid of where a prose key's value and its masked tail end: a key as spelled or one only a decoding of a
     * {@code \\u} escape shows; its value blank, the mask, a quoted mask, prose or a credential; nothing after it, a quote
     * and prose, or a quote (plain, escaped or a {@code \\u} escape), a punctuation mark and a credential; and the line
     * ending at a line break, at a JSON-looking start that does not read, at one only a decoding shows, or at the next
     * secret key. replay/test/leaks.test.mjs generates the same texts.
     */
    static List<String> proseKeyEndCases() {
        List<String> afters = new ArrayList<>(List.of("", "\" read on"));
        for (String quote : List.of("\"", "\\\"", "\\u0022")) {
            for (String punctuation : List.of(",", ":", "}")) {
                afters.add(quote + punctuation + END_TOKEN + "72");
            }
        }
        List<String> cases = new ArrayList<>();
        for (String key : List.of("conf (id_token: ", "conf \\u0028id_token: ")) {
            for (String value : List.of("", Redactor.MASK, "\"" + Redactor.MASK + "\"", "read the guide", END_TOKEN + "71")) {
                for (String after : afters) {
                    for (String ending : List.of("\nread on", " {\"refresh_token\": \"" + END_TOKEN + "73",
                            " \\u007b\"refresh_token\": \"" + END_TOKEN + "73", " secret: " + END_TOKEN + "74")) {
                        cases.add(key + value + after + ending);
                    }
                }
            }
        }
        return cases;
    }

    /** Each text, redacted, that keeps a credential of the grid or that a second redaction changes. */
    private static List<String> keptOrUnstable(List<String> texts, List<String[]> pairs) {
        List<String> wrong = new ArrayList<>();
        for (String text : texts) {
            String out = Redactor.redact(text);
            pairs.add(new String[] {text, out});
            if (out.contains(END_TOKEN)) {
                wrong.add("kept: " + JSON.writeValueAsString(List.of(text, out)));
            } else if (!Redactor.redact(out).equals(out)) {
                wrong.add("not stable: " + JSON.writeValueAsString(List.of(text, out, Redactor.redact(out))));
            }
        }
        return wrong;
    }

    @Test
    void aValueOrMaskedTailThatRunsIntoTheCutIsOneMaskWithIt() {
        // As spelled: a JSON-looking start that does not read is cut and masked; the value before it runs into that mask.
        String cut = " {\"refresh_token\": \"" + END_TOKEN + "73";
        assertNoneWrong(keptOrUnstable(List.of("conf (id_token: " + Redactor.MASK + cut,
                "conf (id_token: \"" + Redactor.MASK + "\"" + cut, "conf (id_token: read the guide" + cut), new ArrayList<>()), 3);
    }

    @Test
    void aQuoteEndsNoValueOfAKeyOnlyADecodingShows() {
        String after = "\"/" + END_TOKEN + "72";
        assertNoneWrong(keptOrUnstable(List.of("conf \\u0028id_token: " + Redactor.MASK + after,
                "conf \\u0028id_token: read" + after), new ArrayList<>()), 2);
    }

    @Test
    void aKeyInJsonThatReadsButIsNotRedactedOnTheTreeIsJudgedWhereItStands() {
        String text = "conf \\u0028id_token: " + END_TOKEN + "71";
        List<String> carriers = endCarriers(text).subList(4, 7);
        assertNoneWrong(keptOrUnstable(carriers, new ArrayList<>()), 3);
    }

    @Test
    void aCutBehindAKeyOnlyADecodingShowsIsOneMaskWithItsValueInEveryCarrier() {
        String cut = " {\"refresh_token\": \"" + END_TOKEN + "73";
        List<String> texts = new ArrayList<>();
        for (String value : List.of(Redactor.MASK, "\"" + Redactor.MASK + "\"", "read the guide")) {
            texts.addAll(endCarriers("conf \\u0028id_token: " + value + cut));
        }
        assertNoneWrong(keptOrUnstable(texts, new ArrayList<>()), texts.size());
    }

    @Test
    void aLineAStringOfItsOwnHoldsIsJudgedInThatStringOnly() {
        // No credential: the string's own reading keeps the line, so no decoding of the JSON around it may mask it.
        for (String key : List.of("conf (id_token: ", "conf \\u0028id_token: ", "conf\\u2028id_token: ")) {
            for (String kept : List.of(key + Redactor.MASK + "\" read on", key + "\"" + Redactor.MASK + "\" read on",
                    key + "\"" + Redactor.MASK + "\"\\\\n", key + "'" + Redactor.MASK + "'\\\\n.")) {
                for (String input : carriers(kept)) {
                    Canonical.assertKept(input);
                }
            }
        }
    }

    @Test
    void judgesAKeyOnlyADecodingShowsInEveryPlaceAStringCanStand() {
        String line = "conf \\u0028id_token: " + END_TOKEN + "71";
        String quoted = JSON.writeValueAsString(line);
        String claims = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                ("{\"note\":" + quoted + "}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        List<String> texts = List.of("{\"a\":" + quoted + ",\"b\":1}", "{" + quoted + ":1}", "[" + quoted + ",2]",
                "[[" + quoted + "]]", quoted, "{\"a\":" + JSON.writeValueAsString("[" + quoted + "]") + "}",
                "body {\"a\":" + quoted + "} and [" + quoted + "] end", "{\"a\":" + JSON.writeValueAsString("body [" + quoted + "] end") + "}",
                // Behind a header line that only the decoding shows, whose value ends in a string before the key's.
                "body [0,\"x\\nCookie: a\"," + quoted + ",{\"id\":7,\"id\":8}] end");
        assertNoneWrong(keptOrUnstable(texts, new ArrayList<>()), texts.size());
        assertEquals(Redactor.MASK, Redactor.redact("eyJhbGciOiJub25lIn0." + claims + ".c2ln"));
        String tree = String.valueOf(Redactor.redactTree(Map.of("a", List.of(line), "b", Map.of(line, 1))));
        assertEquals(false, tree.contains(END_TOKEN), tree);
    }

    @Test
    void endsAProseKeysValueAndItsMaskedTailOneWayOnEveryReadingAndWritesTheGrid() throws Exception {
        List<String> texts = proseKeyEndCases().stream().flatMap(text -> endCarriers(text).stream()).toList();
        assertEquals(2 * 5 * 11 * 4 * 8, texts.size());
        List<String[]> pairs = new ArrayList<>();
        assertNoneWrong(keptOrUnstable(texts, pairs), texts.size());
        RedactorTest.assertScannerGrid("prose-key-line-end-grid", pairs);
    }

    /**
     * JSON in which a credential stands outside the string its key ends: the key at the end of a string or of a member
     * name, blank or nothing behind it, and beside that string a number, a member's value, {@code true} and then a string,
     * or text behind the JSON value.
     */
    private static List<String> besideAStringCases() {
        List<String> cases = new ArrayList<>();
        for (String key : List.of("id_token:", "Refresh_Token: ", "row 7 client_assertion:", "'private_key':", "a,secret:\u00A0")) {
            String quoted = JSON.writeValueAsString(key);
            for (String escape : List.of("one\\ntwo", "one\\ttwo", "one\\\\two")) {
                String other = "\"" + escape + "\"";
                cases.add("[" + quoted + "," + BESIDE + "," + other + "]");
                cases.add("{\"t\":[[" + other + "],[" + quoted + ", " + BESIDE + "]]}");
                cases.add("{" + quoted + ":" + BESIDE + ",\"t\":" + other + "}");
                cases.add("{\"t\":" + other + "," + quoted + ": [" + BESIDE + "]}");
                cases.add("{\"t\":" + quoted + ",\"" + escape + "\":{\"u\":" + quoted + "},\"v\":[" + quoted + "," + BESIDE + "]}");
                cases.add("[" + quoted + ",true,\"" + escape + BESIDE + "\"]");
                cases.add("{\"o\":" + other + ",\"t\":" + quoted + "} " + BESIDE);
                cases.add("log [" + other + "," + quoted + "] " + BESIDE + " end");
            }
        }
        return cases;
    }

    /** {@code text} as it is, held in JSON once and twice, and held once inside prose. */
    private static List<String> besideCarriers(String text) {
        String held = JSON.writeValueAsString(Map.of("body", text));
        return List.of(text, held, JSON.writeValueAsString(Map.of("note", held)), "got " + held + " end");
    }

    /** The credential of {@link #besideAStringCases}: a number, so that it can stand outside a string. */
    private static final String BESIDE = "4410273866";

    @Test
    void aKeyWithNoValueInItsOwnStringIsJudgedByWhatStandsBesideThatString() {
        // A number that is the next item of the list or the member's own value is the label's value: it alone is the mask
        // (LabelValueTest). Anything else beside the string makes the whole text the mask.
        List<String> cases = besideAStringCases();
        List<String> wrong = new ArrayList<>();
        int rows = 0;
        int alone = 0;
        for (int i = 0; i < cases.size(); i++) {
            String text = cases.get(i);
            boolean labelled = List.of(0, 1, 2, 4).contains(i % 8);
            List<String> texts = besideCarriers(text);
            List<String> masked = besideCarriers(text.replace(BESIDE, "\"" + Redactor.MASK + "\""));
            for (int carrier = 0; carrier < texts.size(); carrier++) {
                String out = Redactor.redact(texts.get(carrier));
                rows++;
                alone += labelled ? 1 : 0;
                if (!(labelled ? Canonical.of(masked.get(carrier)) : Redactor.MASK).equals(out)) {
                    wrong.add(JSON.writeValueAsString(List.of(texts.get(carrier), out)));
                }
            }
        }
        assertEquals(List.of(5 * 3 * 8 * 4, 5 * 3 * 4 * 4), List.of(rows, alone));
        assertNoneWrong(wrong, rows);
    }

    @Test
    void aTreesKeyWithNoValueInItsOwnStringIsJudgedByWhatStandsBesideThatString() {
        List<String> wrong = new ArrayList<>();
        int trees = 0;
        for (String text : besideAStringCases()) {
            Object tree;
            try {
                tree = JSON.readValue(text, Object.class);
            } catch (tools.jackson.core.JacksonException textBehindTheValue) {
                tree = Map.of("body", text);
            }
            trees++;
            for (Object value : List.of(tree, Map.of("body", JSON.writeValueAsString(tree)))) {
                String out = String.valueOf(Redactor.redactTree(value));
                if (out.contains(BESIDE)) {
                    wrong.add(out);
                }
            }
        }
        assertNoneWrong(wrong, trees * 2);
    }

    @Test
    void aKeyWithAValueInItsOwnStringIsNotJudgedByWhatStandsBesideThatString() {
        for (String text : List.of("[\"id_token: " + Redactor.MASK + "\"," + BESIDE + ",\"one\\ntwo\"]",
                "[\"id_token: \\\"" + Redactor.MASK + "\\\"\"," + BESIDE + ",\"one\\ntwo\"]",
                "[\"id_token: read on\"," + BESIDE + ",\"one\\ntwo\"]")) {
            Canonical.assertKept(text);
        }
    }

    @Test
    void masksAFormSecretWhoseKeyIsAnyReadingOfInvalidPercentBytesAndWritesTheGrid() throws Exception {
        // Percent escapes that are no UTF-8 are read every way a decoder may: as the characters of their bytes, as
        // nothing, or as the character an overlong spelling spells. A key that any reading spells as a secret field
        // name is one, so its value is masked.
        String value = "f0rmS3cret-synth.42";
        List<String[]> cases = new ArrayList<>();
        for (String key : List.of("client%FFsecret", "client%80secret", "client%C1%9Fsecret", "client%C0secret",
                "client%E2%80secret", "pass%FEword", "api%C1%ADkey")) {
            cases.add(new String[] {key + "=" + value, key + "=" + Redactor.MASK});
            cases.add(new String[] {"grant_type=client_credentials&" + key + "=" + value + "&scope=read",
                    "grant_type=client_credentials&" + key + "=" + Redactor.MASK + "&scope=read"});
            cases.add(new String[] {"GET https://payer.example/token?" + key + "=" + value + " 200",
                    "GET https://payer.example/token?" + key + "=" + Redactor.MASK + " 200"});
        }
        // No reading of these spells a secret name.
        for (String kept : List.of("client%FFsecretx=" + value, "x%C0client_secret=" + value, "q=caf%E9&page=2")) {
            cases.add(new String[] {kept, kept});
        }
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = judged(cases, wrong);
        assertNoneWrong(wrong, pairs.size());
        assertEquals((7 * 3 + 3) * 3, pairs.size());
        RedactorTest.assertScannerGrid("encoded-form-key-reading-grid", pairs);
    }

    @Test
    void readsTheArmorWordAsSecretVocabularyWhateverFollowsItAndWritesTheGrid() throws Exception {
        // After a JSON-looking start that does not read, the text is masked to its end when it holds secret
        // vocabulary. The armor word counts in any letter case whatever follows it: a space, a tab, a no-break space, a
        // line break, a letter, or the end of the text, and with a letter that Java's ignore-case compare reads as
        // one of the word's. Before a space it opens a private key header too, cut short, so in JSON the whole text is
        // masked.
        String material = "k3yM4t3r14l-synth-0003";
        String masked = "note " + Redactor.MASK;
        List<String> wrong = new ArrayList<>();
        List<String[]> pairs = new ArrayList<>();
        for (String word : List.of("-----BEGIN", "-----begin", "-----Begin", "-----BEG\u0131N", "-----beg\u0130n")) {
            List<String> texts = new ArrayList<>();
            for (String after : List.of(" ", "\t", "\u00A0", "\n", "")) {
                texts.add("note {\"k\": \"" + word + after + "PRIVATE KEY-----\n" + material);
            }
            texts.add("note {\"k\": " + word);
            for (String text : texts) {
                List<String> inputs = carriers(text);
                List<String> expected = carriers(masked);
                for (int i = 0; i < inputs.size(); i++) {
                    String out = Redactor.redact(inputs.get(i));
                    pairs.add(new String[] {inputs.get(i), out});
                    boolean header = text.contains(word + " ") && word.chars().allMatch(c -> c < 128);
                    if (!(i > 0 && header ? Redactor.MASK : Canonical.of(expected.get(i))).equals(out)) {
                        wrong.add(JSON.writeValueAsString(List.of(inputs.get(i), out)));
                    }
                }
            }
        }
        assertNoneWrong(wrong, pairs.size());
        assertEquals(5 * 6 * 3, pairs.size());
        RedactorTest.assertScannerGrid("armor-word-gate-grid", pairs);
    }

    /** {@code text} with every armor line's letters in capitals, as the armor rules read it. */
    private static String armorInCapitals(String text) {
        return java.util.regex.Pattern.compile("(?i)-----(?:begin|end) [a-z0-9 ]*-----").matcher(text)
                .replaceAll(m -> m.group().toUpperCase(Locale.ROOT));
    }

    @Test
    void masksKeyArmorInAnyLetterCaseAndWritesTheGrid() throws Exception {
        // Armor is read in any letter case: a private key block whose header or footer is lower case, title case or
        // mixed is masked as the same block in capitals is, whole or cut short, and any other armor header is masked
        // too. The output is the one the text in capitals gives.
        String material = "k3yM4t3r14l-synth-0001";
        List<String[]> plainCases = new ArrayList<>();
        for (String label : List.of("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY",
                "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "CERTIFICATE")) {
            String header = "-----BEGIN " + label + "-----";
            String footer = "-----END " + label + "-----";
            for (UnaryOperator<String> headerCase : List.<UnaryOperator<String>>of(s -> s.toLowerCase(Locale.ROOT),
                    RedactorCredentialShapeTest::titleCase, RedactorCredentialShapeTest::alternatingCase,
                    s -> s.replace("BEGIN", "begin").replace("END", "end"), s -> s.replace(label, label.toLowerCase(Locale.ROOT)))) {
                // The footer in the header's case, in capitals, in lower case, or none (a block cut short).
                for (String footerSpelled : List.of(headerCase.apply(footer), footer,
                        footer.toLowerCase(Locale.ROOT), "")) {
                    if (footerSpelled.isEmpty() && label.equals("CERTIFICATE")) {
                        continue;
                    }
                    String text = "pasted:\n" + headerCase.apply(header) + "\n" + material + "\n"
                            + (footerSpelled.isEmpty() ? "" : footerSpelled + "\ndone");
                    plainCases.add(new String[] {text, Redactor.redact(armorInCapitals(text))});
                }
            }
        }
        assertEquals(6 * 5 * 4 + 5 * 3, plainCases.size());
        List<String> wrong = new ArrayList<>();
        List<String> kept = new ArrayList<>();
        List<String[]> pairs = new ArrayList<>();
        for (String[] plainCase : plainCases) {
            for (String in : carriers(plainCase[0])) {
                String out = Redactor.redact(in);
                pairs.add(new String[] {in, out});
                if (!out.equals(Redactor.redact(armorInCapitals(in)))) {
                    wrong.add(JSON.writeValueAsString(List.of(in, out)));
                }
                if (out.contains(material) || out.toLowerCase(Locale.ROOT).contains("-----begin")) {
                    kept.add(in);
                }
            }
        }
        assertEquals(List.of(), kept, () -> kept.size() + " of " + pairs.size() + " outputs keep key material or a header,"
                + " first: " + kept.subList(0, Math.min(5, kept.size())));
        assertNoneWrong(wrong, pairs.size());
        assertEquals((6 * 5 * 4 + 5 * 3) * 3, pairs.size());
        RedactorTest.assertScannerGrid("armor-case-grid", pairs);
    }

    @Test
    void masksAPrivateKeyBlockInAnyLetterCaseWhoseMaterialIsInALaterString() {
        // A header in one JSON string opens a block whose material may be in the strings after it: in any letter case,
        // as in capitals, the whole text is masked.
        for (String header : List.of("-----begin private key-----", "-----Begin Private Key-----", "-----BEGIN private key-----")) {
            String text = "{\"a\":\"" + header + "\",\"b\":\"k3yM4t3r14l-synth-0002\",\"c\":\"-----end private key-----\"}";
            assertEquals(Redactor.MASK, Redactor.redact(text), text);
        }
    }

    private static String titleCase(String s) {
        StringBuilder out = new StringBuilder(s.length());
        boolean start = true;
        for (char c : s.toCharArray()) {
            out.append(start ? Character.toUpperCase(c) : Character.toLowerCase(c));
            start = !Character.isLetter(c);
        }
        return out.toString();
    }

    private static String alternatingCase(String s) {
        StringBuilder out = new StringBuilder(s.length());
        boolean upper = false;
        for (char c : s.toCharArray()) {
            if (Character.isLetter(c)) {
                out.append(upper ? Character.toUpperCase(c) : Character.toLowerCase(c));
                upper = !upper;
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
