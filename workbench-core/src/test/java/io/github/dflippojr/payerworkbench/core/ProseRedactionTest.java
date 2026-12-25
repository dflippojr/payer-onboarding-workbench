package io.github.dflippojr.payerworkbench.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/**
 * The structural path for text that is not one JSON value (#406, #377 stage 2): each JSON value embedded in it is read
 * on the tree, a JSON-looking start that does not read masks to the end when secret vocabulary follows, the text rules
 * read only the rest, and every decoding of the result must be settled. Everything here is synthetic.
 */
class ProseRedactionTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** The text inside a JSON string {@code levels} levels deep, each level the {@code body} of an object. */
    private static String nested(String text, int levels) {
        String out = text;
        for (int i = 0; i < levels; i++) {
            out = JSON.writeValueAsString(Map.of("body", out));
        }
        return out;
    }

    @Test
    void redactsEachJsonValueEmbeddedInProseOnTheTreeAndKeepsTheProseAroundIt() {
        assertEquals("payer said: {\"password\":\"[REDACTED]\",\"n\":1} then [1,2] and {\"a\":\"A\"} done",
                Redactor.redact("payer said: {\"password\":\"s3cr3t\",\"n\":1} then [1,2] and {\"a\":\"\\u0041\"} done"));
        // A JWK's private member, a scheme credential and a key block in a value, each as on the tree.
        assertEquals("keys: {\"kty\":\"oct\",\"k\":\"[REDACTED]\"}; auth {\"h\":\"Bearer [REDACTED]\"}; {\"pem\":\"[REDACTED]\"}",
                Redactor.redact("keys: {\"kty\":\"oct\",\"k\":\"FAKEK\"}; auth {\"h\":\"Bearer 9f8a7b6c5d4e\"};"
                        + " {\"pem\":\"-----BEGIN PRIVATE KEY-----\\nFAKEKEY\\n-----END PRIVATE KEY-----\"}"));
        // Brackets that start no JSON value are prose.
        assertEquals("[INFO] {code} ok", Redactor.redact("[INFO] {code} ok"));
        // The same text held in a JSON string, at every level the tree path reads.
        for (int levels = 1; levels < JsonRedaction.MAX_LEVELS; levels++) {
            String text = nested("payer said: {\"password\":\"s3cr3t\"} done", levels);
            String out = Redactor.redact(text);
            assertFalse(out.contains("s3cr3t"), out);
            assertEquals(nested("payer said: {\"password\":\"[REDACTED]\"} done", levels), out);
        }
    }

    @Test
    void masksAnEmbeddedValueThatASecretNameFormKeyOrHeaderLineBeforeItMakesASecretOne() {
        // The value reads on the tree, where it holds no secret name; the text around it makes it one. Shapes x value
        // kinds x where the line starts x levels: the inner bytes are gone from every output.
        List<String> shapes = List.of("\"password\": %s", "\\\"password\\\": %s", "password=%s", "client_secret=%s&x=1",
                "Cookie: %s", "Authorization: %s", "\"x-api-key\":%s", "\"kty\":\"oct\",\"k\": %s",
                "\\\"kty\\\":\\\"oct\\\",\\\"d\\\":%s");
        List<String> values = List.of("{\"v\":\"INNERVAL\"}", "[\"INNERVAL\",{\"w\":\"INNERVAL\"}]", "{ \"v\" : [ \"INNERVAL\" ] }");
        List<String> missed = new ArrayList<>();
        int cases = 0;
        for (String shape : shapes) {
            for (String value : values) {
                for (String before : List.of("", "note\n")) {
                    for (int levels = 0; levels <= 2; levels++) {
                        String text = nested(before + shape.formatted(value) + " tail", levels);
                        cases++;
                        if (Redactor.redact(text).contains("INNERVAL")) {
                            missed.add(text);
                        }
                    }
                }
            }
        }
        assertEquals(List.of(), missed, missed.size() + " of " + cases);
        // A header name in the middle of a line is prose, as before (#262): the value after it is the tree's alone.
        assertEquals("log: Cookie: {\"v\":\"kept\"}", Redactor.redact("log: Cookie: {\"v\":\"kept\"}"));
    }

    @Test
    void masksFromAJsonLookingStartThatDoesNotReadToTheEndWhenSecretVocabularyFollows() {
        assertEquals("error [REDACTED]", Redactor.redact("error {\"password\": oops"));
        // Spelled with an escape, and in a value that reads after the start.
        assertEquals("x [REDACTED]", Redactor.redact("x {\"p\\u0061ssword\": oops"));
        assertEquals("x [REDACTED]", Redactor.redact("x {\"a\": oops} then {\"client_secret\":\"s3cr3t\"}"));
        // A credential the text rules would mask counts as vocabulary too.
        assertEquals("x [REDACTED]", Redactor.redact("x [\"a\" oops Bearer 9f8a7b6c5d4e"));
        // No vocabulary after it: kept as it is.
        assertEquals("error {\"note\": oops} and more", Redactor.redact("error {\"note\": oops} and more"));
        // A bracket that does not look like JSON is not such a start, whatever follows it.
        assertEquals("see {code} and [INFO] password", Redactor.redact("see {code} and [INFO] password"));
        // A value whose names repeat does not read: with no vocabulary it is kept as it is spelled.
        assertEquals("x {\"a\":1,\"a\":\"\\u0041\"} y", Redactor.redact("x {\"a\":1,\"a\":\"\\u0041\"} y"));
        assertEquals("x [REDACTED]", Redactor.redact("x {\"a\":1,\"a\":2,\"secret\":3} y"));
    }

    @Test
    void masksTheRestOfAFragmentWhoseSecretValueClosesEarlyBeforeMoreBytes() {
        // Automated review round 1 on #408: in prose with no brace, a secret value whose quote closes before more of its
        // bytes was masked only up to that quote. Main masked from the colon on; so does the head, plain, one level deep,
        // after a scheme kept and before a value the rules mask as a whole string.
        for (String text : List.of("note \"password\":\"abc\"defSECRETTAIL more", "note \"password\": \"abc\"defSECRETTAIL",
                "note \\\"password\\\":\\\"abc\\\"defSECRETTAIL more", "note \"authorization\":\"Bearer abc\"defSECRETTAIL",
                "note \"password\":123SECRETTAIL x", "line\n\"client_secret\":\"\"SECRETTAIL\"")) {
            String out = Redactor.redact(text);
            assertFalse(out.contains("SECRETTAIL"), () -> text + " => " + out);
        }
        // #406 decisions (stage 2): a value that was not already masked masks from the colon on even where it ends at a
        // strict value end, as main did (on dcfa2f5 what followed it was kept); an already-masked one keeps what follows.
        assertEquals("note \"password\":\"[REDACTED]\"", Redactor.redact("note \"password\":\"abc\", \"n\":1 tail"));
        assertEquals("note \"password\":\"[REDACTED]\", \"n\":1 tail", Redactor.redact("note \"password\":\"[REDACTED]\", \"n\":1 tail"));
    }

    @Test
    void aFragmentValueCountsAsMaskedOnlyInAFormTheRulesWriteAtAStrictValueEnd() {
        // #406 decisions (stage 2), closing the review family of rounds 1 to 3 on #408 and #409: in prose with no brace, a
        // secret name's value is taken as already masked only when the ORIGINAL text, before any rule rewrites it, holds
        // exactly a form the rules write (the mask, a kept scheme and the mask, or null), quoted as its name is, followed
        // by the end, whitespace, a comma or a closing bracket. Anything else masks from the colon to the end, separator
        // or not. Grid: value start x suffix x depth (plain, one level deep, each inside a JSON string) x name class.
        record Name(String prefix, String name, List<String> starts) {}
        List<String> plainStarts = List.of("\"[REDACTED]\"", "null", "\"abc\"", "123", "true", "\"\"");
        List<String> schemeStarts = new ArrayList<>(plainStarts);
        schemeStarts.addAll(List.of("\"Bearer [REDACTED]\"", "\"Bearer abc\"", "\"Token [REDACTED]\""));
        List<String> masked = List.of("\"[REDACTED]\"", "null", "\"Bearer [REDACTED]\"", "\"Token [REDACTED]\"");
        List<Name> names = List.of(new Name("note ", "password", plainStarts),
                new Name("note ", "client_secret", plainStarts), new Name("note ", "authorization", schemeStarts),
                new Name("note \"kty\":\"RSA\", ", "d", plainStarts));
        List<String> suffixes = List.of("SECRETTAIL", "7SECRETTAIL", ".SECRETTAIL", "-SECRETTAIL", "_SECRETTAIL",
                ":SECRETTAIL", "\"SECRETTAIL", "'SECRETTAIL", "\\SECRETTAIL", "\\nSECRETTAIL", "\\\\SECRETTAIL",
                "\\\"SECRETTAIL", "\\u0041SECRETTAIL", "/SECRETTAIL", "+SECRETTAIL", "=SECRETTAIL");
        // Separators: a strict value end, then more bytes. They are kept only after a value that already was masked.
        List<String> separators = List.of(" SECRETTAIL", ", SECRETTAIL", ",SECRETTAIL", "\tSECRETTAIL", "\nSECRETTAIL",
                "}SECRETTAIL", "] SECRETTAIL", "  , SECRETTAIL");
        List<String> failures = new ArrayList<>();
        int cases = 0;
        for (boolean inString : new boolean[] {false, true}) {
            for (boolean embedded : new boolean[] {false, true}) {
                String q = embedded ? "\\\"" : "\"";
                for (Name n : names) {
                    String prefix = embedded ? n.prefix().replace("\"", "\\\"") : n.prefix();
                    for (String start : n.starts()) {
                        String value = embedded ? start.replace("\"", "\\\"") : start;
                        for (String suffix : concat(suffixes, separators)) {
                            String fragment = prefix + q + n.name() + q + ":" + value + suffix + " more";
                            String text = inString ? JSON.writeValueAsString(Map.of("msg", fragment)) : fragment;
                            String out = Redactor.redact(text);
                            cases++;
                            boolean keeps = masked.contains(start) && separators.contains(suffix);
                            if (keeps ? !out.contains("SECRETTAIL") : out.contains("SECRETTAIL") || out.contains("more")) {
                                failures.add((keeps ? "kept form changed: " : "") + text + " => " + out);
                            }
                        }
                    }
                }
            }
        }
        assertEquals(List.of(), failures, () -> failures.size() + " grid texts kept bytes after the value");
        assertTrue(cases > 1500, "grid size " + cases);
        // The masked forms at a strict value end keep what follows them, plain and one level deep.
        for (String end : List.of("", " tail", ", \"n\":1", "} tail", "] tail", "\ttail", "\ntail")) {
            for (String form : List.of("\"password\":\"[REDACTED]\"", "\"password\": null", "\"authorization\":\"Bearer [REDACTED]\"",
                    "\\\"password\\\":\\\"[REDACTED]\\\"", "\\\"authorization\\\":\\\"Token [REDACTED]\\\"")) {
                String text = "note " + form + end;
                assertEquals(text, Redactor.redact(text), text);
            }
        }
    }

    @Test
    void masksAJwtWholeWhenADecodedClaimInItsHeaderOrPayloadIsSecretBearing() {
        // #406 decision (stage 2): the option-A keep of a JWT's header and payload applies only where no decoded claim is
        // secret-bearing. Claims are generated at runtime, so no fixed token can satisfy the test by accident.
        java.util.Random rnd = new java.util.Random();
        String secret = "FAKE-CLAIM-" + Long.toString(rnd.nextLong() & Long.MAX_VALUE, 36);
        List<String> claims = List.of("{\"client_secret\":\"" + secret + "\"}", "{\"sub\":\"x\",\"password\":\"" + secret + "\"}",
                "{\"ctx\":{\"apiKey\":\"" + secret + "\"}}", "{\"jwk\":{\"kty\":\"RSA\",\"d\":\"" + secret + "\"}}",
                "{\"note\":\"Bearer " + secret + "\"}", "{\"body\":\"{\\\"access_token\\\":\\\"" + secret + "\\\"}\"}",
                "{\"pem\":\"-----BEGIN PRIVATE KEY-----\\n" + secret + "\\n-----END PRIVATE KEY-----\"}");
        String plainHeader = base64Url("{\"alg\":\"none\"}");
        String harmless = base64Url("{\"sub\":\"user-" + rnd.nextInt(1000) + "\"}");
        List<String> failures = new ArrayList<>();
        for (String claim : claims) {
            for (boolean inHeader : new boolean[] {false, true}) {
                String header = inHeader ? base64Url("{\"alg\":\"none\"," + claim.substring(1)) : plainHeader;
                String jwt = header + "." + (inHeader ? harmless : base64Url(claim)) + ".FAKESIG" + rnd.nextInt(1000);
                for (String text : jwtContexts(jwt)) {
                    String out = Redactor.redact(text);
                    if (leaksAtAnyDecoding(out, secret)) {
                        failures.add(claim + (inHeader ? " in header: " : " in payload: ") + text + " => " + out);
                    }
                }
            }
        }
        // The same token cut short: no signature, an empty one, no payload; and spelled with unicode escapes in a cut body.
        for (String claim : claims) {
            String header = plainHeader + "." + base64Url(claim);
            String claimHeader = base64Url("{\"alg\":\"none\"," + claim.substring(1));
            for (String jwt : List.of(header + ".", header, claimHeader, claimHeader + "." + harmless + ".",
                    claimHeader + "." + harmless)) {
                String respelled = jwt.replace("y", "\\u0079").replace("J", "\\u004A");
                for (String text : List.of("x " + jwt + " y", "{\"jwt\":\"" + jwt + "\",\"n\":1}",
                        "{\"a\":\"plain words\",\"jwt\":\"" + respelled + "\",\"b\":\"\\u")) {
                    String out = Redactor.redact(text);
                    if (leaksAtAnyDecoding(out, secret)) {
                        failures.add(claim + " cut short: " + text + " => " + out);
                    }
                }
            }
        }
        assertEquals(List.of(), failures, () -> failures.size() + " JWT texts kept a secret-bearing claim");
        // A JWT whose claims hold no secret keeps its header and payload, the signature masked, in every context.
        String jwt = plainHeader + "." + harmless + ".FAKESIG";
        for (String text : jwtContexts(jwt)) {
            String out = Redactor.redact(text);
            assertTrue(out.contains(plainHeader + "." + harmless + ".") && !out.contains("FAKESIG"), () -> text + " => " + out);
        }
    }

    @Test
    void fuzzTextsWithCredentialClaimsInTheirJwtsKeepNoSecretAtAnyDecoding() {
        // #406 decision (stage 2): the fuzz families, with every JWT carrying a claim drawn at runtime (a secret-named
        // claim, a JWK private member, a scheme credential, a key block or JSON in a string holding one, or a harmless
        // claim), in the payload or the header. No synthetic secret may survive in the output at any decoding of its
        // escapes or of its base64url tokens.
        long seed = System.nanoTime();
        List<String> failures = new ArrayList<>();
        for (String text : FuzzCorpus.textsWithClaims(seed, 3_000)) {
            String out = Redactor.redact(text);
            if (leaksAtAnyDecoding(out, "FAKE-FUZZ")) {
                failures.add(text + " => " + out);
            }
        }
        assertEquals(List.of(), failures.subList(0, Math.min(5, failures.size())),
                () -> failures.size() + " of 3000 fuzz texts kept a secret (seed " + seed + ")");
    }

    /**
     * The text rules read a secret field name exactly as the tree's rule does ({@link Redactor#isSecretField}): its
     * separators, in any number, anywhere, plainly or as escapes, do not hide it. Each name is put where only the text
     * rules can read it (a fragment, a cut object, an object the tree rejects, a form, a JSON string, a token claim
     * holding such prose); no synthetic secret may survive at any decoding. Names that are not secret once their
     * separators are dropped are kept, and so is the text around them. Everything is built at runtime.
     */
    @Test
    void readsASecretFieldNameAsTheTreeRuleDoesWhateverItsSeparatorsInEveryTextRuleContext() {
        String marker = "FAKE-NAMEV";
        List<String> failures = new ArrayList<>();
        int texts = 0;
        for (String field : List.of("password", "client_secret", "access-token")) {
            String letters = field.replaceAll("[_-]", "");
            for (int run = 1; run <= 256; run *= 2) {
                for (String separator : List.of("_", "-", "_-", "\\u005f", "\\u002D")) {
                    boolean escaped = separator.startsWith("\\");
                    String sep = separator.repeat(run);
                    String inside = letters.substring(0, 4) + sep + letters.substring(4);
                    for (String name : List.of(inside, sep + letters, letters + sep, sep + inside + sep)) {
                        for (String text : nameContexts(name, marker, escaped)) {
                            texts++;
                            String out = Redactor.redact(text);
                            if (leaksAtAnyDecoding(out, marker)) {
                                failures.add(text.length() > 300 ? text.substring(0, 300) : text);
                            }
                        }
                    }
                }
            }
        }
        int total = texts;
        assertEquals(List.of(), failures.subList(0, Math.min(3, failures.size())),
                () -> failures.size() + " of " + total + " texts kept a secret");
        // Controls: a name that is not secret once its separators are dropped is read and kept, as is the text.
        for (int run = 1; run <= 256; run *= 2) {
            String name = "pass" + "_".repeat(run) + "words";
            for (String text : List.of("note \"" + name + "\":\"kept\" end", "note {\"a\":1,\"" + name + "\":\"kept\"} end",
                    "note " + name + "=kept&x=1")) {
                assertEquals(text, Redactor.redact(text));
            }
        }
    }

    /**
     * The text rules read a secret name over the same characters as the tree's rule, which compares names lower-cased
     * ({@link Redactor#isSecretKey}): a name whose letters only lower-case to a secret one is secret in every context
     * only the text rules read, as a member, a form key and a header line, plainly, in a JSON string and in a token
     * claim. Look-alike letters that do not lower-case to the secret letters are kept, as the tree keeps them.
     */
    @Test
    void readsASecretNameWhoseLettersLowerCaseToASecretOneAsTheTreeRuleDoes() {
        String marker = "FAKE-FOLDV";
        List<String> names = new ArrayList<>();
        for (String name : concat(List.copyOf(Redactor.SECRET_FIELDS), List.copyOf(Redactor.SENSITIVE_HEADERS))) {
            for (int cp : foldsToNameLetters()) {
                char ascii = new String(Character.toChars(cp)).toLowerCase(java.util.Locale.ROOT).charAt(0);
                if (name.indexOf(ascii) >= 0) {
                    String folded = name.replace(String.valueOf(ascii), new String(Character.toChars(cp)));
                    names.add(folded);
                    names.add(folded.toUpperCase(java.util.Locale.ROOT).replace(String.valueOf(Character.toUpperCase(ascii)),
                            new String(Character.toChars(cp))));
                }
            }
        }
        assertFalse(names.isEmpty());
        List<String> failures = new ArrayList<>();
        int texts = 0;
        for (String name : names) {
            assertTrue(Redactor.isSecretKey(name), name);
            // A form key is secret only as a secret field name, as its ASCII spelling is: a header name is not one.
            List<String> contexts = new ArrayList<>(nameContexts(name, marker, !Redactor.isSecretField(name)));
            contexts.add("{\"" + name + "\":\"" + marker + "\"}");
            contexts.add("note {\"" + name + "\":{\"x\":\"" + marker + "\"}} end");
            if (Redactor.isSensitiveHeader(name)) {
                contexts.add("GET / HTTP/1.1\n" + name + ": " + marker + "\n\n");
                contexts.add(JSON.writeValueAsString(Map.of("raw", "GET / HTTP/1.1\n" + name + ": " + marker + "\n")));
            }
            for (String text : contexts) {
                texts++;
                if (leaksAtAnyDecoding(Redactor.redact(text), marker)) {
                    failures.add(text.length() > 200 ? text.substring(0, 200) : text);
                }
            }
        }
        int total = texts;
        assertEquals(List.of(), failures.subList(0, Math.min(3, failures.size())),
                () -> failures.size() + " of " + total + " texts kept a secret");
        // Controls: letters that look alike but lower-case to something else are not secret on the tree, nor here.
        for (String name : List.of("pa\u0455\u0455word", "\u0430pikey", "cl\u0131entsecret")) {
            assertFalse(Redactor.isSecretKey(name), name);
            for (String text : List.of("note \"" + name + "\":\"kept\" end", "note " + name + "=kept&x=1")) {
                assertEquals(text, Redactor.redact(text));
            }
        }
    }

    /** {@code name} in each spelling that folds to it: every one of the letter's places, each place alone, and both letters. */
    private static java.util.Set<String> foldedSpellings(String name) {
        java.util.Set<String> spellings = new java.util.LinkedHashSet<>();
        for (int at = name.indexOf('s'); at >= 0; at = name.indexOf('s', at + 1)) {
            spellings.add(name.substring(0, at) + Redactor.LONG_S + name.substring(at + 1));
        }
        spellings.add(name.replace('s', Redactor.LONG_S));
        spellings.add(name.replace('s', Redactor.LONG_S).replace('k', Redactor.KELVIN));
        spellings.add(name.toUpperCase(java.util.Locale.ROOT).replace('S', Redactor.LONG_S));
        spellings.removeIf(spelling -> spelling.indexOf(Redactor.LONG_S) < 0);
        return spellings;
    }

    /** {@code text} with the letters that fold to an ASCII one in place of it. */
    private static String unfolded(String text) {
        return text.replace(Redactor.LONG_S, 's').replace(Redactor.KELVIN, 'k');
    }

    /**
     * A secret name is judged the same way wherever it stands: in every spelling that folds to it, a member name (in JSON
     * that reads, in JSON that does not and in prose, plainly, as escapes and in a JSON string), a form key at every place
     * one may start, a header line and a key without quotes are redacted as the ASCII spelling is there.
     */
    @Test
    void judgesASecretNameTheSameWayWhereverItStandsInEverySpellingThatFoldsToIt() {
        String marker = "FAKE-FOLD5-v";
        List<String> names = new ArrayList<>(concat(List.copyOf(Redactor.SECRET_FIELDS), List.copyOf(Redactor.SENSITIVE_HEADERS)));
        names.addAll(List.of("client_secret", "access-token", "_secret", "secret_", "pass__word"));
        List<String> contexts = List.of("{\"@\":\"#\"}", "{\"@\":{\"x\":[\"#\"]}}", "{\"a\":[{\"@\":\"#\"}],\"b\":1}",
                "note {\"@\":\"#\"} end", "{\"a\":1,\"a\":2,\"@\":\"#\"}", "{\"a\" 1,\"@\":\"#\"}", "{\"@\":\"#",
                "note \"@\":\"#\" end", "note \\\"@\\\":\\\"#\\\" end", "note \"@\" : [\"#\"] end",
                "@=#", "note @=#&x=1", "a=1&@=#", "GET /token?@=# 200", "x\\n@=#", "x-@=#", "-@=#",
                "a=%41&@=#", "@%5F=#", "a=1&%5F@=# end", "x\\n@%5F=#",
                "@: #", "GET / HTTP/1.1\n@: #\n\n", "GET / HTTP/1.1\\n@: #\\r\\n", "'@': '#'", "note @: #", "{@: \"#\"}",
                "{\"a\" 1, @: \"#\"}", "[\"@:\",\"#\"]");
        List<String> wrong = new ArrayList<>();
        int masked = 0;
        int texts = 0;
        for (String name : names) {
            for (String spelling : foldedSpellings(name)) {
                assertTrue(Redactor.isSecretKey(spelling), spelling);
                for (String context : contexts) {
                    for (boolean held : new boolean[] {false, true}) {
                        String plain = context.replace("@", spelling).replace("#", marker);
                        String text = held ? JSON.writeValueAsString(Map.of("body", plain)) : plain;
                        String out = Redactor.redact(text);
                        texts++;
                        masked += out.contains(marker) ? 0 : 1;
                        if (!unfolded(out).equals(unfolded(Redactor.redact(unfolded(text))))) {
                            wrong.add(text + " -> " + out);
                        }
                    }
                }
                // The letter as a JSON escape spells the same name.
                String escaped = spelling.replace(String.valueOf(Redactor.LONG_S), "\\u017F").replace(String.valueOf(Redactor.KELVIN), "\\u212a");
                for (String text : List.of("{\"" + escaped + "\":\"" + marker + "\"}", "note \"" + escaped + "\":\"" + marker + "\"")) {
                    texts++;
                    if (leaksAtAnyDecoding(Redactor.redact(text), marker)) {
                        wrong.add(text);
                    }
                }
            }
        }
        int total = texts;
        assertEquals(List.of(), wrong.subList(0, Math.min(3, wrong.size())), () -> wrong.size() + " of " + total + " texts wrong");
        assertTrue(masked > total / 2, masked + " of " + total + " texts masked");
        // Header maps ask the same question.
        assertEquals(Map.of("\u017Fet-cookie", List.of(Redactor.MASK)), Redactor.redactHeaders(Map.of("\u017Fet-cookie", List.of(marker))));
    }

    /**
     * A name some of whose characters are percent escapes starts at a word start or right after a long s, which is no
     * letter before a name, whatever stands before that one; its value is masked and a name that is none is kept.
     */
    @Test
    void readsAnEncodedFormKeyFromEveryPlaceOneMayStart() {
        String value = "f0rmS3cret-synth.42";
        String s = String.valueOf(Redactor.LONG_S);
        for (String before : List.of("", "a=1&", "x\\n", s, "x" + s, "1" + s, "%41" + s, s + s, s + s + s + s + "x" + s, "%4" + s)) {
            for (String key : List.of("pass%77ord", "pa" + s + s + "%77ord", "%70a" + s + "sword", "client%5F" + s + "ecret", "_%73ecret",
                    "client_%C5%BFecret", "acce" + s + s + "%2Dtoken", "client%5Fa" + s + s + "ertion")) {
                assertEquals(before + key + "=" + Redactor.MASK + "&x=1", Redactor.redact(before + key + "=" + value + "&x=1"));
            }
        }
        for (String kept : List.of("pass%77ordx=", "pass%77ord" + s + "=")) {
            assertEquals(kept + value, Redactor.redact(kept + value));
        }
    }

    /**
     * A value may hold the next key's name, its colon too or not: masking the first may not take the name that shows the
     * second value to be a secret. Every pair of neighbours is read in ASCII letters and with a long s, as text, inside a
     * JSON string and before JSON that does not read; both values are masked, and the output reads the same again.
     */
    @Test
    void masksTheValueOfAKeyThatStandsInTheValueOfTheKeyBeforeIt() {
        String first = "f1rstS3cret-synth.42";
        String second = "s3condS3cret-synth.43";
        List<String> wrong = new ArrayList<>();
        int texts = 0;
        for (String before : List.of("secret=#", "client%5Fsecret=#", "note secret=#", "a=1&secret=#", "secret: #", "Set-Cookie: #",
                "x\\nSet-Cookie: #")) {
            for (String between : List.of(",", ";", "", ", ", " ", "&", "\\u0026", "\\\\n")) {
                for (String after : List.of("password: #", ";api_key: #", "'password': '#'", "password:\t#", "password : #", "id_token\n: #",
                        "id_token\\n: #", "id_token \\r\\n: #", "id_token\\u003a #", "\\u0022password\\u0022: \\u0022#", "password:\"#\"",
                        "\\\\nCookie: #", "\\u000aCookie: #", "password: x id_token\n: #")) {
                    // With no separator a full stop ends the first value, so that a word starts behind it.
                    String join = between.isEmpty() && !after.startsWith(";") && !after.startsWith("\\") ? "." : between;
                    String ascii = before.replace("#", first) + join + after.replace("#", second);
                    for (String plain : List.of(ascii, ascii.replaceFirst("(?<=^|[^a-z])s(?=ecret)|(?<=client%5F)s|(?i)s(?=et-)", String.valueOf(Redactor.LONG_S)))) {
                        for (String text : List.of(plain, "{\"body\":" + JSON.writeValueAsString(plain) + "}", "lead {\"b\":[" + JSON.writeValueAsString(plain) + "]} tail",
                                plain + " {\"broken")) {
                            texts++;
                            String out = Redactor.redact(text);
                            if (leaksAtAnyDecoding(out, first) || leaksAtAnyDecoding(out, second) || !out.equals(Redactor.redact(out))) {
                                wrong.add(text + " -> " + out);
                            }
                        }
                    }
                }
            }
        }
        int total = texts;
        assertEquals(List.of(), wrong.subList(0, Math.min(3, wrong.size())), () -> wrong.size() + " of " + total + " texts wrong");
        // A key whose value is words is no secret, and what stands on the next line is kept.
        for (String s : List.of("s", String.valueOf(Redactor.LONG_S))) {
            assertEquals(s + "ecret=" + Redactor.MASK + " see the docs\nnext line",
                    Redactor.redact(s + "ecret=" + first + ",password: see the docs\nnext line"));
            assertEquals(s + "ecret=" + Redactor.MASK + " " + Redactor.MASK + "\nnext line",
                    Redactor.redact(s + "ecret=" + first + ",password: " + second + "\nnext line"));
        }
        // Of a header line quoted in another and longer than it, no mask can tell where the first ends.
        assertEquals(Redactor.MASK, Redactor.redact("Cookie: " + first + " \\\\nX-Api-Key: " + second + "\\r\\nnext \"line"));
    }

    /**
     * The code points other than ASCII letters whose lower case (as {@link Redactor#isSecretField} takes it) is a letter,
     * {@code _} or {@code -} of a name: the characters the text rules must read as those letters. The whole code space is
     * scanned, so a JDK whose case mapping adds one fails here first.
     */
    private static List<Integer> foldsToNameLetters() {
        List<Integer> found = new ArrayList<>();
        for (int cp = 0x80; cp <= Character.MAX_CODE_POINT; cp++) {
            String lower = new String(Character.toChars(cp)).toLowerCase(java.util.Locale.ROOT);
            if (lower.chars().allMatch(c -> (c >= 'a' && c <= 'z') || c == '_' || c == '-')) {
                found.add(cp);
            }
        }
        return found;
    }

    @Test
    void theTextRulesKnowEveryCodePointThatLowerCasesToALetterOfAName() {
        assertEquals(List.of(0x212A), foldsToNameLetters());
    }

    /** A text whose reads the tests count: the work a pattern does on it. */
    private static final class CountedText implements CharSequence {
        private final String text;
        private long reads;

        CountedText(String text) {
            this.text = text;
        }

        @Override
        public int length() {
            return text.length();
        }

        @Override
        public char charAt(int index) {
            reads++;
            return text.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            reads += end - start;
            return text.subSequence(start, end);
        }

        @Override
        public String toString() {
            return text;
        }
    }

    private static long reads(java.util.regex.Pattern pattern, String text) {
        CountedText counted = new CountedText(text);
        java.util.regex.Matcher m = pattern.matcher(counted);
        while (m.find()) {
            // every match, as the rules take them
        }
        return counted.reads;
    }

    /**
     * Every pattern of the text rules that reads a name ({@link Redactor#NAME_PATTERNS}, the prose vocabulary) does work
     * that grows linearly with the length of the name, also on names that nearly match, plainly, as escapes and in a JSON
     * string: the characters it reads are counted at two lengths, so the check does not depend on a clock. A name that
     * runs on is read without a stack overflow, and a secret one is still masked.
     */
    @Test
    void everyNamePatternReadsANameInWorkThatGrowsLinearlyWithItsLength() {
        List<java.util.regex.Pattern> patterns = new ArrayList<>(Redactor.NAME_PATTERNS);
        patterns.add(ProseRedaction.SECRET_NAME);
        int small = 1 << 11;
        int large = small * 4;
        List<String> failures = new ArrayList<>();
        for (String run : List.of("_", "-", "_-", "\\u005f", "\\\\u005f", "a_", "\u017F", "\u017Fa", "%41\u017F", "%C5%BF", "\u212A")) {
            for (int which = 0; which < 6; which++) {
                String smallText = runText(which, run, small);
                String largeText = runText(which, run, large);
                for (java.util.regex.Pattern pattern : patterns) {
                    long few = reads(pattern, smallText);
                    long many = reads(pattern, largeText);
                    if (many > 6 * few + 4096) {
                        failures.add(which + " " + run + " " + pattern.pattern().substring(0, 40) + ": " + few + " -> " + many);
                    }
                }
            }
        }
        assertEquals(List.of(), failures);
        String marker = "FAKE-NAMEV";
        int length = 1 << 19;
        String plain = "pass" + "_".repeat(length) + "word";
        String escapes = "pass" + "\\u005f".repeat(length / 6) + "word";
        for (String name : List.of(plain, escapes)) {
            String member = "\"" + name + "\":\"" + marker + "\"";
            List<String> texts = new ArrayList<>(List.of("note " + member + " end", "note {\"a\":1,\"a\":2," + member + "} end",
                    JSON.writeValueAsString(Map.of("body", "note " + member))));
            if (name == plain) {
                texts.add("note " + name + "=" + marker + "&x=1");
            }
            for (String text : texts) {
                String out = assertTimeoutPreemptively(Duration.ofSeconds(120), () -> Redactor.redact(text));
                assertFalse(leaksAtAnyDecoding(out, marker), () -> text.substring(0, 80));
            }
        }
    }

    /**
     * An encoded form key is looked for in work that grows linearly with the length of the text, also where a key may start
     * at many places of one long run: the characters read are counted at two lengths.
     */
    @Test
    void readsAnEncodedFormKeyInWorkThatGrowsLinearlyWithItsLength() {
        List<String> failures = new ArrayList<>();
        int small = 1 << 11;
        for (String run : List.of("\u017F", "%C5%BF", "%41\u017F", "a", "%61", "_", "\\n", "\u017F1", "\u017Fpass%77orz=", "a%62=")) {
            for (String end : List.of("", "=v", "pass%77orz=v", "\u017Fpass%77ord=v")) {
                long few = keyReads(run.repeat(small / run.length()) + end);
                long many = keyReads(run.repeat(4 * small / run.length()) + end);
                if (many > 6 * few + 4096) {
                    failures.add(run + " " + end + ": " + few + " -> " + many);
                }
            }
        }
        assertEquals(List.of(), failures);
    }

    /** The characters read to look for an encoded form key in every run of {@code text}. */
    private static long keyReads(String text) {
        CountedText counted = new CountedText(text);
        java.util.regex.Matcher run = Redactor.ENCODED_KEY_RUN.matcher(counted);
        while (run.find()) {
            Redactor.encodedKeyStart(counted, run.start(), run.end());
        }
        return counted.reads;
    }

    /**
     * What stands between a secret member's name and its colon is read in work that grows linearly with its length, by
     * every pattern that reads a name, also where no colon ends it and with a name before each of many runs: the
     * characters read are counted at two lengths.
     */
    @Test
    void everyNamePatternReadsWhatStandsBeforeAMembersColonInWorkThatGrowsLinearlyWithItsLength() {
        List<String> failures = new ArrayList<>();
        int small = 1 << 11;
        for (String run : List.of("\\", "\\:", "\\\\:", " ", "\\n", " \\: ", "\\\\\\n:")) {
            for (String quote : List.of("\"", "\\\"")) {
                String name = quote + "password" + quote;
                List<java.util.function.IntFunction<String>> texts = List.of(
                        n -> "note " + name + run.repeat(n / run.length()) + "x",
                        n -> "note " + name + run.repeat(n / run.length()) + ":" + quote + "value" + quote,
                        n -> (name + run.repeat(32)).repeat(n / 32) + "x");
                for (int which = 0; which < texts.size(); which++) {
                    for (java.util.regex.Pattern pattern : Redactor.NAME_PATTERNS) {
                        long few = reads(pattern, texts.get(which).apply(small));
                        long many = reads(pattern, texts.get(which).apply(small * 4));
                        if (many > 6 * few + 4096) {
                            failures.add(which + " " + run + " " + pattern.pattern().substring(0, 40) + ": " + few + " -> " + many);
                        }
                    }
                }
            }
        }
        assertEquals(List.of(), failures);
    }

    /**
     * A text with {@code run} repeated to {@code length} characters inside a name that nearly matches a secret one: before
     * it, inside it and before a form key's equals sign, in a quoted member, a member in a JSON string, a form and a
     * header line.
     */
    private static String runText(int which, String run, int length) {
        String r = run.repeat(length / run.length());
        return switch (which) {
            case 0 -> "note \"" + r + "passworz\":\"value\" end";
            case 1 -> "note \"pass" + r + "worz\":\"value\" end";
            case 2 -> "note \\\"" + r + "passworz\\\":\\\"value\\\" end";
            case 3 -> "note " + r + "passworz=value&x=1";
            case 4 -> "note pass" + r + "worz=value&x=1";
            default -> "note\n" + r + "cookiz: value\n" + r + "\\nauthorizatioz: v";
        };
    }

    /**
     * {@code "name":"marker"} where only the text rules read it: a fragment, an object cut short, an object the tree
     * rejects for a repeated name (after prose, nested, alone), a JSON string holding such prose, and a token whose
     * claim holds it, in prose and in a JSON value; a form when the name's separators are plain.
     */
    private static List<String> nameContexts(String name, String marker, boolean escaped) {
        String member = "\"" + name + "\":\"" + marker + "\"";
        String rejected = "note {\"a\":1,\"a\":2," + member + "} end";
        List<String> texts = new ArrayList<>(List.of("note " + member + " end", "note {\"a\":1," + member,
                rejected, "note {\"o\":{\"a\":1,\"a\":2," + member + "}} end", "{\"a\":1,\"a\":2," + member + "}",
                JSON.writeValueAsString(Map.of("body", rejected))));
        for (String claim : List.of(rejected, "note " + member + " end")) {
            String jwt = base64Url("{\"alg\":\"none\"}") + "." + base64Url(JSON.writeValueAsString(Map.of("c", claim))) + ".c2ln";
            texts.add("x " + jwt + " y");
            texts.add("{\"t\":\"" + jwt + "\",\"n\":1}");
        }
        if (!escaped) {
            texts.add("note " + name + "=" + marker + "&x=1");
        }
        return texts;
    }

    /** {@code jwt} in prose, as a JSON value, in a JSON value in prose, inside a JSON string and after a scheme word. */
    private static List<String> jwtContexts(String jwt) {
        return List.of("x " + jwt + " y", "{\"jwt\":\"" + jwt + "\",\"n\":1}", "x {\"jwt\":\"" + jwt + "\",\"n\":1} y",
                JSON.writeValueAsString(Map.of("body", "{\"jwt\":\"" + jwt + "\"}")), "token=" + jwt + "&a=b");
    }

    private static String base64Url(String json) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /**
     * Whether {@code marker} is in {@code out} at any decoding of its JSON escapes, or in the base64url decoding of a run
     * of token characters at any of those decodings.
     */
    static boolean leaksAtAnyDecoding(String out, String marker) {
        String pass = out;
        for (int level = 0; pass != null && level <= JsonRedaction.MAX_KEY_LEVELS; level++) {
            if (leaksInTokens(pass, marker, 0)) {
                return true;
            }
            pass = JsonRedaction.unescaped(pass);
        }
        return false;
    }

    /** Whether {@code marker} is in {@code text} or in the base64url decoding of a run of token characters in it, again and again. */
    private static boolean leaksInTokens(String text, String marker, int depth) {
        if (text.contains(marker)) {
            return true;
        }
        if (depth > 64) {
            return false;
        }
        for (String run : text.split("[^A-Za-z0-9_-]+")) {
            if (run.length() >= 8) {
                try {
                    byte[] bytes = java.util.Base64.getUrlDecoder().decode(run.length() % 4 == 1 ? run.substring(1) : run);
                    String decoded = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
                    for (String pass = decoded; pass != null; pass = JsonRedaction.unescaped(pass)) {
                        if (leaksInTokens(pass, marker, depth + 1)) {
                            return true;
                        }
                    }
                } catch (IllegalArgumentException notBase64) {
                    // not a token
                }
            }
        }
        return false;
    }

    private static List<String> concat(List<String> a, List<String> b) {
        List<String> all = new ArrayList<>(a);
        all.addAll(b);
        return all;
    }

    @Test
    void masksTheOutermostTextWhenAnEmbeddedValueOrAFailedStartOpensAKeyBlockItDoesNotClose() {
        String opener = "\"-----BEGIN PRIVATE KEY-----\"";
        // A value that reads, one whose names repeat, one cut short, and one nested past the depth bound before it.
        for (String text : List.of("x {\"a\":" + opener + "} y \"FAKEKEYMATERIAL\"",
                "x {\"a\":1,\"a\":" + opener + "} y \"FAKEKEYMATERIAL\"",
                "x {\"a\":" + opener + ", \"FAKEKEYMATERIAL\"",
                "x " + "[".repeat(JsonRedaction.MAX_DEPTH + 1) + opener + "] \"FAKEKEYMATERIAL\"")) {
            assertEquals(Redactor.MASK, Redactor.redact(text), text);
        }
        // Controls: closed blocks, and the depth bound with no opener.
        assertEquals("x {\"a\":\"[REDACTED]\"} y", Redactor.redact(
                "x {\"a\":\"-----BEGIN PRIVATE KEY-----\\nFAKE\\n-----END PRIVATE KEY-----\"} y"));
        String deep = "x " + "[".repeat(JsonRedaction.MAX_DEPTH + 1) + "1" + "]".repeat(JsonRedaction.MAX_DEPTH + 1) + " y";
        assertEquals(deep, Redactor.redact(deep));
    }

    @Test
    void readsNoValuePastTheLevelOrLengthBoundAndMasksAJsonLookingStartWithVocabularyThere() {
        // At the level bound the text is no value's: kept as spelled, or masked from a start with vocabulary after it.
        assertEquals("note {\"a\":\"\\u0041\"}", ProseRedaction.redact("note {\"a\":\"\\u0041\"}", JsonRedaction.MAX_LEVELS));
        assertEquals("note [REDACTED]", ProseRedaction.redact("note {\"password\":\"s3cr3t\"}", JsonRedaction.MAX_LEVELS));
        // Past the length bound the same.
        String pad = "p".repeat(JsonRedaction.MAX_CHARS);
        assertEquals("[REDACTED]", Redactor.redact("{\"password\":\"s3cr3t\",\"pad\":\"" + pad + "\"}"));
        String plain = "{\"a\":\"\\u0041\",\"pad\":\"" + pad + "\"}";
        assertEquals(plain, Redactor.redact(plain));
    }

    @Test
    void masksAllOrKeepsAllWhenTheTextHoldsAPlaceholderCharacter() {
        assertEquals(Redactor.MASK, Redactor.redact("\uE000 {\"password\":\"x\"}"));
        assertEquals("\uE000 {\"a\":\"\\u0041\"}", Redactor.redact("\uE000 {\"a\":\"\\u0041\"}"));
        // With no embedded value no placeholder is needed: the text rules read it as any other text.
        assertEquals("\uE001 Bearer [REDACTED]", Redactor.redact("\uE001 Bearer 9f8a7b6c5d4e"));
    }

    @Test
    void masksATextHoldingAPlaceholderCharacterWhenAnEmbeddedValueMeetsASecretTheTextPatternsCannotName() {
        // Automated review r1 on #412: with a placeholder character in the text, the fail-closed branch kept the text as
        // it came unless the regex vocabulary named a secret; a name the tree's secret-field rules read but the patterns
        // do not (separators in runs, or past their 64-character limit) kept its value. The branch now also masks when
        // reading any embedded value met a sensitive value (the structural signal). Names and values built at runtime.
        String secret = "FAKE-PH-" + Long.toString(new java.util.Random().nextLong() & Long.MAX_VALUE, 36);
        List<String> names = List.of("p" + "_".repeat(70) + "assword", "client" + "-_".repeat(40) + "secret",
                "a_p_i_k_e_y".repeat(1).replace("_", "__"), "access" + "_".repeat(64) + "token");
        List<String> failures = new ArrayList<>();
        for (char placeholder : new char[] {'\uE000', '\uE0FF', '\uEFFF'}) {
            for (String name : names) {
                for (String value : List.of(secret, ",", Redactor.MASK + Redactor.MASK, "")) {
                    String json = JSON.writeValueAsString(Map.of(name, value));
                    for (String text : List.of(placeholder + " " + json, "see " + json + " then " + placeholder,
                            placeholder + " " + JSON.writeValueAsString(Map.of("kty", "oct", "k", value)) + " x")) {
                        String out = Redactor.redact(text);
                        if (!out.equals(Redactor.MASK)) {
                            failures.add(names.indexOf(name) + "/" + value.length() + "/" + (int) placeholder + " => kept");
                        }
                    }
                }
            }
        }
        assertEquals(List.of(), failures.subList(0, Math.min(8, failures.size())), () -> failures.size() + " texts kept");
    }

    @Test
    void restoresEachPlaceholderTheTextRulesKeptAndRefusesOneCutRepeatedOrMoved() {
        List<String> values = List.of("{\"a\":1}", "[2]");
        String first = "{\uE000\uE001\uE001}";
        String second = "{\uE000\uE001\uE002}";
        assertEquals("x {\"a\":1} y [2] z", ProseRedaction.restore("x " + first + " y " + second + " z", values));
        // One masked with the text around it is gone, the other restored.
        assertEquals("x [REDACTED] y [2]", ProseRedaction.restore("x [REDACTED] y " + second, values));
        // Cut, repeated, out of order, out of range, or a stray digit: refused.
        for (String broken : List.of("x \uE000\uE001\uE001}", "x {\uE000\uE001", first + first, second + first,
                "{\uE000\uE001\uE003}", "x \uE001 y", "{\uE000\uE000\uE001}")) {
            assertNull(ProseRedaction.restore(broken, values), broken);
        }
    }

    @Test
    void readsEveryDecodingOfAnOutputUpToTheBoundAndCountsOnePastItAsUnsettled() {
        String chain = "x" + "\\".repeat(1) + "u005c".repeat(JsonRedaction.MAX_KEY_LEVELS - 2) + "u0041";
        assertTrue(ProseRedaction.settled(chain, false, Redactor.ProseKeys.READ), chain);
        String past = "x\\" + "u005c".repeat(JsonRedaction.MAX_KEY_LEVELS + 1) + "u0041";
        assertFalse(ProseRedaction.settled(past, false, Redactor.ProseKeys.READ));
        assertTrue(ProseRedaction.hasVocabulary(past));
        assertEquals(Redactor.MASK, Redactor.redact(past));
        // A decoding that shows a secret field the text spells only with escapes is not settled.
        assertFalse(ProseRedaction.settled("\\u0022password\\u0022: \\u0022s3cr3t\\u0022", false, Redactor.ProseKeys.READ));
        // One whose text rules only move a quote or a bracket is (a header line's value runs over its string's quote).
        assertEquals("{\"debug\":\"echo:\\nX-Auth-Token: [REDACTED]\"}",
                Redactor.redact("{\"debug\":\"echo:\\nX-Auth-Token: tok\"}"));
    }

    @Test
    void readsManyStartsBeforeALongUnterminatedStringInLinearTime() {
        // In prose (a text that starts with them is one JSON value nested past the depth bound, masked whole): each failed
        // attempt reads to the depth bound or the end of the string, and the attempts' budget stops them after about
        // twice the text's length.
        String text = "x " + "[".repeat(100_000) + "\"" + "a".repeat(1_000_000) + " password=hunter2long";
        String out = assertTimeoutPreemptively(Duration.ofSeconds(20), () -> Redactor.redact(text));
        assertEquals("x " + Redactor.MASK, out);
        String clean = "x " + "{\"a\":".repeat(100_000) + "\"" + "a".repeat(1_000_000);
        assertEquals(clean, assertTimeoutPreemptively(Duration.ofSeconds(20), () -> Redactor.redact(clean)));
    }

    @Test
    void readsProseWithEmbeddedJsonAtEveryLevelInBoundedTime() {
        // Prose holding JSON whose string holds prose holding JSON, to the level bound, many times over: about 1 MB.
        String text = "end {\"password\":\"s3cr3t\"}";
        for (int level = 0; level < JsonRedaction.MAX_LEVELS; level++) {
            text = "said " + JSON.writeValueAsString(Map.of("note", text)) + " then";
        }
        String unit = text;
        String big = (unit + "\n").repeat(Math.max(1, 1_000_000 / unit.length()));
        String out = assertTimeoutPreemptively(Duration.ofSeconds(30), () -> Redactor.redact(big));
        assertFalse(out.contains("s3cr3t"));
    }

    @Test
    void checksTheClaimsOfJwtsNestedInClaimsAndOfALongTokenInBoundedTime() {
        // #406 decisions (stage 2): a JWT's claims are redacted to decide whether it is secret-bearing, and a claim may
        // hold another JWT. Tokens nested in claims up to about 2 MiB, the innermost secret-bearing, and one 4 MiB token.
        String header = base64Url("{\"alg\":\"none\"}");
        String jwt = header + "." + base64Url("{\"client_secret\":\"FAKE-NESTED\"}") + ".sig";
        int levels = 1;
        while (jwt.length() < 2_000_000) {
            jwt = header + "." + base64Url("{\"sub\":\"x\",\"n\":{\"t\":[\"" + jwt + "\"]}}") + ".sig";
            levels++;
        }
        String nested = "x " + jwt + " y";
        String out = assertTimeoutPreemptively(Duration.ofSeconds(60), () -> Redactor.redact(nested));
        assertEquals("x [REDACTED] y", out, "levels " + levels);
        String longToken = "x " + header + "." + base64Url("{\"sub\":\"" + "a".repeat(3_000_000) + "\"}") + ".sig y";
        String kept = assertTimeoutPreemptively(Duration.ofSeconds(30), () -> Redactor.redact(longToken));
        assertTrue(kept.endsWith(".[REDACTED] y") && kept.length() > 4_000_000);
    }

    @Test
    void checksEveryTokenRunFromAnEyjWhateverFollowsItSegmentBySegment() {
        // #406 owner card (after automated review r4 on 8ff735c): a token is recognised by its run of token characters
        // from an eyJ at a word start, whatever punctuation ends it, and each segment is checked. Grid: shape x what
        // follows x context, with a secret claim generated at runtime; and harmless tokens keep header and payload.
        java.util.Random rnd = new java.util.Random();
        String secret = "FAKE-RUN-" + Long.toString(rnd.nextLong() & Long.MAX_VALUE, 36);
        String plainHeader = base64Url("{\"alg\":\"none\"}");
        String claimHeader = base64Url("{\"alg\":\"none\",\"api_key\":\"" + secret + "\"}");
        String harmless = base64Url("{\"sub\":\"user-" + rnd.nextInt(1000) + "\"}");
        String claim = base64Url("{\"sub\":\"x\",\"client_secret\":\"" + secret + "\"}");
        List<String> shapes = List.of(plainHeader + "." + claim + ".SIG", plainHeader + "." + claim + ".",
                plainHeader + "." + claim, claimHeader, claimHeader + "." + harmless + ".SIG", claimHeader + "." + harmless + ".",
                claimHeader + "." + harmless, plainHeader + "." + claim + ".SIG.more", "id-" + plainHeader + "." + claim + ".");
        List<String> follows = List.of("", ".", "..", "...", ",", ")", ".)", "\"", "'", "\\", " ", ";", ":", "!", "?", ".\n",
                "\\n", "]", "}", "&a=b", "=", ". Next");
        List<String> failures = new ArrayList<>();
        int cases = 0;
        for (String shape : shapes) {
            for (String after : follows) {
                String token = shape + after;
                for (String text : List.of("see " + token + " then", "see " + token, token,
                        JSON.writeValueAsString(Map.of("jwt", token)), "x " + JSON.writeValueAsString(Map.of("jwt", token)) + " y",
                        JSON.writeValueAsString(Map.of("body", JSON.writeValueAsString(Map.of("jwt", token)))),
                        "Authorization: Bearer " + token, "token=" + token + "&a=b")) {
                    cases++;
                    String out = Redactor.redact(text);
                    if (leaksAtAnyDecoding(out, secret)) {
                        failures.add(text + " => " + out);
                    }
                }
            }
        }
        assertEquals(List.of(), failures.subList(0, Math.min(5, failures.size())), failures.size() + " of grid texts kept a claim");
        assertTrue(cases > 1500, "grid size " + cases);
        for (String after : follows) {
            String text = "see " + plainHeader + "." + harmless + ".SIG" + after + " then";
            String out = Redactor.redact(text);
            assertTrue(out.contains(plainHeader + "." + harmless + ".") && !out.contains("SIG"), () -> text + " => " + out);
        }
    }

    @Test
    void checksClaimsNestedWithAnEscapeBetweenLevelsInLinearTime() {
        // #406 owner card (after automated review r4 on 8ff735c): tokens nested in claims with an escape between levels
        // were checked again by every pass, so the work grew with each level. One shared budget per call and a memo of
        // each segment's decision keep it linear; past the budget the token is masked.
        String header = base64Url("{\"alg\":\"none\"}");
        // A harmless innermost claim is the slow case: nothing is masked, so every pass reads the whole chain again.
        for (String innermost : List.of("{\"sub\":\"x\"}", "{\"client_secret\":\"FAKE-NEST\"}"))
        for (String escape : List.of("\\t", "\\n", "\\\\", "\\\"", "\\u0041")) {
            for (String end : List.of(".", "", ".SIG")) {
                String token = header + "." + base64Url(innermost) + end;
                int levels = 1;
                while (levels < 26) {
                    token = header + "." + base64Url("{\"n\":\"" + token + escape + "\"}") + end;
                    levels++;
                }
                String text = "x " + token + " y";
                String out = assertTimeoutPreemptively(Duration.ofSeconds(20), () -> Redactor.redact(text),
                        () -> "escape " + escape + ", end '" + end + "', " + text.length() + " chars");
                assertFalse(leaksAtAnyDecoding(out, "FAKE-NEST"), () -> escape + end);
            }
        }
    }

    @Test
    void judgesAClaimSecretBearingByTheSecretFieldRulesOverTheWholeCredentialValueDomain() {
        // #406 redesign (owner card after Codex security r2 on #408): a claim is secret-bearing when the secret-field
        // rules meet a sensitive value in it, whatever its bytes are. Only the exact forms the rules write (the mask, a
        // known scheme then the mask under an Authorization-style name, and null, which no rule rewrites) keep a token's
        // header and payload. Grid: value class (punctuation only, masking markers only, empty and whitespace, short
        // ordinary values, non-string values) x secret name class x nesting x token shape x where the claim sits x
        // context. Every value is built at runtime; the claim's segment must be absent from the output at any decoding.
        String m = Redactor.MASK;
        List<Object> values = new ArrayList<>();
        for (String punctuation : List.of(",", ":", "\"", "'", "{}", "[]", "}", "]", "\\", ",:", " , ", "\",\"", "-", ".", "!")) {
            values.add(punctuation);
        }
        for (String markers : List.of(m + m, m + " " + m, m + ",", m + ":", m + "\"", "\"" + m, m + "}", m + " ", " " + m,
                "[" + m + "]", "Bearer " + m + m, "Bearer " + m + " " + m, "Bearer  " + m, "bearer " + m + ",")) {
            values.add(markers);
        }
        for (String blank : List.of("", " ", "\t", "\n", "  \r\n ")) {
            values.add(blank);
        }
        values.add("x");
        values.add("Bearer x");
        values.add(0);
        values.add(true);
        values.add(Map.of());
        values.add(List.of());
        values.add(List.of(","));
        values.add(List.of(m, m));
        values.add(Map.of("v", ","));
        List<java.util.function.Function<Object, Map<String, Object>>> claims = List.of(
                v -> Map.of("client_secret", v), v -> Map.of("password", v), v -> Map.of("authorization", v),
                v -> Map.of("apiKey", v), v -> Map.of("kty", "oct", "k", v),
                v -> Map.of("ctx", Map.of("access_token", v)), v -> Map.of("list", List.of(Map.of("password", v))),
                v -> Map.of("body", JSON.writeValueAsString(Map.of("client_secret", v))),
                v -> Map.of("jwk", Map.of("kty", "RSA", "d", v)),
                // A token in a claim whose own claim holds the value, unsigned so no signature is masked in it: the
                // inner decision must reach the outer one through the memo.
                v -> Map.of("inner", base64Url("{\"alg\":\"none\"}") + "." + base64Url(JSON.writeValueAsString(Map.of("password", v))) + "."));
        String plainHeader = base64Url("{\"alg\":\"none\"}");
        String harmless = base64Url("{\"sub\":\"x\"}");
        List<String> failures = new ArrayList<>();
        int cases = 0;
        for (Object value : values) {
            for (var claim : claims) {
                Map<String, Object> claimSet = new java.util.LinkedHashMap<>();
                claimSet.put("sub", "x");
                claimSet.putAll(claim.apply(value));
                String segment = base64Url(JSON.writeValueAsString(claimSet));
                for (boolean inHeader : new boolean[] {false, true}) {
                    String head = inHeader ? segment : plainHeader;
                    String body = inHeader ? harmless : segment;
                    for (String jwt : List.of(head + "." + body + ".SIG", head + "." + body + ".", head + "." + body)) {
                        for (String text : List.of("see " + jwt + " then", JSON.writeValueAsString(Map.of("jwt", jwt)),
                                JSON.writeValueAsString(Map.of("body", "x " + jwt)))) {
                            cases++;
                            String out = Redactor.redact(text);
                            if (holdsAtAnyDecoding(out, segment)) {
                                failures.add(claimSet.keySet() + " value class " + values.indexOf(value)
                                        + (inHeader ? " in header" : " in payload"));
                            }
                        }
                    }
                }
            }
        }
        assertTrue(cases > 4000, "grid size " + cases);
        assertEquals(List.of(), failures.subList(0, Math.min(8, failures.size())),
                () -> failures.size() + " of " + values.size() * claims.size() * 18 + " grid texts kept a claim segment");
        // The exact forms the rules write keep the header and payload; the signature is masked.
        for (Map<String, ?> claimSet : List.<Map<String, ?>>of(Map.<String, Object>of("sub", "x", "password", m),
                Map.<String, Object>of("sub", "x", "authorization", "Bearer " + m), Map.of("sub", "x", "kty", "oct", "k", m),
                Map.<String, Object>of("sub", "x", "ctx", Map.of("client_secret", m)),
                new java.util.HashMap<>(java.util.Collections.singletonMap("password", null)),
                new java.util.HashMap<>(Map.of("kty", "oct", "x", "y", "k", "")) {{ put("k", null); }},
                Map.<String, Object>of("sub", "x", "authorization", List.of("Bearer " + m)))) {
            String segment = base64Url(JSON.writeValueAsString(claimSet));
            String text = "see " + plainHeader + "." + segment + ".SIG then";
            String out = Redactor.redact(text);
            assertTrue(out.contains(plainHeader + "." + segment + ".") && !out.contains("SIG"), () -> claimSet + " => " + out);
        }
    }

    @Test
    void judgesTheSettledAndFailedStartChecksByTheSecretFieldRulesOverTheSameValueDomain() {
        // #406 redesign: the settled check (a decoding of the output) and the vocabulary check after a failed start
        // decide by the same structural signal as the claim check, not by comparing text with punctuation and masks
        // dropped. A secret-named field at a depth only a decoding reads, or after a failed start, with a value of
        // punctuation, masking markers or whitespace, must not come back as it was written.
        String m = Redactor.MASK;
        List<String> values = List.of(",", ":", "{}", "[]", " , ", "-", m + m, m + " " + m, m + ",", m + ":", m + "}", " " + m,
                m + " ", "", " ", "Bearer " + m + m);
        List<String> failures = new ArrayList<>();
        int cases = 0;
        for (String v : values) {
            for (String name : List.of("password", "client_secret", "authorization")) {
                String field = JSON.writeValueAsString(Map.of(name, v));
                String inner = field.substring(1, field.length() - 1);
                // Two and three escape levels deep in prose and in a JSON value: only a decoding of the output reads it.
                String twice = JSON.writeValueAsString(JSON.writeValueAsString(inner));
                String thrice = JSON.writeValueAsString(twice);
                List<String> texts = List.of("note " + twice.substring(1, twice.length() - 1) + " end",
                        "note " + thrice.substring(1, thrice.length() - 1) + " end",
                        JSON.writeValueAsString(Map.of("note", "x " + thrice.substring(1, thrice.length() - 1))),
                        // After a failed start.
                        "he said {\"a\":1,, " + inner + " more", "he said [\"a\" " + inner + "] more");
                for (String text : texts) {
                    cases++;
                    String out = Redactor.redact(text);
                    if (holdsAtAnyDecoding(out, inner)) {
                        failures.add(name + " value class " + values.indexOf(v) + " text form " + texts.indexOf(text));
                    }
                }
            }
        }
        assertTrue(cases >= 240, "grid size " + cases);
        assertEquals(List.of(), failures.subList(0, Math.min(8, failures.size())), () -> failures.size() + " of " + 240 + " texts kept the field");
    }

    @Test
    void judgesTheWholeValueOfAHeaderLineOnlyADecodingShowsInStringsAndInTokenClaims() {
        // #406 redesign (Codex security r1 on #412): a header line that only a decoding of the output shows as a line is
        // judged over its whole value, unless a parser proves where its string ends. A value that is the written form
        // up to a quote, with more bytes after it on the line, is no written form, in a string or in a token claim,
        // whatever check reads it. Grid: header name x escape level x line spelling class x written-form prefix x
        // suffix class x context. Every input is built at runtime from parts; the suffix bytes must be absent from the
        // output at any decoding of its escapes and of its tokens.
        String m = Redactor.MASK;
        String marker = "FAKE-HDR-" + Long.toString(System.nanoTime() & Long.MAX_VALUE, 36);
        List<String> failures = new ArrayList<>();
        int cases = 0;
        Map<String, String> lines = new java.util.LinkedHashMap<>();
        for (String name : List.of("Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Auth-Token")) {
            for (int levels = 1; levels <= 2; levels++) {
                String below = "\\".repeat((1 << (levels - 1)) - 1);
                String unicode = below + "\\u00";
                String lineBreak = below + "\\n";
                String escapedQuote = "\\".repeat((1 << levels) - 1) + "\"";
                String spelled = name.charAt(0) + unicode + Integer.toHexString(name.charAt(1)) + name.substring(2);
                List<String[]> spellings = List.of(new String[] {spelled, escapedQuote},
                        new String[] {spelled, unicode + "22"}, new String[] {unicode + "20" + name, escapedQuote},
                        new String[] {name, below + "\""});
                List<String> suffixes = List.of(" " + marker, marker, "," + marker, " x=" + marker + "; y");
                for (int form = 0; form < spellings.size(); form++) {
                    String[] spelling = spellings.get(form);
                    for (String prefix : List.of(m, "Bearer " + m)) {
                        for (int suffix = 0; suffix < suffixes.size(); suffix++) {
                            lines.put(name + " level " + levels + " spelling " + form + " prefix " + prefix.length()
                                    + " suffix form " + suffix, "GET / HTTP/1.1" + lineBreak + spelling[0] + ": " + prefix
                                    + spelling[1] + suffixes.get(suffix));
                        }
                    }
                    // A quoted attribute, then another attribute holding the suffix.
                    lines.put(name + " level " + levels + " spelling " + form + " quoted attribute", "GET / HTTP/1.1"
                            + lineBreak + spelling[0] + ": a=" + spelling[1] + "v" + spelling[1] + "; s=" + marker);
                }
            }
        }
        String plainHeader = base64Url("{\"alg\":\"none\"}");
        for (var line : lines.entrySet()) {
            List<String> texts = new ArrayList<>(List.of("note " + line.getValue() + " end",
                    "he said {\"a\":1,, " + line.getValue(), "x {\"raw\":\"" + line.getValue() + "\"} y"));
            // The same line as the text of a token's claim: prose, and a claim holding it as a string.
            for (String claim : List.of(line.getValue(), "{\"note\":\"" + line.getValue() + "\"}")) {
                String jwt = plainHeader + "." + base64Url(claim) + ".";
                texts.add("see " + jwt + " then");
                texts.add(JSON.writeValueAsString(Map.of("jwt", jwt)));
            }
            for (int form = 0; form < texts.size(); form++) {
                cases++;
                if (leaksAtAnyDecoding(Redactor.redact(texts.get(form)), marker)) {
                    failures.add(line.getKey() + " text form " + form);
                }
            }
        }
        assertEquals(2520, cases, "grid size");
        assertEquals(List.of(), failures.subList(0, Math.min(8, failures.size())),
                () -> failures.size() + " of 2520 texts kept the bytes after a header line's written form");
        // A parser proves the end of a line in a JSON string: a header line there, its value the written form, keeps the
        // members after its string, in a text and in a token claim.
        for (String[] form : List.of(new String[] {"Authorization", m}, new String[] {"Authorization", "Bearer " + m},
                new String[] {"Cookie", m})) {
            String name = form[0];
            String json = JSON.writeValueAsString(Map.of("raw", "GET /\n" + name + ": " + form[1]));
            String text = "{\"note\":\"plain words\",\"echo\":" + JSON.writeValueAsString(json) + "}";
            assertEquals(text, Redactor.redact(text), () -> name + " written form in a string");
            String jwt = base64Url("{\"alg\":\"none\"}") + "." + base64Url(json) + ".";
            String inToken = "see " + jwt + " then";
            assertEquals(inToken, Redactor.redact(inToken), () -> name + " written form in a token claim");
        }
    }

    /** Whether {@code out} holds {@code part} at any decoding of its JSON escapes. */
    private static boolean holdsAtAnyDecoding(String out, String part) {
        String pass = out;
        for (int level = 0; pass != null && level <= JsonRedaction.MAX_KEY_LEVELS; level++, pass = JsonRedaction.unescaped(pass)) {
            if (pass.contains(part)) {
                return true;
            }
        }
        return false;
    }
}
