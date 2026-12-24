package io.github.dflippojr.payerworkbench.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.IntPredicate;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Masks credential material in strings and HTTP headers before they are stored,
 * shown or written to a report.
 *
 * <p>Covers {@code Bearer}, {@code Basic}, {@code Token} and {@code DPoP} credentials (a
 * {@code Bearer} one also URL-encoded, {@code Bearer%20} or {@code Bearer+}; the scheme's separator may be any
 * separator class character, such as a no-break space, read as a space, and after {@code Token} or {@code DPoP} any but
 * a line break), JWT signatures, over the whole base64 and base64url alphabet (the end of one may stay where the text
 * spells part of the token in escapes)
 * (the header and payload stay readable because their claims are useful for diagnosis, unless the rules meet a
 * sensitive value in a decoded claim ({@link #secretBearing}), when the token is masked whole), PEM
 * blocks and PGP private key blocks (whole, their armor header and footer too, in any letter case), the private members of a JWK ({@link #JWK_PRIVATE_MEMBERS}
 * of a JSON object with a {@code kty} member, also in JSON nested in JSON strings at any
 * depth), and the values of well-known secret fields such as {@code client_secret},
 * {@code access_token} and {@code private_key} in form and query bodies and in JSON (any
 * value, including an object such as a private JWK, also in JSON nested in JSON strings at any
 * depth and in JSON whose quotes are spelled {@code \\u0022}; see {@link #isSecretField(String)}; a form key also
 * spelled with percent escapes, {@code client%5Fsecret}), and the value of such a name used as a key in prose,
 * YAML-style or between single quotes ({@code client_secret: value}, {@link #PROSE_KEY}); where such a key ends a JSON
 * string or member name, its value is the next item of the list or the member's own ({@link #endsInAKey}). The value of a
 * credential header ({@link #isSensitiveHeader(String)}, such as {@code Cookie}) is
 * masked in a header map, in a {@code Name: value} line of free text and in a JSON field
 * of that name; in all three an {@code Authorization}-style value keeps its first word only if it is one of
 * {@link #AUTH_SCHEMES}. A JSON member name is read as JSON reads it, a {@code \\u} escape as the
 * character it spells ({@code "kt\\u0079"} is {@code kty}). It is a safety net, not a
 * guarantee: callers should still avoid passing secrets around in the first place.
 *
 * <p>Out of scope (#262): other schemes in free text, such as {@code Digest}, {@code Negotiate}, {@code HOBA},
 * {@code GNAP} or {@code OAuth} credentials ({@code Digest response=...}; an {@code Authorization} header or line is
 * still masked whole); a short all-letter token, with no digit or symbol, after a scheme or a secret key in prose,
 * which is read as a prose word ({@link #PROSE_WORD}) whatever it holds; URL-encoded separators
 * after any scheme but {@code Bearer}; JWK member names outside an object with a
 * {@code kty} member, so an ordinary field named {@code d} or {@code k} is kept (except in
 * text too tangled to find the JWKs in linear time, where every such name is masked); in a
 * name in embedded JSON, a {@code \\u} escape whose own {@code u} or hex digits the outer
 * string spells as escapes too.
 */
public final class Redactor {

    /** Replacement text for masked material. */
    public static final String MASK = "[REDACTED]";

    /** Where an armor header starts: its label follows, then {@link #ARMOR_DASHES}. */
    private static final String ARMOR_BEGIN = "-----BEGIN ";
    /** Where an armor footer starts: the label of the header it closes follows, then {@link #ARMOR_DASHES}. */
    private static final String ARMOR_END = "-----END ";
    private static final String ARMOR_DASHES = "-----";

    /**
     * {@code text} with the armor word and label of every armor line in capitals, the one spelling the armor rules
     * read: a header or footer in any letter case ({@code -----begin private key-----}, {@code -----Begin Private
     * Key-----}) is the same armor in capitals. Only ASCII letters change, so the copy has the text's length and every
     * index in it is the same index in the text: masks found in it are applied to the text as it came. At every
     * {@code -----} the word after it is compared ignoring case, and only the run of label characters after a word is
     * read, so the text is read in linear time.
     */
    static String armorInCapitals(String text) {
        char[] out = null;
        for (int at = text.indexOf(ARMOR_DASHES); at >= 0; at = text.indexOf(ARMOR_DASHES, at + 1)) {
            int word = at + ARMOR_DASHES.length();
            int length = text.regionMatches(true, word, "BEGIN ", 0, 6) ? 6
                    : text.regionMatches(true, word, "END ", 0, 4) ? 4 : 0;
            if (length == 0) {
                continue;
            }
            int end = word + length;
            while (end < text.length() && (isArmorLabelChar(text.charAt(end))
                    || text.charAt(end) >= 'a' && text.charAt(end) <= 'z')) {
                end++;
            }
            for (int i = word; i < end; i++) {
                char c = text.charAt(i);
                if (c >= 'a' && c <= 'z') {
                    out = out == null ? text.toCharArray() : out;
                    out[i] = (char) (c - 'a' + 'A');
                }
            }
        }
        return out == null ? text : new String(out);
    }

    /**
     * Whether {@code text} holds the armor word {@code -----BEGIN} in any letter case, whatever follows it: a space, any
     * other character or the end of the text. Fail closed: wider than the armor rules, which read a header only before
     * its space. The letters are compared as {@link String#regionMatches(boolean, int, String, int, int)} compares them,
     * which also reads U+0130 and U+0131 as {@code I}; the replay check reads the same letters.
     */
    static boolean holdsArmorWord(String text) {
        for (int at = text.indexOf(ARMOR_DASHES); at >= 0; at = text.indexOf(ARMOR_DASHES, at + 1)) {
            if (text.regionMatches(true, at + ARMOR_DASHES.length(), "BEGIN", 0, 5)) {
                return true;
            }
        }
        return false;
    }

    /**
     * A private key header, PEM or PGP ({@code PRIVATE KEY BLOCK}), not already masked. One that is in no
     * {@link #keyBlocks} block has no matching footer (a truncated paste) and is masked to the end of the text.
     */
    private static final Pattern UNTERMINATED_PEM_KEY = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----(?!\\s*" + Pattern.quote(MASK) + ")");

    /**
     * Any armor header, of any label or none, as the replay scanner reads one: the Redactor writes none, so one left
     * after the blocks are masked (a header with no footer that opens no private key, or one already followed by the
     * mask) is masked itself.
     */
    private static final Pattern ARMOR_HEADER = Pattern.compile("-----BEGIN [A-Z0-9 ]*-----");

    /**
     * Where a word starts: a word boundary, or right after a JSON escape such as {@code \n}, which
     * leaves a letter in front of the word in text quoted inside a JSON string.
     */
    private static final String WORD_START = "(?:\\b|(?<=\\\\[nrtbf]))";

    /**
     * A JSON escape of a token68 character, also escaped again: {@code \/}, or a {@code \}{@code uXXXX}
     * escape of a letter, digit or one of {@code -._~+/=}. Serializers write these inside a token
     * ({@code System.Text.Json} escapes {@code +}, Gson {@code =}, PHP {@code /}).
     */
    private static final String ESCAPED_TOKEN_CHAR =
            "\\\\++(?:/|u00(?:2[BDEF]|3[0-9D]|[46][1-9A-F]|[57][0-9A]|5F|7E))";

    /**
     * A JSON escape of any whitespace {@code \s} matches (space, tab, line feed, vertical tab, form feed, carriage
     * return), also escaped again: {@code \t}, {@code \n}, {@code \f}, {@code \r} or a {@code \}{@code uXXXX} escape
     * ({@code 0020}, {@code 0009} to {@code 000D}, either case). After a scheme it is the whitespace it stands for, as
     * {@link #ESCAPED_TOKEN_CHAR} is the character it stands for, so a serializer that writes
     * {@code Bearer<tab><token>} as {@code Bearer\t<token>} does not hide the token (#212).
     */
    private static final String ESCAPED_WHITESPACE = "\\\\++(?:[nrtf]|u00(?:20|0[9A-D]))";

    /** {@link #ESCAPED_WHITESPACE} of a space or tab only. */
    private static final String ESCAPED_SPACE_OR_TAB = "\\\\++(?:t|u00(?:20|09))";

    /**
     * A separator after a scheme that is an ordinary word too ({@code Token}, {@code DPoP}): any of
     * {@link #SEPARATOR_CHARACTERS} but a line break ({@code \\R}), so a no-break space, any other Unicode space, a
     * format or a control character separates a credential from its scheme as a space does.
     */
    private static final String SCHEME_SPACE = "[" + Redactor.SEPARATOR_CHARACTERS + "&&[^\\n\\x0B\\f\\r\\u0085\\u2028\\u2029]]";

    /**
     * A scheme (group 1), its token68 part (group 2, which may be URL-encoded) and anything else up to
     * the next whitespace, quote, comma, semicolon or backslash (group 3), so a {@code token:suffix} is
     * masked whole. After {@code Bearer} the space may be URL-encoded too ({@code Bearer%20},
     * {@code Bearer+}), also right after another escape ({@code %3A%20Bearer%20}), and after {@code Bearer} and
     * {@code Basic} it is any of {@link #SEPARATOR_CHARACTERS}. After {@code Token}
     * and {@code DPoP}, ordinary words, only {@link #SCHEME_SPACE} is: a word on the next line
     * ({@code a bearer token}, then a JWT) is not their credential. The whitespace may be written as a JSON
     * escape ({@link #ESCAPED_WHITESPACE}, after {@code Token} and {@code DPoP} {@link #ESCAPED_SPACE_OR_TAB}),
     * read in place, not decoded first. Both parts read a
     * JSON escape of a token character ({@link #ESCAPED_TOKEN_CHAR}) as the character it stands for,
     * so a token quoted by a serializer that escapes some of its characters
     * ({@code tok\/en}, {@code tok}{@code \}{@code u002Ben}) is masked whole too. Case-insensitive, so
     * the escapes' hex digits may be either case. Possessive quantifiers, as in {@link #JSON_FIELD}.
     */
    private static final Pattern AUTH_SCHEME = Pattern.compile(
            "(?i)(?:" + WORD_START + "|(?<=%[0-9A-F]{2})(?=Bearer))(Bearer|Basic|Token|DPoP)"
                    + "(?:(?:" + SCHEME_SPACE + "|" + ESCAPED_SPACE_OR_TAB + ")++|(?<=Bearer|Basic)(?:["
                    + Redactor.SEPARATOR_CHARACTERS + "]|" + ESCAPED_WHITESPACE + ")++"
                    + "|(?<=Bearer)(?:%20|\\+))(?!(?:realm|error|error_description|scope)\\s*=\\s*[^\\s,])"
                    + "((?:[A-Za-z0-9\\-._~+/%]++|" + ESCAPED_TOKEN_CHAR + ")++=*)"
                    + "((?:[^\\s\"',;\\\\]++|" + ESCAPED_TOKEN_CHAR + ")*+)");

    /** Short all-letter words after a scheme are prose ("missing bearer token."), not credentials. */
    private static final Pattern PROSE_WORD = Pattern.compile("[A-Za-z]{1,15}[.)]*");

    /**
     * A run of token characters and dots, the unit a JWT is read from (#406 owner card after automated review r4):
     * possessive, so each character is read once, and maximal, so the punctuation that ends it never decides whether
     * it is read. Only a run with an {@code eyJ} at a word start ({@link #JWT_HEADER}) is a token. The run holds no
     * {@code +}, {@code /} or {@code =}, or a URL's path and query would read as a token's header and payload; a
     * signature, which may hold them, is read on past the run's end ({@link #endOfSignature}).
     */
    private static final Pattern TOKEN_RUN = Pattern.compile("(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]++");

    /**
     * Where a token's header starts in a {@link #TOKEN_RUN}: its first {@code eyJ} at a word start (#310: the first one
     * only, so {@code eyJ-eyJ-eyJ-...} stays linear). Whatever comes before it in the run goes back unchanged.
     */
    private static final Pattern JWT_HEADER = Pattern.compile(WORD_START + "eyJ");

    /**
     * The rest of a signature behind its {@link #TOKEN_RUN}: base64url characters and {@code +}, {@code /} and
     * {@code =}, the last three also as a JSON escape at any depth of backslashes ({@code \\/}, or a {@code \}{@code uXXXX}
     * escape in either hex case). No other escape is read, and a dot ends the signature. Possessive, so each character
     * is read once.
     */
    private static final Pattern SIGNATURE_TAIL = Pattern.compile(
            "(?:[A-Za-z0-9_+/=-]++|\\\\++(?:/|u00(?:2[BbFf]|3[Dd])))*+");

    /**
     * An {@code eyJ} right behind a signature symbol spelled as a {@code \}{@code uXXXX} escape: a word start once the escape
     * is decoded, but not in the text as written, where the escape's last hex digit stands before it.
     */
    private static final Pattern ESCAPED_TOKEN_START = Pattern.compile("\\\\u00(?:2[BbFf]|3[Dd])eyJ");

    /** The claim checks of the outermost call on this thread ({@link TokenChecks}), or null outside one. */
    private static final ThreadLocal<TokenChecks> TOKEN_CHECKS = new ThreadLocal<>();

    /** The pass this thread is in ({@link #inPasses}), or null outside one. */
    private static final ThreadLocal<Pass> PASS = new ThreadLocal<>();

    /**
     * JSON field names whose values are always masked, lower case without {@code _} and {@code -}
     * (see {@link #isSecretField(String)}).
     */
    static final Set<String> SECRET_FIELDS = Set.of(
            "clientsecret", "accesstoken", "refreshtoken", "idtoken", "password", "apikey", "privatekey",
            "secret", "clientassertion", "assertion");

    /**
     * The private members of a JWK (RFC 7518 section 6: the RSA private key and other primes, the EC and
     * OKP private key, the symmetric key), masked only in a JSON object that has a {@code kty} member,
     * where {@link #isSecretField(String)} does not apply: elsewhere these are ordinary short names.
     */
    static final Set<String> JWK_PRIVATE_MEMBERS = Set.of("d", "p", "q", "dp", "dq", "qi", "oth", "k");

    /** A literal backslash, as a regex. */
    private static final String BACKSLASH = "\\\\";

    /** KELVIN SIGN, which Unicode case folding reads as {@code k}. */
    static final char KELVIN = '\u212A';

    /** LATIN SMALL LETTER LONG S, which Unicode case folding reads as {@code s}. */
    static final char LONG_S = '\u017F';

    /**
     * The letters a name is spelled with, as the body of a regex character class: the ASCII ones, and {@link #KELVIN} and
     * {@link #LONG_S}, the only other characters that fold to one ({@code ProseRedactionTest} scans the code space).
     */
    private static final String NAME_LETTERS = "A-Za-z" + KELVIN + LONG_S;

    /**
     * The name {@code name} folds to: the one spelling a secret name is compared in, wherever it stands. {@link #spelling}
     * is the same fold for the patterns that spell a secret name out.
     */
    static String folded(String name) {
        return name.toLowerCase(Locale.ROOT).replace(LONG_S, 's');
    }

    /**
     * {@code lower}, a secret name in lower-case ASCII, as a regex for every spelling that folds to it ({@link #folded})
     * under a case-insensitive ASCII match: each {@code k} also as {@link #KELVIN}, each {@code s} also as {@link #LONG_S}.
     */
    static String spelling(String lower) {
        return lower.replace("k", "[k" + KELVIN + "]").replace("s", "[s" + LONG_S + "]");
    }

    /**
     * A JSON member name: {@link #NAME_LETTERS}, {@code _} and {@code -}, and the {@code \\u} escape of any character, as JSON may
     * spell one ({@code "kt\\u0079"} is {@code kty}). {@link #decodeName} gives the name the escapes spell, which is
     * the one compared. It has no length bound: the names {@link #isSecretField} accepts have separators in any number,
     * plain or escaped, so no bound may stop a name the tree would read. Each repetition is a run of letters and
     * separators or one escape, possessive, so a long name neither backtracks nor recurses per character.
     */
    private static final String NAME = "(?:[" + NAME_LETTERS + "_-]++|" + BACKSLASH + "u[0-9A-Fa-f]{4})++";

    /**
     * {@link #NAME} in JSON embedded in a JSON string: an inner escape's backslash is escaped ({@code \\\\u0064}),
     * or the outer string spells the character itself ({@code \\u0064}).
     */
    private static final String EMBEDDED_NAME = "(?:[" + NAME_LETTERS + "_-]++|" + BACKSLASH + "{1,2}u[0-9A-Fa-f]{4})++";

    /** A {@code \\u} escape in a name matched with {@link #NAME} or {@link #EMBEDDED_NAME}. */
    private static final Pattern NAME_ESCAPE = Pattern.compile(BACKSLASH + "++u([0-9A-Fa-f]{4})");

    /** A unicode escape, from its backslash: {@code u} and four hex digits, either case. */
    private static final Pattern UNICODE_ESCAPE = Pattern.compile(BACKSLASH + "u([0-9A-Fa-f]{4})");

    /** The {@code kty} member name, each letter also as a {@code \\u} escape; it starts at the opening quote. */
    private static final Pattern KTY_NAME = Pattern.compile("\"" + spelled("kty", false) + "\"");

    /** A JSON number, {@code true} or {@code false}: a secret-named field holding one is masked too. */
    private static final String JSON_SCALAR = "-?+\\d[\\d.eE+-]*+|true\\b|false\\b";

    /**
     * The characters that read as whitespace between a member's name and its colon, as the body of a regex character
     * class (#368): every character {@link Character#isWhitespace} or {@link Character#isSpaceChar} accepts,
     * {@code U+0085}, every Unicode format character and every control character ({@code \\p{Cc}}). A space is one of
     * them, and each of the others is read as a space is there.
     */
    static final String SEPARATOR_CHARACTERS = "\\s\\p{Z}\\p{Cf}\\p{Cc}";

    /** Whitespace between a member's name and its colon: any of {@link #SEPARATOR_CHARACTERS}. */
    private static final String KEY_SPACE = "[" + SEPARATOR_CHARACTERS + "]*+";

    /** The {@code kty} member that makes a JSON object a JWK; it starts at the name's opening quote. */
    private static final Pattern JWK_TYPE = Pattern.compile(KTY_NAME.pattern() + KEY_SPACE + ":");

    /**
     * A JSON field and its string or scalar value; group 1 is the name, checked with
     * {@link #isSecretKey(String)}, and group 3 the string's content. A string cut off by the end of
     * the text (a body truncated at the size limit) counts too, also when the cut leaves half an
     * escape: a lone backslash at the end, or before the line break that starts a note appended to the
     * cut body. Possessive quantifiers: a plain alternation recurses per character and overflows on
     * long values.
     */
    private static final Pattern JSON_FIELD = Pattern.compile(
            "\"(" + NAME + ")\"(" + KEY_SPACE + ":\\s*)(?:\"((?:[^\"\\\\]++|\\\\.)*+)(?:\"|\\\\?+(?=\\R|\\z))|"
                    + JSON_SCALAR + ")");

    /** Any character but a quote or backslash, as a regex. */
    private static final String PLAIN = "[^\"\\\\]";

    /** Whitespace in JSON embedded in a JSON string, where a line break or tab is escaped. */
    private static final String EMBEDDED_SPACE = "(?:\\s|" + BACKSLASH + "[nrt])*+";

    /** {@link #EMBEDDED_SPACE} between a member's name and its colon, with any of {@link #SEPARATOR_CHARACTERS}. */
    private static final String EMBEDDED_KEY_SPACE = "(?:[" + SEPARATOR_CHARACTERS + "]|" + BACKSLASH + "[nrt])*+";

    /**
     * The same inside JSON that is itself embedded in a JSON string ({@code {\"key\": \"value\"}}),
     * where the inner string's own escapes are escaped again: an inner {@code \\} is four backslashes
     * and an inner {@code \"} three and a quote. A string cut off by the end of the text counts too,
     * and so does one cut off by the end of the outer string (an unescaped quote): embedded JSON that
     * was truncated before it was quoted. Either cut may leave up to three backslashes of an escape,
     * and a cut at the end of the text may be followed by a line break, as in {@link #JSON_FIELD}. The outer
     * string may spell the closing quote {@code \\u0022}.
     */
    private static final Pattern EMBEDDED_JSON_FIELD = Pattern.compile(
            BACKSLASH + "\"(" + EMBEDDED_NAME + ")" + BACKSLASH + "\"(" + EMBEDDED_KEY_SPACE + ":" + EMBEDDED_SPACE
                    + ")(?:"
                    + BACKSLASH + "\"((?:" + PLAIN + "++"
                    + "|" + BACKSLASH.repeat(4) + "|" + BACKSLASH.repeat(3) + "\"|" + BACKSLASH.repeat(2) + PLAIN
                    + "|" + BACKSLASH + "(?!u0022)" + PLAIN + ")*+)(?:" + BACKSLASH + "(?:\"|u0022)|(?:" + BACKSLASH
                    + "){0,3}+(?=\"|\\R|\\z))|"
                    + JSON_SCALAR + ")");

    /** A JSON field whose value is an object or array; group 1 is the name. */
    private static final Pattern JSON_FIELD_STRUCTURE = Pattern.compile(
            "\"(" + NAME + ")\"" + KEY_SPACE + ":\\s*(?=[{\\[])");

    /** The same inside JSON embedded in a JSON string. */
    private static final Pattern EMBEDDED_JSON_FIELD_STRUCTURE = Pattern.compile(
            BACKSLASH + "\"(" + EMBEDDED_NAME + ")" + BACKSLASH + "\"" + EMBEDDED_KEY_SPACE + ":" + EMBEDDED_SPACE
                    + "(?=[{\\[])");

    /**
     * What separates a member's name from its value where the text rules fail closed: a colon behind any
     * {@link #EMBEDDED_KEY_SPACE}, or any number of escaped ones, at any depth of backslashes, with or without a plain one
     * behind them. Each step starts on another character and is possessive, so a long run is read a fixed number of times.
     */
    private static final String LOOSE_COLON = "(?:(?:" + EMBEDDED_KEY_SPACE + BACKSLASH + "++:)++(?:" + EMBEDDED_KEY_SPACE
            + ":)?+|" + EMBEDDED_KEY_SPACE + ":)";

    /**
     * A JSON member name and what separates it from its value ({@link #LOOSE_COLON}); group 1 is the name. The separator
     * may be escaped, so a name in text copied from inside a JSON string reads too.
     */
    private static final Pattern FIELD_NAME = Pattern.compile("\"(" + NAME + ")\"" + LOOSE_COLON);

    /** The same inside JSON embedded in a JSON string, as {@link #EMBEDDED_JSON_FIELD} starts; it starts at the backslash. */
    private static final Pattern EMBEDDED_FIELD_NAME = Pattern.compile(
            BACKSLASH + "\"(" + EMBEDDED_NAME + ")" + BACKSLASH + "\"" + LOOSE_COLON);

    /** {@link #KTY_NAME} inside JSON embedded in a JSON string; it starts at the backslash. */
    private static final Pattern EMBEDDED_KTY_NAME = Pattern.compile(
            BACKSLASH + "\"" + spelled("kty", true) + BACKSLASH + "\"");

    /** {@link #JWK_TYPE} inside JSON embedded in a JSON string; it starts at the backslash. */
    private static final Pattern EMBEDDED_JWK_TYPE = Pattern.compile(EMBEDDED_KTY_NAME.pattern() + EMBEDDED_KEY_SPACE + ":");

    /** The name of a {@link #JWK_PRIVATE_MEMBERS} field, each letter also as a {@code \\u} escape, through its colon. */
    private static final Pattern JWK_PRIVATE_NAME = Pattern.compile("\"" + privateNames(false) + "\"" + KEY_SPACE + ":");

    /** Whitespace in JSON embedded in a JSON string ({@link #EMBEDDED_SPACE}), as a pattern of its own. */
    private static final Pattern SPACE_RUN = Pattern.compile(EMBEDDED_SPACE);

    /** {@link #JWK_PRIVATE_NAME} inside JSON embedded in a JSON string; it starts at the backslash. */
    private static final Pattern EMBEDDED_JWK_PRIVATE_NAME = Pattern.compile(
            BACKSLASH + "\"" + privateNames(true) + BACKSLASH + "\"" + EMBEDDED_KEY_SPACE + ":");

    /** Header names whose values are always masked, lower case (see {@link #isSensitiveHeader(String)}). */
    static final Set<String> SENSITIVE_HEADERS = Set.of(
            "authorization", "proxy-authorization", "cookie", "set-cookie",
            "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "x-client-secret");

    /**
     * The name of a credential header line, {@code Name: value}, and its colon: group 2 of
     * {@link #HEADER_LINE} and {@link #ESCAPED_HEADER_LINE} is the name, any {@link #SENSITIVE_HEADERS}
     * name in any case (only the name ignores case), and group 1 everything from where the line starts
     * to the value. A line starts at the start of the text or after a line break (also an escaped one
     * in a JSON string), and may be indented; a header name anywhere else ({@code see the Cookie:
     * header docs}) is prose. The names are letters and {@code -} only.
     */
    private static final String HEADER_NAME = "((?i:" + spelling(String.join("|", SENSITIVE_HEADERS)) + ")):";

    /**
     * A header line in plain text. The value (group 3) runs to the end of the line ({@code ;} and {@code =} are
     * part of a cookie), or to a backslash that starts a JSON {@code \n} or {@code \r} escape, as in
     * {@link #FORM_SECRET}.
     */
    private static final Pattern HEADER_LINE = Pattern.compile("(?m)^([ \\t]*+" + HEADER_NAME + "[ \\t]*+)"
            + "((?:[^\\r\\n\\\\]++|" + BACKSLASH.repeat(2) + "|" + BACKSLASH + "(?![nr]))*+)");

    /** Spaces and tabs, also tabs escaped in a JSON string at any depth. */
    private static final String ESCAPED_SPACE = "(?:[ \\t]|" + BACKSLASH + "++t)*+";

    /**
     * The start of a header line quoted inside a JSON string, after an escaped line break; its indent
     * and the space after the colon may be escaped tabs too. Its value ends where
     * {@link #endOfEscapedLine} says.
     */
    private static final Pattern ESCAPED_HEADER_LINE = Pattern.compile("(?<=" + BACKSLASH + "[nr])("
            + ESCAPED_SPACE + HEADER_NAME + ESCAPED_SPACE + ")");

    /**
     * The first word of an {@code Authorization}-style value (an RFC 9110 token, group 1) and more after it;
     * it is kept only if it is one of {@link #AUTH_SCHEMES}.
     */
    private static final Pattern SCHEME = Pattern.compile(
            "[ \\t]*+([A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*+)[ \\t]++\\S");

    /**
     * Authentication schemes an {@code Authorization}-style value keeps in front of the mask, lower case:
     * the IANA HTTP Authentication Scheme Registry, and {@code Token}, {@code NTLM} and
     * {@code AWS4-HMAC-SHA256}. Any other first word may be the credential itself.
     */
    private static final Set<String> AUTH_SCHEMES = Set.of(
            "basic", "bearer", "concealed", "digest", "dpop", "gnap", "hoba", "mutual", "negotiate", "oauth",
            "privatetoken", "scram-sha-1", "scram-sha-256", "vapid", "token", "ntlm", "aws4-hmac-sha256");

    /**
     * Every {@link #SECRET_FIELDS} name as a key in text: any number of {@code _} or {@code -} may come
     * before, after or between its letters, and each letter is any that folds to it ({@link #spelling}). That is the
     * normalization {@link #isSecretField(String)} applies, so {@code client_secret}, {@code clientSecret} and
     * {@code client-secret} all match {@code clientsecret}. The names are lower-case letters only.
     */
    static final String SECRET_KEYS = "[_-]*+(?:" + SECRET_FIELDS.stream()
            .map(name -> spelling(String.join("[_-]*+", name.split(""))))
            .collect(Collectors.joining("|")) + ")[_-]*+";

    /**
     * Where the word that is a form key starts: {@link #WORD_START}, which knows ASCII letters only, or before a
     * {@link #LONG_S} where an {@code s} in its place would start a word.
     */
    private static final String KEY_START = "(?:\\b(?!" + LONG_S + ")|(?<=\\\\[nrtbf])|(?<![A-Za-z0-9_])(?=" + LONG_S + "))";

    /**
     * A key starts at a word start ({@link #KEY_START}) anywhere in the separators before its letters, but is matched
     * from the first of them, so a long run of separators is read once, not once from each of its characters; the key
     * and its separators are kept as they are either way.
     * A form secret runs to the next {@code &}, whitespace or quote, or to a backslash that starts a
     * JSON escape ({@code \n}, {@code \"}) in a form body quoted inside JSON. Any other backslash,
     * an escaped one ({@code \\}) included, is part of the value.
     */
    private static final Pattern FORM_SECRET = Pattern.compile(
            "(?i)(?<![_-])(?=[_-]*?" + KEY_START + ")(" + SECRET_KEYS + ")=(?:[^&\\s\"\\\\]++|" + BACKSLASH.repeat(2) + "|"
                    + BACKSLASH + "(?![nrtbf\"]))*+");

    /**
     * A run of the characters a form or query key may be spelled with: letters, {@code _}, {@code -} and percent escapes.
     * A run that holds an escape and that an equals sign follows ends in a key if a part of it spells one
     * ({@link #encodedKeyStart}). Possessive, so each run is read once.
     */
    static final Pattern ENCODED_KEY_RUN = Pattern.compile("(?:[" + NAME_LETTERS + "_-]++|%[0-9A-Fa-f]{2})++");

    /** The value of a form secret, as {@link #FORM_SECRET} reads it after the equals sign. */
    private static final Pattern FORM_VALUE = Pattern.compile("(?:[^&\\s\"\\\\]++|" + BACKSLASH.repeat(2) + "|"
            + BACKSLASH + "(?![nrtbf\"]))*+");

    /**
     * A secret field name used as a key in prose, YAML-style ({@code client_secret: value}) or between single quotes
     * ({@code 'client_secret': 'value'}), with no JSON quoting: an optional single quote (group 1), the name as
     * {@link #SECRET_KEYS} reads one (group 2), the same quote, any of {@link #SEPARATOR_CHARACTERS} and the colon,
     * and the separator class characters after it but a carriage return or line feed (group 3); its value follows, to
     * {@link #proseValueEnd}. The key starts where a word does, and not inside a longer name. A name between double
     * quotes is a JSON member's ({@link #JSON_FIELD}).
     */
    private static final Pattern PROSE_KEY = Pattern.compile("(?i)(?:(?<![A-Za-z0-9\u212A_-])|(?<=\\\\[nrtbf]))('?+)("
            + SECRET_KEYS + ")\\1" + KEY_SPACE + ":([" + SEPARATOR_CHARACTERS + "&&[^\\r\\n]]*+)");

    /** A run of spaces and tabs, where the words of a value in prose split. */
    private static final Pattern SPACES = Pattern.compile("[ \\t]++");

    /** What stands between the strings of JSON: brackets, commas, colons and whitespace. */
    private static final Pattern JSON_PUNCTUATION = Pattern.compile("[\\]}\\[{,:\\s]*+");

    /**
     * The mask, alone or between a pair of quotes, before the end or a terminator (any of {@link #SEPARATOR_CHARACTERS},
     * a quote, a comma, a semicolon, a closing bracket or a backslash): a prose key's value that is already masked. Only
     * the match itself is the masked value; what follows it is read again.
     */
    private static final Pattern QUOTED_MASK = Pattern.compile("([\"']?+)" + Pattern.quote(MASK)
            + "\\1(?=\\z|[" + SEPARATOR_CHARACTERS + "\"',;)\\]}\\\\])");

    /**
     * Every pattern of the text rules that reads a member, key or header name, for the tests that pin how its work grows
     * with the length of a name.
     */
    static final List<Pattern> NAME_PATTERNS = List.of(JSON_FIELD, EMBEDDED_JSON_FIELD, JSON_FIELD_STRUCTURE,
            EMBEDDED_JSON_FIELD_STRUCTURE, FIELD_NAME, EMBEDDED_FIELD_NAME, HEADER_LINE, ESCAPED_HEADER_LINE, FORM_SECRET,
            ENCODED_KEY_RUN, PROSE_KEY);

    private Redactor() {
    }

    /**
     * {@code name} (lower-case letters) as a regex for a JSON member name: each letter as it is, or as
     * its {@code \\u} escape in either hex case, its backslash as in {@link #NAME} or, if
     * {@code embedded}, {@link #EMBEDDED_NAME}.
     */
    private static String spelled(String name, boolean embedded) {
        String escape = embedded ? BACKSLASH + "{1,2}u00" : BACKSLASH + "u00";
        return name.chars()
                .mapToObj(c -> "(?:" + (char) c + "|" + escape + "(?i:" + Integer.toHexString(c) + "))")
                .collect(Collectors.joining());
    }

    /** The {@link #JWK_PRIVATE_MEMBERS} names, {@link #spelled} as in JSON, as a regex alternation. */
    private static String privateNames(boolean embedded) {
        return JWK_PRIVATE_MEMBERS.stream().map(name -> spelled(name, embedded)).collect(Collectors.joining("|", "(?:", ")"));
    }

    /**
     * The member name a name matched with {@link #NAME} or {@link #EMBEDDED_NAME} spells, each
     * {@code \\u} escape decoded: the name JSON reads, so {@code "\\u0064"} is {@code d}.
     */
    static String decodeName(String name) {
        if (name.indexOf('\\') < 0) {
            return name;
        }
        return NAME_ESCAPE.matcher(name).replaceAll(m ->
                Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1), 16))));
    }

    /** A private key header, PEM or PGP; group 1 is its label, which the matching footer repeats. */
    private static final Pattern PRIVATE_KEY_HEADER = Pattern.compile("-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----");

    /** The footer that closes a {@link #PRIVATE_KEY_HEADER} of the same label (group 1). */
    private static final Pattern PRIVATE_KEY_FOOTER = Pattern.compile("-----END ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----");

    /**
     * The number of places in {@code spelled} where a private key header ({@link #PRIVATE_KEY_HEADER}, in any letter case:
     * {@link #armorInCapitals}) starts, counted at
     * every {@code -----BEGIN } however the headers overlap, so a header whose closing dashes open another is counted
     * too (#389). Linear in the text: the label after each start is a run of label characters, and no two runs share
     * a character.
     */
    static int privateKeyHeaderStarts(String spelled) {
        String text = armorInCapitals(spelled);
        int count = 0;
        Matcher header = PRIVATE_KEY_HEADER.matcher(text);
        for (int at = text.indexOf(ARMOR_BEGIN); at >= 0; at = text.indexOf(ARMOR_BEGIN, at + 1)) {
            if (header.region(at, text.length()).lookingAt()) {
                count++;
            }
        }
        return count;
    }

    /**
     * Whether a string in {@code spelled} opens a private key block it does not close: the one open-key predicate of the
     * structural path and its entry check (#389), its armor read in any letter case ({@link #armorInCapitals}) as
     * {@code text}. {@code text} is read in pieces split at each quote, and a private key
     * header ({@link #PRIVATE_KEY_HEADER}) is open unless a footer of its own label ({@link #PRIVATE_KEY_FOOTER}) comes
     * after it in the same piece. Headers are found at every {@code -----BEGIN }, however they overlap, so a header
     * whose closing dashes open another is not hidden by the one before it.
     *
     * <p>A decoded JSON string holds no quote unless JSON held in it does, so for one string's text this is that
     * string's own block check, and for JSON held in it, or a decoding of a whole text at level {@code k}, it is the
     * check of each string at every level up to {@code k}, whose quotes bound it. In one string, the key material of an
     * open block may be in the strings after it, which the structural path reads one at a time ({@link JsonRedaction}),
     * so the whole text is masked.
     *
     * <p>Linear in the text: each piece that holds a header is read once for its footers and once for its headers, and
     * pieces that hold none are only skipped.
     */
    static boolean opensAnUnterminatedKey(String spelled) {
        String text = armorInCapitals(spelled);
        if (!text.contains(ARMOR_BEGIN)) {
            return false;
        }
        // Each piece's footer labels, by their last footer, found in one pass and kept in a trie (#396): a label is
        // added and found in time linear in its length, with no hash of it taken, so the work stays linear however the
        // labels are chosen.
        ArmorLabels labels = null;
        int pieceEnd = -1;
        Matcher header = PRIVATE_KEY_HEADER.matcher(text);
        for (int at = text.indexOf(ARMOR_BEGIN); at >= 0; at = text.indexOf(ARMOR_BEGIN, at + 1)) {
            if (at > pieceEnd) {
                // The first header start in a new piece: index that piece's footers alone.
                int pieceStart = text.lastIndexOf('"', at) + 1;
                int quote = text.indexOf('"', at);
                pieceEnd = quote < 0 ? text.length() : quote;
                labels = new ArmorLabels();
                Matcher footer = PRIVATE_KEY_FOOTER.matcher(text).region(pieceStart, pieceEnd);
                while (footer.find()) {
                    labels.last.set(labels.add(text, footer.start(1), footer.end(1)), footer.start());
                }
            }
            if (!header.region(at, pieceEnd).lookingAt()) {
                continue;
            }
            int node = labels.find(text, header.start(1), header.end(1));
            if (node < 0 || labels.last.get(node) < header.end()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code text} with credential material masked, or {@code null} if
     * {@code text} is {@code null}.
     *
     * <p>Text that is one JSON object, array or string is read with a JSON parser, redacted on the tree and written
     * back with canonical escape spellings ({@link JsonRedaction}, #377); its whitespace, member order and numbers are
     * kept. JSON that path will not read (names that repeat in one object, nesting deeper than
     * {@link JsonRedaction#MAX_DEPTH}) is masked whole, and so is the text when anything on that path fails. In any other
     * text each embedded JSON value is read the same way and spliced back, a JSON-looking start that does not read masks
     * to the end when secret vocabulary follows, and the text rules read only the rest ({@link ProseRedaction}, #406).
     * First, a text in which a decoding of its JSON escapes, at any depth, shows a private key header the text does not
     * spell plainly ({@link JsonRedaction#hidesAKey}) is masked whole; last, an output any decoding of whose escapes
     * still holds a value the text rules meet as sensitive ({@link ProseRedaction#settled}) is masked whole.
     */
    public static String redact(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        return inPasses(() -> withTokenChecks(text.length(), () -> redactWhole(text)),
                out -> withTokenChecks(out.length(), () -> redactWhole(out)), () -> maskedWhole(text));
    }

    /**
     * One reading of a whole text or tree ({@link #inPasses}). It is apart from {@link TokenChecks}, whose budget and memo
     * each pass, and each string of a tree, has its own of.
     */
    private static final class Pass {
        /** Whether each signature is masked to its end, past its {@link #TOKEN_RUN}: the second pass. */
        private final boolean toTheEnd;
        /** Whether a signature runs on past its run, in any string, decoding or claim this pass read. */
        private boolean runsOn;
        /**
         * Whether, in a text with such a signature, a token's mask covers a secret key in its run: the second pass could
         * mask that key's separator.
         */
        private boolean coversAKey;

        private Pass(boolean toTheEnd) {
            this.toTheEnd = toTheEnd;
        }
    }

    /**
     * Redacts a whole text or tree, and masks each JWT signature past its run, as far as {@link #SIGNATURE_TAIL} reads
     * it. {@code first} runs every rule and every
     * check over the whole of it with each signature read only to the end of its {@link #TOKEN_RUN}. Only if a signature
     * runs on past that does {@code second} then read what {@code first} left, never the text as it came, and mask the
     * rest. What a signature runs over may be what shows that a value elsewhere is secret: a name that ends one string
     * and whose value is the next, or a name that repeats. By then every such value is masked, so the wider mask keeps
     * nothing that the narrower one does not. The result is {@code mask} if a text with such a signature has a
     * secret key covered by a token's mask: the first pass left only the key's separator, and the second could take that.
     *
     * <p>A call from inside a pass, such as a token's claims read as a text, is one reading in that pass.
     */
    static <T> T inPasses(Supplier<T> first, UnaryOperator<T> second, Supplier<T> mask) {
        if (PASS.get() != null) {
            return first.get();
        }
        try {
            Pass inRuns = new Pass(false);
            PASS.set(inRuns);
            T out = first.get();
            if (!inRuns.runsOn) {
                return out;
            }
            if (inRuns.coversAKey) {
                return mask.get();
            }
            PASS.set(new Pass(true));
            return second.apply(out);
        } finally {
            PASS.remove();
        }
    }

    /** {@link #redact(String)} of a non-empty text in one pass, inside the claim checks of the outermost call. */
    private static String redactWhole(String text) {
        try {
            if (JsonRedaction.hidesAKey(text, 0)) {
                // A key opener only a decoding shows (#389): no bound the structural path stops at can then rule out
                // key material in a later string, so the whole text is the mask.
                return maskedWhole(text);
            }
            String out = redactAt(text, 0);
            // Settled (#377 stage 2): no decoding of the output's escapes may hold anything the text rules mask. Each
            // level reads its own strings; this reads them across their quotes, as the text rules once read every text.
            return ProseRedaction.settled(out, false, ProseKeys.STRING_ENDS) ? out : maskedWhole(text);
        } catch (RuntimeException | StackOverflowError failed) {
            // Fail closed (#377): nothing of a text the structural path could not finish is kept.
            return maskedWhole(text);
        }
    }

    /**
     * {@code text} redacted at JSON-in-string level {@code level}: on the tree if it is one JSON value and
     * {@code level} is below {@link JsonRedaction#MAX_LEVELS}, the mask if it is JSON that path will not read, and
     * otherwise as text with JSON embedded in it ({@link ProseRedaction}).
     */
    static String redactAt(String text, int level) {
        if (text.isEmpty()) {
            return text;
        }
        if (level < JsonRedaction.MAX_LEVELS && JsonRedaction.mayBeJson(text)) {
            try {
                String structural = JsonRedaction.redact(text, level);
                if (structural != null) {
                    return structural;
                }
            } catch (JsonRedaction.Unreadable unreadable) {
                return maskedWhole(text);
            }
        }
        return ProseRedaction.redact(text, level);
    }

    /**
     * The text rules: {@code text} redacted by the patterns and readers below, adding to {@code reads}, unless it is
     * {@code null}, each read JWK discovery makes: at which escape level, and how much of that level's budget was left
     * before and after it. Since #406 no JSON value reaches them from {@link #redact(String)} ({@link ProseRedaction}
     * holds each one out), and deeper escape levels are read by {@link ProseRedaction#settled} on every decoding of
     * their output; they read the plain spelling and JSON held in a string one level deep.
     */
    static String redact(String text, List<DiscoveryRead> reads) {
        return textRules(text, reads, true);
    }

    /**
     * The text rules, as {@link #redact(String, List)}; {@code jwkContext}: whether a {@code kty} name in the text makes
     * every JWK private member name in it a secret one ({@link ProseRedaction#settled}).
     */
    static String textRules(String given, List<DiscoveryRead> reads, boolean jwkContext) {
        return textRules(given, reads, jwkContext, null, ProseKeys.READ);
    }

    /**
     * The text rules on {@code head}, the text before a JSON-looking start that does not read, whose cut the structural
     * path masks to the end ({@link ProseRedaction}): a prose key's value reads on into that mask
     * ({@link ProseKeys#READ_TO_CUT}).
     */
    static String redactBeforeCut(String head) {
        return textRules(head, null, true, null, ProseKeys.READ_TO_CUT);
    }

    /**
     * How a reading of a text judges the secret keys in its prose ({@link #PROSE_KEY}). Each such key is judged by the
     * reading that owns its value: that of the text it is prose of, as spelled and at every decoding of its escapes, where each
     * JSON value judged on the tree is held out. The span held out is carried into every decoding as its placeholder,
     * which holds no escape, so no decoding moves it, reads into it or has to find it again; a value that was not held
     * out, for whatever reason, is still prose there, and its keys are judged with it.
     */
    enum ProseKeys {
        /** Judged: the text is prose, the values judged on the tree held out, or a text nothing in which was judged yet. */
        READ,
        /**
         * Judged, the text being the head of one the structural path cuts and masks from there on: the cut's mask is read
         * as what follows the text, so a value or masked tail that runs into it becomes one mask with it.
         */
        READ_TO_CUT,
        /**
         * Judged only for a key with no value in its own string: the text is an output with its JSON values in it, and a key
         * that has a value was judged where it stands, in the prose around the values or in its own string. One that ends
         * its string, with nothing but blank after its colon, has none there, so what stands beside the string is judged
         * instead ({@link #judgeKeysThatEndAString}).
         */
        STRING_ENDS
    }

    /**
     * The text one level of JSON escapes above a decoding the text rules read ({@link ProseRedaction#settled}): what
     * proves where a header line only the decoding shows as a line ends ({@link #judgeDecodedHeaderLines}). It is passed
     * down as a value, so no nested check (a token's claims, a nested settled check) can change what a check reads.
     */
    static final class Above {
        private final String text;
        private int[] sources;
        private List<int[]> values;
        /** How many spans {@link #inOneValue} has compared against, for the bound the tests hold it to. */
        int comparisons;

        Above(String text) {
            this.text = text;
        }

        /**
         * Whether {@code from} and {@code to} both lie inside one JSON value in {@link #text} that the parser reads
         * ({@link JsonRedaction#readsTo}): each object or array from the left that reads, the next one tried after its
         * end, as {@link ProseRedaction#redact} tries them, with attempts that fail reading at most {@code 2n + 4096}
         * characters in all. Past {@link JsonRedaction#MAX_CHARS} no value reads. The values are found once and searched
         * by binary search, so each check costs comparisons logarithmic in their number.
         */
        boolean inOneValue(int from, int to) {
            if (values == null) {
                values = new ArrayList<>();
                if (text.length() <= JsonRedaction.MAX_CHARS) {
                    char[] chars = text.toCharArray();
                    long budget = 2L * text.length() + 4096;
                    for (int at = ProseRedaction.nextStart(text, 0); at >= 0 && budget > 0; ) {
                        int end = JsonRedaction.readsTo(chars, at);
                        if (end >= 0) {
                            values.add(new int[] {at, end});
                            at = ProseRedaction.nextStart(text, end);
                        } else {
                            budget -= Math.max(1, ~end - at);
                            at = ProseRedaction.nextStart(text, at + 1);
                        }
                    }
                }
            }
            // The values are in order and do not overlap, each found after the end of the one before, so only the last
            // one that starts before from can hold it: a binary search finds that one.
            int low = 0;
            int high = values.size() - 1;
            int last = -1;
            while (low <= high) {
                int middle = (low + high) >>> 1;
                comparisons++;
                if (values.get(middle)[0] < from) {
                    last = middle;
                    low = middle + 1;
                } else {
                    high = middle - 1;
                }
            }
            return last >= 0 && to < values.get(last)[1];
        }

        /**
         * Where in {@link #text} each character of its decoding came from ({@link JsonRedaction#unescaped(String, int[])}),
         * made the first time a header line needs it.
         */
        private int[] sources() {
            if (sources == null) {
                sources = new int[text.length()];
                JsonRedaction.unescaped(text, sources);
            }
            return sources;
        }
    }

    /**
     * Whether the text rules meet a sensitive value ({@link #meets}) in {@code decoding}, the decoding of one level of
     * the JSON escapes in {@code above} ({@link JsonRedaction#unescaped(String)}).
     */
    static boolean meetsInDecoding(String above, String decoding, boolean jwkContext, ProseKeys proseKeys) {
        Above level = new Above(above);
        return meets(decoding.length(), () -> textRules(decoding, null, jwkContext, level, proseKeys));
    }

    private static String textRules(String given, List<DiscoveryRead> reads, boolean jwkContext, Above above,
            ProseKeys proseKeys) {
        if (given == null || given.isEmpty()) {
            return given;
        }
        return withTokenChecks(given.length(), () -> textRulesIn(given, reads, jwkContext, above, proseKeys));
    }

    /**
     * The text rules, in the pass this call is part of ({@link #inPasses}). In the first, or outside one, each signature
     * is masked to the end of its {@link #TOKEN_RUN} ({@link #rulesInRuns}). In the second, {@code given} is what the
     * first left, or a decoding of it: the rest of each signature is masked first ({@link #signaturesThatRunOn}), and the
     * rules read what that leaves, as a key may start right behind the wider mask. If that mask would cover a secret key,
     * or the start of a token that only a decoding shows, the text is the mask (fail closed): the replay check tells by
     * the key what stands behind its value, and only a token's header tells that a signature stands behind its last dot.
     */
    private static String textRulesIn(String given, List<DiscoveryRead> reads, boolean jwkContext, Above above,
            ProseKeys proseKeys) {
        Pass pass = PASS.get();
        if (pass == null || !pass.toTheEnd) {
            return rulesInRuns(given, reads, jwkContext, above, proseKeys);
        }
        List<Mask> signatures = signaturesThatRunOn(given);
        if (signatures.isEmpty()) {
            return rulesInRuns(given, reads, jwkContext, above, proseKeys);
        }
        return holdsAKey(given, signatures) || holdsAnEscapedTokenStart(given, signatures) ? maskedWhole(given)
                : rulesInRuns(applyMasks(given, signatures), reads, jwkContext, above, proseKeys);
    }

    /**
     * Every text rule in order, each signature read only to the end of its {@link #TOKEN_RUN}. Notes in the pass, if there
     * is one, whether a signature runs on past it, and if one does, whether a token's mask covers a secret key.
     */
    private static String rulesInRuns(String given, List<DiscoveryRead> reads, boolean jwkContext, Above above,
            ProseKeys proseKeys) {
        // Fail closed on the text as it came (#406 decisions, stage 2): a secret name whose value is not already a form
        // the rules write, at a strict value end, masks from its colon to the end before any rule rewrites that value.
        // Judged after a rewrite, an early-closing value the field rules had just masked would pass, and the bytes after
        // its separator would stay (security round 1 on #408, #409).
        String text = maskUnreadSecretNames(given, jwkContext && (KTY_NAME.matcher(given).find()
                || EMBEDDED_KTY_NAME.matcher(given).find()));
        // The JWKs' private members and the PEM and PGP blocks are found in the text as it came, and masked
        // together: masking either first would hide the other (an unterminated block masked to the end of the
        // text may hold the JWK's kty; a JWK member's mask may hold the block's header).
        Discovery discovery = new Discovery(given.length(), reads);
        List<Mask> masks = jwkMasks(text, discovery);
        List<Mask> pem = pemMasks(text);
        masks.addAll(pem);
        String out = applyMasks(text, masks);
        // A stray quote in a masked block may have hidden a JWK member from that read ({"kty":"RSA","note":
        // "-----BEGIN PRIVATE KEY-----"-----END PRIVATE KEY-----","d":...}): with the blocks masked, the JWKs are
        // found once more, spending what that read left of each level's budget, but never more than a first read of
        // the shortened text would get, with the same fallback once it is spent. This only adds masks.
        if (!pem.isEmpty()) {
            out = applyMasks(out, jwkMasks(out, discovery));
        }
        out = maskSchemeCredentials(out);
        Tokens tokens = readTokens(out);
        Pass pass = PASS.get();
        if (pass != null && !tokens.masks().equals(tokens.inRuns())) {
            pass.runsOn = true;
            pass.coversAKey |= holdsAKey(out, tokens.inRuns());
        }
        out = applyMasks(out, tokens.inRuns());
        // A JWK's private members in a fragment no object bounds (#377 stage 2): the text rules see no JSON value, so
        // any kty name in the text makes every private member name a secret one.
        boolean jwk = jwkContext && (KTY_NAME.matcher(out).find() || EMBEDDED_KTY_NAME.matcher(out).find());
        out = maskStructures(out, JSON_FIELD_STRUCTURE, false, jwk);
        out = maskStructures(out, EMBEDDED_JSON_FIELD_STRUCTURE, true, jwk);
        out = JSON_FIELD.matcher(out).replaceAll(m -> Matcher.quoteReplacement(isSecret(decodeName(m.group(1)), jwk)
                ? "\"" + m.group(1) + "\"" + m.group(2) + "\"" + maskedField(m) + "\""
                : m.group()));
        out = EMBEDDED_JSON_FIELD.matcher(out).replaceAll(m -> Matcher.quoteReplacement(isSecret(decodeName(m.group(1)), jwk)
                ? "\\\"" + m.group(1) + "\\\"" + m.group(2) + "\\\"" + maskedField(m) + "\\\""
                : m.group()));
        if (above == null) {
            KeyedValues values = keyedValues(out, proseKeys);
            if (values.hideWhatADecodingShows(out, jwkContext, proseKeys)) {
                return maskedWhole(given);
            }
            out = values.masked(out);
        } else {
            // In a decoding only what is reported counts. A header line's value is judged on the decoding as given, where the
            // level above proves where it ends, and so are the keys in prose: the rewrite of a header line reports nothing
            // and only shapes what the last rule reads.
            KeyedValues values = new KeyedValues();
            values.readFormKeys(out);
            out = applyMasks(out, values.masks);
            judgeDecodedHeaderLines(given, above);
            out = HEADER_LINE.matcher(out).replaceAll(Redactor::rewriteHeaderLine);
            values = new KeyedValues();
            values.readEscapedHeaderLines(out);
            out = applyMasks(out, values.masks);
            if (proseKeys == ProseKeys.STRING_ENDS) {
                judgeKeysThatEndAString(given);
            } else {
                keyedValuesInProse(given, proseKeys).masked(given);
            }
        }
        return maskUnreadSecretNames(out, jwk);
    }

    /** The most long s a secret field name can be spelled with, one for each {@code s} in it. */
    private static final int MOST_LONG_S = SECRET_FIELDS.stream()
            .mapToInt(name -> (int) name.chars().filter(c -> c == 's').count()).max().orElseThrow();

    /**
     * Where the encoded form key that ends the run ({@link #ENCODED_KEY_RUN}) from {@code from} to {@code to} in
     * {@code text} starts, or -1 if an equals sign does not follow the run, it holds no escape, or no part of it that may be
     * a key spells a secret field name ({@link #spellsSecretField}), so {@code client%5Fsecret} is {@code client_secret}.
     * A key starts with the run where the run starts a word, behind the letter of a JSON escape, as a word does, or right
     * behind a {@link #LONG_S}, which before a name is no letter of it, as before a key in prose ({@link #PROSE_KEY}); an
     * escaped {@code &} spells no key boundary, as it is part of a value. A name holds at most {@link #MOST_LONG_S} of
     * them, so a key can start only behind one of the last few, and each run is read a fixed number of times.
     */
    static int encodedKeyStart(CharSequence text, int from, int to) {
        if (to == text.length() || text.charAt(to) != '=') {
            return -1;
        }
        String run = text.subSequence(from, to).toString();
        if (run.indexOf('%') < 0) {
            return -1;
        }
        char before = from == 0 ? ' ' : text.charAt(from - 1);
        if (before != '%' && (before < '0' || before > '9') && spellsSecretField(run)) {
            return from;
        }
        if (before == '\\' && "nrtbf".indexOf(run.charAt(0)) >= 0 && spellsSecretField(run.substring(1))) {
            return from + 1;
        }
        int at = run.length();
        for (int left = MOST_LONG_S; left >= 0 && (at = run.lastIndexOf(LONG_S, at - 1)) >= 0; left--) {
            if (spellsSecretField(run.substring(at + 1))) {
                return from + at + 1;
            }
        }
        return -1;
    }

    /** The terminators that may follow a masked value ({@link #QUOTED_MASK}), and separators, in a run. */
    private static final Pattern MASK_TERMINATORS = Pattern.compile("[" + SEPARATOR_CHARACTERS + "\"',;)\\]}\\\\]*+");

    /**
     * The values of the keys in a text that the rules for form keys, header lines and keys in prose mask, all found in the
     * same text: a value one rule masks may hold the name by which another finds the next one ({@code a=1,b: 2}), so no
     * rule reads what another has already masked. {@link #masked} then writes all the masks at once.
     */
    private static final class KeyedValues {
        /** Each value to mask. */
        private final List<Mask> masks = new ArrayList<>();
        /** Where the value of each key found starts, whether or not it is masked. */
        private final TreeSet<Integer> starts = new TreeSet<>();
        /** Where the value of each form key starts. */
        private final TreeSet<Integer> formStarts = new TreeSet<>();
        /** Where the value of each header line that is masked whole ends, by where it starts. */
        private final Map<Integer, Integer> lines = new HashMap<>();
        /** Where the value of each header line ends: a mask right behind it stays one of its own ({@link #joined}). */
        private final Set<Integer> lineEnds = new HashSet<>();
        /** Where the value of each header line that is not quoted ends, by where it starts. */
        private final TreeMap<Integer, Integer> plainLines = new TreeMap<>();
        /** Whether a header line quoted in the value of another runs on past that one's end. */
        private boolean lineRunsOn;
        /** The values of form keys and header lines, joined, by where they start: {@link #readKeysInProse} reads across them. */
        private final TreeMap<Integer, Integer> read = new TreeMap<>();
        /** How many of the masks are those of form keys: the first ones. */
        private int forms;
        /** Whether a value in prose runs into the cut behind the text ({@link ProseKeys#READ_TO_CUT}). */
        private boolean reachesTheCut;

        private void add(int from, int to, String replacement) {
            starts.add(from);
            masks.add(new Mask(from, to, replacement));
        }

        /**
         * The value of every form or query key: {@link #FORM_SECRET}'s, and those of the keys whose percent escapes spell a
         * secret field name ({@link #encodedKeyStart}), read as the others are. Each keeps its key as spelled
         * ({@code client%5Fsecret=[REDACTED]}).
         */
        private void readFormKeys(String text) {
            Matcher form = FORM_SECRET.matcher(text);
            while (form.find()) {
                add(form.end(1) + 1, form.end(), MASK);
            }
            if (text.indexOf('%') >= 0) {
                readEncodedFormKeys(text);
            }
            forms = masks.size();
            formStarts.addAll(starts);
        }

        private void readEncodedFormKeys(String text) {
            Matcher run = ENCODED_KEY_RUN.matcher(text);
            Matcher value = FORM_VALUE.matcher(text);
            boolean found = run.find();
            while (found) {
                if (encodedKeyStart(text, run.start(), run.end()) < 0) {
                    found = run.find();
                    continue;
                }
                value.region(run.end() + 1, text.length()).lookingAt();
                add(run.end() + 1, value.end(), MASK);
                found = value.end() < text.length() && run.find(value.end());
            }
        }

        /**
         * The value of every header line that is not one the rules keep ({@link #keepsLine}). A line with no value is left
         * as it is, and so is an {@code Authorization}-style line whose {@code Bearer} or {@code Basic} value
         * {@link #AUTH_SCHEME} keeps as prose ({@code Authorization: Bearer access token required}), as it does anywhere
         * else. After {@code Token} or {@code DPoP} such a line is a credential ({@code Authorization: Token abc}).
         */
        private void readHeaderLines(String text) {
            Matcher line = HEADER_LINE.matcher(text);
            while (line.find()) {
                readLine(text, line, line.start(3), line.end(3));
                plainLines.put(line.start(3), line.end(3));
            }
        }

        /** The value of every header line quoted inside a JSON string, as {@link #readHeaderLines} reads one. */
        private void readEscapedHeaderLines(String text) {
            Matcher line = ESCAPED_HEADER_LINE.matcher(text);
            int from = 0;
            while (from < text.length() && line.find(from)) {
                // The backslashes before the n or r of the line break in front of the line.
                int depth = Integer.lowestOneBit(backslashesBefore(text, line.start() - 1));
                int end = endOfEscapedLine(text, line.end(), depth);
                from = Math.max(end, line.end() + 1);
                Map.Entry<Integer, Integer> outer = plainLines.lowerEntry(line.end());
                lineRunsOn |= outer != null && outer.getValue() >= line.end() && outer.getValue() < end;
                readLine(text, line, line.end(), end);
            }
        }

        private void readLine(String text, Matcher line, int from, int to) {
            String value = text.substring(from, to);
            if (!keepsLine(line.group(2), value)) {
                String written = Redactor.masked(line.group(2), value);
                add(from, to, written);
                lineEnds.add(to);
                if (written.equals(MASK)) {
                    lines.merge(from, to, Math::max);
                }
            }
        }

        /**
         * The value of every secret key in prose {@link #PROSE_KEY} finds: the key, its colon and the spaces after it are
         * kept, and its value, to {@link #proseValueEnd}, is masked. A value that is blank or prose is kept: every word in it
         * one {@link #PROSE_WORD} reads, as after a scheme ({@code client_secret: see the docs}). A value that is already
         * the mask ({@link #QUOTED_MASK}), or that a header line's rule masks, is read to its end; what follows it, to
         * {@link #proseValueEnd} or the next secret key, is judged as a value is after the mask's terminators, and masked
         * with the value unless it is blank or prose, so another key on the line is judged on its own. A key that starts in
         * a value and ends behind it, its colon on the next line, is read too. Each part of the text is read a fixed number
         * of times.
         */
        private void readKeysInProse(String text) {
            joined(masks).forEach(mask -> read.put(mask.start(), mask.end()));
            Matcher key = PROSE_KEY.matcher(text);
            Matcher mask = QUOTED_MASK.matcher(text);
            Matcher terminators = MASK_TERMINATORS.matcher(text);
            boolean found = key.find();
            while (found) {
                int at = key.end();
                starts.add(at);
                int tail = lines.containsKey(at) ? lines.get(at) : mask.region(at, text.length()).lookingAt() ? mask.end() : -1;
                int masked;
                if (tail < 0) {
                    masked = endOfValue(text, at);
                    found = findFrom(key, at, masked);
                    if (keepsWords(withoutTrailingSpaces(text.substring(at, masked)))) {
                        continue;
                    }
                } else {
                    found = findFrom(key, at, tail);
                    int stop = proseValueEnd(text, tail, found ? Math.max(tail, key.start()) : text.length());
                    terminators.region(tail, stop).lookingAt();
                    String words = withoutTrailingSpaces(text.substring(terminators.end(), stop));
                    if (keepsWords(words)) {
                        continue;
                    }
                    masked = terminators.end() + words.length();
                    if (found && masked == key.start()) {
                        // The mask would join the next key's name and read as part of its own value: the rest of the line
                        // is masked with the value, keys on it included.
                        masked = endOfValue(text, tail);
                        while (masked > terminators.end()
                                && (text.charAt(masked - 1) == ' ' || text.charAt(masked - 1) == '\t')) {
                            masked--;
                        }
                        found = findFrom(key, terminators.end(), masked);
                    }
                }
                masks.add(new Mask(at, masked, MASK));
            }
        }

        /**
         * {@link #proseValueEnd} of the value from {@code from} to the end of the text, but not inside the value of a form key
         * or a header line, which goes with this one as a whole.
         */
        private int endOfValue(String text, int from) {
            int end = proseValueEnd(text, from, text.length());
            for (Map.Entry<Integer, Integer> in = read.lowerEntry(end); in != null && in.getValue() > end; in = read.lowerEntry(end)) {
                end = proseValueEnd(text, in.getValue(), text.length());
            }
            return end;
        }

        /** Finds the next key that ends behind the value from {@code from} to {@code to}, noting those in it. */
        private boolean findFrom(Matcher key, int from, int to) {
            boolean found = key.find(from);
            while (found && key.end() <= to) {
                starts.add(key.end());
                found = key.find();
            }
            return found;
        }

        /**
         * {@code text}, in which the values were found, with each masked and reported ({@link #wrote}): values that overlap
         * or touch are one mask ({@link #joined}).
         */
        private String masked(String text) {
            return applyMasks(text, written(text, masks));
        }

        /**
         * {@code some} of the masks in order, those that overlap or touch joined, but none past the end of a header line's
         * value: a decoding judges a line to its end, and what follows its mask there masks the text whole.
         */
        private List<Mask> joined(List<Mask> some) {
            List<Mask> sorted = new ArrayList<>(some);
            sorted.sort((a, b) -> a.start() != b.start() ? Integer.compare(a.start(), b.start()) : Integer.compare(b.end(), a.end()));
            List<Mask> joined = new ArrayList<>();
            for (Mask mask : sorted) {
                Mask last = joined.isEmpty() ? null : joined.get(joined.size() - 1);
                if (last != null && mask.start() <= last.end() && lineEnds.contains(last.end())) {
                    if (mask.end() > last.end()) {
                        joined.add(new Mask(last.end(), mask.end(), mask.replacement()));
                    }
                } else if (last != null && mask.start() <= last.end()) {
                    joined.set(joined.size() - 1, new Mask(last.start(), Math.max(last.end(), mask.end()), last.replacement()));
                } else {
                    joined.add(mask);
                }
            }
            return joined;
        }

        /** {@code some} of the masks as written ({@link #joined}): one that runs into the cut leaves the mask to it. */
        private List<Mask> written(String text, List<Mask> some) {
            List<Mask> written = joined(some);
            if (reachesTheCut && !lineEnds.contains(text.length())) {
                Mask last = written.get(written.size() - 1);
                written.set(written.size() - 1, new Mask(last.start(), text.length(), ""));
            }
            return written;
        }

        /**
         * Whether a value to mask holds what makes something behind it a secret, and only a decoding of {@code text} shows
         * it: a name whose colon, or itself, is spelled with an escape, say. The decodings of the output cannot tell once the
         * value is masked, so those of {@code text} are read with each value set apart from its key ({@link #setApart}); and
         * with the values of the form keys alone set apart and the others masked, as a form key's value may hold the name of
         * a line that a decoding reads further than the text does. Fail closed: a secret that ends in the value counts too.
         * Behind a value that runs to the end of the text nothing stands, so it is masked in both. Of two header lines, one
         * quoted in the other and longer than it, no mask can tell where the first ends: that counts, too.
         */
        private boolean hideWhatADecodingShows(String text, boolean jwkContext, ProseKeys proseKeys) {
            if (masks.isEmpty() || text.indexOf('\\') < 0) {
                return false;
            }
            if (lineRunsOn) {
                return true;
            }
            List<Mask> last = written(text, masks).stream().filter(mask -> mask.end() == text.length()).toList();
            if (!ProseRedaction.settled(setApart(text, starts, last), jwkContext, proseKeys)) {
                return true;
            }
            return forms > 0 && forms < masks.size() && !ProseRedaction.settled(
                    setApart(text, formStarts, written(text, masks.subList(forms, masks.size()))), jwkContext, proseKeys);
        }

        /**
         * {@code text} with the mask as the value of each key whose value starts at one of {@code values}, and what the value
         * was behind it, on a line of its own that starts with no name; each of {@code masked} is masked, whatever starts in it.
         */
        private static String setApart(String text, TreeSet<Integer> values, List<Mask> masked) {
            StringBuilder out = new StringBuilder(text.length() + values.size() * (MASK.length() + 3));
            int copied = 0;
            for (Mask mask : masked) {
                copied = setApart(text, values, copied, mask.start(), out);
                out.append(mask.replacement());
                copied = mask.end();
            }
            setApart(text, values, copied, text.length() + 1, out);
            return out.toString();
        }

        /** Appends {@code text} from {@code from} to {@code to}, or its end, to {@code out}, the values in it set apart. */
        private static int setApart(String text, TreeSet<Integer> values, int from, int to, StringBuilder out) {
            int copied = from;
            for (int start : from < to ? values.subSet(from, to) : Set.<Integer>of()) {
                out.append(text, copied, start).append(MASK).append("\n. ");
                copied = start;
            }
            int end = Math.min(to, text.length());
            out.append(text, copied, Math.max(copied, end));
            return end;
        }
    }

    /** Every value in {@code text} the rules for form keys, header lines and keys in prose mask ({@link KeyedValues}). */
    private static KeyedValues keyedValues(String text, ProseKeys proseKeys) {
        KeyedValues values = new KeyedValues();
        values.readFormKeys(text);
        values.readHeaderLines(text);
        values.readEscapedHeaderLines(text);
        readKeysInProse(values, text, proseKeys);
        return values;
    }

    /** The values of the keys in the prose of {@code text} alone, as {@code proseKeys} says. */
    private static KeyedValues keyedValuesInProse(String text, ProseKeys proseKeys) {
        KeyedValues values = new KeyedValues();
        readKeysInProse(values, text, proseKeys);
        return values;
    }

    /** Reads the keys in prose, before a cut with the cut's mask as what follows the text ({@link ProseKeys#READ_TO_CUT}). */
    private static void readKeysInProse(KeyedValues values, String text, ProseKeys proseKeys) {
        if (proseKeys != ProseKeys.READ_TO_CUT) {
            values.readKeysInProse(text);
            return;
        }
        values.readKeysInProse(text + MASK);
        values.masks.removeIf(mask -> mask.start() >= text.length());
        for (int i = 0; i < values.masks.size(); i++) {
            Mask mask = values.masks.get(i);
            if (mask.end() > text.length()) {
                values.masks.set(i, new Mask(mask.start(), text.length(), MASK));
                values.reachesTheCut = true;
            }
        }
    }

    /**
     * Reports ({@link #met}) each secret key in prose that ends its string in {@code text}, a decoding of an output with its
     * JSON values in it, and beside whose string something other than JSON's own punctuation, prose or a mask stands: a
     * number, {@code true}, or text behind the JSON value. This says nothing about where a value ends: the key has none in
     * its own string, so no quote ends one. A quote right behind the key and its blanks is the end of the key's string, as a
     * value that opens with a quote was masked where it stands unless it is the quoted mask. It reads what stands beside
     * that string, to {@link #proseValueEnd}.
     */
    private static void judgeKeysThatEndAString(String text) {
        Matcher key = PROSE_KEY.matcher(text);
        while (key.find()) {
            int end = key.end();
            if (end == text.length() || text.charAt(end) != '"' || text.startsWith(MASK, end + 1)) {
                continue;
            }
            int next = text.indexOf('"', end + 1);
            String beside = text.substring(end + 1, proseValueEnd(text, end + 1, next < 0 ? text.length() : next));
            if (!JSON_PUNCTUATION.matcher(beside).matches() && !keepsWords(withoutTrailingSpaces(beside))) {
                met();
                return;
            }
        }
    }

    /**
     * Where a prose key's value ends, and where what follows its mask ends if it is already masked: the one definition of
     * both, for every reading of a prose key ({@link ProseKeys}), and the same as {@code proseValueEnd} in the replay check
     * (replay/test/invariants.mjs). Read from {@code from}, the start of the value or the end of its mask, up to
     * {@code limit}, the end of the text or the next secret key, it ends at a line break or at a backslash that starts a
     * JSON {@code \n} or {@code \r} escape (the last of an odd run of them), as {@link #HEADER_LINE} ends a value.
     *
     * <p>A quote ends nothing, in any reading: in prose it closes no string, whatever follows it, and a string of JSON that
     * was read is judged on its own, where its end is the end of the text.
     */
    static int proseValueEnd(String text, int from, int limit) {
        int at = from;
        while (at < limit) {
            char c = text.charAt(at);
            if (c == '\n' || c == '\r') {
                return at;
            }
            if (c == '\\') {
                int run = at;
                while (run < text.length() && text.charAt(run) == '\\') {
                    run++;
                }
                if ((run - at) % 2 == 1 && run < text.length() && (text.charAt(run) == 'n' || text.charAt(run) == 'r')) {
                    return Math.min(run - 1, limit);
                }
                at = Math.min(run, limit);
                continue;
            }
            at++;
        }
        return limit;
    }

    /** {@code words} without the spaces and tabs that end it. */
    private static String withoutTrailingSpaces(String words) {
        int end = words.length();
        while (end > 0 && (words.charAt(end - 1) == ' ' || words.charAt(end - 1) == '\t')) {
            end--;
        }
        return words.substring(0, end);
    }

    /**
     * Whether {@code text}, a string or a member name of a JSON value, is a label: as spelled or at a decoding of its JSON
     * escapes ({@link JsonRedaction#unescaped}) it ends in a secret key in prose ({@link #PROSE_KEY}) with nothing behind
     * the colon but {@link #SEPARATOR_CHARACTERS}, quotes and backslashes. Its value is then the next one: the item after
     * the string, or the member's own value ({@link #isLabelledSecret}). A text whose escapes still decode after
     * {@link JsonRedaction#MAX_KEY_LEVELS} levels counts as one. The same rule as {@code endsInAKey} in the replay check
     * (replay/test/invariants.mjs).
     *
     * <p>Only a text whose last character before that tail is a colon is searched for a key, so each decoding is read a
     * constant number of times.
     */
    static boolean endsInAKey(String text) {
        String pass = text;
        for (int level = 0; pass != null && level <= JsonRedaction.MAX_KEY_LEVELS; level++) {
            int end = pass.length();
            while (end > 0 && isNoValue(pass.codePointBefore(end))) {
                end -= Character.charCount(pass.codePointBefore(end));
            }
            if (end > 0 && pass.charAt(end - 1) == ':') {
                Matcher key = PROSE_KEY.matcher(pass);
                while (key.find()) {
                    // The separators behind a key's colon hold no colon, so a match that reaches this one ends in it.
                    if (key.end() >= end) {
                        return true;
                    }
                }
            }
            pass = JsonRedaction.unescaped(pass);
        }
        return pass != null;
    }

    /** Whether {@code c} behind a key is no value: a quote, a backslash or one of {@link #SEPARATOR_CHARACTERS}. */
    private static boolean isNoValue(int c) {
        return c == '"' || c == '\'' || c == '\\' || isSeparator(c);
    }

    /** Whether {@code c} is one of {@link #SEPARATOR_CHARACTERS}. */
    private static boolean isSeparator(int c) {
        return switch (Character.getType(c)) {
            case Character.SPACE_SEPARATOR, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.FORMAT,
                    Character.CONTROL -> true;
            default -> false;
        };
    }

    /**
     * Whether {@code value}, the string a label ({@link #endsInAKey}) names, may be a credential: anything but the mask, a
     * blank string and plain prose words, which are the words a key's value in its own string may be ({@link #keepsWords}),
     * read without the separators around them. When in doubt it may.
     */
    static boolean isLabelledSecret(String value) {
        int from = 0;
        int end = value.length();
        while (from < end && isSeparator(value.codePointAt(from))) {
            from += Character.charCount(value.codePointAt(from));
        }
        while (end > from && isSeparator(value.codePointBefore(end))) {
            end -= Character.charCount(value.codePointBefore(end));
        }
        return !value.equals(MASK) && !keepsWords(value.substring(from, end));
    }

    /** Whether {@code words} is blank or prose: every word in it one {@link #PROSE_WORD} reads. */
    private static boolean keepsWords(String words) {
        return words.isEmpty() || SPACES.splitAsStream(words).allMatch(word -> PROSE_WORD.matcher(word).matches());
    }

    /** How {@link #percentDecoded} reads bytes that are no UTF-8. */
    enum Malformed {
        /** Each such byte is the character of its value. */
        BYTES,
        /** Such bytes spell nothing. */
        DROPPED,
        /**
         * A sequence that is well formed but not allowed (an overlong spelling, a surrogate) is the character it spells;
         * any other such byte spells nothing.
         */
        LENIENT
    }

    /** The lowest code point a UTF-8 sequence with this many following bytes may spell. */
    private static final int[] LOWEST_CODE_POINT = {0, 0x80, 0x800, 0x10000};

    /**
     * Whether a form key spelled with percent escapes spells a secret field name ({@link #isSecretField}) under any
     * reading of its bytes that are no UTF-8 ({@link Malformed}). Fail closed: a decoder may read such bytes any of
     * these ways, so a key one of them makes a secret name is one.
     */
    static boolean spellsSecretField(String key) {
        for (Malformed reading : Malformed.values()) {
            if (isSecretField(percentDecoded(key, reading))) {
                return true;
            }
        }
        return false;
    }

    /**
     * The text a form key spells: every character but an escape is itself, and each run of percent escapes is the
     * UTF-8 its bytes spell, each sequence in it decoded on its own and bytes that are no UTF-8 read as {@code malformed}
     * says. {@link #ENCODED_KEY_RUN} matched the key, so each escape has its two hex digits.
     */
    static String percentDecoded(String key, Malformed malformed) {
        StringBuilder out = new StringBuilder(key.length());
        int[] bytes = new int[key.length() / 3];
        int i = 0;
        while (i < key.length()) {
            if (key.charAt(i) != '%') {
                out.append(key.charAt(i++));
                continue;
            }
            int count = 0;
            for (; i < key.length() && key.charAt(i) == '%'; i += 3) {
                bytes[count++] = Integer.parseInt(key, i + 1, i + 3, 16);
            }
            decodeRun(bytes, count, malformed, out);
        }
        return out.toString();
    }

    private static void decodeRun(int[] bytes, int count, Malformed malformed, StringBuilder out) {
        for (int i = 0; i < count; ) {
            int lead = bytes[i];
            if (lead < 0x80) {
                out.append((char) lead);
                i++;
                continue;
            }
            int more = lead >= 0xC0 && lead <= 0xDF ? 1 : lead >= 0xE0 && lead <= 0xEF ? 2
                    : lead >= 0xF0 && lead <= 0xF7 ? 3 : -1;
            int point = more < 0 ? -1 : lead & (0x3F >> more);
            for (int k = 1; k <= more && point >= 0; k++) {
                point = i + k < count && (bytes[i + k] & 0xC0) == 0x80 ? (point << 6) | (bytes[i + k] & 0x3F) : -1;
            }
            int length = point < 0 ? 1 : more + 1;
            boolean surrogate = point >= 0xD800 && point <= 0xDFFF;
            if (point >= 0 && point >= LOWEST_CODE_POINT[more] && point <= Character.MAX_CODE_POINT && !surrogate) {
                out.appendCodePoint(point);
            } else if (malformed == Malformed.BYTES) {
                for (int k = i; k < i + length; k++) {
                    out.append((char) bytes[k]);
                }
            } else if (malformed == Malformed.LENIENT && point >= 0 && point <= Character.MAX_CODE_POINT) {
                if (surrogate) {
                    out.append((char) point);
                } else {
                    out.appendCodePoint(point);
                }
            }
            i += length;
        }
    }

    /**
     * The mask a {@link #JSON_FIELD} or {@link #EMBEDDED_JSON_FIELD} match of a secret field writes for its value, reported
     * ({@link #wrote}): a string's content against that mask; a number or boolean is always a sensitive value.
     */
    private static String maskedField(MatchResult m) {
        String written = masked(decodeName(m.group(1)), m.group(3));
        if (m.group(3) == null) {
            met();
        } else {
            wrote(m.group(3), written);
        }
        return written;
    }

    /**
     * The masks of a text's tokens ({@link #readTokens}), and the same masks with each signature read only to the end of
     * its {@link #TOKEN_RUN}.
     */
    private record Tokens(List<Mask> masks, List<Mask> inRuns) {
    }

    /**
     * The masks of every token in {@code text}: each {@link #TOKEN_RUN} is read from its first {@code eyJ} at a word
     * start, token by token ({@link #readToken}), whatever follows the run. The runs are read one after another whatever
     * the signatures in them run over, so a token that starts behind or inside what a signature runs over is still found,
     * and the masks that overlap become one ({@link #applyMasks}).
     */
    private static Tokens readTokens(String text) {
        Tokens tokens = new Tokens(new ArrayList<>(), new ArrayList<>());
        int eyj = text.indexOf("eyJ");
        if (eyj < 0) {
            return tokens;
        }
        Matcher run = TOKEN_RUN.matcher(text);
        Matcher header = JWT_HEADER.matcher(text).useTransparentBounds(true);
        while (eyj >= 0 && run.find()) {
            int at = run.start();
            int end = run.end();
            if (eyj < at) {
                eyj = text.indexOf("eyJ", at);
            }
            while (eyj >= 0 && eyj < end && at < end && header.region(at, end).find()) {
                at = readToken(text, header.start(), end, tokens);
                eyj = text.indexOf("eyJ", at);
            }
        }
        return tokens;
    }

    /**
     * The masks of what a signature runs over past its run ({@link #SIGNATURE_TAIL}) in {@code text}, what the first pass
     * left. Where a token was masked whole nothing tells its mask from another, so what reads as the rest of a signature
     * right behind any mask is masked with it (fail closed).
     */
    private static List<Mask> signaturesThatRunOn(String text) {
        List<Mask> masks = readTokens(text).masks();
        for (int at = text.indexOf(MASK); at >= 0; at = text.indexOf(MASK, at + MASK.length())) {
            int end = endOfSignature(text, at + MASK.length());
            if (end > at + MASK.length()) {
                masks.add(new Mask(at, end, MASK));
            }
        }
        return masks;
    }

    /**
     * Whether any of {@code masks} covers a token start right behind an escaped signature symbol in {@code text}
     * ({@link #ESCAPED_TOKEN_START}). {@link #readTokens} finds no token there, so its signature has no mask of its own.
     */
    private static boolean holdsAnEscapedTokenStart(String text, List<Mask> masks) {
        BitSet covered = new BitSet(text.length());
        masks.forEach(mask -> covered.set(mask.start(), mask.end()));
        Matcher token = ESCAPED_TOKEN_START.matcher(text);
        while (token.find()) {
            if (covered.get(token.end() - 1)) {
                return true;
            }
        }
        return false;
    }

    /** Whether any of {@code masks} covers a character of a secret form or prose key in {@code text}, its separator included. */
    private static boolean holdsAKey(String text, List<Mask> masks) {
        BitSet covered = new BitSet(text.length());
        masks.forEach(mask -> covered.set(mask.start(), mask.end()));
        for (Pattern keys : List.of(FORM_SECRET, PROSE_KEY, ENCODED_KEY_RUN)) {
            Matcher key = keys.matcher(text);
            int name = keys == PROSE_KEY ? 2 : keys == FORM_SECRET ? 1 : 0;
            while (key.find()) {
                int start = name == 0 ? encodedKeyStart(text, key.start(), key.end()) : key.start(name);
                // To the key's end only: a search on to the next mask would read the rest of the text for every key.
                for (int at = start; start >= 0 && at <= key.end(name); at++) {
                    if (covered.get(at)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Reads the token at {@code from}, an {@code eyJ} in a run that ends at {@code end}, and returns where the run is
     * read on (#406 option A and owner cards). The header runs to the first dot and the payload to the second dot or the
     * end of the run. If either is secret-bearing ({@link #secretBearing}) the rest of the run is masked, with the rest
     * of the signature behind it if the token has a second dot. Otherwise both are kept and the signature right after
     * the second dot is masked ({@link #endOfSignature}), and the run is read on after it for another token; with no
     * signature the run is read on from the payload, as the JWT rule did before #310. Adds its mask, and the part of it
     * inside the run, if any, to {@code tokens}.
     */
    private static int readToken(String text, int from, int end, Tokens tokens) {
        // Each search stops at the run's end: past it, every token start with no dot would read the rest of the text.
        int first = text.indexOf('.', from, end);
        first = first < 0 ? end : first;
        int second = first == end ? end : text.indexOf('.', first + 1, end);
        second = second < 0 ? end : second;
        if (secretBearing(text.substring(from, first)) || (first < end && secretBearing(text.substring(first + 1, second)))) {
            tokens.masks().add(new Mask(from, second == end ? end : endOfSignature(text, end), MASK));
            tokens.inRuns().add(new Mask(from, end, MASK));
            return end;
        }
        // No signature: the token is kept, and the run is read on from its payload, which may start a token itself.
        int payload = first == end ? end : first + 1;
        if (second == end) {
            return payload;
        }
        int inRun = second + 1;
        while (inRun < end && text.charAt(inRun) != '.') {
            inRun++;
        }
        int signature = inRun == end ? endOfSignature(text, end) : inRun;
        if (signature > second + 1) {
            tokens.masks().add(new Mask(second + 1, signature, MASK));
        }
        if (inRun == second + 1) {
            return payload;
        }
        tokens.inRuns().add(new Mask(second + 1, inRun, MASK));
        return inRun;
    }

    /** Where the signature that runs to {@code end}, the end of its run, ends ({@link #SIGNATURE_TAIL}). */
    private static int endOfSignature(String text, int end) {
        Matcher tail = SIGNATURE_TAIL.matcher(text).region(end, text.length());
        return tail.lookingAt() ? tail.end() : end;
    }

    /**
     * The claim checks of one outermost call (#406 owner card after automated review r4): a memo of each segment's
     * decision, and one budget of decoded characters, about twice the outermost text, shared by every nested check.
     * Without them a token nested in a claim is checked again by each pass that reads it, at each level.
     */
    private static final class TokenChecks {
        private final Map<String, Boolean> decided = new HashMap<>();
        private long budget;

        /**
         * How many sensitive values the rules have met in this call so far (#406 redesign): only ever counts up, so a
         * check reads what a nested run of the rules met as the difference ({@link #meets}).
         */
        private long met;

        private TokenChecks(int length) {
            budget = 2L * length + 4096;
        }
    }

    /**
     * Runs {@code rules} inside the claim checks of the outermost call, opening them, sized by {@code length}, if this is
     * the outermost call.
     */
    static <T> T withTokenChecks(int length, Supplier<T> rules) {
        if (TOKEN_CHECKS.get() != null) {
            return rules.get();
        }
        TOKEN_CHECKS.set(new TokenChecks(length));
        try {
            return rules.get();
        } finally {
            TOKEN_CHECKS.remove();
        }
    }

    /**
     * Records that a rule met a sensitive value (#406 redesign): it is about to write a mask over bytes that are not
     * already exactly the form it writes. Every site that writes a mask reports here, so a check knows that the rules met
     * a secret from the rules themselves, never from comparing the text before and after.
     */
    static void met() {
        TokenChecks checks = TOKEN_CHECKS.get();
        if (checks != null) {
            checks.met++;
        }
    }

    /**
     * {@link #met} unless {@code original}, the bytes a rule is about to replace, already is exactly {@code written}, the
     * form it writes: a value the Redactor masked before, read again, is no sensitive value.
     */
    static void wrote(CharSequence original, String written) {
        if (!written.contentEquals(original)) {
            met();
        }
    }

    /** {@link #MASK} for the whole of {@code text}, reported as met ({@link #wrote}). */
    static String maskedWhole(String text) {
        wrote(text, MASK);
        return MASK;
    }

    /**
     * Whether {@code rules} meet a sensitive value ({@link #met}) while they run, inside the claim checks of the
     * outermost call, opening them, sized by {@code length}, if there are none.
     */
    static boolean meets(int length, Runnable rules) {
        return withTokenChecks(length, () -> {
            TokenChecks checks = TOKEN_CHECKS.get();
            long before = checks.met;
            rules.run();
            return checks.met > before;
        });
    }

    /**
     * Whether the base64url segment {@code segment} of a token is secret-bearing: redacting its decoded text, the rules
     * meet a sensitive value ({@link #meets}), whatever its bytes are: a secret-named claim, a JWK private member, a
     * scheme credential, a key block or a token holding one, at any level. Only the exact forms the rules write count as
     * no secret. Each segment is decided once per outermost call. Past the call's budget a segment is secret-bearing:
     * nothing shows it holds no credential (fail closed).
     */
    private static boolean secretBearing(String segment) {
        if (segment.isEmpty()) {
            return false;
        }
        TokenChecks checks = TOKEN_CHECKS.get();
        if (checks == null) {
            return withTokenChecks(segment.length(), () -> secretBearing(segment));
        }
        Boolean known = checks.decided.get(segment);
        if (known != null) {
            return known;
        }
        if (checks.budget < segment.length()) {
            return true;
        }
        checks.budget -= segment.length();
        String run = segment.length() % 4 == 1 ? segment.substring(0, segment.length() - 1) : segment;
        boolean secret;
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(run), StandardCharsets.UTF_8);
            secret = meets(decoded.length(), () -> redact(decoded));
        } catch (IllegalArgumentException notBase64) {
            secret = true;
        }
        checks.decided.put(segment, secret);
        return secret;
    }

    /** Whether a member named {@code name} is masked by the text rules: a secret name, or with {@code jwk} a JWK private member. */
    private static boolean isSecret(String name, boolean jwk) {
        return isSecretKey(name) || (jwk && JWK_PRIVATE_MEMBERS.contains(name));
    }

    /**
     * Fail closed (owner decision on #339, kept through #377 stage 2): the first secret name, plain ({@code "name":}) or
     * in JSON held in a JSON string ({@code \"name\":}), whose value the rules before this left as anything but the
     * mask or {@code null} has its value masked from just after its colon to the end of the text. The text rules see no
     * JSON value ({@link ProseRedaction}), so such a name is in a fragment no reading can bound. A name spelled at a
     * deeper escape level is plain in some decoding of the text, which {@link ProseRedaction#settled} reads.
     */
    private static String maskUnreadSecretNames(String text, boolean jwk) {
        int cut = -1;
        String quote = null;
        for (boolean embedded : new boolean[] {false, true}) {
            Matcher m = (embedded ? EMBEDDED_FIELD_NAME : FIELD_NAME).matcher(text);
            while (m.find() && (cut < 0 || m.end() < cut)) {
                String name = decodeName(m.group(1));
                if (isSecret(name, jwk) && !readsAsMasked(text, m.end(), name, embedded)) {
                    cut = m.end();
                    quote = embedded ? "\\\"" : "\"";
                    break;
                }
            }
        }
        if (cut < 0) {
            return text;
        }
        // The value is not a form the rules write (readsAsMasked): a sensitive value.
        met();
        // The spaces after the colon stay, as the field rules keep them.
        while (cut < text.length() && (text.charAt(cut) == ' ' || text.charAt(cut) == '\t')) {
            cut++;
        }
        return text.substring(0, cut) + quote + MASK + quote;
    }

    /**
     * Whether the value from {@code at}, after the secret name {@code name}'s colon, is exactly a form the rules write
     * (#406 decision, stage 2): {@code null}, or quoted as the name is, the mask or, for an {@code Authorization}-style
     * name, one of {@link #AUTH_SCHEMES} then the mask ({@link #masked}), or a list of those scheme forms
     * ({@link #isWrittenSchemeList}). It must end where a value ends: the end of the
     * text, whitespace, a comma or a closing bracket. Any other byte after it may be the rest of the secret, behind a
     * quote that closed early or a token that only starts like {@code null} (automated review rounds 1 and 2 on #408).
     */
    private static boolean readsAsMasked(String text, int at, String name, boolean embedded) {
        Matcher space = SPACE_RUN.matcher(text);
        int i = space.region(at, text.length()).lookingAt() ? space.end() : at;
        if (text.startsWith("null", i)) {
            return endsValue(text, i + 4);
        }
        String quote = embedded ? "\\\"" : "\"";
        if (text.startsWith("[", i)) {
            // The list form the tree's rule writes (isWrittenSchemeList), as the structure rule exempts it.
            int end = endOfStructure(text, i, embedded);
            return end > i && text.charAt(end - 1) == ']' && isWrittenSchemeList(name, text.substring(i, end), quote)
                    && endsValue(text, end);
        }
        if (!text.startsWith(quote, i)) {
            return false;
        }
        int value = i + quote.length();
        int close = text.indexOf(quote, value);
        if (close < 0) {
            return false;
        }
        String written = text.substring(value, close);
        return (written.equals(MASK) || (keepsScheme(name) && written.endsWith(" " + MASK)
                && AUTH_SCHEMES.contains(written.substring(0, written.length() - MASK.length() - 1).toLowerCase(Locale.ROOT))))
                && endsValue(text, close + quote.length());
    }

    /** Whether a value ending just before {@code at} ends where a value can: the end, whitespace, a comma or a closing bracket. */
    private static boolean endsValue(String text, int at) {
        return at == text.length() || ",}]".indexOf(text.charAt(at)) >= 0 || Character.isWhitespace(text.charAt(at));
    }

    /**
     * Masks every credential {@link #AUTH_SCHEME} finds, keeping the scheme ({@code Bearer [REDACTED]}).
     * A match kept as prose ({@link #isProse}) is read again from its word, so a scheme there
     * ({@code token DPoP <credential>}) is found too.
     */
    private static String maskSchemeCredentials(String text) {
        Matcher m = AUTH_SCHEME.matcher(text);
        StringBuilder out = null;
        int copied = 0;
        int from = 0;
        while (from < text.length() && m.find(from)) {
            if (isProse(m)) {
                from = m.end(1);
                continue;
            }
            out = out == null ? new StringBuilder(text.length()) : out;
            met();
            out.append(text, copied, m.start()).append(m.group(1)).append(' ').append(MASK);
            copied = m.end();
            from = copied;
        }
        return out == null ? text : out.append(text, copied, text.length()).toString();
    }

    /** A header line with its value masked as {@link KeyedValues#readHeaderLines} reads one, reporting nothing. */
    private static String rewriteHeaderLine(MatchResult m) {
        String value = m.group(3);
        if (keepsLine(m.group(2), value)) {
            return Matcher.quoteReplacement(m.group());
        }
        return Matcher.quoteReplacement(m.group(1) + masked(m.group(2), value));
    }

    /**
     * Reports ({@link #wrote}) each header line in {@code decoding}, a decoding of {@code above}'s escapes, whose value
     * is not the form {@link #masked} writes. The whole value to the end of the line is judged (Codex security
     * r1 on #412), unless a parser proves where it ends: the line is one {@link #ESCAPED_HEADER_LINE} reads in
     * {@code above}, inside a JSON value there that the parser reads, and its value ends where {@link #endOfEscapedLine}
     * ends it inside that value. Those bytes are what that level's rule judged; the bytes after are read by the rules
     * at that level as any other text.
     */
    private static void judgeDecodedHeaderLines(String decoding, Above above) {
        Matcher m = HEADER_LINE.matcher(decoding);
        Matcher spelled = ESCAPED_HEADER_LINE.matcher(above.text).useTransparentBounds(true).useAnchoringBounds(false);
        while (m.find()) {
            String name = m.group(2);
            String value = m.group(3);
            if (keepsLine(name, value)) {
                continue;
            }
            int end = m.end(3);
            int start = above.sources()[m.start()];
            if (start > 1 && spelled.region(start, above.text.length()).lookingAt()) {
                int depth = Integer.lowestOneBit(backslashesBefore(above.text, start - 1));
                int limit = endOfEscapedLine(above.text, spelled.end(), depth);
                // Only a parser proves the line is in a string and where that string ends: in a JSON value that reads,
                // an escaped line break is inside a string, which the first quote no backslash escapes closes.
                if (!above.inOneValue(start, limit)) {
                    limit = Integer.MAX_VALUE;
                }
                for (int i = m.start(3); i < end; i++) {
                    if (above.sources()[i] >= limit) {
                        end = i;
                        break;
                    }
                }
            }
            String judged = decoding.substring(m.start(3), end);
            wrote(judged, masked(name, judged));
        }
    }

    private static boolean keepsLine(String name, String value) {
        Matcher scheme = AUTH_SCHEME.matcher(value);
        return value.isBlank() || (keepsScheme(name) && scheme.lookingAt()
                && scheme.group(1).matches("(?i)Bearer|Basic") && isProse(scheme));
    }

    private static int backslashesBefore(String text, int index) {
        int i = index;
        while (i > 0 && text.charAt(i - 1) == '\\') {
            i--;
        }
        return index - i;
    }

    /**
     * Where the value of a header line quoted inside a JSON string ends: at the line break or the
     * closing quote of that string, or at the end of the text. The line break before the line was
     * escaped with {@code depth} backslashes: 1 in a JSON string, 2 in JSON embedded in one, and so on.
     * There, a run of {@code c} backslashes before {@code n} or {@code r} is a line break when
     * {@code c % (2 * depth) == depth}, and before a quote ends the string when
     * {@code c % (2 * depth) < depth}. Anything else, such as an escaped quote in a quoted cookie value,
     * is part of the value.
     */
    private static int endOfEscapedLine(String text, int start, int depth) {
        int i = start;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (c == '\r' || c == '\n' || c == '"') {
                return i;
            }
            int run = i;
            while (i < text.length() && text.charAt(i) == '\\') {
                i++;
            }
            if (i == text.length()) {
                return i;
            }
            int escapes = (i - run) % (2 * depth);
            char next = text.charAt(i);
            if (next == '\r' || next == '\n') {
                return i;
            }
            if (i > run && (((next == 'n' || next == 'r') && escapes == depth) || (next == '"' && escapes < depth))) {
                return run;
            }
            i++;
        }
        return i;
    }

    /**
     * The mask for the value of the secret field or credential header {@code name}: an
     * {@code Authorization}-style string value keeps its scheme ({@code Bearer [REDACTED]}) when it starts
     * with one of {@link #AUTH_SCHEMES}; any other value (or {@code null}, for a number or boolean) is
     * masked whole.
     */
    static String masked(String name, String value) {
        if (value != null && keepsScheme(name)) {
            Matcher scheme = SCHEME.matcher(value);
            if (scheme.lookingAt() && AUTH_SCHEMES.contains(scheme.group(1).toLowerCase(Locale.ROOT))) {
                return scheme.group(1) + " " + MASK;
            }
        }
        return MASK;
    }

    private static boolean keepsScheme(String name) {
        return name.toLowerCase(Locale.ROOT).endsWith("authorization");
    }

    /**
     * Whether a scheme match is prose ("Missing bearer token", "Basic authentication is required")
     * rather than a credential: one short all-letter word, and for {@code Basic} not the base64 of a
     * {@code user:pass} pair (RFC 7617), which can be all letters too ({@code dXNlcjpwYXNz}), even
     * with the period that ends a sentence after it. So is an arrow after {@code Token}, as the app's own
     * log lines put one after a token endpoint ({@code POST /oauth/token -> 200}); any other punctuation, and
     * an arrow after any other scheme, may be a credential ({@code Bearer -._~+/=}).
     */
    private static boolean isProse(MatchResult m) {
        String word = m.group(2) + m.group(3);
        boolean token = m.group(1).equalsIgnoreCase("Token");
        if (token && word.equals("->")) {
            return true;
        }
        // Token is also an ordinary word, as in "token endpoint: <url>".
        if (token && word.endsWith(":")) {
            word = word.substring(0, word.length() - 1);
        }
        return PROSE_WORD.matcher(word).matches()
                && !(m.group(1).equalsIgnoreCase("Basic") && isUserPass(withoutTrailingPeriods(m.group(2))));
    }

    private static String withoutTrailingPeriods(String token) {
        int end = token.length();
        while (end > 0 && token.charAt(end - 1) == '.') {
            end--;
        }
        return token.substring(0, end);
    }

    /**
     * Replaces the object or array value of every field named like a secret or a credential header
     * that {@code fields} finds with a masked string, through its matching close bracket or, in a body
     * cut off at the size limit, to the end of the text.
     */
    private static String maskStructures(String text, Pattern fields, boolean embedded, boolean jwk) {
        Matcher m = fields.matcher(text);
        StringBuilder out = null;
        int copied = 0;
        int from = 0;
        while (from < text.length() && m.find(from)) {
            from = m.end();
            if (isSecret(decodeName(m.group(1)), jwk)) {
                String quote = embedded ? "\\\"" : "\"";
                int end = endOfStructure(text, m.end(), embedded);
                if (isWrittenSchemeList(decodeName(m.group(1)), text.substring(m.end(), end), quote)) {
                    // Already the form the tree's rule writes: no sensitive value, and left as it is, as the mask is.
                    from = end;
                    continue;
                }
                met();
                out = out == null ? new StringBuilder(text.length()) : out;
                out.append(text, copied, m.end()).append(quote).append(MASK).append(quote);
                copied = end;
                from = copied;
            }
        }
        return out == null ? text : out.append(text, copied, text.length()).toString();
    }

    /**
     * Whether {@code structure}, the value of the secret-named {@code name}, is exactly a form the tree's secret-field
     * rule writes for a list (#406 redesign; the owner's posture of 2026-11-19): a non-empty array of strings, each one
     * of {@link #AUTH_SCHEMES}, a space and the mask, under an {@code Authorization}-style name, quoted with
     * {@code quote}. Such a value re-read is no sensitive value; any other structure is.
     */
    private static boolean isWrittenSchemeList(String name, String structure, String quote) {
        if (!keepsScheme(name) || structure.length() < 2 || structure.charAt(0) != '['
                || structure.charAt(structure.length() - 1) != ']') {
            return false;
        }
        Matcher item = Pattern.compile("\\s*" + Pattern.quote(quote) + "([A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*+) "
                + Pattern.quote(MASK) + Pattern.quote(quote) + "\\s*").matcher(structure);
        int at = 1;
        int last = structure.length() - 1;
        while (item.region(at, last).lookingAt()) {
            if (!AUTH_SCHEMES.contains(item.group(1).toLowerCase(Locale.ROOT))) {
                return false;
            }
            at = item.end();
            if (at == last) {
                return true;
            }
            if (structure.charAt(at) != ',') {
                return false;
            }
            at++;
        }
        return false;
    }

    /**
     * Where the JSON object or array starting at {@code start} ends; brackets inside strings don't
     * count. In embedded JSON every character may carry one more escape ({@code \"} is a quote of
     * the inner JSON), and an unescaped quote ends the outer string and with it the inner JSON.
     */
    private static int endOfStructure(String text, int start, boolean embedded) {
        return endOfStructure(text, start, embedded, i -> false);
    }

    /**
     * {@link #endOfStructure} that, read as plain JSON, also ends at a quote {@code outer} names: one of a level above,
     * which ends the string holding the structure.
     */
    private static int endOfStructure(String text, int start, boolean embedded, IntPredicate outer) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        int i = start;
        while (i < text.length()) {
            char c = text.charAt(i++);
            if (embedded && c == '"') {
                return i - 1;
            }
            if (embedded && c == '\\' && i < text.length()) {
                c = text.charAt(i++);
            }
            if (!embedded && c == '"' && outer.test(i - 1)) {
                return i - 1;
            }
            if (inString) {
                inString = escaped || c != '"';
                escaped = !escaped && c == '\\';
            } else if (c == '"') {
                inString = true;
            } else if (c == '{' || c == '[') {
                depth++;
            } else if ((c == '}' || c == ']') && --depth == 0) {
                return i;
            }
        }
        return text.length();
    }

    /**
     * For each position in {@code json}, where the string holding the JSON there ends: at the next quote of the level
     * above ({@code outer}, before the backslash a level down shows in front of it) or, for embedded JSON, the next bare
     * quote; else at the end. Read once from the end, so it costs one pass.
     */
    private static int[] stringEnds(String json, boolean embedded, IntPredicate outer) {
        int[] ends = new int[json.length() + 1];
        int next = json.length();
        ends[json.length()] = next;
        for (int k = json.length() - 1; k >= 0; k--) {
            if (json.charAt(k) == '"') {
                if (outer.test(k)) {
                    next = k > 0 && json.charAt(k - 1) == '\\' ? k - 1 : k;
                } else if (embedded && backslashesBefore(json, k) % 2 == 0) {
                    next = k;
                }
            }
            ends[k] = Math.min(next, json.length());
        }
        return ends;
    }




    /**
     * Masks the {@link #JWK_PRIVATE_MEMBERS} of every JSON object with a {@code kty} member, as a secret
     * field is masked: a string or scalar value becomes the mask, and so does an object or array, through
     * its close bracket. Only the JWK's own members count, not those of an object inside or next to it.
     * Finding the JWKs reads at most {@code 4n + 1024} characters of a text of length {@code n}, then
     * masks every private member name in the text instead, in a JWK or not: text that spends that budget
     * is nothing a payer would send, so it is over-masked rather than read for longer. {@code characters} is the
     * budget; {@link #redact(String)} gives {@code 4n + 1024}. {@code embedded}: JSON embedded in a JSON string.
     */
    static String maskJwks(String text, boolean embedded, int characters) {
        List<JwkValue> values = jwkValues(text, embedded, new int[] {characters});
        if (values.isEmpty()) {
            return text;
        }
        String masked = embedded ? "\\\"" + MASK + "\\\"" : "\"" + MASK + "\"";
        StringBuilder out = new StringBuilder(text.length());
        int copied = 0;
        for (JwkValue value : values) {
            out.append(text, copied, value.start()).append(masked);
            copied = value.end();
        }
        return out.append(text, copied, text.length()).toString();
    }

    /**
     * Where the value of each JWK private member that {@link #maskJwks(String, boolean, int)} masks starts and
     * ends, in order and apart: the opening quote (or bracket) through the closing quote (or bracket), and
     * where the member's name starts (its opening quote, or in embedded JSON the backslash before it). The
     * searches spend {@code budget[0]}, one character a step, and leave in it what is left (below 0 once spent).
     * A private member whose value this reading does not consume and that opens with a quote of another level
     * ({@link #opensOtherQuote}) comes {@link JwkValue#unread}, from its value to the end of the string holding it or of
     * the text: fail closed (#352, security round 1), as {@link #maskUnreadSecretNames} masks a secret name's value.
     */
    private static List<JwkValue> jwkValues(String text, boolean embedded, int[] budget) {
        TreeSet<Integer> names = jwkNames(text, embedded, budget);
        List<JwkValue> values = new ArrayList<>();
        Matcher field = (embedded ? EMBEDDED_JSON_FIELD : JSON_FIELD).matcher(text);
        Matcher structure = (embedded ? EMBEDDED_JSON_FIELD_STRUCTURE : JSON_FIELD_STRUCTURE).matcher(text);
        Matcher member = (embedded ? EMBEDDED_JWK_PRIVATE_NAME : JWK_PRIVATE_NAME).matcher(text);
        int[] limits = null;
        int copied = 0;
        // The length of a quote: an embedded one has a backslash before it.
        int quote = embedded ? 2 : 1;
        for (int name : names) {
            // A name inside a value already masked goes with it, except one that opens on the quote that closed
            // that value (malformed: {"d":""p":...}), whose own value still comes after it.
            if (name < copied - quote) {
                continue;
            }
            if (structure.region(name, text.length()).lookingAt() && structure.end() >= copied
                    && JWK_PRIVATE_MEMBERS.contains(decodeName(structure.group(1)))) {
                copied = endOfStructure(text, structure.end(), embedded);
                values.add(new JwkValue(structure.end(), copied, name, false));
            } else if (field.region(name, text.length()).lookingAt() && field.end(2) >= copied
                    && JWK_PRIVATE_MEMBERS.contains(decodeName(field.group(1)))) {
                copied = field.end();
                values.add(new JwkValue(field.end(2), copied, name, false));
            } else if (member.region(name, text.length()).lookingAt() && member.end() >= copied) {
                int start = embedded ? afterSpace(text, member.end()) : afterJavaSpace(text, member.end());
                if (limits == null) {
                    limits = stringEnds(text, embedded, k -> false);
                }
                int limit = limits[start];
                if (start < limit && opensOtherQuote(text, start, embedded)) {
                    copied = limit;
                    values.add(new JwkValue(start, limit, name, true));
                }
            }
        }
        return values;
    }

    /**
     * Where the name of each {@link #JWK_PRIVATE_MEMBERS} member of a JWK in {@code text} starts, as {@link #jwkValues}
     * finds them. Once the budget is spent, every private member name in the text, in a JWK or not.
     */
    private static TreeSet<Integer> jwkNames(String text, boolean embedded, int[] budget) {
        Matcher type = (embedded ? EMBEDDED_JWK_TYPE : JWK_TYPE).matcher(text);
        Matcher kty = (embedded ? EMBEDDED_KTY_NAME : KTY_NAME).matcher(text);
        Pattern every = embedded ? EMBEDDED_JWK_PRIVATE_NAME : JWK_PRIVATE_NAME;
        // Where the text read by objects() so far ends: every object before it is known.
        int readEnd = 0;
        Map<Integer, Integer> matching = new HashMap<>();
        TreeSet<Integer> names = new TreeSet<>();
        // The last kty found not to be in an object, and how its search ended.
        int outside = -1;
        int outsideResult = NOT_IN_BRACKETS;
        while (type.find()) {
            int member = type.start();
            if (member < readEnd || !opensName(text, member, embedded, budget)) {
                continue;
            }
            int start = startOfObject(text, member, embedded, matching, outside, outsideResult, budget);
            if (start == OUT_OF_TIME) {
                return everyPrivateMember(text, every);
            }
            if (start < 0) {
                outside = member;
                outsideResult = start;
                continue;
            }
            List<JsonObject> objects = new ArrayList<>();
            int end = objects(text, start, embedded, matching, objects, budget);
            if (end == OUT_OF_TIME) {
                return everyPrivateMember(text, every);
            }
            readEnd = end;
            for (JsonObject object : objects) {
                if (object.names().stream().anyMatch(name -> kty.region(name, text.length()).lookingAt())) {
                    names.addAll(object.names());
                }
            }
        }
        return names;
    }

    /** Where whitespace as {@link #EMBEDDED_SPACE} reads it, from {@code from} in {@code text}, ends. */
    private static int afterSpace(String text, int from) {
        Matcher space = SPACE_RUN.matcher(text);
        return space.region(from, text.length()).lookingAt() ? space.end() : from;
    }

    /** Where Java's whitespace ({@code \s}, as {@link #JSON_FIELD} reads it), from {@code from} in {@code text}, ends. */
    private static int afterJavaSpace(String text, int from) {
        int i = from;
        while (i < text.length() && " \t\n\013\f\r".indexOf(text.charAt(i)) >= 0) {
            i++;
        }
        return i;
    }

    /**
     * Whether a member's value from {@code at} in {@code text} opens with a quote of another escape level than the
     * reading's own ({@code "} in plain JSON, {@code \"} in {@code embedded} JSON): a quote after another number of
     * backslashes, or a unicode escape of one after an odd number (in embedded JSON, three or more). No reading of this
     * level consumes such a value, and it may be the member's own value quoted as the level below spells it, so it is
     * masked (#352, security round 1). Any other value no reading consumes (a bare word, a second colon, a string cut
     * short) is kept, as the leak scanner keeps it.
     */
    private static boolean opensOtherQuote(String text, int at, boolean embedded) {
        int i = at;
        while (i < text.length() && text.charAt(i) == '\\') {
            i++;
        }
        int run = i - at;
        if (i >= text.length()) {
            return false;
        }
        if (text.charAt(i) == '"') {
            return run != (embedded ? 1 : 0);
        }
        return run % 2 == 1 && run >= (embedded ? 3 : 1) && text.regionMatches(true, i, "u0022", 0, 5);
    }

    /**
     * A JWK private member's value found by {@link #jwkValues}: where it starts and ends, and where its name starts.
     * {@code unread}: a value the reading does not consume, from its start to the end of the string holding it; it is
     * masked only where no other reading masks a value from there ({@link #withUnread}).
     */
    private record JwkValue(int start, int end, int name, boolean unread) {
    }

    /**
     * {@code masks} and each of the {@code unread} masks that starts where no mask in {@code masks} covers: a value one
     * reading does not consume and another reads whole is masked as that one reads it, so a value quoted with unicode
     * escapes in plain JSON keeps the rest of the text; a value no reading consumes is masked to the end of the string
     * holding it.
     */
    private static List<Mask> withUnread(List<Mask> masks, List<Mask> unread) {
        if (unread.isEmpty()) {
            return masks;
        }
        Coverage coverage = new Coverage(masks);
        List<Mask> all = new ArrayList<>(masks);
        for (Mask mask : unread) {
            if (!coverage.startsAt(mask.start()) && coverage.reach(mask.start()) <= mask.start()) {
                all.add(mask);
            }
        }
        return all;
    }

    /** Where masks start, in order, and the furthest any mask starting up to each place reaches. */
    private static final class Coverage {

        private final int[] starts;
        private final int[] reach;

        Coverage(List<Mask> masks) {
            List<Mask> sorted = new ArrayList<>(masks);
            sorted.sort((a, b) -> Integer.compare(a.start(), b.start()));
            starts = new int[sorted.size()];
            reach = new int[sorted.size()];
            for (int i = 0; i < sorted.size(); i++) {
                starts[i] = sorted.get(i).start();
                reach[i] = Math.max(i > 0 ? reach[i - 1] : 0, sorted.get(i).end());
            }
        }

        /** Whether a mask starts at {@code position}. */
        boolean startsAt(int position) {
            return Arrays.binarySearch(starts, position) >= 0;
        }

        /** The furthest any mask starting at or before {@code position} reaches, or -1 with none. */
        int reach(int position) {
            int at = Arrays.binarySearch(starts, position);
            if (at < 0) {
                at = -at - 2;
            } else {
                while (at + 1 < starts.length && starts[at + 1] == position) {
                    at++;
                }
            }
            return at < 0 ? -1 : reach[at];
        }
    }

    /** What a {@link Decoder} reads at the end of its level: the end of the text, or the quote closing the string. */
    private static final int END = -1;






    /**
     * Every JWK private member's value in the text, as masks on it: in plain JSON and in JSON embedded in a JSON
     * string. Deeper escape levels are read by {@link ProseRedaction#settled}, on every decoding of the output.
     */
    private static List<Mask> jwkMasks(String text, Discovery discovery) {
        List<Mask> masks = new ArrayList<>();
        List<Mask> unread = new ArrayList<>();
        for (JwkValue value : discovery.read("plain", text, false, discovery.plain)) {
            (value.unread() ? unread : masks).add(new Mask(value.start(), value.end(), "\"" + MASK + "\""));
        }
        // With a unicode escape, a quote may be spelled two ways; a decoding of the text reads that level
        // (ProseRedaction.settled).
        if (!UNICODE_ESCAPE.matcher(text).find()) {
            for (JwkValue value : discovery.read("embedded", text, true, discovery.embedded)) {
                (value.unread() ? unread : masks).add(new Mask(value.start(), value.end(), "\\\"" + MASK + "\\\""));
            }
        }
        return withUnread(masks, unread);
    }

    /** A read JWK discovery made at an escape level: how much of that level's budget was left before and after it. */
    record DiscoveryRead(String level, int before, int after) {
    }

    /**
     * What JWK discovery has left to read at each escape level: {@code 4n + 1024} characters for the plain and
     * the embedded JSON of a text of length {@code n}. Reading the text again (after its key blocks are masked) spends
     * what is left, but no more than {@code 4m + 1024} for the text it reads then, of length {@code m}.
     */
    private static final class Discovery {

        private final int[] plain;
        private final int[] embedded;
        private final List<DiscoveryRead> reads;

        Discovery(int length, List<DiscoveryRead> reads) {
            plain = new int[] {4 * length + 1024};
            embedded = new int[] {4 * length + 1024};
            this.reads = reads;
        }

        /**
         * {@link #jwkValues} at {@code level}, spending {@code budget}, recorded in the reads. A read gets no more
         * than {@code 4m + 1024} for a {@code text} of length {@code m}, however much the level has left: a second
         * read, of a text masking its key blocks has shortened, gets no more than a first read of that text would.
         */
        List<JwkValue> read(String level, String text, boolean embedded, int[] budget) {
            return spend(level, text, budget, left -> jwkValues(text, embedded, left));
        }

        private <T> T spend(String level, String text, int[] budget, java.util.function.Function<int[], T> search) {
            int before = budget[0];
            int allowance = Math.min(before, 4 * text.length() + 1024);
            int[] left = {allowance};
            T found = search.apply(left);
            budget[0] = left[0] < 0 ? left[0] : before - (allowance - left[0]);
            if (reads != null) {
                reads.add(new DiscoveryRead(level, before, budget[0]));
            }
            return found;
        }
    }

    /**
     * Every PEM block and PGP private key block in {@code given}, its armor read in any letter case ({@link #armorInCapitals}),
     * as masks on it: a terminated block is masked whole, its
     * armor header and footer too (#377: the replay scanner reads any armor header in the Redactor's output as a leak);
     * an unterminated private key header is masked to the end of the text, unless it is in a terminated block or already
     * masked; and any other armor header is masked itself, so no header is left in the output.
     */
    private static List<Mask> pemMasks(String given) {
        // Found in the text with its armor in capitals: the same indices as the text's, where the masks go.
        String text = armorInCapitals(given);
        List<Mask> masks = new ArrayList<>();
        List<int[]> blocks = keyBlocks(text);
        for (int[] block : blocks) {
            masks.add(new Mask(block[0], block[1], MASK));
        }
        // The blocks are in order and apart: one pointer walks them as the headers are found, and a header in a
        // block resumes the search after that block, so the text is read once.
        Matcher header = UNTERMINATED_PEM_KEY.matcher(text);
        int next = 0;
        while (header.find()) {
            int start = header.start();
            while (next < blocks.size() && blocks.get(next)[1] <= start) {
                next++;
            }
            if (next < blocks.size() && blocks.get(next)[0] <= start) {
                header.region(blocks.get(next)[1], text.length());
                continue;
            }
            masks.add(new Mask(start, text.length(), MASK));
            break;
        }
        // A header in a mask above goes with that mask (applyMasks).
        Matcher armor = ARMOR_HEADER.matcher(text);
        while (armor.find()) {
            masks.add(new Mask(armor.start(), armor.end(), MASK));
        }
        return masks;
    }

    /**
     * Every terminated armor block in the text, in order, as {@code {start, end}}: an armor header of a label of
     * capital letters, digits and spaces, up to the first footer of the same label after it, and the next block
     * searched for after that footer. A header with no such footer opens no block. This is what the regular expression
     * {@code -----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----} (DOTALL) finds in turn, found in one linear pass (#390).
     *
     * <p>A label is the whole run of label characters after the armor word, as the dashes after it are not label
     * characters, so each header and footer has one label. The footers are listed by label first, in
     * {@link ArmorLabels}. The headers are then read in order, and a header's end is past every earlier header's, so a
     * footer that starts before it can close no later header either and is dropped: each footer is passed once.
     */
    static List<int[]> keyBlocks(String text) {
        ArmorLabels labels = new ArmorLabels();
        // Footer i starts at footerAt[i] and ends at footerEnd[i]; the footers of one label are chained in order by
        // nextFooter, from labels.first to labels.last of that label's node.
        IntList footerAt = new IntList();
        IntList footerEnd = new IntList();
        IntList nextFooter = new IntList();
        for (int at = text.indexOf(ARMOR_END); at >= 0; at = text.indexOf(ARMOR_END, at + 1)) {
            int labelStart = at + ARMOR_END.length();
            int labelEnd = armorLabelEnd(text, labelStart);
            if (labelEnd > labelStart && text.startsWith(ARMOR_DASHES, labelEnd)) {
                int footer = footerAt.size();
                footerAt.add(at);
                footerEnd.add(labelEnd + ARMOR_DASHES.length());
                nextFooter.add(-1);
                int node = labels.add(text, labelStart, labelEnd);
                int last = labels.last.get(node);
                if (last < 0) {
                    labels.first.set(node, footer);
                } else {
                    nextFooter.set(last, footer);
                }
                labels.last.set(node, footer);
            }
        }
        List<int[]> blocks = new ArrayList<>();
        int from = 0;
        for (int at = text.indexOf(ARMOR_BEGIN); at >= 0; at = text.indexOf(ARMOR_BEGIN, Math.max(at + 1, from))) {
            int labelStart = at + ARMOR_BEGIN.length();
            int labelEnd = armorLabelEnd(text, labelStart);
            if (labelEnd == labelStart || !text.startsWith(ARMOR_DASHES, labelEnd)) {
                continue;
            }
            int node = labels.find(text, labelStart, labelEnd);
            if (node < 0) {
                continue;
            }
            int headerEnd = labelEnd + ARMOR_DASHES.length();
            int footer = labels.first.get(node);
            while (footer >= 0 && footerAt.get(footer) < headerEnd) {
                footer = nextFooter.get(footer);
            }
            if (footer >= 0) {
                blocks.add(new int[] {at, footerEnd.get(footer)});
                from = footerEnd.get(footer);
                footer = nextFooter.get(footer);
            }
            labels.first.set(node, footer);
        }
        return blocks;
    }

    /**
     * The footer labels of {@link #keyBlocks} and of {@link #opensAnUnterminatedKey}, in a trie over the
     * {@value #ARMOR_LABEL_CHARS} armor label characters, a node per distinct prefix. A node's children are chained as
     * siblings, so finding a child reads at most that many nodes, and a label is added or found in time linear in its
     * length: no hash of the label is taken, which labels could be chosen to collide on (automated review on #395, #396).
     */
    private static final class ArmorLabels {
        private final IntList firstChild = new IntList();
        private final IntList nextSibling = new IntList();
        private final StringBuilder edge = new StringBuilder();
        /**
         * Per node, -1 until set: in {@link #keyBlocks}, the first footer of its label not yet passed and its label's
         * last footer; in {@link #opensAnUnterminatedKey}, {@code last} is where its label's last footer starts.
         */
        final IntList first = new IntList();
        final IntList last = new IntList();

        ArmorLabels() {
            node('\0');
        }

        /** The node of the label {@code text[start, end)}, added with its prefixes if new. */
        int add(String text, int start, int end) {
            int node = 0;
            for (int i = start; i < end; i++) {
                char c = text.charAt(i);
                int child = child(node, c);
                if (child < 0) {
                    child = node(c);
                    nextSibling.set(child, firstChild.get(node));
                    firstChild.set(node, child);
                }
                node = child;
            }
            return node;
        }

        /** The node of the label {@code text[start, end)}, or -1 if no footer label starts with it. */
        int find(String text, int start, int end) {
            int node = 0;
            for (int i = start; i < end && node >= 0; i++) {
                node = child(node, text.charAt(i));
            }
            return node;
        }

        private int child(int node, char c) {
            int child = firstChild.get(node);
            while (child >= 0 && edge.charAt(child) != c) {
                child = nextSibling.get(child);
            }
            return child;
        }

        private int node(char c) {
            edge.append(c);
            firstChild.add(-1);
            nextSibling.add(-1);
            first.add(-1);
            last.add(-1);
            return edge.length() - 1;
        }
    }

    /** A growable list of ints, without boxing. */
    private static final class IntList {
        private int[] values = new int[16];
        private int size;

        void add(int value) {
            if (size == values.length) {
                values = Arrays.copyOf(values, 2 * size);
            }
            values[size++] = value;
        }

        int get(int i) {
            return values[i];
        }

        void set(int i, int value) {
            values[i] = value;
        }

        int size() {
            return size;
        }
    }

    /** Where the run of armor label characters (capital letters, digits and spaces) that starts at {@code at} ends. */
    private static int armorLabelEnd(String text, int at) {
        int end = at;
        while (end < text.length() && isArmorLabelChar(text.charAt(end))) {
            end++;
        }
        return end;
    }

    private static boolean isArmorLabelChar(char c) {
        return c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == ' ';
    }

    /**
     * {@code text} with each mask's stretch replaced: a mask inside another goes with it, and masks that only
     * overlap are masked as one, by the first one's replacement.
     */
    private static String applyMasks(String text, List<Mask> masks) {
        if (masks.isEmpty()) {
            return text;
        }
        masks.sort((a, b) -> a.start() != b.start() ? Integer.compare(a.start(), b.start()) : Integer.compare(b.end(), a.end()));
        StringBuilder out = new StringBuilder(text.length());
        int copied = 0;
        for (int i = 0; i < masks.size(); i++) {
            Mask mask = masks.get(i);
            int end = mask.end();
            while (i + 1 < masks.size() && masks.get(i + 1).start() < end) {
                end = Math.max(end, masks.get(++i).end());
            }
            wrote(text.subSequence(mask.start(), end), mask.replacement());
            out.append(text, copied, mask.start()).append(mask.replacement());
            copied = end;
        }
        return out.append(text, copied, text.length()).toString();
    }

    /** A stretch of the text to replace: where it starts and ends, and what replaces it. */
    private record Mask(int start, int end, String replacement) {
    }




    /** {@link #startOfObject}: no open bracket before the member, to the start of the text or the string. */
    private static final int NOT_IN_BRACKETS = -1;

    /** {@link #startOfObject}: the member is in an array, not an object. */
    private static final int IN_ARRAY = -2;

    /** {@link #startOfObject} and {@link #objects}: the budget is spent. */
    private static final int OUT_OF_TIME = -3;

    /**
     * Where the name of every {@link #JWK_PRIVATE_MEMBERS} field in the text starts, in a JWK or not. Only
     * the names are matched, not the values before them: in malformed text a value can end at the quote
     * that opens the next name ({@code "x":""d":}), and a search for whole fields would skip that name.
     */
    private static TreeSet<Integer> everyPrivateMember(String text, Pattern names) {
        TreeSet<Integer> found = new TreeSet<>();
        Matcher m = names.matcher(text);
        while (m.find()) {
            found.add(m.start());
        }
        return found;
    }

    /**
     * Whether the quote at {@code member} opens a string rather than being escaped inside one: one
     * backslash before it in embedded JSON ({@code \"}, not {@code \\\"}), none in plain JSON. The
     * backslashes it reads are charged to the budget.
     */
    private static boolean opensName(String text, int member, boolean embedded, int[] budget) {
        int run = backslashesBefore(text, embedded ? member + 1 : member);
        budget[0] -= run;
        return embedded ? run % 4 == 1 : run % 2 == 0;
    }

    /** A JSON object found by {@link #objects}: where it starts and where each of its own members' names starts. */
    private record JsonObject(int start, List<Integer> names) {
    }

    /**
     * Where the JSON object that holds the member whose name starts at {@code member} starts, or
     * {@link #NOT_IN_BRACKETS} or {@link #IN_ARRAY} if it is not in an object, or {@link #OUT_OF_TIME}
     * once the searches have read {@code budget[0]} characters in all, a run of backslashes before a
     * quote included. Reads back from the member,
     * skipping strings and closed brackets, and jumping over each pair of brackets already matched, by
     * an earlier search (which adds each pair it matches to {@code matching}) or by {@link #objects}.
     * Reading back to {@code outside}, a member found not to be in an object (its search ended with
     * {@code outsideResult}), outside any string, ends the same way: at any bracket depth for
     * {@link #NOT_IN_BRACKETS}, outside any bracket for {@link #IN_ARRAY}. In
     * embedded JSON, where an inner quote is {@code \"} and an escaped one {@code \\\"}, an unescaped
     * quote is the start of the outer string, so the member is not in embedded JSON.
     */
    private static int startOfObject(String text, int member, boolean embedded, Map<Integer, Integer> matching,
            int outside, int outsideResult, int[] budget) {
        // The close brackets read back over and not yet matched, innermost last.
        List<Integer> closes = new ArrayList<>();
        boolean inString = false;
        for (int i = member - 1; i >= 0; i--) {
            if (--budget[0] < 0) {
                return OUT_OF_TIME;
            }
            char c = text.charAt(i);
            if (c == '"') {
                int run = backslashesBefore(text, i);
                budget[0] -= run;
                if (budget[0] < 0) {
                    return OUT_OF_TIME;
                }
                if (embedded && run % 2 == 0) {
                    return NOT_IN_BRACKETS;
                }
                if (run % (embedded ? 4 : 2) == (embedded ? 1 : 0)) {
                    inString = !inString;
                }
                i -= run;
                if (i == outside && !inString && (closes.isEmpty() || outsideResult == NOT_IN_BRACKETS)) {
                    return outsideResult;
                }
            } else if (!inString && (c == '}' || c == ']') && matching.containsKey(i)) {
                i = matching.get(i);
            } else if (!inString && (c == '}' || c == ']')) {
                closes.add(i);
            } else if (!inString && (c == '{' || c == '[')) {
                if (closes.isEmpty()) {
                    return c == '{' ? i : IN_ARRAY;
                }
                matching.put(closes.removeLast(), i);
            }
        }
        return NOT_IN_BRACKETS;
    }

    /**
     * Adds to {@code found} every JSON object from the one starting at {@code start} through its close
     * bracket, the ones inside it included, and returns where it stopped reading: after that bracket, or
     * at the end of the text or of the string holding embedded JSON. Each object comes with where each of
     * its own members' names starts: the
     * opening quote, or in embedded JSON the backslash before it. Reads the text as
     * {@link #endOfStructure} does. {@code matching} maps each bracket of an object read so far to the
     * other one: this adds the objects it closes, and skips an object read before. Returns
     * {@link #OUT_OF_TIME} once the budget is spent, as {@link #startOfObject} does.
     */
    private static int objects(String text, int start, boolean embedded, Map<Integer, Integer> matching,
            List<JsonObject> found, int[] budget) {
        // The open objects, innermost last, with null for an open array.
        List<JsonObject> open = new ArrayList<>();
        boolean inString = false;
        boolean escaped = false;
        boolean nameNext = false;
        int i = start;
        while (i < text.length()) {
            if (--budget[0] < 0) {
                return OUT_OF_TIME;
            }
            int at = i;
            char c = text.charAt(i++);
            if (embedded && c == '"') {
                break;
            }
            if (embedded && c == '\\' && i < text.length()) {
                c = text.charAt(i++);
            }
            if (inString) {
                inString = escaped || c != '"';
                escaped = !escaped && c == '\\';
            } else if (c == '"') {
                inString = true;
                if (nameNext) {
                    open.getLast().names().add(at);
                    nameNext = false;
                }
            } else if (c == '{' && at > start && matching.containsKey(at)) {
                i = matching.get(at) + 1;
                nameNext = false;
            } else if (c == '{') {
                JsonObject object = new JsonObject(at, new ArrayList<>());
                found.add(object);
                open.add(object);
                nameNext = true;
            } else if (c == '[') {
                open.add(null);
                nameNext = false;
            } else if (c == ',') {
                nameNext = open.getLast() != null;
            } else if (c == '}' || c == ']') {
                JsonObject object = open.removeLast();
                if (object != null) {
                    matching.put(at, object.start());
                    matching.put(object.start(), at);
                }
                nameNext = false;
                if (open.isEmpty()) {
                    break;
                }
            }
        }
        return i;
    }

    private static boolean isUserPass(String token) {
        String decoded;
        try {
            decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(Base64.getDecoder().decode(token)))
                    .toString();
        } catch (IllegalArgumentException | CharacterCodingException e) {
            return false;
        }
        return decoded.indexOf(':') >= 0 && decoded.chars().noneMatch(Character::isISOControl);
    }

    /**
     * Whether a JSON field with this name holds a secret and is always masked. Case ({@link #folded}), {@code _} and
     * {@code -} are ignored, so {@code client_secret}, {@code clientSecret} and {@code client-secret}
     * all match.
     */
    public static boolean isSecretField(String name) {
        return name != null
                && SECRET_FIELDS.contains(folded(name).replace("_", "").replace("-", ""));
    }

    /** Whether a header with this name carries credentials and must never be shown verbatim. */
    public static boolean isSensitiveHeader(String name) {
        return name != null && SENSITIVE_HEADERS.contains(folded(name));
    }

    /**
     * Returns an unmodifiable copy of {@code headers} (iteration order kept) in
     * which credential headers are masked and every other value is passed through
     * {@link #redact(String)}. For {@code Authorization}-style headers a listed scheme
     * ({@link #AUTH_SCHEMES}) is kept ({@code Bearer [REDACTED]}) so diagnostics can still tell which
     * scheme was sent; any other first word may be the credential itself, and the value is masked whole,
     * as in a tree or a header line ({@link #masked}).
     */
    public static Map<String, List<String>> redactHeaders(Map<String, List<String>> headers) {
        if (headers == null || headers.isEmpty()) {
            return Map.of();
        }
        Map<String, List<String>> out = new LinkedHashMap<>();
        headers.forEach((name, values) -> {
            List<String> safe = values == null ? List.of() : values.stream()
                    .map(v -> redactHeaderValue(name, v))
                    .toList();
            out.put(name, safe);
        });
        return Collections.unmodifiableMap(out);
    }

    /**
     * Returns JSON-shaped plain data redacted by the same rules as a JSON text ({@link #redact(String)}), as new plain
     * data, or {@code null} if {@code value} is {@code null}.
     *
     * <p>{@code value} may hold only {@code null}, strings, booleans, the JDK's own number types ({@code Integer},
     * {@code Long}, {@code Short}, {@code Byte}, {@code Double}, {@code Float}, {@code BigInteger} and
     * {@code BigDecimal}), maps whose keys are all strings, and lists, holding only the same (#377, typed tree). Any
     * other value anywhere in it (a record, an enum, a set, an array, a map with a key that is not a string, a Jackson
     * tree) is rejected, and the whole result is the mask: a caller converts such values to plain data first.
     *
     * <p>The tree is read once into the JSON path's own nodes and redacted there ({@link JsonRedaction#redactTree}), so
     * each string, member name and secret-named or JWK member is redacted exactly as it is in the same tree written as
     * JSON text. Maps keep their order, and numbers and booleans are returned as they are. A tree that weighs more than
     * {@link JsonRedaction#MAX_WEIGHT}, nests deeper than {@link JsonRedaction#MAX_DEPTH}, or that the JSON path would
     * mask whole as a text, is the mask, as is any failure while it is read.
     */
    public static Object redactTree(Object value) {
        try {
            return JsonRedaction.redactTree(value);
        } catch (Exception | LinkageError | AssertionError | StackOverflowError failed) {
            // Fail closed (#360, #377): a caller value that cannot be read or redacted is not kept, nor is its error.
            met();
            return MASK;
        }
    }

    /** Whether a field with this name holds a secret or a credential header's value. */
    static boolean isSecretKey(String key) {
        return isSecretField(key) || isSensitiveHeader(key);
    }

    private static String redactHeaderValue(String name, String value) {
        if (value == null) {
            return null;
        }
        if (!isSensitiveHeader(name)) {
            return redact(value);
        }
        return masked(name, value.strip());
    }
}
