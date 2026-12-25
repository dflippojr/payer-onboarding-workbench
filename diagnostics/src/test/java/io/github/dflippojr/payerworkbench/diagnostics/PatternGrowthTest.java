package io.github.dflippojr.payerworkbench.diagnostics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/** How the work of the patterns in this module grows with the length of the text they read. */
class PatternGrowthTest {

    /** Punctuation the texts the checks read are made of. */
    private static final List<String> MARKS = List.of("", "-", "_", ".", ",", ":", "/", "|", "=", "+", "%", "\"", "'", "\\",
            "[", "{", "(", " ", "\n", "0", "a");

    /** A text whose reads are counted: the work a pattern does on it. */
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
            return text.subSequence(start, end);
        }

        @Override
        public String toString() {
            return text;
        }
    }

    /**
     * Every pattern a class of this module keeps does work that grows linearly with the length of the text: the characters
     * it reads are counted at two lengths, so no clock decides. The texts repeat what the patterns themselves spell, each
     * with every mark, so a pattern added later is held to the same. Each pattern must find something in one of them, as a
     * text that stops at the start of a pattern shows nothing about the rest of it.
     */
    @Test
    void everyPatternReadsATextInWorkThatGrowsLinearlyWithItsLength() throws Exception {
        List<Field> fields = patternFields();
        assertTrue(fields.size() > 1, "patterns found");
        Set<String> words = new LinkedHashSet<>(List.of(""));
        for (Field field : fields) {
            words.addAll(wordsOf((Pattern) field.get(null)));
        }
        int small = 1 << 9;
        List<String> failures = new ArrayList<>();
        for (Field field : fields) {
            Pattern pattern = (Pattern) field.get(null);
            String name = field.getDeclaringClass().getSimpleName() + "." + field.getName();
            boolean found = false;
            for (String word : words) {
                for (String mark : MARKS) {
                    String fragment = word + mark;
                    if (fragment.isEmpty()) {
                        continue;
                    }
                    for (String end : List.of("", "\n")) {
                        String text = fragment.repeat(small / fragment.length()) + end;
                        found |= pattern.matcher(text).find();
                        long few = reads(pattern, text);
                        long many = reads(pattern, fragment.repeat(4 * small / fragment.length()) + end);
                        if (many > 6 * few + 4096) {
                            failures.add(name + " grows");
                        }
                    }
                }
            }
            if (!found) {
                failures.add(name + " finds nothing");
            }
        }
        assertEquals(List.of(), failures.stream().distinct().toList());
    }

    /**
     * What {@code pattern} spells: its runs of literal characters, without classes, groups and quantifiers, and all of them
     * in one, joined by nothing and by a digit, which most classes hold.
     */
    private static Set<String> wordsOf(Pattern pattern) {
        // A quoted part is spelled out first, with an escape before each mark.
        String literals = Pattern.compile("\\\\Q(.*?)\\\\E").matcher(pattern.pattern())
                .replaceAll(quoted -> Matcher.quoteReplacement(quoted.group(1).replaceAll("[^A-Za-z0-9]", "\\\\$0")))
                .replaceAll("\\(\\?(?:[a-z]+\\)|[:=!>]|<[=!])", " ")
                .replaceAll("\\\\[A-Za-z]", " ")
                .replaceAll("(?<!\\\\)\\[(?:\\\\.|[^\\]\\\\])*\\]", " ")
                .replaceAll("(?<!\\\\)[()?*+^$]|(?<!\\\\)\\{[0-9,]+\\}", "")
                .replaceAll("(?<!\\\\)\\|", " ")
                .replace("\\", "");
        Set<String> words = new LinkedHashSet<>();
        for (String word : literals.split(" +")) {
            if (!word.isEmpty()) {
                words.add(word);
            }
        }
        List<String> parts = List.copyOf(words);
        words.add(literals.strip());
        words.add(String.join("", parts));
        words.add(String.join("0", parts));
        return words;
    }

    /** Every static pattern of the module's own classes, read from where they were compiled to. */
    private static List<Field> patternFields() throws Exception {
        Path root = Path.of(DiagnosticEngine.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        List<Field> fields = new ArrayList<>();
        try (Stream<Path> files = Files.walk(root)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".class")).sorted().toList()) {
                String name = root.relativize(file).toString().replaceAll("[/\\\\]", ".").replaceAll("\\.class$", "");
                for (Field field : Class.forName(name).getDeclaredFields()) {
                    if (field.getType() == Pattern.class && Modifier.isStatic(field.getModifiers())) {
                        field.setAccessible(true);
                        fields.add(field);
                    }
                }
            }
        }
        return fields;
    }

    private static long reads(Pattern pattern, String text) {
        CountedText counted = new CountedText(text);
        Matcher m = pattern.matcher(counted);
        while (m.find()) {
            // every match
        }
        return counted.reads;
    }
}
