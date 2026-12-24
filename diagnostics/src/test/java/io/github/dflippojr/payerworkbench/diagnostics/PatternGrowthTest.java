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
     * it reads are counted at two lengths, so no clock decides. The texts repeat the words the patterns themselves spell,
     * each with every mark, so a pattern added later is held to the same.
     */
    @Test
    void everyPatternReadsATextInWorkThatGrowsLinearlyWithItsLength() throws Exception {
        List<Field> fields = patternFields();
        assertTrue(fields.size() > 1, "patterns found");
        Set<String> words = new LinkedHashSet<>(List.of(""));
        for (Field field : fields) {
            // The words a pattern spells, without the escapes that are no text.
            Matcher word = Pattern.compile("[A-Za-z0-9:/.]{2,}").matcher(((Pattern) field.get(null)).pattern()
                    .replaceAll("\\\\[A-Za-z]", " ").replace("\\", ""));
            while (word.find()) {
                words.add(word.group());
            }
        }
        int small = 1 << 9;
        List<String> failures = new ArrayList<>();
        for (Field field : fields) {
            Pattern pattern = (Pattern) field.get(null);
            for (String word : words) {
                for (String mark : MARKS) {
                    String fragment = word + mark;
                    if (fragment.isEmpty()) {
                        continue;
                    }
                    for (String end : List.of("", "\n")) {
                        long few = reads(pattern, fragment.repeat(small / fragment.length()) + end);
                        long many = reads(pattern, fragment.repeat(4 * small / fragment.length()) + end);
                        if (many > 6 * few + 4096) {
                            failures.add(field.getDeclaringClass().getSimpleName() + "." + field.getName());
                        }
                    }
                }
            }
        }
        assertEquals(List.of(), failures.stream().distinct().toList());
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
