package io.github.dflippojr.payerworkbench.core;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.source.util.JavacTask;
import com.sun.source.util.Trees;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.lang.model.element.TypeElement;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.FileObject;
import javax.tools.ForwardingJavaFileManager;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileManager;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;

/**
 * A version of one source file of this package, compiled by the JDK's compiler against this module's classes, for the
 * hash-free guards that read code as the compiler does ({@code RedactorTest}, {@code JsonRedactionNamesTest}):
 * comments and literals are not part of the trees they read. {@link IndexSteps} compiles its counting copy here too.
 */
record CompiledSource(Trees trees, Elements elements, Types types) {

    /** The source of {@code simpleName}{@code .java} in this package, read from this module. */
    static String read(String simpleName) throws IOException {
        return Files.readString(Path.of("src/main/java/io/github/dflippojr/payerworkbench/core/" + simpleName + ".java"));
    }

    /** {@code source}, a version of {@code simpleName}{@code .java} in this package, compiled; fails if it does not compile. */
    static CompiledSource compile(String simpleName, String source) {
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        JavacTask task = task(simpleName, source, null, diagnostics);
        try {
            task.parse();
            task.analyze();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        assertNoErrors(simpleName, diagnostics);
        return new CompiledSource(Trees.instance(task), task.getElements(), task.getTypes());
    }

    /** The class files of {@code source}, a version of {@code simpleName}{@code .java}, by the binary name of each class. */
    static Map<String, byte[]> classes(String simpleName, String source) {
        Map<String, ByteArrayOutputStream> files = new HashMap<>();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (JavaFileManager inMemory = new ForwardingJavaFileManager<JavaFileManager>(
                ToolProvider.getSystemJavaCompiler().getStandardFileManager(diagnostics, null, null)) {
            @Override
            public JavaFileObject getJavaFileForOutput(Location location, String className, JavaFileObject.Kind kind,
                    FileObject sibling) {
                return new SimpleJavaFileObject(URI.create("mem:///" + className.replace('.', '/') + kind.extension), kind) {
                    @Override
                    public OutputStream openOutputStream() {
                        return files.computeIfAbsent(className, name -> new ByteArrayOutputStream());
                    }
                };
            }
        }) {
            task(simpleName, source, inMemory, diagnostics).call();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        assertNoErrors(simpleName, diagnostics);
        Map<String, byte[]> classes = new HashMap<>();
        files.forEach((name, file) -> classes.put(name, file.toByteArray()));
        return classes;
    }

    private static JavacTask task(String simpleName, String source, JavaFileManager files,
            DiagnosticCollector<JavaFileObject> diagnostics) {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the hash-free guard needs the JDK's compiler");
        JavaFileObject file = new SimpleJavaFileObject(URI.create(
                "string:///io/github/dflippojr/payerworkbench/core/" + simpleName + ".java"), JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return source;
            }
        };
        String classPath = "target/classes" + File.pathSeparator + System.getProperty("java.class.path");
        return (JavacTask) compiler.getTask(null, files, diagnostics,
                List.of("-proc:none", "-implicit:none", "-classpath", classPath), null, List.of(file));
    }

    private static void assertNoErrors(String simpleName, DiagnosticCollector<JavaFileObject> diagnostics) {
        List<String> errors = diagnostics.getDiagnostics().stream()
                .filter(d -> d.getKind() == Diagnostic.Kind.ERROR).map(Object::toString).toList();
        assertTrue(errors.isEmpty(), () -> simpleName + ".java does not compile:\n" + String.join("\n", errors));
    }

    /** The compiled class {@code qualifiedName}, nested ones spelled with dots. */
    TypeElement type(String qualifiedName) {
        TypeElement type = elements.getTypeElement(qualifiedName);
        assertNotNull(type, () -> "no class " + qualifiedName);
        return type;
    }

    /** {@code source} with its one {@code target} replaced, failing if {@code target} is not there exactly once. */
    static String replaceOnce(String source, String target, String replacement) {
        int at = source.indexOf(target);
        assertTrue(at >= 0 && source.indexOf(target, at + 1) < 0, () -> "not found once in the source:\n" + target);
        return source.substring(0, at) + replacement + source.substring(at + target.length());
    }
}
