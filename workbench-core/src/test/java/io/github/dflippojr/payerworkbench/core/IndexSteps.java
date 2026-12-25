package io.github.dflippojr.payerworkbench.core;

import com.sun.source.tree.BinaryTree;
import com.sun.source.tree.BlockTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.CompoundAssignmentTree;
import com.sun.source.tree.DoWhileLoopTree;
import com.sun.source.tree.EnhancedForLoopTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.ForLoopTree;
import com.sun.source.tree.LambdaExpressionTree;
import com.sun.source.tree.MemberReferenceTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.NewArrayTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.StatementTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.WhileLoopTree;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.TypeMirror;
import javax.tools.Diagnostic;

/**
 * Counts the steps of {@code JsonRedaction.Names}, the name index, so that a test can judge its cost without a clock
 * (#476): the time per step depends on the JIT compiler, the heap and the computer, the number of steps only on the
 * names. The counting is written into a copy of the class's source, which is compiled in memory and loaded beside the
 * real class; the program itself is not changed and counts nothing.
 *
 * <p>One step is one method entered, one turn of a loop, one element of an array made or copied, or one character of a
 * string compared as a whole. Everything else in the class takes constant time and belongs to the step it is in. A
 * construct whose cost is not known here, such as a call to another class, fails the test instead of going uncounted.
 */
public final class IndexSteps {

    private static final String NAMES = JsonRedaction.class.getName() + ".Names";
    private static final String STEPS = IndexSteps.class.getName();
    /** Methods that take constant time, as {@code Owner.method}. */
    private static final Set<String> CONSTANT = Set.of("java.lang.String.length", "java.lang.String.charAt",
            "java.lang.Integer.highestOneBit", "java.lang.Math.min", "java.lang.Math.max");

    private static long steps;

    private final Constructor<?> constructor;
    private final Method add;

    /** Counts the steps of {@code JsonRedaction.Names} as it is in {@code source}, a version of {@code JsonRedaction.java}. */
    IndexSteps(String source) {
        Map<String, byte[]> classes = CompiledSource.classes("JsonRedaction", counting(source));
        ClassLoader loader = new ClassLoader(IndexSteps.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                synchronized (getClassLoadingLock(name)) {
                    byte[] code = classes.get(name);
                    if (code == null) {
                        return super.loadClass(name, resolve);
                    }
                    Class<?> loaded = findLoadedClass(name);
                    return loaded != null ? loaded : defineClass(name, code, 0, code.length);
                }
            }
        };
        try {
            Class<?> names = loader.loadClass(JsonRedaction.Names.class.getName());
            constructor = names.getDeclaredConstructor();
            constructor.setAccessible(true);
            add = names.getDeclaredMethod("add", String.class);
            add.setAccessible(true);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    /** The steps it takes to add {@code names}, all distinct, to an empty index. */
    long toAdd(List<String> names) {
        try {
            steps = 0;
            Object index = constructor.newInstance();
            for (String name : names) {
                if (!(boolean) add.invoke(index, name)) {
                    throw new AssertionError("a distinct name was taken for another");
                }
            }
            return steps;
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    /** Called by the counting copy: one method entered or one turn of a loop. */
    public static void step() {
        steps++;
    }

    /** Called by the counting copy: {@code length} elements of an array made or copied. */
    public static int elements(int length) {
        steps += length;
        return length;
    }

    /** Called by the counting copy: {@code text} compared as a whole. */
    public static String read(String text) {
        steps += text.length() + 1L;
        return text;
    }

    /** {@code source} with the counting calls written into {@code Names}. */
    static String counting(String source) {
        CompiledSource compiled = CompiledSource.compile("JsonRedaction", source);
        TreePath names = compiled.trees().getPath(compiled.type(NAMES));
        Counter counter = new Counter(compiled.trees(), names.getCompilationUnit());
        counter.scan(names, null);
        // Stable: of two insertions at one place, the outer tree's was made first and stays first.
        counter.insertions.sort(Comparator.comparingLong(Insertion::at));
        StringBuilder out = new StringBuilder();
        int from = 0;
        for (Insertion insertion : counter.insertions) {
            out.append(source, from, (int) insertion.at()).append(insertion.text());
            from = (int) insertion.at();
        }
        return out.append(source, from, source.length()).toString();
    }

    private record Insertion(long at, String text) {
    }

    /** Finds where the counting calls go in one class. */
    private static final class Counter extends TreePathScanner<Void, Void> {
        private final Trees trees;
        private final CompilationUnitTree unit;
        private final SourcePositions positions;
        final List<Insertion> insertions = new ArrayList<>();

        Counter(Trees trees, CompilationUnitTree unit) {
            this.trees = trees;
            this.unit = unit;
            this.positions = trees.getSourcePositions();
        }

        @Override
        public Void visitMethod(MethodTree node, Void unused) {
            if (positions.getEndPosition(unit, node) == Diagnostic.NOPOS) {
                // The constructor that the compiler adds.
                return null;
            }
            if (node.getBody() != null) {
                countIn(node.getBody());
            }
            return super.visitMethod(node, unused);
        }

        @Override
        public Void visitWhileLoop(WhileLoopTree node, Void unused) {
            countIn(node.getStatement());
            return super.visitWhileLoop(node, unused);
        }

        @Override
        public Void visitDoWhileLoop(DoWhileLoopTree node, Void unused) {
            countIn(node.getStatement());
            return super.visitDoWhileLoop(node, unused);
        }

        @Override
        public Void visitForLoop(ForLoopTree node, Void unused) {
            countIn(node.getStatement());
            return super.visitForLoop(node, unused);
        }

        @Override
        public Void visitEnhancedForLoop(EnhancedForLoopTree node, Void unused) {
            countIn(node.getStatement());
            return super.visitEnhancedForLoop(node, unused);
        }

        @Override
        public Void visitNewArray(NewArrayTree node, Void unused) {
            node.getDimensions().forEach(this::countElements);
            return super.visitNewArray(node, unused);
        }

        @Override
        public Void visitMethodInvocation(MethodInvocationTree node, Void unused) {
            TypeElement owner = (TypeElement) trees.getElement(getCurrentPath()).getEnclosingElement();
            String method = owner.getQualifiedName() + "." + trees.getElement(getCurrentPath()).getSimpleName();
            if (method.equals("java.lang.String.equals")) {
                wrap(((MemberSelectTree) node.getMethodSelect()).getExpression(), "read");
            } else if (method.equals("java.util.Arrays.copyOf")) {
                countElements(node.getArguments().get(1));
            } else if (!owner.getQualifiedName().contentEquals(NAMES) && !CONSTANT.contains(method)) {
                throw unknown(node);
            }
            return super.visitMethodInvocation(node, unused);
        }

        @Override
        public Void visitNewClass(NewClassTree node, Void unused) {
            throw unknown(node);
        }

        @Override
        public Void visitLambdaExpression(LambdaExpressionTree node, Void unused) {
            throw unknown(node);
        }

        @Override
        public Void visitMemberReference(MemberReferenceTree node, Void unused) {
            throw unknown(node);
        }

        @Override
        public Void visitBinary(BinaryTree node, Void unused) {
            refuseText(node);
            return super.visitBinary(node, unused);
        }

        @Override
        public Void visitCompoundAssignment(CompoundAssignmentTree node, Void unused) {
            refuseText(node);
            return super.visitCompoundAssignment(node, unused);
        }

        /** Joining strings copies them. */
        private void refuseText(ExpressionTree node) {
            TypeMirror type = trees.getTypeMirror(getCurrentPath());
            if (type != null && type.toString().equals("java.lang.String")) {
                throw unknown(node);
            }
        }

        private void countIn(StatementTree body) {
            long start = positions.getStartPosition(unit, body);
            if (body instanceof BlockTree) {
                insertions.add(new Insertion(start + 1, STEPS + ".step();"));
            } else {
                insertions.add(new Insertion(start, "{" + STEPS + ".step();"));
                insertions.add(new Insertion(positions.getEndPosition(unit, body), "}"));
            }
        }

        private void countElements(ExpressionTree length) {
            wrap(length, "elements");
        }

        private void wrap(ExpressionTree expression, String method) {
            insertions.add(new Insertion(positions.getStartPosition(unit, expression), STEPS + "." + method + "("));
            insertions.add(new Insertion(positions.getEndPosition(unit, expression), ")"));
        }

        private static AssertionError unknown(Tree node) {
            return new AssertionError("IndexSteps does not know what this costs; teach it to count it: " + node);
        }
    }
}
