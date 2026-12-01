package io.github.dflippojr.payerworkbench.app;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.dflippojr.payerworkbench.core.AuditEvent;
import io.github.dflippojr.payerworkbench.core.AuditSink;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

/**
 * Opt-in durable audit journal: rolling JSON-lines segments in an owner-only directory, a versioned
 * {@code manifest.json} with SHA-256 checksums of closed segments, and time/size retention. Append only
 * inside the application; the machine owner is trusted and checksums detect accidental damage, not a
 * deliberate rewrite. Failures throw a constant-message exception and never include event content.
 */
final class AuditJournal implements AuditSink, AutoCloseable {
    static final String MANIFEST = "manifest.json";
    static final String WRITER_LOCK = ".writer.lock";
    static final int MANIFEST_VERSION = 1;
    // Written as audit-%06d; a sequence past 999999 has seven or more digits, and order is by value, not by text.
    private static final Pattern SEGMENT_FILE = Pattern.compile("audit-(\\d{6,})\\.jsonl");
    private static final Pattern LABEL = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Duration RETENTION_CHECK = Duration.ofHours(1);
    private static final Set<Object> WRITERS = ConcurrentHashMap.newKeySet();
    /** Channels whose close could drop a lock this JVM already holds; kept open and reachable forever. */
    private static final List<FileChannel> RETAINED = new CopyOnWriteArrayList<>();

    /** Rejected setup; the message is a constant reason code, never a path or content. */
    static final class UnsafeJournalException extends IOException {
        UnsafeJournalException(String reason) {
            super(reason);
        }
    }

    /** Largest accepted {@code segment-bytes}; bigger segments take too long to seal at rotation. */
    static final long MAX_SEGMENT_BYTES = 1L << 30;
    /** Longest line {@link #seal} parses; a longer one is kept and hashed but not counted as an event. */
    private static final int MAX_LINE_BYTES = 16 * 1024 * 1024;
    /** How many times a segment closed after a failed write is sealed before it is listed without a checksum. */
    static final int SEAL_ATTEMPTS = 2;
    /** Largest manifest read at start; a bigger one is unreadable, never loaded whole. */
    static final int MAX_MANIFEST_BYTES = 64 * 1024 * 1024;

    record Policy(Duration retention, long segmentBytes, long totalBytes) {
        boolean isValid() {
            return retention != null && retention.isPositive() && segmentBytes > 0
                    && segmentBytes <= MAX_SEGMENT_BYTES && totalBytes > 0;
        }
    }

    /** {@code sha256} is null for a segment that could not be sealed. */
    private record Segment(String id, long bytes, long events, String firstAt, String lastAt, String sha256) { }

    private final Path dir;
    private final Policy policy;
    private final String operatorLabel;
    private final Clock clock;
    private final ObjectMapper mapper;
    private final SegmentSource segmentSource;
    private final List<Segment> closed = new ArrayList<>();
    private long nextSeq = 1;
    private FileChannel channel;
    private FileChannel lockChannel;
    private FileLock writerLock;
    private Object ownershipKey;
    private boolean shutdown;
    private String activeId;
    private long activeBytes;
    private Instant lastRetentionCheck;

    private AuditJournal(Path dir, Policy policy, String operatorLabel, Clock clock, ObjectMapper mapper,
                         SegmentSource segmentSource) {
        this.dir = dir;
        this.policy = policy;
        this.operatorLabel = operatorLabel;
        this.clock = clock;
        this.mapper = mapper;
        this.segmentSource = segmentSource;
    }

    /** Opens a segment file for {@link #seal}; replaceable so a test can make a seal attempt fail. */
    @FunctionalInterface
    interface SegmentSource {
        InputStream open(Path segment) throws IOException;
    }

    /** Validates the location, creates it owner-only if needed, adopts what is already there. */
    static AuditJournal open(String directory, Policy policy, String operatorLabel, Clock clock,
                             ObjectMapper mapper) throws IOException {
        return open(directory, policy, operatorLabel, clock, mapper, Files::newInputStream);
    }

    static AuditJournal open(String directory, Policy policy, String operatorLabel, Clock clock,
                             ObjectMapper mapper, SegmentSource segmentSource) throws IOException {
        if (operatorLabel != null && !LABEL.matcher(operatorLabel).matches()) {
            throw new UnsafeJournalException("invalid_operator_label");
        }
        if (!policy.isValid()) {
            // Checked before the lock or any file: a non-positive value would make retention delete everything.
            throw new UnsafeJournalException("invalid_policy");
        }
        Path dir = prepareDirectory(directory);
        AuditJournal journal = new AuditJournal(dir, policy, operatorLabel, clock, mapper, segmentSource);
        boolean initialized = false;
        try {
            journal.acquireWriter();
            journal.adoptExisting();
            journal.retention();
            initialized = true;
            return journal;
        } finally {
            if (!initialized) {
                journal.close();
            }
        }
    }

    private void acquireWriter() throws IOException {
        Object key = ownershipKey(dir);
        // On some OSes closing ANY channel for a lock file releases this JVM's locks on it.
        // Reserve the directory's identity first, so same-JVM contenders never open a second channel.
        if (!WRITERS.add(key)) {
            throw new UnsafeJournalException("journal_busy");
        }
        ownershipKey = key;
        // Keep the lock file permanently: deleting it can let writers lock different inodes.
        lockChannel = FileChannel.open(dir.resolve(WRITER_LOCK), StandardOpenOption.CREATE,
                StandardOpenOption.WRITE);
        try {
            writerLock = lockChannel.tryLock();
        } catch (OverlappingFileLockException e) {
            // This JVM already holds the lock through an alias the reservation missed. Closing this
            // channel would release that owner's POSIX lock, so it is never closed or collected.
            RETAINED.add(lockChannel);
            lockChannel = null;
            throw new UnsafeJournalException("journal_busy");
        }
        if (writerLock == null) {
            throw new UnsafeJournalException("journal_busy");
        }
    }

    /** File identity, so aliased paths (bind mounts, symlinked parents) share one reservation. */
    static Object ownershipKey(Path dir) throws IOException {
        Object fileKey = Files.readAttributes(dir, BasicFileAttributes.class).fileKey();
        return fileKey != null ? fileKey : dir.toRealPath();
    }

    /** Release the segment before ownership; leave it unsealed for the next successful opener. */
    @Override
    public synchronized void close() throws IOException {
        if (shutdown) {
            return;
        }
        shutdown = true;
        // Release the lock and ownership channel even if segment close fails.
        try (FileChannel ownership = lockChannel; FileLock lock = writerLock) {
            if (channel != null) {
                channel.close();
            }
        } catch (IOException e) {
            throw new IOException("close_failed");
        } finally {
            channel = null;
            activeBytes = 0;
            if (ownershipKey != null) {
                WRITERS.remove(ownershipKey);
            }
        }
    }

    /**
     * Runs at each {@link Stage} of {@link #prepareDirectory}, and at {@code CREATED} once per directory it
     * makes; replaceable so a test can swap a link there.
     */
    @FunctionalInterface
    interface Interleave {
        enum Stage { BEFORE_CREATE, CREATED, AFTER_CREATE }

        void at(Stage stage, Path dir) throws IOException;
    }

    static Path prepareDirectory(String directory) throws IOException {
        return prepareDirectory(directory, (stage, dir) -> { });
    }

    /**
     * Returns the checked real path. Every later operation uses it, so re-pointing a link on the configured
     * path after open cannot move writes or retention deletes somewhere the guard never judged.
     */
    static Path prepareDirectory(String directory, Interleave interleave) throws IOException {
        Path dir;
        try {
            dir = Path.of(directory);
        } catch (RuntimeException e) {
            throw new UnsafeJournalException("invalid_path");
        }
        if (!dir.isAbsolute()) {
            throw new UnsafeJournalException("path_not_absolute");
        }
        dir = dir.normalize();
        if (Files.isSymbolicLink(dir)) {
            throw new UnsafeJournalException("path_is_link");
        }
        rejectCheckout(dir);
        // A symlinked ancestor can land a lexically clean path inside a checkout, so judge the real path too.
        Path existing = dir;
        while (existing != null && !Files.exists(existing)) {
            existing = existing.getParent();
        }
        if (existing == null) {
            // The root itself is missing: an absent drive or an unreachable share.
            throw new UnsafeJournalException("invalid_path");
        }
        Path base = existing.toRealPath();
        rejectCheckout(base);
        interleave.at(Interleave.Stage.BEFORE_CREATE, dir);
        // Build on the checked ancestor, so re-pointing a link on the configured path cannot redirect creation.
        Path rest = existing.relativize(dir);
        Path target = base.resolve(rest);
        boolean posix = Files.getFileStore(base).supportsFileAttributeView("posix");
        if (Files.exists(target)) {
            if (!Files.isDirectory(target)) {
                throw new UnsafeJournalException("not_a_directory");
            }
        } else {
            Path level = base;
            for (Path name : rest) {
                level = level.resolve(name);
                boolean leaf = level.equals(target);
                try {
                    if (leaf && posix) {
                        Files.createDirectory(level,
                                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
                    } else {
                        Files.createDirectory(level);
                    }
                } catch (FileAlreadyExistsException e) {
                    if (leaf) {
                        throw e;
                    }
                    // made by someone else since the walk above
                    continue;
                }
                interleave.at(Interleave.Stage.CREATED, level);
            }
            if (!posix) {
                restrictAcl(target);
            }
        }
        interleave.at(Interleave.Stage.AFTER_CREATE, target);
        // An ancestor swapped for a link while the directory was created is caught here. A refusal deletes
        // nothing: Java has no portable remove-only-a-directory call, so cleanup could delete a file swapped in
        // at a path made here. Only a race is refused at this point, and it leaves at most empty directories.
        Path real = target.toRealPath();
        rejectCheckout(real);
        if (!ownerOnly(real, posix)) {
            throw new UnsafeJournalException("directory_not_owner_only");
        }
        return real;
    }

    private static void rejectCheckout(Path dir) throws UnsafeJournalException {
        for (Path p = dir; p != null; p = p.getParent()) {
            if (Files.exists(p.resolve(".git")) || Files.exists(p.resolve("pom.xml"))) {
                throw new UnsafeJournalException("inside_checkout");
            }
        }
    }

    private static void restrictAcl(Path dir) throws IOException {
        AclFileAttributeView view = Files.getFileAttributeView(dir, AclFileAttributeView.class);
        if (view == null) {
            throw new UnsafeJournalException("cannot_restrict_directory");
        }
        UserPrincipal owner = view.getOwner();
        view.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
                .setPermissions(Set.of(AclEntryPermission.values()))
                .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build()));
    }

    private static boolean ownerOnly(Path dir, boolean posix) throws IOException {
        if (posix) {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(dir);
            return perms.stream().allMatch(p -> p.name().startsWith("OWNER"));
        }
        AclFileAttributeView view = Files.getFileAttributeView(dir, AclFileAttributeView.class);
        if (view == null) {
            return false;
        }
        String owner = view.getOwner().getName().toUpperCase(Locale.ROOT);
        for (AclEntry entry : view.getAcl()) {
            if (entry.type() != AclEntryType.ALLOW) {
                continue;
            }
            String who = entry.principal().getName().toUpperCase(Locale.ROOT);
            boolean trusted = who.equals(owner) || who.equals("NT AUTHORITY\\SYSTEM")
                    || who.equals("BUILTIN\\ADMINISTRATORS") || who.endsWith("\\CREATOR OWNER");
            if (!trusted) {
                return false;
            }
        }
        return true;
    }

    private void adoptExisting() throws IOException {
        Path manifest = dir.resolve(MANIFEST);
        if (Files.exists(manifest)) {
            try {
                JsonNode root = mapper.readTree(readBounded(manifest, MAX_MANIFEST_BYTES));
                if (root == null || root.path("version").asInt() != MANIFEST_VERSION) {
                    throw new IOException();
                }
                for (JsonNode s : root.path("segments")) {
                    Segment segment = new Segment(s.path("id").asText(), s.path("bytes").asLong(),
                            s.path("events").asLong(), s.path("firstAt").asText(null),
                            s.path("lastAt").asText(null), digest(s.path("sha256")));
                    if (!SEGMENT_FILE.matcher(segment.id() + ".jsonl").matches()) {
                        throw new IOException();
                    }
                    closed.add(segment);
                    nextSeq = Math.max(nextSeq, seq(segment.id()) + 1);
                }
            } catch (IOException | RuntimeException e) {
                throw new UnsafeJournalException("manifest_unreadable");
            }
        }
        List<String> files = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path p : stream) {
                String name = p.getFileName().toString();
                if (SEGMENT_FILE.matcher(name).matches()) {
                    files.add(name.substring(0, name.length() - ".jsonl".length()));
                    nextSeq = Math.max(nextSeq, seq(files.getLast()) + 1);
                }
            }
        }
        files.sort(Comparator.comparingLong(AuditJournal::seq));
        boolean sealed = false;
        for (String id : files) {
            if (closed.stream().noneMatch(s -> s.id().equals(id))) {
                closed.add(seal(id));
                sealed = true;
            }
        }
        closed.sort(Comparator.comparingLong(s -> seq(s.id())));
        if (sealed || !Files.exists(manifest)) {
            writeManifest();
        }
    }

    /** A listed checksum; a JSON null (a segment that could not be sealed) stays absent, not the text "null". */
    private static String digest(JsonNode sha256) {
        return sha256.isNull() ? null : sha256.asText();
    }

    /** Reads a small file whole; one over {@code max} bytes is refused after reading at most one byte more. */
    static byte[] readBounded(Path file, int max) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            byte[] bytes = in.readNBytes(max + 1);
            if (bytes.length > max) {
                throw new IOException("file_too_large");
            }
            return bytes;
        }
    }

    private static long seq(String id) {
        return Long.parseLong(id.substring("audit-".length()));
    }

    @Override
    public synchronized void append(AuditEvent event) {
        if (shutdown) {
            throw new UncheckedIOException("Audit journal write failed", new IOException("journal_closed"));
        }
        // FileChannel is interruptible: with the caller's interrupt flag set (a request thread at shutdown, a
        // run whose payer-lock wait was interrupted) write and force close the channel and throw. Write with
        // the flag cleared and hand it back afterwards.
        boolean interrupted = Thread.interrupted();
        try {
            byte[] line = (mapper.writeValueAsString(event) + "\n").getBytes(StandardCharsets.UTF_8);
            maybeRetention();
            write(line);
        } catch (IOException | RuntimeException e) {
            abandonActive();
            throw new UncheckedIOException("Audit journal write failed", new IOException("write_failed"));
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void write(byte[] line) throws IOException {
        if (channel != null && activeBytes > 0 && activeBytes + line.length > policy.segmentBytes()) {
            rotate();
        }
        if (channel == null) {
            activeId = String.format(Locale.ROOT, "audit-%06d", nextSeq++);
            channel = FileChannel.open(dir.resolve(activeId + ".jsonl"), StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);
            activeBytes = 0;
        }
        ByteBuffer buffer = ByteBuffer.wrap(line);
        while (buffer.hasRemaining()) {
            channel.write(buffer);
        }
        channel.force(false);
        activeBytes += line.length;
    }

    /** A failed write may leave a partial line; close the segment so the next event starts a fresh one. */
    private void abandonActive() {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
                // nothing more can be done
            }
            closed.add(sealQuietly(activeId));
            channel = null;
        }
        activeBytes = 0;
    }

    /**
     * Tries {@link #SEAL_ATTEMPTS} times. A segment that still cannot be sealed is listed with no checksum, written
     * as a JSON null; journals from before #323 hold the string {@code "unsealed"} there, which is kept as read.
     */
    private Segment sealQuietly(String id) {
        for (int attempt = 1; ; attempt++) {
            try {
                return seal(id);
            } catch (IOException e) {
                if (attempt >= SEAL_ATTEMPTS) {
                    return new Segment(id, 0, 0, null, null, null);
                }
            }
        }
    }

    private void rotate() throws IOException {
        String id = activeId;
        channel.close();
        channel = null;
        activeBytes = 0;
        closed.add(seal(id));
        writeManifest();
        retention();
    }

    /** Streams the segment, so a leftover file of any size is sealed without holding it in memory. */
    private Segment seal(String id) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable");
        }
        Tally tally = new Tally();
        long bytes = 0;
        byte[] chunk = new byte[64 * 1024];
        try (InputStream in = segmentSource.open(dir.resolve(id + ".jsonl"))) {
            for (int n; (n = in.read(chunk)) > 0; ) {
                digest.update(chunk, 0, n);
                bytes += n;
                int start = 0;
                for (int i = 0; i < n; i++) {
                    if (chunk[i] == '\n') {
                        tally.add(chunk, start, i - start);
                        tally.endLine();
                        start = i + 1;
                    }
                }
                tally.add(chunk, start, n - start);
            }
        }
        tally.endLine();
        return new Segment(id, bytes, tally.events, tally.first, tally.last,
                HexFormat.of().formatHex(digest.digest()));
    }

    /** Line-by-line event count and time range of a segment being sealed. */
    private final class Tally {
        private final ByteArrayOutputStream line = new ByteArrayOutputStream();
        private boolean overlong;
        long events;
        String first;
        String last;
        Instant firstInstant;
        Instant lastInstant;

        void add(byte[] bytes, int offset, int length) {
            if (overlong || line.size() + length > MAX_LINE_BYTES) {
                overlong = true;
                line.reset();
            } else {
                line.write(bytes, offset, length);
            }
        }

        void endLine() {
            if (!overlong && line.size() > 0) {
                try {
                    String at = mapper.readTree(line.toByteArray()).path("occurredAt").asText(null);
                    if (at != null) {
                        // Compare instants: ISO text misorders a whole second against its fraction ('.' < 'Z').
                        Instant instant = Instant.parse(at);
                        events++;
                        if (firstInstant == null || instant.isBefore(firstInstant)) {
                            first = at;
                            firstInstant = instant;
                        }
                        if (lastInstant == null || instant.isAfter(lastInstant)) {
                            last = at;
                            lastInstant = instant;
                        }
                    }
                } catch (IOException | RuntimeException ignored) {
                    // damaged line: stays in the file, is not counted
                }
            }
            line.reset();
            overlong = false;
        }
    }

    private void writeManifest() throws IOException {
        var root = mapper.createObjectNode();
        root.put("version", MANIFEST_VERSION);
        root.put("operatorLabel", operatorLabel);
        var segments = root.putArray("segments");
        for (Segment s : closed) {
            var node = segments.addObject();
            node.put("id", s.id());
            node.put("file", s.id() + ".jsonl");
            node.put("bytes", s.bytes());
            node.put("events", s.events());
            node.put("firstAt", s.firstAt());
            node.put("lastAt", s.lastAt());
            node.put("sha256", s.sha256());
        }
        Path tmp = dir.resolve(MANIFEST + ".tmp");
        Files.write(tmp, mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(root));
        Files.move(tmp, dir.resolve(MANIFEST), StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE);
    }

    private void maybeRetention() throws IOException {
        Instant now = clock.instant();
        if (lastRetentionCheck == null || now.isAfter(lastRetentionCheck.plus(RETENTION_CHECK))) {
            retention();
        }
    }

    /** Expires whole closed segments by age, then by the total size cap, and records what it removed. */
    private void retention() throws IOException {
        Instant now = clock.instant();
        lastRetentionCheck = now;
        Instant cutoff = now.minus(policy.retention());
        List<String> expired = new ArrayList<>();
        boolean byAge = false;
        boolean bySize = false;
        for (var it = closed.iterator(); it.hasNext(); ) {
            Segment s = it.next();
            if (s.lastAt() != null && Instant.parse(s.lastAt()).isBefore(cutoff) && delete(s)) {
                it.remove();
                expired.add(s.id());
                byAge = true;
            }
        }
        while (!closed.isEmpty() && total() > policy.totalBytes()) {
            Segment s = closed.getFirst();
            if (!delete(s)) {
                break;
            }
            closed.removeFirst();
            expired.add(s.id());
            bySize = true;
        }
        if (expired.isEmpty()) {
            return;
        }
        writeManifest();
        String reason = byAge && bySize ? "age_and_size_cap" : byAge ? "age" : "size_cap";
        AuditEvent event = new AuditEvent(1, UUID.randomUUID(), now, "system", "audit-journal", "lifecycle",
                "audit.retention", "success", null, null, "audit_segments", null,
                AuditEvent.Metadata.ofLifecycle(reason, null, null, AuditEvent.Lifecycle.retention(expired)));
        write((mapper.writeValueAsString(event) + "\n").getBytes(StandardCharsets.UTF_8));
    }

    private long total() {
        long sum = activeBytes;
        for (Segment s : closed) {
            sum += s.bytes();
        }
        return sum;
    }

    private boolean delete(Segment s) {
        try {
            Files.deleteIfExists(dir.resolve(s.id() + ".jsonl"));
            return true;
        } catch (IOException e) {
            return false;
        }
    }
}
