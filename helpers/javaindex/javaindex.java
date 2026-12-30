// javaindex -- Java retriever helper for rvl.
//
// Retrieval mode: emit the SOURCE that bears on a call site, never a verdict.
// This is the Java sibling of helpers/goindex, helpers/pyindex, and
// helpers/tsindex. It emits the SAME versioned packet stream rvl
// consumes, for Java source.
//
// The split this enforces
//
//   Per-language work is RETRIEVAL: mechanical, semantically neutral, no
//   reliability opinion. "Here is the call site." "Here is the client this
//   receiver was constructed from." That is compiler-frontend work. Nothing
//   here decides whether a call is bounded, retried, or safe.
//
// Engine: the JDK's own javac Compiler Tree API (com.sun.source.*, exported
// by the jdk.compiler module) driven through ToolProvider's system compiler:
// JavacTask.parse() + analyze(), Trees for positions and type mirrors. The
// helper is a single .java source file run in JEP 330 source-file mode
// (`java javaindex.java ...`), discovered by rvl the same way pyindex.py
// runs under python3 and tsindex.js under node. No build step, no dependency
// jars; requires a JDK (11+), not just a JRE.
//
// Degradation story (classpath-less analysis, on record):
//   The run compiles the repo WITHOUT its dependency classpath. Receivers
//   whose types live in the JDK platform itself (java.sql JDBC, java.net.http
//   HttpClient, java.util.logging, java.util.concurrent schedulers) resolve
//   fully through the checker -> confidence tier "high". Third-party
//   receivers (OkHttp, Jedis, Kafka, Spring) do NOT resolve -- javac leaves
//   an error type -- and fall back to IMPORT ATTRIBUTION: the receiver's
//   declared type name (or a static-call class identifier) matched against
//   exactly one explicit single-type import yields the dotted identity
//   (okhttp3.OkHttpClient), still tier "high" because the import binding is a
//   compiler-verified per-file fact (the pyindex import-driven model, the
//   tsindex import-binding fallback). Anything else -- a wildcard-ambiguous
//   name, a `var` with an unresolvable initializer, an unknown parameter
//   type -- lands at tier "low" with an empty client_type, and is emitted
//   ONLY when its method is a strong I/O verb (the tsindex `any` rule:
//   abstain-by-omission, a site is never guessed at). If analyze() itself
//   fails, element resolution degrades to nothing and every receiver lands
//   on the strong-verb/low path -- honest, never fabricated.
//
// callers/callees are empty in v1: per-site evidence and in-scope
// construction, not a cross-module call graph. The keys are emitted (as
// empty arrays) so the packet shape is stable and a later version can fill
// them without a schema bump.

import com.sun.source.tree.AnnotationTree;
import com.sun.source.tree.AssignmentTree;
import com.sun.source.tree.CatchTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.ExpressionStatementTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.ImportTree;
import com.sun.source.tree.LiteralTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.UnaryTree;
import com.sun.source.tree.UnionTypeTree;
import com.sun.source.tree.VariableTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TaskEvent;
import com.sun.source.util.TaskListener;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.TreeScanner;
import com.sun.source.util.Trees;
import java.io.PrintWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.tools.DiagnosticCollector;
import javax.tools.ForwardingJavaFileManager;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileManager;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;

class JavaIndex {

    // PACKET_SCHEMA is the version of the emitted packet contract. rvl
    // absorbs helper churn behind this number: a consumer that does not know a
    // version refuses the stream rather than guessing at its shape. It MUST
    // agree with goindex's PacketSchema, pyindex's and tsindex's
    // PACKET_SCHEMA, and rvl_core::PACKET_SCHEMA.
    //
    // v2 adds const_args (constant-valued arguments at the call site) and
    // macro_expansion (always false for Java, which has no macros; mechanical
    // for C/C++). v2 is a strict superset of v1.
    static final int PACKET_SCHEMA = 2;

    // A --narrow run with a listed file it cannot load from a source root
    // exits with this code; the same call without --narrow can read it.
    static final int EXIT_UNROOTED = 5;

    // contentVersion is the second line of the --packet-schema reply: which
    // javaindex this is. The schema integer says what SHAPE the stream has. It
    // does not move when the helper learns a new client surface, so a week-old
    // javaindex and today's answer the same "2" and scan differently. This is
    // the first 12 hex digits of the sha256 of this source file. rvl computes
    // the same value for the copy it ships and warns when the helper it found
    // is a different one.
    //
    // Source-file mode (JEP 330) compiles this file in memory and keeps no
    // reference to it, so the path is recovered from the launcher's own record
    // of its command line: "[launcher class] <file> <args...>". Null when that record is absent
    // or does not name a readable file (a JVM that does not set the property,
    // or a precompiled class). Then the line is omitted. A wrong version would
    // be worse than none.
    static String contentVersion(String[] args) {
        try {
            String command = System.getProperty("sun.java.command");
            if (command == null) {
                return null;
            }
            String tail = args.length == 0 ? "" : " " + String.join(" ", args);
            if (!command.endsWith(tail)) {
                return null;
            }
            // Some launchers record their own main class first
            // ("jdk.compiler/com.sun.tools.javac.launcher.Main <file>").
            String named = command.substring(0, command.length() - tail.length());
            Path source = Paths.get(named);
            if (!Files.isRegularFile(source) && named.indexOf(' ') >= 0) {
                source = Paths.get(named.substring(named.indexOf(' ') + 1));
            }
            if (!source.toString().endsWith(".java") || !Files.isRegularFile(source)) {
                return null;
            }
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(source));
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < 6; i++) {
                hex.append(String.format("%02x", digest[i]));
            }
            return hex.toString();
        } catch (Exception e) {
            return null;
        }
    }

    // Byte cap per emitted snippet, mirroring goindex's maxSnippetBytes.
    static final int MAX_SNIPPET_BYTES = 2400;

    // Construction snippets to include per site (mirrors goindex
    // maxCtorsEmitted).
    static final int MAX_CTORS_EMITTED = 2;

    // Directories never worth descending into. `target` covers Maven output,
    // `build`/`out` cover Gradle/IDE output, `generated` covers codegen.
    static final Set<String> SKIP_DIRS = new HashSet<>(Arrays.asList(
            ".git", "node_modules", "target", "build", "out", "vendor",
            ".gradle", ".idea", "generated", "__pycache__"));

    // -----------------------------------------------------------------------
    // Client-detection policy (retrieval selection, not judgment).
    //
    // Java always resolves the JDK platform, so "the receiver resolved" is
    // not by itself the external-client signal it is in TypeScript. The
    // volume-control rule, fully mechanical:
    //   * third-party (incl. import-attributed) receivers emit every
    //     non-noise method -- the tsindex rule;
    //   * JDK platform CLIENT packages (java.sql, javax.sql, java.net,
    //     com.sun.net) emit strong or weak I/O verbs;
    //   * any other platform type (collections, streams, strings) emits
    //     strong verbs only -- which in practice is none;
    //   * unresolved receivers emit strong verbs only, at tier "low";
    //   * a resolved type ending in "Builder" is client CONFIGURATION, not a
    //     client call: its timeout-ish fields ride the repo_config record.
    // -----------------------------------------------------------------------

    static final Set<String> STRONG_IO_METHODS = new HashSet<>(Arrays.asList(
            // JDBC
            "execute", "executeQuery", "executeUpdate", "executeBatch",
            "executeLargeUpdate", "executeLargeBatch",
            // HTTP
            "send", "sendAsync",
            // messaging / queues
            "enqueue", "publish", "subscribe", "poll"));

    static final Set<String> WEAK_IO_METHODS = new HashSet<>(Arrays.asList(
            "get", "set", "put", "post", "delete", "patch", "head", "options",
            "query", "exchange", "call", "run", "read", "write", "connect",
            "invoke", "fetch", "exec"));

    // Suppressed even on a resolved third-party client: object-protocol and
    // iteration methods a real client object also carries.
    static final Set<String> NOISE_METHODS = new HashSet<>(Arrays.asList(
            "toString", "equals", "hashCode", "getClass", "clone", "close",
            "iterator", "stream", "forEach", "wait", "notify", "notifyAll"));

    // -----------------------------------------------------------------------
    // G2 server-entry surfaces (conventions).
    // Call-form registrations, keyed on the resolved/attributed receiver FQN.
    // -----------------------------------------------------------------------
    static final Map<String, Set<String>> SERVER_ENTRY_CALLS = new HashMap<>();
    static {
        SERVER_ENTRY_CALLS.put("com.sun.net.httpserver.HttpServer",
                new HashSet<>(Arrays.asList("createContext")));
        SERVER_ENTRY_CALLS.put("javax.servlet.ServletContext",
                new HashSet<>(Arrays.asList("addServlet")));
        SERVER_ENTRY_CALLS.put("jakarta.servlet.ServletContext",
                new HashSet<>(Arrays.asList("addServlet")));
    }

    // Annotation-form registrations: simple name -> candidate framework
    // packages. Attribution requires the import to bind the name to one of
    // the candidate packages (single-type import, or a wildcard import of
    // exactly that package -- the dominant Spring idiom). A same-named local
    // annotation abstains.
    static final Map<String, List<String>> SERVER_ENTRY_ANNOTATIONS = new HashMap<>();
    static {
        List<String> spring = Arrays.asList("org.springframework.web.bind.annotation");
        for (String n : Arrays.asList("RequestMapping", "GetMapping", "PostMapping",
                "PutMapping", "DeleteMapping", "PatchMapping")) {
            SERVER_ENTRY_ANNOTATIONS.put(n, spring);
        }
        List<String> jaxrs = Arrays.asList("javax.ws.rs", "jakarta.ws.rs");
        for (String n : Arrays.asList("GET", "POST", "PUT", "DELETE", "PATCH",
                "HEAD", "OPTIONS")) {
            SERVER_ENTRY_ANNOTATIONS.put(n, jaxrs);
        }
    }

    // -----------------------------------------------------------------------
    // G3 background-job surfaces (conventions).
    // -----------------------------------------------------------------------
    static final Map<String, Set<String>> JOB_CALLS = new HashMap<>();
    static {
        Set<String> sched = new HashSet<>(Arrays.asList(
                "schedule", "scheduleAtFixedRate", "scheduleWithFixedDelay"));
        JOB_CALLS.put("java.util.concurrent.ScheduledExecutorService", sched);
        JOB_CALLS.put("java.util.concurrent.ScheduledThreadPoolExecutor", sched);
        JOB_CALLS.put("java.util.Timer",
                new HashSet<>(Arrays.asList("schedule", "scheduleAtFixedRate")));
        JOB_CALLS.put("org.quartz.Scheduler",
                new HashSet<>(Arrays.asList("scheduleJob")));
    }

    static final Map<String, List<String>> JOB_ANNOTATIONS = new HashMap<>();
    static {
        JOB_ANNOTATIONS.put("Scheduled",
                Arrays.asList("org.springframework.scheduling.annotation"));
    }

    // -----------------------------------------------------------------------
    // G4 emission-point surfaces (conventions). Aggregates, one
    // per (enclosing function, framework identity, category); a log emission
    // on an error path recategorizes to error_capture (the pyindex rule); a
    // catch clause with no recognized emission and no throw aggregates under
    // the `catch_clause` identity (the Java sibling of except_handler /
    // recover_block).
    // -----------------------------------------------------------------------
    static final String SITE_KIND_SERVER_ENTRY = "server_entry";
    static final String SITE_KIND_BACKGROUND_JOB = "background_job";
    static final String SITE_KIND_EMISSION = "emission_point";

    static final Set<String> EMISSION_LOG_TYPES = new HashSet<>(Arrays.asList(
            "org.slf4j.Logger", "org.apache.logging.log4j.Logger",
            "org.apache.log4j.Logger", "java.util.logging.Logger"));
    static final Set<String> EMISSION_LOG_METHODS = new HashSet<>(Arrays.asList(
            "trace", "debug", "info", "warn", "error", "fatal", "log",
            "severe", "warning", "config", "fine", "finer", "finest"));
    static final Set<String> EMISSION_TRACE_METHODS = new HashSet<>(Arrays.asList(
            "spanBuilder", "startSpan"));
    static final Set<String> EMISSION_CAPTURE_METHODS = new HashSet<>(Arrays.asList(
            "captureException", "captureMessage", "captureEvent"));

    // -----------------------------------------------------------------------
    // Unsized-construction inventory.
    //
    // A connection pool or a cache was built here. One packet per
    // construction, on the SAME stream, stamped
    // site_kind: "unsized_construction". The retrieval/judgment split holds:
    // the packet lists what was OBSERVED on the construction -- the links of
    // its builder chain, the methods called on the variable it is assigned
    // to -- and a construction-bound spec downstream says which of them is a
    // bound and which values of it mean "no limit".
    //
    // A constant is reported as a value. Anything else
    // (setMaximumPoolSize(settings.poolSize())) is reported with how: "name":
    // its source text, never a resolved value.
    //
    // A value that LEAVES the method (returned, stored in a field, passed on,
    // or never named) can be bounded where this method cannot see. Such a
    // packet carries bound_escapes, plus every method the module calls on a
    // receiver of the same type anywhere, labeled how: "type". That label is
    // evidence to abstain on. It never reads as an in-scope bound.
    //
    // Detection is by identity: the constructed type must resolve through the
    // checker or through a single-type import. A same-named local class and a
    // wildcard import abstain.
    // -----------------------------------------------------------------------
    static final String SITE_KIND_UNSIZED = "unsized_construction";

    // BoundCtor is one row of the table: which construction to inventory.
    // Like STRONG_IO_METHODS it selects WHICH sites to surface, never what
    // they mean.
    static final class BoundCtor {
        final String boundClass;     // pool | cache
        final String factory;        // static factory name; null = `new T(...)`
        final Set<String> terminals; // chain links that end the builder

        BoundCtor(String boundClass, String factory, String... terminals) {
            this.boundClass = boundClass;
            this.factory = factory;
            this.terminals = new HashSet<>(Arrays.asList(terminals));
        }
    }

    static final Map<String, BoundCtor> BOUND_CONSTRUCTORS = new LinkedHashMap<>();
    static {
        BOUND_CONSTRUCTORS.put("com.zaxxer.hikari.HikariConfig", new BoundCtor("pool", null));
        BOUND_CONSTRUCTORS.put("com.zaxxer.hikari.HikariDataSource", new BoundCtor("pool", null));
        BOUND_CONSTRUCTORS.put("com.github.benmanes.caffeine.cache.Caffeine",
                new BoundCtor("cache", "newBuilder", "build", "buildAsync"));
    }

    // mentionsBoundType: a cheap per-file gate, so a file that names none of
    // the table's types pays nothing for this inventory.
    static boolean mentionsBoundType(String src) {
        for (String type : BOUND_CONSTRUCTORS.keySet()) {
            if (src.contains(type.substring(type.lastIndexOf('.') + 1))) {
                return true;
            }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // Misuse-shape inventory: shapes that are wrong where they stand. They
    // ride the SAME stream, stamped site_kind: "misuse_shape", as AGGREGATES
    // like the emission points: one packet per (enclosing function, class,
    // identity), with the class and the count in const_args.
    //
    //   overbroad_catch  a catch clause whose type is java.lang.Exception or
    //                    java.lang.Throwable. Identity: the caught type.
    //
    // Two handlers are kept back, because each is a different FACT (the
    // pyindex rule):
    //
    //   - A handler with a throw in it. It propagates the error.
    //   - A handler the emission lane counts as a swallow (`catch_clause`).
    //     That is the emission lane's finding already, and one handler is
    //     reported once.
    //
    // The identity is CHECKER-resolved, never read from the name: a class of
    // the repository with the name `Exception` is not the root type, and a
    // run in which analyze() failed reports nothing.
    // -----------------------------------------------------------------------
    static final String SITE_KIND_MISUSE = "misuse_shape";
    static final String MISUSE_OVERBROAD_CATCH = "overbroad_catch";

    // Broadest first: a union that names both is a catch of Throwable.
    static final List<String> ROOT_EXCEPTION_TYPES = Arrays.asList(
            "java.lang.Throwable", "java.lang.Exception");

    // Timeout-ish builder/setter names for the repo_config record
    // (case-insensitive substring match, mirroring tsindex's isTimeoutish).
    static boolean isTimeoutish(String name) {
        String lower = name.toLowerCase();
        return lower.contains("timeout") || lower.contains("deadline");
    }

    // =======================================================================
    // CLI
    // =======================================================================

    // Stack size of the thread that does the work. javac's attribution and
    // the scanners below recurse once per level of an expression, so a long
    // call chain or string concatenation needs far more stack than the
    // default thread has. 64 MiB reads a call chain of 50000 links.
    static final long WORKER_STACK_BYTES = 64L << 20;

    // The deepest tree a file may nest, counted in tree levels (a call-chain
    // link is two: the call and the member it selects). A file deeper than
    // this is named and skipped before anything recurses into it. It sits
    // well inside what WORKER_STACK_BYTES reads, so the answer is the same on
    // every run.
    static final int MAX_NESTING = 40_000;

    public static void main(String[] args) throws Exception {
        Throwable[] failure = new Throwable[1];
        Thread worker = new Thread(null, () -> {
            try {
                cli(args);
            } catch (Throwable t) {
                failure[0] = t;
            }
        }, "main", WORKER_STACK_BYTES);
        worker.start();
        worker.join();
        // Rethrown on the main thread, so the exit code and the trace are
        // what they were when the work ran there.
        if (failure[0] instanceof Exception) {
            throw (Exception) failure[0];
        }
        if (failure[0] instanceof Error) {
            throw (Error) failure[0];
        }
    }

    static void cli(String[] args) throws Exception {
        boolean packetSchema = false;
        boolean retrieve = false;
        String root = ".";
        String name = null;
        String files = "";
        String fileList = null;
        boolean narrow = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--packet-schema":
                    packetSchema = true;
                    break;
                case "--retrieve":
                    retrieve = true;
                    break;
                case "--root":
                    root = args[++i];
                    break;
                case "--name":
                    name = args[++i];
                    break;
                case "--files":
                    files = i + 1 < args.length ? args[++i] : "";
                    break;
                case "--file-list":
                    fileList = i + 1 < args.length ? args[++i] : "";
                    break;
                case "--narrow":
                    narrow = true;
                    break;
                default:
                    // ignore unknown flags for forward-compat with siblings
                    break;
            }
        }

        if (packetSchema) {
            // Let a consumer negotiate the contract before paying for a load.
            System.out.println(PACKET_SCHEMA);
            String version = contentVersion(args);
            if (version != null) {
                System.out.println("content-version " + version);
            }
            return;
        }

        if (!retrieve) {
            System.err.println("usage: java javaindex.java --packet-schema | "
                    + "--retrieve --root <dir> [--name <snap>] [--files A.java,B.java] "
                    + "[--file-list <file>] [--narrow]");
            System.exit(2);
        }

        Path rootPath = Paths.get(root).toAbsolutePath().normalize();
        String snapshot = name != null ? name
                : (rootPath.getFileName() != null ? rootPath.getFileName().toString() : "repo");
        Set<String> only = new HashSet<>();
        for (String f : files.split(",")) {
            if (!f.isEmpty()) {
                only.add(f);
            }
        }

        // --narrow parses only the --files units and loads what they use
        // from the source roots of the --file-list, so it needs both.
        if (narrow && (only.isEmpty() || fileList == null)) {
            System.err.println("javaindex: --narrow needs --files and --file-list");
            System.exit(2);
        }
        List<Path> listed = fileList == null ? null : readFileList(rootPath, Paths.get(fileList));

        JavaIndex ix = new JavaIndex(rootPath, snapshot);
        // --narrow parses only the --files entries it finds on the list, so
        // an entry that is missing or not listed would be dropped without a
        // word. Each one is named.
        if (narrow) {
            Set<String> onList = new HashSet<>();
            for (Path f : listed) {
                onList.add(ix.relPath(f));
            }
            List<String> bad = new ArrayList<>();
            for (String f : new TreeSet<>(only)) {
                if (!Files.isRegularFile(rootPath.resolve(f).normalize())) {
                    bad.add(f + " (no such file)");
                } else if (!onList.contains(f)) {
                    bad.add(f + " (not in the --file-list)");
                }
            }
            if (!bad.isEmpty()) {
                System.err.println("javaindex: --narrow cannot read these --files entries: "
                        + String.join(", ", bad));
                System.exit(2);
            }
        }
        java.io.BufferedWriter w = new java.io.BufferedWriter(
                new java.io.OutputStreamWriter(System.out, StandardCharsets.UTF_8), 1 << 20);
        StringBuilder sb = new StringBuilder();
        // Each file's records are written as soon as the file is scanned and
        // not kept after, so memory does not grow with the sites of the run.
        int sites = ix.run(only, listed, narrow, records -> {
            for (Map<String, Object> rec : records) {
                rec.put("packet_schema", PACKET_SCHEMA);
                rec.put("site_key", siteKey(rec));
                sb.setLength(0);
                writeJson(sb, rec);
                sb.append('\n');
                w.write(sb.toString());
            }
        });
        // One repo-scoped record per run, after the site packets. rvl_core's
        // parse_stream keys on kind:"repo_config" to route it away from
        // sites. Emitted even when empty, like tsindex.
        sb.setLength(0);
        writeJson(sb, ix.repoConfigRecord());
        sb.append('\n');
        // The files this run could not read, on the record the other helpers
        // name theirs on, so rvl can name them too.
        writeJson(sb, ix.retrievalStatsRecord());
        sb.append('\n');
        w.write(sb.toString());
        w.flush();
        System.err.println(snapshot + ": " + sites + " retrieved sites, "
                + ix.repoConfig.size() + " config constructions");
        // Given files and read none of them: the run read nothing, and says
        // so by its exit code too.
        if (ix.filesTotal > 0 && ix.filesParsed == 0) {
            System.err.println("javaindex: read none of the " + ix.filesTotal
                    + " file(s) it was given"
                    + (ix.unread.isEmpty() ? "" : " (" + String.join(", ", ix.unread) + ")")
                    + "; no Java source was retrieved");
            System.exit(2);
        }
    }

    // Receives the records of one file, in output order.
    interface RecordSink {
        void accept(List<Map<String, Object>> records) throws java.io.IOException;
    }

    // The .java files a --file-list names: repo-relative paths, each ended by
    // a NUL, resolved against the root.
    static List<Path> readFileList(Path root, Path list) throws java.io.IOException {
        String text = new String(Files.readAllBytes(list), StandardCharsets.UTF_8);
        List<Path> out = new ArrayList<>();
        for (String rel : text.split("\0")) {
            if (rel.isEmpty() || !rel.endsWith(".java")) {
                continue;
            }
            Path p = root.resolve(rel).normalize();
            if (Files.isRegularFile(p)) {
                out.add(p);
            }
        }
        return out;
    }

    static String siteKey(Map<String, Object> rec) {
        // MUST agree with rvl_index::site_key and the sibling helpers:
        // file:line:client_type:func. A file:line is NOT unique -- one
        // location can resolve to several sites with different client types.
        return rec.get("file_path") + ":" + rec.get("line_number") + ":"
                + rec.get("client_type") + ":" + rec.get("func");
    }

    // =======================================================================
    // Retrieval
    // =======================================================================

    final Path root;
    final String snapshot;
    // Constructed-client registry: variable element -> declaration snippet,
    // for client_construction (built across ALL units, so a field constructed
    // in another file is still found).
    final Map<Element, Map<String, Object>> constructions = new HashMap<>();
    // repo_config constructions, one per construction: type, file and line
    // -> the timeout-ish fields its chain sets. Sorted by that key, so a
    // type's facts sit together in file and line order.
    final TreeMap<ConfigKey, TreeSet<String>> repoConfig = new TreeMap<>();
    // Unsized constructions: table type FQN -> the methods the module calls
    // on a receiver of that type anywhere (built across ALL units in pass A,
    // so a --files reload carries the same type-level observations).
    final Map<String, TreeSet<String>> boundTypeMethods = new HashMap<>();
    // The files left out for nesting too deep, among those whose packets this
    // run emits: a --files run names only the files it was asked for.
    final TreeSet<String> unread = new TreeSet<>();
    // The files whose packets this run emits, and how many of them it read.
    int filesTotal = 0;
    int filesParsed = 0;

    Trees trees;
    SourcePositions positions;

    JavaIndex(Path root, String snapshot) {
        this.root = root;
        this.snapshot = snapshot;
    }

    // Every .java file under the root, for a run given no --file-list.
    List<Path> walkSources() throws java.io.IOException {
        List<Path> files = new ArrayList<>();
        Files.walkFileTree(root, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (!dir.equals(root) && SKIP_DIRS.contains(dir.getFileName().toString())) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (file.toString().endsWith(".java")) {
                    files.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        return files;
    }

    // `listed` (--file-list) is the set of files the caller chose; null walks
    // the root. Hands each file's records to `sink` and returns how many there
    // were in all.
    //
    // `narrow` parses only the `only` files. javac loads the classes they use
    // from the source roots of `listed`, and pass A reads those classes'
    // trees too, so a site gets the construction a whole-list run would give
    // it. A class nothing in the parsed files uses is not loaded, and its
    // constructions are not seen.
    int run(Set<String> only, List<Path> listed, boolean narrow, RecordSink sink)
            throws Exception {
        List<Path> files = listed != null ? new ArrayList<>(listed) : walkSources();
        files.sort(null);
        List<Path> toParse = files;
        if (narrow) {
            toParse = new ArrayList<>();
            for (Path f : files) {
                if (only.contains(relPath(f))) {
                    toParse.add(f);
                }
            }
        }
        if (toParse.isEmpty()) {
            return 0;
        }

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        // A JRE with no compiler is a toolchain that is not installed, not a
        // broken helper: exit 4 is rvl's "prerequisite missing".
        if (compiler == null) {
            System.err.println("javaindex requires a JDK 11+ (no system Java compiler available); "
                + "install a JDK 11+ with your system package manager");
            System.exit(4);
        }
        DiagnosticCollector<JavaFileObject> diags = new DiagnosticCollector<>();
        StandardJavaFileManager fm =
                compiler.getStandardFileManager(diags, null, StandardCharsets.UTF_8);
        JavaFileManager taskFm = fm;
        if (narrow) {
            // A listed file with no source root cannot be loaded, so a site
            // that uses it would differ from a whole-list run's. Each one is
            // named, and the run stops for the caller to read the whole list.
            List<String> unrooted = new ArrayList<>();
            fm.setLocation(StandardLocation.SOURCE_PATH, sourceRoots(files, unrooted));
            if (!unrooted.isEmpty()) {
                System.err.println("javaindex: --narrow found no source root for "
                        + unrooted.size() + " listed file(s): " + String.join(", ", unrooted)
                        + "; run without --narrow");
                System.exit(EXIT_UNROOTED);
            }
            taskFm = new ListedSources(fm, files);
        }
        List<java.io.File> asFiles = new ArrayList<>();
        for (Path f : toParse) {
            asFiles.add(f.toFile());
        }
        JavacTask task = newTask(compiler, fm, taskFm, narrow, diags, asFiles);
        List<CompilationUnitTree> parsed = new ArrayList<>();
        for (CompilationUnitTree cu : task.parse()) {
            parsed.add(cu);
        }
        // A file nested deeper than MAX_NESTING is left out of the whole run,
        // attribution included: it is measured before javac or a scanner
        // recurses into it, so whether it is read never depends on how much
        // stack a run happens to use. Parsing does not recurse per level, so
        // the files that remain are parsed again in a task without it.
        Set<String> tooDeep = new HashSet<>();
        List<java.io.File> kept = new ArrayList<>();
        for (CompilationUnitTree cu : parsed) {
            String rel = relPath(cu);
            if (new NestingProbe().exceeds(cu, MAX_NESTING)) {
                tooDeep.add(rel);
                reportTooDeep(rel);
            } else {
                kept.add(Paths.get(cu.getSourceFile().toUri()).toFile());
            }
        }
        if (!tooDeep.isEmpty()) {
            parsed.clear();
            if (!kept.isEmpty()) {
                task = newTask(compiler, fm, taskFm, narrow, diags, kept);
                for (CompilationUnitTree cu : task.parse()) {
                    parsed.add(cu);
                }
            }
        }
        try {
            // Attribution over ALL units, classpath-less: platform types
            // resolve, third-party types become error types. Diagnostics are
            // collected and discarded -- they are expected, not failures.
            task.analyze();
        } catch (Throwable t) {
            // Degrade honestly: with no attribution, receivers land on the
            // strong-verb/low path (see the header's degradation story).
        }
        trees = Trees.instance(task);
        positions = trees.getSourcePositions();

        // Pass A reads the parsed units and, under --narrow, the units javac
        // loaded from the source path. A loaded unit nested past the limit is
        // left out, as a whole-list run leaves it out.
        List<CompilationUnitTree> constructionUnits = new ArrayList<>(parsed);
        if (narrow) {
            Set<String> parsedRel = new HashSet<>();
            for (CompilationUnitTree cu : parsed) {
                parsedRel.add(relPath(cu));
            }
            for (CompilationUnitTree cu : parsedUnits.values()) {
                String rel = relPath(cu);
                if (!parsedRel.contains(rel) && !new NestingProbe().exceeds(cu, MAX_NESTING)) {
                    constructionUnits.add(cu);
                }
            }
        }

        // Pass A: constructions (client_construction registry + repo_config).
        // A file a scanner still cannot finish is left out of the whole run.
        // Pass A then runs again without it, so nothing it half-registered
        // stays behind.
        if (!scanConstructions(constructionUnits, tooDeep)) {
            constructions.clear();
            repoConfig.clear();
            boundTypeMethods.clear();
            scanConstructions(constructionUnits, tooDeep);
        }

        // Pass B: sites. ALL units stay in the analysis (that is what keeps
        // full-load and --files retrieval identical per file); `only` filters
        // which files' packets are EMITTED.
        int count = 0;
        for (CompilationUnitTree cu : parsed) {
            String rel = relPath(cu);
            if ((!only.isEmpty() && !only.contains(rel)) || tooDeep.contains(rel)) {
                continue;
            }
            String src = sourceOf(cu);
            UnitImports imps = importsOf(cu);
            SiteScanner scanner = new SiteScanner(cu, rel, src, imps);
            try {
                scanner.scan(cu, null);
            } catch (StackOverflowError e) {
                tooDeep.add(rel);
                reportTooDeep(rel);
                continue;
            }
            List<Map<String, Object>> out = new ArrayList<>(scanner.sites);
            out.addAll(scanner.emissionRecords());
            out.addAll(scanner.misuseRecords());
            count += out.size();
            sink.accept(out);
        }
        for (String rel : tooDeep) {
            if (only.isEmpty() || only.contains(rel)) {
                unread.add(rel);
            }
        }
        // Counted from the files the run was given, so a file javac handed
        // back no tree for is counted as not read.
        Set<String> read = new HashSet<>();
        for (CompilationUnitTree cu : parsed) {
            read.add(relPath(cu));
        }
        for (Path f : files) {
            String rel = relPath(f);
            if (only.isEmpty() || only.contains(rel)) {
                filesTotal++;
                if (read.contains(rel) && !tooDeep.contains(rel)) {
                    filesParsed++;
                }
            }
        }
        return count;
    }

    // -proc:none: never run annotation processors over scanned code. `fm`
    // makes the file objects; `taskFm` is the manager javac reads through.
    // With `recordParsed` the task records each unit it parses, the ones
    // javac loads from the source path included, in `parsedUnits`.
    JavacTask newTask(JavaCompiler compiler, StandardJavaFileManager fm,
            JavaFileManager taskFm, boolean recordParsed,
            DiagnosticCollector<JavaFileObject> diags, List<java.io.File> files) {
        // getJavaFileObjectsFromFiles: the JDK 11-safe overload (the Paths
        // variants moved around in later JDKs).
        Iterable<? extends JavaFileObject> units = fm.getJavaFileObjectsFromFiles(files);
        JavacTask task = (JavacTask) compiler.getTask(new PrintWriter(Writer.nullWriter()),
                taskFm, diags, Arrays.asList("-proc:none"), null, units);
        parsedUnits.clear();
        if (!recordParsed) {
            return task;
        }
        task.addTaskListener(new TaskListener() {
            @Override
            public void finished(TaskEvent e) {
                if (e.getKind() == TaskEvent.Kind.PARSE && e.getCompilationUnit() != null) {
                    parsedUnits.putIfAbsent(e.getCompilationUnit().getSourceFile().toUri()
                            .toString(), e.getCompilationUnit());
                }
            }
        });
        return task;
    }

    // The units the last task parsed, the given ones and the ones javac
    // loaded from the source path, by source URI. javac attributes a loaded
    // unit with the given ones.
    final Map<String, CompilationUnitTree> parsedUnits = new TreeMap<>();

    // The source roots of `files`: each file's directory less its package's
    // directories. A file whose directory does not end in its package, or
    // whose root falls outside the repository, gives no root and is added to
    // `unrooted`, repo-relative.
    List<java.io.File> sourceRoots(List<Path> files, List<String> unrooted) {
        TreeSet<Path> roots = new TreeSet<>();
        for (Path f : files) {
            Path dir = f.toAbsolutePath().normalize().getParent();
            Path r = dir == null ? null : stripPackage(dir, packageOf(f));
            if (r != null && r.startsWith(root)) {
                roots.add(r);
            } else {
                unrooted.add(relPath(f));
            }
        }
        List<java.io.File> out = new ArrayList<>();
        for (Path r : roots) {
            out.add(r.toFile());
        }
        return out;
    }

    // `dir` less the trailing directories `pkg` names; null when they do not
    // match. The default package ("") is its own directory.
    static Path stripPackage(Path dir, String pkg) {
        if (pkg == null) {
            return null;
        }
        Path r = dir;
        if (!pkg.isEmpty()) {
            String[] segs = pkg.split("\\.");
            for (int i = segs.length - 1; i >= 0; i--) {
                if (r == null || r.getFileName() == null
                        || !r.getFileName().toString().equals(segs[i])) {
                    return null;
                }
                r = r.getParent();
            }
        }
        return r;
    }

    static final Pattern PACKAGE_DECL =
            Pattern.compile("(?<![\\w$.])package\\s+([\\w$.\\s]+?)\\s*$");

    // The package a source file declares, read from its text up to the first
    // `;` or `{` outside a comment: "" for the default package, null when
    // the file cannot be read.
    static String packageOf(Path file) {
        String text;
        try {
            text = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            return null;
        }
        StringBuilder head = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            char next = i + 1 < text.length() ? text.charAt(i + 1) : 0;
            if (c == '/' && next == '/') {
                int nl = text.indexOf('\n', i);
                if (nl < 0) {
                    break;
                }
                i = nl;
                head.append(' ');
            } else if (c == '/' && next == '*') {
                int end = text.indexOf("*/", i + 2);
                if (end < 0) {
                    break;
                }
                i = end + 1;
                head.append(' ');
            } else if (c == ';' || c == '{') {
                break;
            } else {
                head.append(c);
            }
        }
        Matcher m = PACKAGE_DECL.matcher(head);
        return m.find() ? m.group(1).replaceAll("\\s+", "") : "";
    }

    // ListedSources shows javac only the source files of the file list when
    // it looks a class up on the source path, so a --narrow run loads no
    // file a whole-list run would not have read.
    static final class ListedSources extends ForwardingJavaFileManager<StandardJavaFileManager> {
        final Set<Path> listed = new HashSet<>();

        ListedSources(StandardJavaFileManager fm, List<Path> files) {
            super(fm);
            for (Path f : files) {
                listed.add(f.toAbsolutePath().normalize());
            }
        }

        @Override
        public Iterable<JavaFileObject> list(Location location, String packageName,
                Set<JavaFileObject.Kind> kinds, boolean recurse) throws java.io.IOException {
            Iterable<JavaFileObject> all = super.list(location, packageName, kinds, recurse);
            if (!StandardLocation.SOURCE_PATH.equals(location)) {
                return all;
            }
            List<JavaFileObject> out = new ArrayList<>();
            for (JavaFileObject f : all) {
                if (f.getKind() != JavaFileObject.Kind.SOURCE
                        || listed.contains(Paths.get(f.toUri()).toAbsolutePath().normalize())) {
                    out.add(f);
                }
            }
            return out;
        }
    }

    // NestingProbe measures how deep a tree nests without recursing: scan()
    // queues a child instead of visiting it, and exceeds() visits the queue,
    // so the probe's own stack stays flat however deep the file is.
    static final class NestingProbe extends TreeScanner<Void, Void> {
        final Deque<Tree> pending = new ArrayDeque<>();
        final Deque<Integer> depths = new ArrayDeque<>();
        int depth;

        @Override
        public Void scan(Tree tree, Void unused) {
            if (tree != null) {
                pending.push(tree);
                depths.push(depth + 1);
            }
            return null;
        }

        boolean exceeds(Tree root, int limit) {
            scan(root, null);
            while (!pending.isEmpty()) {
                Tree tree = pending.pop();
                depth = depths.pop();
                if (depth > limit) {
                    return true;
                }
                tree.accept(this, null);
            }
            return false;
        }
    }

    // scanConstructions runs pass A over every unit not in tooDeep. It adds
    // each unit it could not finish to tooDeep and returns false.
    boolean scanConstructions(List<CompilationUnitTree> parsed, Set<String> tooDeep) {
        boolean finished = true;
        for (CompilationUnitTree cu : parsed) {
            String rel = relPath(cu);
            if (tooDeep.contains(rel)) {
                continue;
            }
            String src = sourceOf(cu);
            UnitImports imps = importsOf(cu);
            try {
                new ConstructionScanner(cu, rel, src, imps).scan(cu, null);
            } catch (StackOverflowError e) {
                tooDeep.add(rel);
                reportTooDeep(rel);
                finished = false;
            }
        }
        return finished;
    }

    static void reportTooDeep(String rel) {
        System.err.println("parse failed " + rel + ": expression nesting too deep");
    }

    // The retrieval_stats record: the files this run was asked for and could
    // not read, repo-relative and sorted.
    Map<String, Object> retrievalStatsRecord() {
        Map<String, Object> rec = new LinkedHashMap<>();
        rec.put("packet_schema", PACKET_SCHEMA);
        rec.put("kind", "retrieval_stats");
        rec.put("snapshot_id", snapshot);
        rec.put("lang", "java");
        rec.put("files_total", filesTotal);
        rec.put("files_parsed", filesParsed);
        rec.put("files_failed", unread.size());
        rec.put("files_failed_paths", new ArrayList<>(unread));
        return rec;
    }

    Map<String, Object> repoConfigRecord() {
        Map<String, Object> rec = new LinkedHashMap<>();
        rec.put("packet_schema", PACKET_SCHEMA);
        rec.put("kind", "repo_config");
        rec.put("snapshot_id", snapshot);
        List<Object> ctors = new ArrayList<>();
        for (Map.Entry<ConfigKey, TreeSet<String>> e : repoConfig.entrySet()) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("type", e.getKey().type);
            c.put("fields", new ArrayList<>(e.getValue()));
            c.put("file", e.getKey().file);
            c.put("line", e.getKey().line);
            ctors.add(c);
        }
        rec.put("constructions", ctors);
        return rec;
    }

    // Where one repo_config construction is: its built type, then its file
    // and line, in that order.
    static final class ConfigKey implements Comparable<ConfigKey> {
        final String type;
        final String file;
        final long line;

        ConfigKey(String type, String file, long line) {
            this.type = type;
            this.file = file;
            this.line = line;
        }

        @Override
        public int compareTo(ConfigKey o) {
            int c = type.compareTo(o.type);
            if (c == 0) {
                c = file.compareTo(o.file);
            }
            return c != 0 ? c : Long.compare(line, o.line);
        }
    }

    String relPath(CompilationUnitTree cu) {
        return relPath(Paths.get(cu.getSourceFile().toUri()));
    }

    String relPath(Path p) {
        return root.relativize(p.toAbsolutePath().normalize()).toString().replace('\\', '/');
    }

    final Map<String, String> sourceCache = new HashMap<>();

    String sourceOf(CompilationUnitTree cu) {
        String key = cu.getSourceFile().toUri().toString();
        return sourceCache.computeIfAbsent(key, k -> {
            try {
                return cu.getSourceFile().getCharContent(true).toString();
            } catch (Exception e) {
                return "";
            }
        });
    }

    String cap(String s) {
        if (s.length() > MAX_SNIPPET_BYTES) {
            return s.substring(0, MAX_SNIPPET_BYTES) + "\n// ... truncated";
        }
        return s;
    }

    String text(CompilationUnitTree cu, Tree tree, String src) {
        long start = positions.getStartPosition(cu, tree);
        long end = positions.getEndPosition(cu, tree);
        if (start < 0 || end < 0 || end <= start || end > src.length()) {
            return "";
        }
        return cap(src.substring((int) start, (int) end));
    }

    long lineOf(CompilationUnitTree cu, Tree tree) {
        long start = positions.getStartPosition(cu, tree);
        if (start < 0) {
            return 0;
        }
        return cu.getLineMap().getLineNumber(start);
    }

    // --- imports ---

    static class UnitImports {
        final Map<String, String> single = new HashMap<>();   // Simple -> FQN
        final Set<String> wildcards = new HashSet<>();        // package names
        final Map<String, String> statics = new HashMap<>();  // member -> owner FQN
        final Set<String> staticWildcards = new HashSet<>();  // owner FQNs
    }

    UnitImports importsOf(CompilationUnitTree cu) {
        UnitImports imps = new UnitImports();
        for (ImportTree imp : cu.getImports()) {
            String q = imp.getQualifiedIdentifier().toString();
            int dot = q.lastIndexOf('.');
            if (dot < 0) {
                continue;
            }
            String head = q.substring(0, dot);
            String tail = q.substring(dot + 1);
            if (imp.isStatic()) {
                if (tail.equals("*")) {
                    imps.staticWildcards.add(head);
                } else {
                    imps.statics.put(tail, head);
                }
            } else if (tail.equals("*")) {
                imps.wildcards.add(head);
            } else {
                imps.single.put(tail, q);
            }
        }
        return imps;
    }

    // attributeType maps a source-level type name to a dotted identity via the
    // unit's imports. Conservative: a wildcard-ambiguous simple name abstains
    // (returns null) rather than guessing -- misattributing a same-package
    // class to a wildcard package would poison the site_key identity.
    static String attributeType(String raw, UnitImports imps) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        raw = raw.replaceAll("<.*>", "").trim();
        if (raw.isEmpty() || raw.endsWith("[]") || raw.equals("var")) {
            return null;
        }
        int dot = raw.indexOf('.');
        if (dot >= 0) {
            String first = raw.substring(0, dot);
            if (!first.isEmpty() && Character.isLowerCase(first.charAt(0))) {
                // Written fully qualified in source (org.slf4j.Logger).
                return raw;
            }
            // A nested-class reference (OkHttpClient.Builder): map the outer
            // name through the imports and keep the nesting.
            String outer = imps.single.get(first);
            return outer != null ? outer + raw.substring(dot) : null;
        }
        return imps.single.get(raw);
    }

    // --- receiver resolution ---

    static class Resolved {
        final String clientType; // "" when unresolved
        final boolean resolved;  // checker-resolved OR import-attributed
        final String tier;       // "high" | "low"

        Resolved(String clientType, boolean resolved, String tier) {
            this.clientType = clientType;
            this.resolved = resolved;
            this.tier = tier;
        }
    }

    static final Resolved UNRESOLVED = new Resolved("", false, "low");

    // checkerFqn: the fully-qualified name of a checker-resolved declared
    // type, or null for error/primitive/unqualified types.
    String checkerFqn(TypeMirror t) {
        if (t == null || t.getKind() != TypeKind.DECLARED) {
            return null;
        }
        Element e = ((DeclaredType) t).asElement();
        if (!(e instanceof TypeElement)) {
            return null;
        }
        String q = ((TypeElement) e).getQualifiedName().toString();
        return q.indexOf('.') >= 0 ? q : null;
    }

    Resolved resolveReceiver(TreePath recvPath, UnitImports imps) {
        TypeMirror t = null;
        try {
            t = trees.getTypeMirror(recvPath);
        } catch (Throwable ignore) {
            // no attribution: fall through to the raw-name path
        }
        String fqn = checkerFqn(t);
        if (fqn != null) {
            return new Resolved(fqn, true, "high");
        }
        // Import attribution (the classpath-less third-party path).
        String raw = null;
        Element el = null;
        try {
            el = trees.getElement(recvPath);
        } catch (Throwable ignore) {
            // no attribution
        }
        if (el instanceof VariableElement) {
            Tree decl = trees.getTree(el);
            if (decl instanceof VariableTree && ((VariableTree) decl).getType() != null) {
                raw = ((VariableTree) decl).getType().toString();
            }
            if (raw == null || raw.equals("var")) {
                TypeMirror vt = el.asType();
                raw = vt != null ? vt.toString() : null;
            }
        } else if (el instanceof TypeElement) {
            // Static call on a class reference (Sentry.captureException).
            raw = ((TypeElement) el).getQualifiedName().toString();
        } else if (t != null && t.getKind() == TypeKind.ERROR) {
            raw = t.toString();
        }
        String attributed = attributeType(raw, imps);
        if (attributed != null) {
            return new Resolved(attributed, true, "high");
        }
        return UNRESOLVED;
    }

    static boolean isPlatform(String fqn) {
        return fqn.startsWith("java.") || fqn.startsWith("javax.")
                || fqn.startsWith("jdk.") || fqn.startsWith("com.sun.")
                || fqn.startsWith("sun.");
    }

    static boolean isPlatformClient(String fqn) {
        return fqn.startsWith("java.sql.") || fqn.startsWith("javax.sql.")
                || fqn.startsWith("java.net.") || fqn.startsWith("com.sun.net.");
    }

    // constructedType: the FQN of `new X(...)` / `new X.Builder()`, via the
    // checker when it resolves, via imports otherwise; null when neither
    // works (abstain).
    String constructedType(TreePath path, NewClassTree node, UnitImports imps) {
        String fqn = null;
        try {
            fqn = checkerFqn(trees.getTypeMirror(path));
        } catch (Throwable ignore) {
            // unattributed construction
        }
        if (fqn == null) {
            fqn = attributeType(node.getIdentifier().toString(), imps);
        }
        return fqn;
    }

    // chainAbove: the calls of the fluent chain written on `from`, innermost
    // first: for `x` in `x.a().b()`, the paths of `x.a()` and `x.a().b()`.
    static List<TreePath> chainAbove(TreePath from) {
        List<TreePath> out = new ArrayList<>();
        TreePath top = from;
        while (true) {
            TreePath select = top.getParentPath();
            TreePath call = select == null ? null : select.getParentPath();
            if (call == null || !(select.getLeaf() instanceof MemberSelectTree)
                    || ((MemberSelectTree) select.getLeaf()).getExpression() != top.getLeaf()
                    || !(call.getLeaf() instanceof MethodInvocationTree)
                    || ((MethodInvocationTree) call.getLeaf()).getMethodSelect()
                            != select.getLeaf()) {
                return out;
            }
            out.add(call);
            top = call;
        }
    }

    // linkName: the method name of one chain call (`a` for `x.a()`).
    static String linkName(TreePath call) {
        return ((MemberSelectTree) ((MethodInvocationTree) call.getLeaf()).getMethodSelect())
                .getIdentifier().toString();
    }

    // --- const args (schema v2) ---

    // literalText: the source text of a literal token (string literals keep
    // their quotes, matching the sibling helpers), or null. A substitution:
    // -1 rides UnaryTree with a literal operand.
    String literalText(CompilationUnitTree cu, ExpressionTree e, String src) {
        if (e instanceof LiteralTree) {
            return text(cu, e, src);
        }
        if (e instanceof UnaryTree
                && (e.getKind() == Tree.Kind.UNARY_MINUS || e.getKind() == Tree.Kind.UNARY_PLUS)
                && ((UnaryTree) e).getExpression() instanceof LiteralTree) {
            return text(cu, e, src);
        }
        return null;
    }

    // namedConstantText: the checker-folded constant value of an identifier /
    // member-select argument (a static final with a constant initializer), or
    // null. Evidence, never a verdict; no deep constant propagation.
    String namedConstantText(TreePath argPath, ExpressionTree e) {
        if (!(e instanceof IdentifierTree) && !(e instanceof MemberSelectTree)) {
            return null;
        }
        Element el = null;
        try {
            el = trees.getElement(argPath);
        } catch (Throwable ignore) {
            return null;
        }
        if (!(el instanceof VariableElement)) {
            return null;
        }
        Object cv = ((VariableElement) el).getConstantValue();
        if (cv == null) {
            return null;
        }
        return cv instanceof String ? "\"" + jsonEscape((String) cv) + "\"" : String.valueOf(cv);
    }

    List<Object> constArgsOf(CompilationUnitTree cu, TreePath callPath,
            List<? extends ExpressionTree> args, String src) {
        List<Object> out = new ArrayList<>();
        for (int i = 0; i < args.size(); i++) {
            ExpressionTree a = args.get(i);
            String name = "";
            ExpressionTree value = a;
            if (a instanceof AssignmentTree) {
                // Annotation arguments carry names (fixedRate = 5000) --
                // Java's only named-argument surface.
                AssignmentTree as = (AssignmentTree) a;
                name = as.getVariable().toString();
                value = as.getExpression();
            }
            String lit = literalText(cu, value, src);
            if (lit != null) {
                out.add(constArg(i, name, lit, "literal"));
                continue;
            }
            String named = namedConstantText(new TreePath(callPath, value), value);
            if (named != null) {
                out.add(constArg(i, name, named, "named_constant"));
            }
        }
        return out;
    }

    static Map<String, Object> constArg(int index, String name, String value, String how) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("index", index);
        m.put("name", name);
        m.put("value", value);
        m.put("how", how);
        return m;
    }

    // --- pass A: constructions ---

    class ConstructionScanner extends TreePathScanner<Void, Void> {
        final CompilationUnitTree cu;
        final String rel;
        final String src;
        final UnitImports imps;
        final Deque<String> methodStack = new ArrayDeque<>();
        final boolean boundUnit;

        ConstructionScanner(CompilationUnitTree cu, String rel, String src, UnitImports imps) {
            this.cu = cu;
            this.rel = rel;
            this.src = src;
            this.imps = imps;
            this.boundUnit = mentionsBoundType(src);
        }

        @Override
        public Void visitMethod(MethodTree node, Void p) {
            methodStack.push(node.getName().toString());
            try {
                return super.visitMethod(node, p);
            } finally {
                methodStack.pop();
            }
        }

        @Override
        public Void visitVariable(VariableTree node, Void p) {
            // Register declarations whose initializer constructs something,
            // so a site on this receiver can cite where its client was
            // configured (client_construction).
            ExpressionTree init = node.getInitializer();
            if (init instanceof NewClassTree || init instanceof MethodInvocationTree) {
                Element el = null;
                try {
                    el = trees.getElement(getCurrentPath());
                } catch (Throwable ignore) {
                    // unattributed declaration: no registry entry
                }
                if (el != null) {
                    Map<String, Object> snip = new LinkedHashMap<>();
                    snip.put("file", rel);
                    snip.put("line", lineOf(cu, node));
                    snip.put("symbol", node.getName().toString());
                    snip.put("source", text(cu, node, src));
                    constructions.put(el, snip);
                }
            }
            return super.visitVariable(node, p);
        }

        @Override
        public Void visitNewClass(NewClassTree node, Void p) {
            String type = constructedType(getCurrentPath(), node, imps);
            recordBuilderChain(node, type);
            return super.visitNewClass(node, p);
        }

        @Override
        public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
            // Factory chain roots: X.newBuilder() / X.builder().
            if (node.getMethodSelect() instanceof MemberSelectTree) {
                MemberSelectTree ms = (MemberSelectTree) node.getMethodSelect();
                String m = ms.getIdentifier().toString();
                boolean factory = m.equals("newBuilder") || m.equals("builder");
                if (factory || boundUnit) {
                    TreePath msPath = new TreePath(getCurrentPath(), ms);
                    Resolved r = resolveReceiver(new TreePath(msPath, ms.getExpression()), imps);
                    if (r.resolved && factory) {
                        recordBuilderChain(node, r.clientType);
                    }
                    // The type-level evidence for an unsized construction
                    // that leaves its method: a method called on the type,
                    // and the links of the fluent chain written on it.
                    BoundCtor bound = r.resolved ? BOUND_CONSTRUCTORS.get(r.clientType) : null;
                    if (bound != null) {
                        TreeSet<String> methods =
                                boundTypeMethods.computeIfAbsent(r.clientType, k -> new TreeSet<>());
                        if (!m.equals(bound.factory)) {
                            methods.add(m);
                        }
                        for (TreePath link : chainAbove(getCurrentPath())) {
                            methods.add(linkName(link));
                        }
                    }
                }
            }
            return super.visitMethodInvocation(node, p);
        }

        // recordBuilderChain walks UP from a construction/factory node
        // through the enclosing fluent chain (`.connectTimeout(...)
        // .readTimeout(...).build()`), recording timeout-ish link names on
        // the built type for the repo_config record. Inline chains only --
        // a builder handed around as a variable is not traced (documented
        // limitation, the tsindex options-variable analog).
        void recordBuilderChain(Tree node, String type) {
            if (type == null) {
                return;
            }
            // The nested-builder convention: new OkHttpClient.Builder()
            // configures an OkHttpClient.
            if (type.endsWith(".Builder")) {
                type = type.substring(0, type.length() - ".Builder".length());
            }
            TreeSet<String> fields = new TreeSet<>();
            TreePath p = getCurrentPath();
            Tree current = node;
            while (p.getParentPath() != null) {
                Tree parent = p.getParentPath().getLeaf();
                if (parent instanceof MemberSelectTree
                        && ((MemberSelectTree) parent).getExpression() == current) {
                    Tree grand = p.getParentPath().getParentPath() != null
                            ? p.getParentPath().getParentPath().getLeaf()
                            : null;
                    if (grand instanceof MethodInvocationTree
                            && ((MethodInvocationTree) grand).getMethodSelect() == parent) {
                        String m = ((MemberSelectTree) parent).getIdentifier().toString();
                        if (isTimeoutish(m)) {
                            fields.add(m);
                        }
                        current = grand;
                        p = p.getParentPath().getParentPath();
                        continue;
                    }
                }
                break;
            }
            if (!fields.isEmpty()) {
                repoConfig.computeIfAbsent(new ConfigKey(type, rel, lineOf(cu, node)),
                        k -> new TreeSet<>()).addAll(fields);
            }
        }
    }

    // --- pass B: sites ---

    class SiteScanner extends TreePathScanner<Void, Void> {
        final CompilationUnitTree cu;
        final String rel;
        final String src;
        final UnitImports imps;
        final List<Map<String, Object>> sites = new ArrayList<>();
        final Deque<MethodTree> methodStack = new ArrayDeque<>();
        final Deque<TreePath> methodPaths = new ArrayDeque<>();
        final boolean boundUnit;
        // Innermost-catch bookkeeping for the swallow fact.
        final Deque<CatchFrame> catchStack = new ArrayDeque<>();
        // (symbol|framework|category) -> aggregate.
        final Map<String, Agg> aggs = new LinkedHashMap<>();
        // (symbol|class|identity) -> aggregate. `framework` holds the
        // identity and `category` the class.
        final Map<String, Agg> misuseAggs = new LinkedHashMap<>();

        SiteScanner(CompilationUnitTree cu, String rel, String src, UnitImports imps) {
            this.cu = cu;
            this.rel = rel;
            this.src = src;
            this.imps = imps;
            this.boundUnit = mentionsBoundType(src);
        }

        class CatchFrame {
            final CatchTree node;
            boolean emits;
            boolean rethrows;
            // A throw anywhere in the handler, a nested handler included.
            boolean throwsWithin;

            CatchFrame(CatchTree node) {
                this.node = node;
            }
        }

        class Agg {
            final long line;
            final String symbol;
            final String method;
            final String framework;
            final String category;
            final String snippet;
            int count;

            Agg(long line, String symbol, String method, String framework,
                    String category, String snippet) {
                this.line = line;
                this.symbol = symbol;
                this.method = method;
                this.framework = framework;
                this.category = category;
                this.snippet = snippet;
            }
        }

        String symbol() {
            return methodStack.isEmpty() ? "" : methodStack.peek().getName().toString();
        }

        String enclosingBody() {
            return methodStack.isEmpty() ? "" : text(cu, methodStack.peek(), src);
        }

        @Override
        public Void visitMethod(MethodTree node, Void p) {
            // Annotation-form registrations (G2 routes, G3 schedulers) hang
            // off the method's modifiers; scan them against the tables before
            // descending into the body.
            for (AnnotationTree ann : node.getModifiers().getAnnotations()) {
                annotationRecord(node, ann);
            }
            methodStack.push(node);
            methodPaths.push(getCurrentPath());
            try {
                return super.visitMethod(node, p);
            } finally {
                methodStack.pop();
                methodPaths.pop();
            }
        }

        @Override
        public Void visitNewClass(NewClassTree node, Void p) {
            if (boundUnit) {
                String type = constructedType(getCurrentPath(), node, imps);
                BoundCtor bound = type == null ? null : BOUND_CONSTRUCTORS.get(type);
                if (bound != null && bound.factory == null) {
                    unsizedRecord(node, type, type.substring(type.lastIndexOf('.') + 1), bound,
                            node.getArguments());
                }
            }
            return super.visitNewClass(node, p);
        }

        @Override
        public Void visitCatch(CatchTree node, Void p) {
            CatchFrame frame = new CatchFrame(node);
            catchStack.push(frame);
            try {
                super.visitCatch(node, p);
            } finally {
                catchStack.pop();
            }
            if (!frame.emits && !frame.rethrows) {
                // A handled error path with no recognized emission and no
                // rethrow: the swallow fact RC-027's question needs.
                aggregate("catch_clause", "error_capture", "catch", node, "");
            } else if (!frame.throwsWithin) {
                String caught = rootCaught(node);
                if (caught != null) {
                    misuse(MISUSE_OVERBROAD_CATCH, caught, "catch", node);
                }
            }
            return null;
        }

        // rootCaught: the root exception type a catch clause names, or null
        // for a clause that names only narrower types. A multi-catch is read
        // alternative by alternative.
        String rootCaught(CatchTree node) {
            Tree type = node.getParameter().getType();
            List<? extends Tree> alternatives = type instanceof UnionTypeTree
                    ? ((UnionTypeTree) type).getTypeAlternatives()
                    : Collections.singletonList(type);
            TreePath paramPath = new TreePath(getCurrentPath(), node.getParameter());
            Set<String> caught = new HashSet<>();
            for (Tree alt : alternatives) {
                TreePath altPath = type == alt
                        ? new TreePath(paramPath, alt)
                        : new TreePath(new TreePath(paramPath, type), alt);
                try {
                    String fqn = checkerFqn(trees.getTypeMirror(altPath));
                    if (fqn != null) {
                        caught.add(fqn);
                    }
                } catch (Throwable ignore) {
                    // no attribution: this alternative names nothing
                }
            }
            for (String root : ROOT_EXCEPTION_TYPES) {
                if (caught.contains(root)) {
                    return root;
                }
            }
            return null;
        }

        void misuse(String cls, String identity, String method, Tree at) {
            String sym = symbol();
            String key = sym + "|" + cls + "|" + identity;
            Agg agg = misuseAggs.get(key);
            if (agg == null) {
                agg = new Agg(lineOf(cu, at), sym, method, identity, cls, "");
                misuseAggs.put(key, agg);
            }
            agg.count++;
        }

        List<Map<String, Object>> misuseRecords() {
            List<Agg> ordered = new ArrayList<>(misuseAggs.values());
            ordered.sort((a, b) -> Long.compare(a.line, b.line));
            List<Map<String, Object>> out = new ArrayList<>();
            for (Agg a : ordered) {
                // Volume control: no function body on aggregates.
                Map<String, Object> rec = baseRecord(a.line, a.symbol, a.method, "",
                        a.framework, a.snippet, "");
                rec.put("site_kind", SITE_KIND_MISUSE);
                List<Object> ca = new ArrayList<>();
                ca.add(constArg(0, "misuse_class", a.category, "aggregate"));
                ca.add(constArg(0, "misuse_count", String.valueOf(a.count), "aggregate"));
                rec.put("const_args", ca);
                rec.put("provenance", provenance(true, "high"));
                out.add(rec);
            }
            return out;
        }

        @Override
        public Void visitThrow(com.sun.source.tree.ThrowTree node, Void p) {
            if (!catchStack.isEmpty()) {
                catchStack.peek().rethrows = true;
            }
            for (CatchFrame frame : catchStack) {
                frame.throwsWithin = true;
            }
            return super.visitThrow(node, p);
        }

        void aggregate(String framework, String category, String method, Tree at, String snippet) {
            String sym = symbol();
            String key = sym + "|" + framework + "|" + category;
            Agg agg = aggs.get(key);
            if (agg == null) {
                agg = new Agg(lineOf(cu, at), sym, method, framework, category, snippet);
                aggs.put(key, agg);
            }
            agg.count++;
        }

        List<Map<String, Object>> emissionRecords() {
            List<Agg> ordered = new ArrayList<>(aggs.values());
            ordered.sort((a, b) -> Long.compare(a.line, b.line));
            List<Map<String, Object>> out = new ArrayList<>();
            for (Agg a : ordered) {
                Map<String, Object> rec = baseRecord(a.line, a.symbol, a.method, "",
                        a.framework, a.snippet, "");
                rec.put("site_kind", SITE_KIND_EMISSION);
                List<Object> ca = new ArrayList<>();
                ca.add(constArg(0, "emission_category", a.category, "aggregate"));
                ca.add(constArg(0, "emission_count", String.valueOf(a.count), "aggregate"));
                rec.put("const_args", ca);
                rec.put("provenance", provenance(
                        !a.framework.equals("catch_clause"), "high"));
                out.add(rec);
            }
            return out;
        }

        @Override
        public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
            ExpressionTree select = node.getMethodSelect();
            if (select instanceof MemberSelectTree) {
                memberCall(node, (MemberSelectTree) select);
            } else if (select instanceof IdentifierTree) {
                // A bare call is a local method -- except when a static
                // import binds it to a telemetry surface (import static
                // io.sentry.Sentry.captureException).
                String m = ((IdentifierTree) select).getName().toString();
                String owner = imps.statics.get(m);
                if (owner == null && EMISSION_CAPTURE_METHODS.contains(m)) {
                    for (String w : imps.staticWildcards) {
                        owner = w;
                        break;
                    }
                }
                if (owner != null && EMISSION_CAPTURE_METHODS.contains(m)) {
                    markCatchEmits();
                    aggregate(owner, "error_capture", m, node, text(cu, node, src));
                }
            }
            return super.visitMethodInvocation(node, p);
        }

        void markCatchEmits() {
            if (!catchStack.isEmpty()) {
                catchStack.peek().emits = true;
            }
        }

        void memberCall(MethodInvocationTree node, MemberSelectTree ms) {
            String method = ms.getIdentifier().toString();
            TreePath msPath = new TreePath(getCurrentPath(), ms);
            TreePath recvPath = new TreePath(msPath, ms.getExpression());
            Resolved r = resolveReceiver(recvPath, imps);

            // An unsized construction by static factory
            // (Caffeine.newBuilder()) is builder configuration: one
            // unsized_construction record, never a G1 site.
            BoundCtor bound = r.resolved ? BOUND_CONSTRUCTORS.get(r.clientType) : null;
            if (bound != null && method.equals(bound.factory)) {
                unsizedRecord(node, r.clientType, method, bound, node.getArguments());
                return;
            }

            // G2 call-form registrations are checked FIRST: a matched
            // registration emits one server_entry record, never a G1 site.
            Set<String> serverMethods = SERVER_ENTRY_CALLS.get(r.clientType);
            if (r.resolved && serverMethods != null && serverMethods.contains(method)) {
                Map<String, Object> rec = classicRecord(node, ms, method, r, recvPath);
                rec.put("site_kind", SITE_KIND_SERVER_ENTRY);
                sites.add(rec);
                return;
            }

            // G3 call-form registrations: scheduler/queue surfaces ride the
            // stream as background_job sites. Type-driven: an unresolved or
            // same-named local method is never guessed at.
            Set<String> jobMethods = JOB_CALLS.get(r.clientType);
            if (r.resolved && jobMethods != null && jobMethods.contains(method)) {
                Map<String, Object> rec = classicRecord(node, ms, method, r, recvPath);
                rec.put("site_kind", SITE_KIND_BACKGROUND_JOB);
                sites.add(rec);
                return;
            }

            // G4 emission points are routed OUT of the G1 list (a log.info
            // must not double-count as a client call).
            String category = emissionCategory(r, method);
            if (category != null) {
                markCatchEmits();
                // A log emission ON an error path is the capture fact.
                if (category.equals("log") && !catchStack.isEmpty()) {
                    category = "error_capture";
                }
                aggregate(r.clientType, category, method, node, text(cu, node, src));
                return;
            }

            // G1 emission decision (documented in the header).
            boolean emit;
            if (r.resolved) {
                if (r.clientType.endsWith("Builder")) {
                    // Client configuration, inventoried by repo_config.
                    emit = false;
                } else if (isPlatform(r.clientType)) {
                    emit = isPlatformClient(r.clientType)
                            ? STRONG_IO_METHODS.contains(method) || WEAK_IO_METHODS.contains(method)
                            : STRONG_IO_METHODS.contains(method);
                } else {
                    emit = !NOISE_METHODS.contains(method);
                }
            } else {
                emit = STRONG_IO_METHODS.contains(method);
            }
            if (!emit) {
                return;
            }
            sites.add(classicRecord(node, ms, method, r, recvPath));
        }

        String emissionCategory(Resolved r, String method) {
            if (!r.resolved) {
                return null;
            }
            if (EMISSION_LOG_TYPES.contains(r.clientType)
                    && EMISSION_LOG_METHODS.contains(method)) {
                return "log";
            }
            if (r.clientType.startsWith("io.opentelemetry.")
                    && EMISSION_TRACE_METHODS.contains(method)) {
                return "trace";
            }
            if (r.clientType.equals("io.sentry.Sentry")
                    && EMISSION_CAPTURE_METHODS.contains(method)) {
                return "error_capture";
            }
            return null;
        }

        // --- unsized constructions ---

        // unsizedRecord emits the packet for the construction at the current
        // path: its class, the options seen on it, and how it leaves.
        void unsizedRecord(ExpressionTree node, String type, String func, BoundCtor bound,
                List<? extends ExpressionTree> args) {
            List<Object> ca = new ArrayList<>();
            ca.add(constArg(0, "bound_class", bound.boundClass, "aggregate"));
            Set<String> seen = new HashSet<>();

            // A constructor argument (a HikariConfig, a Properties, a file
            // name) carries options that are not written out here.
            List<String> opaque = new ArrayList<>();
            for (ExpressionTree a : args) {
                opaque.add(text(cu, a, src));
            }

            boolean[] built = new boolean[1];
            TreePath top = walkChain(getCurrentPath(), bound, ca, seen, built);
            String escapes = "";
            if (!built[0]) {
                TreePath parent = top.getParentPath();
                Tree holder = parent.getLeaf();
                TreePath target = null;
                if (holder instanceof VariableTree
                        && ((VariableTree) holder).getInitializer() == top.getLeaf()) {
                    target = parent;
                } else if (holder instanceof AssignmentTree
                        && ((AssignmentTree) holder).getExpression() == top.getLeaf()) {
                    target = new TreePath(parent, ((AssignmentTree) holder).getVariable());
                } else if (!(holder instanceof ExpressionStatementTree)) {
                    // Returned, passed to a call, or otherwise never named.
                    escapes = "unnamed";
                }
                if (target != null) {
                    Element el = elementOf(target);
                    if (!(el instanceof VariableElement)) {
                        // No attribution: the uses of the target cannot be
                        // followed, so nothing is claimed about them.
                        escapes = "stored";
                        opaque.add("unresolved target");
                    } else {
                        // A local is followed through its method. A field is
                        // followed through its file, and is visible outside
                        // the method by construction.
                        boolean field = el.getKind() == ElementKind.FIELD;
                        TreePath scope = field || methodPaths.isEmpty()
                                ? new TreePath(cu) : methodPaths.peek();
                        TargetUses uses = new TargetUses(el, bound, ca, seen);
                        uses.scan(scope, null);
                        escapes = field ? "stored" : (uses.leaves ? "leaves" : "");
                    }
                }
            }
            if (!opaque.isEmpty()) {
                ca.add(constArg(0, "bound_opaque", String.join(", ", opaque), "aggregate"));
            }
            if (!escapes.isEmpty()) {
                ca.add(constArg(0, "bound_escapes", escapes, "aggregate"));
                for (String m : boundTypeMethods.getOrDefault(type, new TreeSet<>())) {
                    ca.add(constArg(0, m, "", "type"));
                }
            }

            Map<String, Object> rec = baseRecord(lineOf(cu, node), symbol(), func, "", type,
                    text(cu, top.getLeaf(), src), "");
            rec.put("site_kind", SITE_KIND_UNSIZED);
            rec.put("const_args", ca);
            rec.put("provenance", provenance(true, "high"));
            sites.add(rec);
        }

        Element elementOf(TreePath path) {
            try {
                return trees.getElement(path);
            } catch (Throwable ignore) {
                return null; // no attribution
            }
        }

        // walkChain reports each link of the fluent chain written above
        // `from` (`.expireAfterWrite(...).maximumSize(...)`) as an
        // observation, and returns the path of the whole chain. It stops at a
        // terminal link (`build()`), which is not an option: built[0] says the
        // builder ended inside the expression.
        TreePath walkChain(TreePath from, BoundCtor bound, List<Object> ca, Set<String> seen,
                boolean[] built) {
            TreePath top = from;
            for (TreePath call : chainAbove(from)) {
                top = call;
                if (bound.terminals.contains(linkName(call))) {
                    built[0] = true;
                    break;
                }
                observe(linkName(call), call, ca, seen);
            }
            return top;
        }

        // observe reports one method called on the construction: its first
        // argument as a value when it is a constant, as a NAME (its source
        // text) when it is not.
        void observe(String name, TreePath callPath, List<Object> ca, Set<String> seen) {
            List<? extends ExpressionTree> args =
                    ((MethodInvocationTree) callPath.getLeaf()).getArguments();
            String value = "";
            String how = "name";
            if (!args.isEmpty()) {
                ExpressionTree arg = args.get(0);
                String literal = literalText(cu, arg, src);
                String named = literal != null ? null
                        : namedConstantText(new TreePath(callPath, arg), arg);
                if (literal != null) {
                    value = literalValue(arg, literal);
                    how = "literal";
                } else if (named != null) {
                    value = named;
                    how = "named_constant";
                } else {
                    value = text(cu, arg, src);
                }
            }
            if (seen.add(name + "\u0000" + value + "\u0000" + how)) {
                ca.add(constArg(0, name, value, how));
            }
        }

        // literalValue: a numeric literal as its value (10_000 -> 10000, so a
        // spec's unbounded_values compare against one spelling); any other
        // literal as its source text.
        String literalValue(ExpressionTree arg, String sourceText) {
            if (arg instanceof LiteralTree && ((LiteralTree) arg).getValue() instanceof Number) {
                return String.valueOf(((LiteralTree) arg).getValue());
            }
            if (arg instanceof UnaryTree) {
                ExpressionTree operand = ((UnaryTree) arg).getExpression();
                if (((LiteralTree) operand).getValue() instanceof Number) {
                    String sign = arg.getKind() == Tree.Kind.UNARY_MINUS ? "-" : "";
                    return sign + ((LiteralTree) operand).getValue();
                }
            }
            return sourceText;
        }

        // TargetUses follows one variable by element identity through a
        // scope: a method called on it is an observation, and any other use
        // of it (returned, passed to a call, assigned on) means it leaves.
        class TargetUses extends TreePathScanner<Void, Void> {
            final Element target;
            final BoundCtor bound;
            final List<Object> ca;
            final Set<String> seen;
            // Uses that are not an escape: a method receiver, and the left
            // side of an assignment.
            final Set<Tree> benign = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
            boolean leaves;

            TargetUses(Element target, BoundCtor bound, List<Object> ca, Set<String> seen) {
                this.target = target;
                this.bound = bound;
                this.ca = ca;
                this.seen = seen;
            }

            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                if (node.getMethodSelect() instanceof MemberSelectTree) {
                    MemberSelectTree ms = (MemberSelectTree) node.getMethodSelect();
                    TreePath recv = new TreePath(new TreePath(getCurrentPath(), ms),
                            ms.getExpression());
                    if (elementOf(recv) == target) {
                        benign.add(ms.getExpression());
                        walkChain(recv, bound, ca, seen, new boolean[1]);
                    }
                }
                return super.visitMethodInvocation(node, p);
            }

            @Override
            public Void visitAssignment(AssignmentTree node, Void p) {
                if (elementOf(new TreePath(getCurrentPath(), node.getVariable())) == target) {
                    benign.add(node.getVariable());
                }
                return super.visitAssignment(node, p);
            }

            @Override
            public Void visitIdentifier(IdentifierTree node, Void p) {
                use(node);
                return super.visitIdentifier(node, p);
            }

            @Override
            public Void visitMemberSelect(MemberSelectTree node, Void p) {
                use(node);
                return super.visitMemberSelect(node, p);
            }

            void use(Tree node) {
                if (!benign.contains(node) && elementOf(getCurrentPath()) == target) {
                    leaves = true;
                }
            }
        }

        Map<String, Object> classicRecord(MethodInvocationTree node, MemberSelectTree ms,
                String method, Resolved r, TreePath recvPath) {
            Map<String, Object> rec = baseRecord(lineOf(cu, node), symbol(), method,
                    text(cu, ms.getExpression(), src), r.clientType,
                    text(cu, node, src), enclosingBody());
            rec.put("const_args",
                    constArgsOf(cu, getCurrentPath(), node.getArguments(), src));
            rec.put("client_construction", constructionFor(recvPath));
            Map<String, Object> prov = provenance(r.resolved, r.tier);
            if (declaredInRepo(elementOf(getCurrentPath()))) {
                prov.put("api_in_repo", true);
            }
            rec.put("provenance", prov);
            return rec;
        }

        // declaredInRepo: the called method resolved to a declaration in the
        // scanned source, so the surface is the repository's own code and not
        // an API that other repositories share. Asked of the METHOD, never of
        // the receiver type: a repository class that extends a dependency
        // class inherits methods that are not in the repository, and with no
        // classpath those do not resolve at all, which reads as false.
        boolean declaredInRepo(Element callee) {
            if (!(callee instanceof ExecutableElement)) {
                return false;
            }
            try {
                return trees.getTree(callee) != null;
            } catch (Throwable ignore) {
                return false; // no attribution
            }
        }

        List<Object> constructionFor(TreePath recvPath) {
            List<Object> out = new ArrayList<>();
            Element el = null;
            try {
                el = trees.getElement(recvPath);
            } catch (Throwable ignore) {
                return out;
            }
            Map<String, Object> snip = el != null ? constructions.get(el) : null;
            if (snip != null && out.size() < MAX_CTORS_EMITTED) {
                out.add(snip);
            }
            return out;
        }

        void annotationRecord(MethodTree method, AnnotationTree ann) {
            Tree annType = ann.getAnnotationType();
            String simple;
            String fq = null;
            if (annType instanceof IdentifierTree) {
                simple = ((IdentifierTree) annType).getName().toString();
            } else if (annType instanceof MemberSelectTree) {
                simple = ((MemberSelectTree) annType).getIdentifier().toString();
                fq = annType.toString();
            } else {
                return;
            }
            String kind;
            List<String> pkgs = SERVER_ENTRY_ANNOTATIONS.get(simple);
            if (pkgs != null) {
                kind = SITE_KIND_SERVER_ENTRY;
            } else {
                pkgs = JOB_ANNOTATIONS.get(simple);
                if (pkgs == null) {
                    return;
                }
                kind = SITE_KIND_BACKGROUND_JOB;
            }
            String clientType = attributeAnnotation(simple, fq, pkgs);
            if (clientType == null) {
                return; // a same-named local annotation abstains
            }
            Map<String, Object> rec = baseRecord(lineOf(cu, ann),
                    method.getName().toString(), simple, "", clientType,
                    text(cu, ann, src), text(cu, method, src));
            rec.put("site_kind", kind);
            rec.put("const_args", constArgsOf(cu,
                    new TreePath(getCurrentPath(), ann), ann.getArguments(), src));
            rec.put("provenance", provenance(true, "high"));
            sites.add(rec);
        }

        // attributeAnnotation: the annotation identity, iff its name binds to
        // one of the candidate framework packages -- written fully qualified,
        // via a single-type import, or via a wildcard import of exactly that
        // package (the dominant Spring idiom).
        String attributeAnnotation(String simple, String fq, List<String> pkgs) {
            for (String p : pkgs) {
                String candidate = p + "." + simple;
                if (candidate.equals(fq)
                        || candidate.equals(imps.single.get(simple))
                        || (fq == null && imps.single.get(simple) == null
                                && imps.wildcards.contains(p))) {
                    return candidate;
                }
            }
            return null;
        }

        Map<String, Object> baseRecord(long line, String symbol, String func,
                String receiver, String clientType, String snippet, String body) {
            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("packet_schema", PACKET_SCHEMA);
            rec.put("site_key", ""); // stamped in main(), like every packet
            rec.put("snapshot_id", snapshot);
            rec.put("file_path", rel);
            rec.put("line_number", line);
            rec.put("symbol", symbol);
            rec.put("func", func);
            rec.put("receiver", receiver);
            rec.put("client_type", clientType);
            // No manifest resolution in v1: kept a stable empty field, like
            // the site_key formula, so a later version can fill it from
            // pom.xml/gradle metadata without a schema bump.
            rec.put("client_version", "");
            rec.put("snippet", snippet);
            rec.put("enclosing_function_body", body);
            rec.put("callers", new ArrayList<>());
            rec.put("callees", new ArrayList<>());
            rec.put("const_args", new ArrayList<>());
            rec.put("macro_expansion", false);
            rec.put("site_kind", "");
            rec.put("client_construction", new ArrayList<>());
            rec.put("provenance", provenance(false, "low"));
            rec.put("lang", "java");
            return rec;
        }

        Map<String, Object> provenance(boolean resolved, String tier) {
            Map<String, Object> prov = new LinkedHashMap<>();
            prov.put("client_type_resolved", resolved);
            prov.put("confidence_tier", tier);
            prov.put("callers_total", 0);
            prov.put("callers_included", 0);
            prov.put("callees_total", 0);
            prov.put("callees_included", 0);
            return prov;
        }
    }

    // =======================================================================
    // JSON writer (no dependencies; the helper must stay a single source
    // file runnable in JEP 330 mode).
    // =======================================================================

    static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    static void writeJson(StringBuilder sb, Object v) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof String) {
            sb.append('"').append(jsonEscape((String) v)).append('"');
        } else if (v instanceof Boolean || v instanceof Integer || v instanceof Long) {
            sb.append(v);
        } else if (v instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append('"').append(jsonEscape(e.getKey())).append("\":");
                writeJson(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object o : (List<Object>) v) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeJson(sb, o);
            }
            sb.append(']');
        } else {
            sb.append('"').append(jsonEscape(String.valueOf(v))).append('"');
        }
    }
}
