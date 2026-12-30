// javaindex test harness. Plain Java (no JUnit -- the helper's toolchain rule
// is "a JDK and nothing else"), run from helpers/javaindex:
//
//     java test/JavaIndexTest.java
//
// It spawns the helper as a subprocess (`java javaindex.java ...`), exactly
// the way rvl invokes it, and asserts the properties every consumer
// depends on: schema stamped, site_key unique and equal to the
// file:line:client_type:func formula, typed vs import-attributed vs
// unresolved confidence behavior, the G2/G3/G4 site kinds, const_args
// evidence, the repo_config record, and full-load vs --files retrieval
// invariance.

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Stream;

class JavaIndexTest {

    static int failures = 0;

    public static void main(String[] args) throws Exception {
        if (!Files.isRegularFile(Paths.get("javaindex.java"))) {
            System.err.println("run from helpers/javaindex: java test/JavaIndexTest.java");
            System.exit(2);
        }

        // --packet-schema negotiation before any load.
        // Line 1 stays the bare schema integer; line 2 is the content version,
        // which rvl computes for a script by hashing the file. The
        // two must be the same number or every javaindex reads as drifted.
        String[] schema = run("--packet-schema").split("\\R");
        check("2".equals(schema[0]), "--packet-schema prints 2 first, got " + schema[0]);
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(Files.readAllBytes(Paths.get("javaindex.java")));
        StringBuilder want = new StringBuilder("content-version ");
        for (int i = 0; i < 6; i++) {
            want.append(String.format("%02x", digest[i]));
        }
        check(schema.length > 1 && want.toString().equals(schema[1]),
                "--packet-schema line 2 is `" + want + "`, got "
                        + (schema.length > 1 ? schema[1] : "nothing"));

        List<Map<String, Object>> all = retrieve("--retrieve", "--root", "testdata/fixture",
                "--name", "fx");
        List<Map<String, Object>> sites = new ArrayList<>();
        Map<String, Object> repoConfig = null;
        Map<String, Object> stats = null;
        for (Map<String, Object> rec : all) {
            if ("repo_config".equals(rec.get("kind"))) {
                repoConfig = rec;
            } else if ("retrieval_stats".equals(rec.get("kind"))) {
                stats = rec;
            } else {
                sites.add(rec);
            }
        }

        // --- shared packet invariants ---
        check(repoConfig != null, "exactly one repo_config record rides the stream");
        check(stats != null && new ArrayList<>().equals(stats.get("files_failed_paths")),
                "the retrieval_stats record names no unread file on the fixture, got " + stats);
        check(stats != null && stats.get("files_total") instanceof Long
                        && ((Long) stats.get("files_total")) > 0
                        && stats.get("files_total").equals(stats.get("files_parsed")),
                "the retrieval_stats record counts every fixture file as read, got " + stats);
        Set<String> keys = new HashSet<>();
        for (Map<String, Object> s : sites) {
            check(((Long) s.get("packet_schema")) == 2L,
                    "packet_schema stamped on " + s.get("site_key"));
            check("java".equals(s.get("lang")), "lang is java on " + s.get("site_key"));
            check(Boolean.FALSE.equals(s.get("macro_expansion")),
                    "macro_expansion false on " + s.get("site_key"));
            String expect = s.get("file_path") + ":" + s.get("line_number") + ":"
                    + s.get("client_type") + ":" + s.get("func");
            check(expect.equals(s.get("site_key")),
                    "site_key formula: want " + expect + " got " + s.get("site_key"));
            check(keys.add((String) s.get("site_key")),
                    "site_key unique: " + s.get("site_key"));
        }

        // --- G1: JDK platform types resolve classpath-lessly at tier high ---
        Map<String, Object> jdbc = byTypeFunc(sites, "java.sql.PreparedStatement", "executeQuery");
        check(jdbc != null, "JDBC executeQuery is a site");
        if (jdbc != null) {
            check("high".equals(tier(jdbc)), "JDBC site resolves at tier high");
            check(Boolean.TRUE.equals(prov(jdbc).get("client_type_resolved")),
                    "JDBC client_type_resolved");
            check("".equals(siteKind(jdbc)), "JDBC site is a classic G1 site");
        }
        Map<String, Object> http = byTypeFunc(sites, "java.net.http.HttpClient", "send");
        check(http != null, "java.net.http send is a site");
        if (http != null) {
            List<?> ctors = (List<?>) http.get("client_construction");
            check(!ctors.isEmpty(), "http.send cites its field construction");
            if (!ctors.isEmpty()) {
                String source = (String) ((Map<?, ?>) ctors.get(0)).get("source");
                check(source.contains("connectTimeout"),
                        "the cited construction shows the connectTimeout config");
            }
        }

        // --- G1: stub-typed third-party resolution (the tsindex .d.ts analog) ---
        Map<String, Object> okCall = byTypeFunc(sites, "okhttp3.Call", "execute");
        check(okCall != null, "stub-typed okhttp3.Call.execute is a site");
        if (okCall != null) {
            check("high".equals(tier(okCall)), "stub-typed site is tier high");
        }

        // --- G1: import attribution keeps a weak verb alive on a no-stub client ---
        Map<String, Object> jedis = byTypeFunc(sites, "redis.clients.jedis.Jedis", "get");
        check(jedis != null, "import-attributed Jedis.get survives (weak verb, resolved identity)");
        if (jedis != null) {
            check("high".equals(tier(jedis)), "import-attributed site is tier high");
            check(hasConstArg(jedis, "\"user:1\"", "literal"),
                    "jedis.get carries its literal key as a const_arg");
            check(!((List<?>) jedis.get("client_construction")).isEmpty(),
                    "jedis.get cites the new Jedis(...) construction");
        }

        // --- G1: unresolved receiver + strong verb emits at tier low ---
        Map<String, Object> unknown = byTypeFunc(sites, "", "execute");
        check(unknown != null, "unresolved strong-verb call still emits (abstain-friendly)");
        if (unknown != null) {
            check("low".equals(tier(unknown)), "unresolved site is tier low");
            check(Boolean.FALSE.equals(prov(unknown).get("client_type_resolved")),
                    "unresolved site reports client_type_resolved false");
            check(hasConstArg(unknown, "\"REFRESH MATERIALIZED VIEW users_mv\"", "named_constant"),
                    "the folded REFRESH_SQL constant rides const_args as named_constant");
        }

        // --- api_in_repo: the called method is declared in the scanned source ---
        Map<String, Object> local = byTypeFunc(sites, "com.example.Local.Ledger", "post");
        check(local != null, "a call to a method the repository declares is a site");
        if (local != null) {
            check(Boolean.TRUE.equals(prov(local).get("api_in_repo")),
                    "a method declared in the repository is marked api_in_repo");
        }
        if (jdbc != null) {
            check(!prov(jdbc).containsKey("api_in_repo"),
                    "a JDK method is not in the repository, and a false mark is absent");
        }
        if (jedis != null) {
            check(!prov(jedis).containsKey("api_in_repo"),
                    "an import-attributed dependency method is not in the repository");
        }
        if (unknown != null) {
            check(!prov(unknown).containsKey("api_in_repo"),
                    "an unresolved call is never marked api_in_repo");
        }

        // --- G1: noise never emits ---
        for (Map<String, Object> s : sites) {
            String f = (String) s.get("func");
            check(!f.equals("add") && !f.equals("trim") && !f.equals("next"),
                    "container/string noise must not emit: " + s.get("site_key"));
        }

        // --- G2 server entries ---
        Map<String, Object> spring = byTypeFunc(sites,
                "org.springframework.web.bind.annotation.GetMapping", "GetMapping");
        check(spring != null, "@GetMapping (wildcard import) is a server_entry");
        if (spring != null) {
            check("server_entry".equals(siteKind(spring)), "@GetMapping site_kind");
            check(hasConstArg(spring, "\"/users/{id}\"", "literal"),
                    "the route path rides const_args");
        }
        Map<String, Object> reqMap = byTypeFunc(sites,
                "org.springframework.web.bind.annotation.RequestMapping", "RequestMapping");
        check(reqMap != null && "server_entry".equals(siteKind(reqMap)),
                "@RequestMapping is a server_entry");
        if (reqMap != null) {
            check(hasNamedConstArg(reqMap, "path", "\"/health\""),
                    "@RequestMapping(path=...) keeps the argument NAME on const_args");
        }
        Map<String, Object> jaxrs = byTypeFunc(sites, "javax.ws.rs.GET", "GET");
        check(jaxrs != null && "server_entry".equals(siteKind(jaxrs)),
                "JAX-RS @GET (single import) is a server_entry");
        Map<String, Object> jdkServer = byTypeFunc(sites,
                "com.sun.net.httpserver.HttpServer", "createContext");
        check(jdkServer != null && "server_entry".equals(siteKind(jdkServer)),
                "HttpServer.createContext (JDK-typed) is a server_entry");

        // --- G3 background jobs ---
        Map<String, Object> ses = byTypeFunc(sites,
                "java.util.concurrent.ScheduledExecutorService", "scheduleAtFixedRate");
        check(ses != null && "background_job".equals(siteKind(ses)),
                "ScheduledExecutorService.scheduleAtFixedRate is a background_job");
        Map<String, Object> timer = byTypeFunc(sites, "java.util.Timer", "schedule");
        check(timer != null && "background_job".equals(siteKind(timer)),
                "Timer.schedule is a background_job");
        Map<String, Object> quartz = byTypeFunc(sites, "org.quartz.Scheduler", "scheduleJob");
        check(quartz != null && "background_job".equals(siteKind(quartz)),
                "quartz scheduleJob (import-attributed) is a background_job");
        List<Map<String, Object>> scheduled = allByType(sites,
                "org.springframework.scheduling.annotation.Scheduled");
        check(scheduled.size() == 2, "both @Scheduled registrations are background_job sites, got "
                + scheduled.size());
        boolean sawBounded = false;
        for (Map<String, Object> s : scheduled) {
            check("background_job".equals(siteKind(s)), "@Scheduled site_kind");
            String body = (String) s.get("enclosing_function_body");
            if (body.contains("@Transactional(timeout = 30)")) {
                sawBounded = true;
            }
        }
        check(sawBounded, "the bounded @Scheduled record carries the neighbouring "
                + "@Transactional(timeout=30) in its enclosing source");
        for (Map<String, Object> s : scheduled) {
            if (((String) s.get("enclosing_function_body")).contains("fixedRate")) {
                check(hasNamedConstArg(s, "fixedRate", "5000"),
                        "@Scheduled(fixedRate = 5000) rides const_args with its name");
            }
        }

        // --- G4 emission aggregates ---
        Map<String, Object> slf4jLog = emissionAgg(sites, "org.slf4j.Logger", "log");
        check(slf4jLog != null, "slf4j (import-attributed) aggregates under category log");
        if (slf4jLog != null) {
            check("2".equals(emissionCount(slf4jLog)),
                    "two off-error-path slf4j calls aggregate to count 2");
        }
        Map<String, Object> slf4jErr = emissionAgg(sites, "org.slf4j.Logger", "error_capture");
        check(slf4jErr != null, "a log emission ON the error path recategorizes to error_capture");
        Map<String, Object> julLog = emissionAgg(sites, "java.util.logging.Logger", "log");
        check(julLog != null, "JUL (JDK-typed) aggregates under category log");
        Map<String, Object> sentry = emissionAgg(sites, "io.sentry.Sentry", "error_capture");
        check(sentry != null, "Sentry.captureException aggregates under error_capture");
        Map<String, Object> swallow = emissionAgg(sites, "catch_clause", "error_capture");
        check(swallow != null, "the swallowing catch aggregates under catch_clause");
        if (swallow != null) {
            check("1".equals(emissionCount(swallow)), "exactly one swallowing catch in the fixture");
            check("catch".equals(swallow.get("func")), "swallow func is `catch`");
        }
        for (Map<String, Object> s : sites) {
            if ("emission_point".equals(siteKind(s))) {
                check("".equals(s.get("enclosing_function_body")),
                        "emission aggregates omit function bodies (volume control)");
            }
        }

        // --- repo_config constructions ---
        if (repoConfig != null) {
            List<?> ctors = (List<?>) repoConfig.get("constructions");
            check(hasConstruction(ctors, "java.net.http.HttpClient", "connectTimeout"),
                    "HttpClient.newBuilder().connectTimeout(...) rides repo_config");
            check(hasConstruction(ctors, "okhttp3.OkHttpClient", "readTimeout"),
                    "new OkHttpClient.Builder().readTimeout(...) rides repo_config "
                            + "(.Builder folds onto the built type)");
        }

        // --- retrieval invariance: --files emits the same packets for a file ---
        List<Map<String, Object>> onlyService = retrieve("--retrieve", "--root",
                "testdata/fixture", "--name", "fx", "--files", "src/com/example/Service.java");
        List<String> fullServiceKeys = new ArrayList<>();
        for (Map<String, Object> s : sites) {
            if ("src/com/example/Service.java".equals(s.get("file_path"))) {
                fullServiceKeys.add((String) s.get("site_key"));
            }
        }
        List<String> incServiceKeys = new ArrayList<>();
        for (Map<String, Object> s : onlyService) {
            if (s.containsKey("kind")) {
                continue; // repo_config rides every run
            }
            check("src/com/example/Service.java".equals(s.get("file_path")),
                    "--files restricts output to the listed file, got " + s.get("file_path"));
            incServiceKeys.add((String) s.get("site_key"));
        }
        check(fullServiceKeys.equals(incServiceKeys),
                "full-load and --files retrieval agree per file (invariance): full="
                        + fullServiceKeys + " inc=" + incServiceKeys);

        // --- --file-list: the listed files are read, and no other ---
        Path list = Files.createTempFile("javaindex-list", "");
        Files.write(list, "src/com/example/Service.java\0".getBytes(StandardCharsets.UTF_8));
        Set<String> listedFiles = new HashSet<>();
        try {
            for (Map<String, Object> rec : retrieve("--retrieve", "--root", "testdata/fixture",
                    "--name", "fx", "--file-list", list.toString())) {
                if (!rec.containsKey("kind")) {
                    listedFiles.add((String) rec.get("file_path"));
                }
            }
        } finally {
            Files.deleteIfExists(list);
        }
        check(listedFiles.equals(Set.of("src/com/example/Service.java")),
                "--file-list reads only the listed file, got " + listedFiles);

        // --- output order: each file's records together, the files in path
        // order, then the one repo_config record, then the one
        // retrieval_stats record ---
        checkOrder(all, "full run");
        checkOrder(onlyService, "--files");
        Path pair = Files.createTempFile("javaindex-list", "");
        // Listed out of order: the output still follows the paths.
        Files.write(pair, "src/com/example/Web.java\0src/com/example/Service.java\0"
                .getBytes(StandardCharsets.UTF_8));
        try {
            checkOrder(retrieve("--retrieve", "--root", "testdata/fixture", "--name", "fx",
                    "--file-list", pair.toString()), "--file-list");
        } finally {
            Files.deleteIfExists(pair);
        }

        // --- misuse shapes: overbroad_catch ---
        List<Map<String, Object>> misuse = new ArrayList<>();
        for (Map<String, Object> rec : retrieve("--retrieve", "--root",
                "testdata/fixture_misuse", "--name", "fx")) {
            if ("misuse_shape".equals(rec.get("site_kind"))) {
                misuse.add(rec);
            }
        }
        // One packet per (function, identity), and nothing for the bounded
        // forms: a narrow type, a handler that throws, a swallow, and a
        // local class with the name of the root type.
        check(misuse.size() == 3, "three overbroad_catch packets, got " + misuse.size()
                + ": " + siteKeys(misuse));
        checkOverbroad(misuse, "broad", "java.lang.Exception", "2", 17L);
        checkOverbroad(misuse, "broad", "java.lang.Throwable", "1", 27L);
        checkOverbroad(misuse, "alsoBroad", "java.lang.Exception", "1", 36L);
        for (Map<String, Object> s : misuse) {
            check(!"bounded".equals(s.get("symbol")) && !"local".equals(s.get("symbol")),
                    "a bounded form is not an overbroad catch: " + s.get("site_key"));
        }
        // The handler that logs in the classic fixture is one, and the
        // swallow next to it stays with the emission lane only.
        List<Map<String, Object>> classicMisuse = new ArrayList<>();
        for (Map<String, Object> s : sites) {
            if ("misuse_shape".equals(siteKind(s))) {
                classicMisuse.add(s);
            }
        }
        check(classicMisuse.size() == 1, "one overbroad catch in the classic fixture, got "
                + siteKeys(classicMisuse));
        checkOverbroad(classicMisuse, "work", "java.lang.Exception", "1", 21L);

        unsizedConstructions();
        deepExpressions(all);
        narrowRuns();
        narrowShapes();
        narrowRefusals();

        if (failures > 0) {
            System.err.println(failures + " assertion(s) FAILED");
            System.exit(1);
        }
        System.out.println("javaindex tests OK (" + sites.size() + " sites)");
    }

    // --- --narrow: only the changed files are parsed, and javac loads the
    // classes they use from the source roots of the file list. Two roots:
    // the changed file uses an enum constant built in the other root, and a
    // client it builds itself. ---

    static final String NARROW = "testdata/fixture_narrow";
    static final String FIRING = "kiln/src/main/java/net/thistlecove/kiln/Firing.java";
    static final String DAMPER = "kiln/src/main/java/net/thistlecove/kiln/Damper.java";
    static final String FURNACE = "glaze/src/main/java/net/thistlecove/glaze/Furnace.java";

    static void narrowRuns() throws Exception {
        List<String> every = List.of(DAMPER, FIRING, FURNACE);
        List<Map<String, Object>> whole = listedRetrieve(every);
        List<Map<String, Object>> wholeSites = sitesOf(whole, FIRING);

        // Without --narrow: a whole-list run cites each construction where
        // it is, and the walk and a --files run agree with it.
        Map<String, Object> stoke = byFunc(wholeSites, "stoke");
        check(stoke != null && constructedAt(stoke, FURNACE, "EMBER"),
                "the enum-constant receiver cites its construction in the other root, got "
                        + (stoke == null ? siteKeys(wholeSites)
                                : stoke.get("client_construction")));
        Map<String, Object> send = byFunc(wholeSites, "send");
        check(send != null && constructedAt(send, FIRING, "bellows"),
                "the field receiver cites its construction in the changed file, got "
                        + (send == null ? siteKeys(wholeSites) : send.get("client_construction")));
        List<String> walked = siteDiff(wholeSites,
                sitesOf(tryRetrieve("--retrieve", "--root", NARROW, "--name", "nw"), FIRING));
        check(walked.isEmpty(), "a whole-list run and the walk agree: " + walked);
        List<String> filesOnly = siteDiff(wholeSites,
                sitesOf(listedRetrieve(every, "--files", FIRING), FIRING));
        check(filesOnly.isEmpty(), "--files without --narrow agrees with a whole-list run: "
                + filesOnly);

        // Parity: --narrow emits the changed file's sites field for field.
        List<Map<String, Object>> narrow = listedRetrieve(every, "--files", FIRING, "--narrow");
        List<String> diff = siteDiff(wholeSites, sitesOf(narrow, FIRING));
        check(!wholeSites.isEmpty() && diff.isEmpty(),
                "--narrow emits the whole-list run's sites for the changed file: " + diff);
        for (Map<String, Object> rec : narrow) {
            check(rec.containsKey("kind") || FIRING.equals(rec.get("file_path")),
                    "--narrow emits only the changed file, got " + rec.get("file_path"));
        }

        // One construction fact per construction, each with its file and
        // line. --narrow has the facts of the units it parsed.
        List<?> wholeFacts = factsOf(whole);
        check(factAt(wholeFacts, "java.net.http.HttpClient", FIRING, 4)
                        && factAt(wholeFacts, "java.net.http.HttpClient", DAMPER, 5),
                "two HttpClient constructions in two files are two facts, got " + wholeFacts);
        List<?> narrowFacts = factsOf(narrow);
        check(factAt(narrowFacts, "java.net.http.HttpClient", FIRING, 4),
                "--narrow has the changed file's fact, got " + narrowFacts);

        // Planted fault: with the other root's file left off the list, javac
        // cannot load the enum, and the comparison names the lost site.
        List<String> lost = siteDiff(wholeSites,
                sitesOf(listedRetrieve(List.of(DAMPER, FIRING), "--files", FIRING, "--narrow"),
                        FIRING));
        boolean named = false;
        for (String d : lost) {
            named |= d.contains(":stoke");
        }
        check(named, "with the enum's file not loaded, the comparison names the stoke site, got "
                + lost);
    }

    // --- --narrow parity over shapes the source path must load right: a
    // construction in a nested class, a changed file in the default
    // package, and a class the changed file reaches only through another
    // loaded class. ---

    static final String SHAPES = "testdata/fixture_narrow_shapes";
    static final String SRC = "src/main/java/";
    static final String WEAVE = SRC + "net/quillmoor/loom/Weave.java";
    static final String SHUTTLE = SRC + "net/quillmoor/loom/Shuttle.java";
    static final String WARP = SRC + "net/quillmoor/loom/Warp.java";
    static final String TREADLE = SRC + "net/quillmoor/heddle/Treadle.java";
    static final String TALLY = SRC + "Tally.java";
    static final String LEDGER = SRC + "Ledger.java";
    static final String STRAY = SRC + "odd/Stray.java";
    static final List<String> SHAPES_LISTED =
            List.of(LEDGER, TALLY, TREADLE, SHUTTLE, WARP, WEAVE);

    static void narrowShapes() throws Exception {
        List<Map<String, Object>> whole = listedRetrieve(SHAPES, SHAPES_LISTED);
        String[][] cases = {
            {WEAVE, "pass", SHUTTLE, "SPOOL", "a construction in a nested class"},
            {WEAVE, "beat", TREADLE, "client", "a class reached through another loaded class"},
            {TALLY, "count", LEDGER, "CLERK", "a changed file in the default package"},
        };
        for (String[] c : cases) {
            List<Map<String, Object>> wholeSites = sitesOf(whole, c[0]);
            Map<String, Object> site = null;
            for (Map<String, Object> w : wholeSites) {
                if (c[1].equals(w.get("symbol"))) {
                    site = w;
                }
            }
            check(site != null && constructedAt(site, c[2], c[3]),
                    c[4] + ": a whole-list run cites the construction, got "
                            + (site == null ? siteKeys(wholeSites)
                                    : site.get("client_construction")));
            List<Map<String, Object>> narrow =
                    listedRetrieve(SHAPES, SHAPES_LISTED, "--files", c[0], "--narrow");
            List<String> diff = siteDiff(wholeSites, sitesOf(narrow, c[0]));
            check(diff.isEmpty(), c[4] + ": --narrow emits the whole-list run's sites: " + diff);
            check(factsIn(whole, c[0]).equals(factsIn(narrow, c[0])),
                    c[4] + ": --narrow has the whole-list run's facts for the changed file, got "
                            + factsIn(narrow, c[0]) + ", want " + factsIn(whole, c[0]));
        }
    }

    // factsIn is the repo_config constructions of a run that sit in `file`.
    static List<Object> factsIn(List<Map<String, Object>> records, String file) {
        List<Object> out = new ArrayList<>();
        for (Object o : factsOf(records)) {
            if (file.equals(((Map<?, ?>) o).get("file"))) {
                out.add(o);
            }
        }
        return out;
    }

    // --- --narrow refuses input it would otherwise lose: a listed file with
    // no source root, and a --files entry that is missing or not listed. ---

    static void narrowRefusals() throws Exception {
        List<String> withStray = new ArrayList<>(SHAPES_LISTED);
        withStray.add(STRAY);
        Object[] unrooted = listedRun(SHAPES, withStray, "--files", WEAVE, "--narrow");
        check(Integer.valueOf(5).equals(unrooted[0]) && ((String) unrooted[2]).contains(STRAY),
                "--narrow with a listed file that has no source root exits 5 and names it, got "
                        + unrooted[0] + ": " + unrooted[2]);
        Object[] full = listedRun(SHAPES, withStray, "--files", WEAVE);
        check(Integer.valueOf(0).equals(full[0]),
                "the same list without --narrow still reads, got " + full[0] + ": " + full[2]);

        String ghost = SRC + "net/quillmoor/loom/Ghost.java";
        Object[] unlisted = listedRun(SHAPES, List.of(SHUTTLE, WEAVE),
                "--files", WEAVE + "," + TALLY + "," + ghost, "--narrow");
        String err = (String) unlisted[2];
        check(Integer.valueOf(2).equals(unlisted[0]) && err.contains(TALLY)
                        && err.contains(ghost) && !err.contains(WEAVE + " ("),
                "--narrow with an unlisted and a missing --files entry exits 2 and names both, got "
                        + unlisted[0] + ": " + err);
    }

    // listedRetrieve runs the helper over NARROW with `listed` as its
    // --file-list, plus `extra`.
    static List<Map<String, Object>> listedRetrieve(List<String> listed, String... extra)
            throws Exception {
        return listedRetrieve(NARROW, listed, extra);
    }

    // listedRetrieve over the fixture `root`.
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> listedRetrieve(String root, List<String> listed,
            String... extra) throws Exception {
        Object[] r = listedRun(root, listed, extra);
        List<Map<String, Object>> out = new ArrayList<>();
        if (!Integer.valueOf(0).equals(r[0])) {
            String msg = "helper exited " + r[0] + ": " + r[2];
            check(false, msg.length() > 400 ? msg.substring(0, 400) + "..." : msg);
            return out;
        }
        for (String line : ((String) r[1]).split("\n")) {
            if (!line.trim().isEmpty()) {
                out.add((Map<String, Object>) new Json(line).parse());
            }
        }
        return out;
    }

    // listedRun runs the helper over `root` with `listed` as its
    // --file-list, plus `extra`: {exit code, stdout, stderr}.
    static Object[] listedRun(String root, List<String> listed, String... extra)
            throws Exception {
        Path list = Files.createTempFile("javaindex-list", "");
        try {
            Files.write(list,
                    (String.join("\0", listed) + "\0").getBytes(StandardCharsets.UTF_8));
            List<String> args = new ArrayList<>(List.of("--retrieve", "--root", root,
                    "--name", "nw", "--file-list", list.toString()));
            args.addAll(java.util.Arrays.asList(extra));
            return runExit(args.toArray(new String[0]));
        } finally {
            Files.deleteIfExists(list);
        }
    }

    // sitesOf is a run's site records from one file, in output order.
    static List<Map<String, Object>> sitesOf(List<Map<String, Object>> records, String file) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> rec : records) {
            if (!rec.containsKey("kind") && file.equals(rec.get("file_path"))) {
                out.add(rec);
            }
        }
        return out;
    }

    static Map<String, Object> byFunc(List<Map<String, Object>> sites, String func) {
        for (Map<String, Object> s : sites) {
            if (func.equals(s.get("func"))) {
                return s;
            }
        }
        return null;
    }

    static boolean constructedAt(Map<String, Object> site, String file, String symbol) {
        List<?> ctors = (List<?>) site.get("client_construction");
        if (ctors == null || ctors.isEmpty()) {
            return false;
        }
        Map<?, ?> c = (Map<?, ?>) ctors.get(0);
        return file.equals(c.get("file")) && symbol.equals(c.get("symbol"));
    }

    // siteDiff names each way `got` is not `want`: a site on one side only,
    // a field that differs, or the order. Empty when they are equal.
    static List<String> siteDiff(List<Map<String, Object>> want, List<Map<String, Object>> got) {
        Map<String, Map<String, Object>> w = new LinkedHashMap<>();
        for (Map<String, Object> s : want) {
            w.put((String) s.get("site_key"), s);
        }
        Map<String, Map<String, Object>> g = new LinkedHashMap<>();
        for (Map<String, Object> s : got) {
            g.put((String) s.get("site_key"), s);
        }
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, Map<String, Object>> e : w.entrySet()) {
            Map<String, Object> other = g.get(e.getKey());
            if (other == null) {
                out.add("missing site " + e.getKey());
                continue;
            }
            Set<String> fields = new java.util.TreeSet<>(e.getValue().keySet());
            fields.addAll(other.keySet());
            for (String f : fields) {
                if (!Objects.equals(e.getValue().get(f), other.get(f))) {
                    out.add(e.getKey() + ": " + f + " is " + other.get(f) + ", want "
                            + e.getValue().get(f));
                }
            }
        }
        for (String k : g.keySet()) {
            if (!w.containsKey(k)) {
                out.add("extra site " + k);
            }
        }
        if (out.isEmpty() && !new ArrayList<>(w.keySet()).equals(new ArrayList<>(g.keySet()))) {
            out.add("site order is " + g.keySet() + ", want " + w.keySet());
        }
        return out;
    }

    // factsOf is the constructions of a run's repo_config record.
    static List<?> factsOf(List<Map<String, Object>> records) {
        for (Map<String, Object> rec : records) {
            if ("repo_config".equals(rec.get("kind"))) {
                return (List<?>) rec.get("constructions");
            }
        }
        return new ArrayList<>();
    }

    static boolean factAt(List<?> facts, String type, String file, long line) {
        for (Object o : facts) {
            Map<?, ?> c = (Map<?, ?>) o;
            if (type.equals(c.get("type")) && file.equals(c.get("file"))
                    && Long.valueOf(line).equals(c.get("line"))) {
                return true;
            }
        }
        return false;
    }

    // --- unsized constructions: pools and caches ride the same stream, one
    // packet per construction, stamped site_kind: "unsized_construction". The
    // class and everything seen on the construction ride const_args. A
    // constant is a value; anything else is a NAME (how: "name") ---

    static void unsizedConstructions() throws Exception {
        List<Map<String, Object>> all = retrieve("--retrieve", "--root",
                "testdata/fixture_bounds", "--name", "fx");
        Map<String, List<Map<String, Object>>> bySymbol = new LinkedHashMap<>();
        Set<String> keys = new HashSet<>();
        for (Map<String, Object> s : all) {
            if (s.containsKey("kind")) {
                continue;
            }
            check(keys.add((String) s.get("site_key")),
                    "site_key unique in the bounds fixture: " + s.get("site_key"));
            if ("unsized_construction".equals(siteKind(s))) {
                bySymbol.computeIfAbsent((String) s.get("symbol"), k -> new ArrayList<>()).add(s);
            } else {
                check(!"newBuilder".equals(s.get("func")),
                        "Caffeine.newBuilder() is a construction, not also a G1 site: "
                                + s.get("site_key"));
            }
        }

        // One packet per named identity, with the fields the contract requires.
        String hikariConfig = "com.zaxxer.hikari.HikariConfig";
        String hikariSource = "com.zaxxer.hikari.HikariDataSource";
        String caffeine = "com.github.benmanes.caffeine.cache.Caffeine";
        Map<String, Object> cfg = oneUnsized(bySymbol, "unsizedConfig");
        if (cfg != null) {
            check(hikariConfig.equals(cfg.get("client_type")), "HikariConfig identity, got "
                    + cfg.get("client_type"));
            check("HikariConfig".equals(cfg.get("func")), "a constructor's func is the class name");
            check("pool".equals(aggregate(cfg, "bound_class")), "HikariConfig is class pool");
            check(((Long) cfg.get("packet_schema")) == 2L, "packet_schema on an unsized packet");
            check((cfg.get("file_path") + ":" + cfg.get("line_number") + ":" + hikariConfig
                    + ":HikariConfig").equals(cfg.get("site_key")), "site_key formula holds");
            check("src/com/example/Pools.java".equals(cfg.get("file_path")), "file_path");
            check(((String) cfg.get("snippet")).contains("new HikariConfig()"), "snippet");
            check(Boolean.TRUE.equals(prov(cfg).get("client_type_resolved")),
                    "an import-attributed construction is resolved");
            check(seen(cfg).equals(java.util.Arrays.asList(
                    "setJdbcUrl=\"jdbc:postgresql://db/app\"/literal", "validate=/name")),
                    "every method called on the local is seen, and no bound: " + seen(cfg));
            check(aggregate(cfg, "bound_escapes") == null, "a local that stays does not escape");
            check(aggregate(cfg, "bound_opaque") == null, "nothing is opaque");
        }
        Map<String, Object> source = oneUnsized(bySymbol, "unsizedSource");
        if (source != null) {
            check(hikariSource.equals(source.get("client_type")), "HikariDataSource identity");
            check("pool".equals(aggregate(source, "bound_class")), "HikariDataSource is class pool");
            check(!names(source).contains("setMaximumPoolSize"), "no pool size is seen");
            check(aggregate(source, "bound_escapes") == null, "the data source stays local");
        }
        Map<String, Object> cache = oneUnsized(bySymbol, "unsizedCache");
        if (cache != null) {
            check(caffeine.equals(cache.get("client_type")), "Caffeine identity");
            check("newBuilder".equals(cache.get("func")), "a factory's func is the factory");
            check("cache".equals(aggregate(cache, "bound_class")), "Caffeine is class cache");
            check(seen(cache).isEmpty(), "build() ends the builder and is not an option: "
                    + seen(cache));
            check(aggregate(cache, "bound_escapes") == null,
                    "a builder that is built in the expression does not escape");
        }
        Map<String, Object> expiring = oneUnsized(bySymbol, "expiringOnly");
        if (expiring != null) {
            check(seen(expiring).equals(java.util.Arrays.asList("expireAfterWrite=10/literal")),
                    "an expiry is seen, a size is not: " + seen(expiring));
        }

        // The bounded form of each: the packet carries the bound. A constant
        // is a value, anything else is a name and is never resolved.
        checkSeen(bySymbol, "literalConfig", "setMaximumPoolSize=10/literal");
        checkSeen(bySymbol, "constantConfig", "setMaximumPoolSize=20/named_constant");
        checkSeen(bySymbol, "namedConfig", "setMaximumPoolSize=settings.poolSize()/name");
        checkSeen(bySymbol, "sizedSource", "setMaximumPoolSize=5/literal");
        checkSeen(bySymbol, "sizedCache", "maximumSize=10000/literal");
        checkSeen(bySymbol, "weightedCache", "maximumWeight=1000000/named_constant");
        checkSeen(bySymbol, "namedSize", "maximumSize=settings.cacheSize()/name");
        checkSeen(bySymbol, "stepwise", "maximumSize=50/literal");
        Map<String, Object> stepwise = oneUnsized(bySymbol, "stepwise");
        if (stepwise != null) {
            check(aggregate(stepwise, "bound_escapes") == null,
                    "a local builder used only as a receiver does not escape");
        }

        // A value that leaves the method: bound_escapes, plus the methods the
        // module calls on the type anywhere, labeled how: "type".
        checkEscapes(bySymbol, "leavesConfig", "leaves", "setMaximumPoolSize");
        checkEscapes(bySymbol, "storedSource", "stored", "setMaximumPoolSize");
        checkEscapes(bySymbol, "builderLeaves", "leaves", "maximumSize");
        Map<String, Object> stored = oneUnsized(bySymbol, "storedSource");
        if (stored != null) {
            check(seen(stored).contains("setJdbcUrl=\"jdbc:postgresql://db/app\"/literal"),
                    "a setter on the field in the same method is seen in scope: " + seen(stored));
            check(!seen(stored).contains("setMaximumPoolSize=5/literal"),
                    "another construction's setter is never an in-scope observation");
        }

        // Options that are not written out: the constructor takes them.
        Map<String, Object> from = oneUnsized(bySymbol, "fromConfig");
        if (from != null) {
            check("cfg".equals(aggregate(from, "bound_opaque")),
                    "new HikariDataSource(cfg) is opaque: " + aggregate(from, "bound_opaque"));
            check("unnamed".equals(aggregate(from, "bound_escapes")), "a returned value is unnamed");
        }

        // An unattributed lookalike is never guessed at.
        check(!bySymbol.containsKey("lookalike"), "a local class named HikariConfig is skipped");
        check(!bySymbol.containsKey("wildcard"), "a wildcard import abstains");

        // Retrieval invariance: the type-level evidence comes from ALL units,
        // so a --files reload of one file carries the same observations.
        List<Map<String, Object>> onlyCaches = retrieve("--retrieve", "--root",
                "testdata/fixture_bounds", "--name", "fx", "--files",
                "src/com/example/Caches.java");
        for (Map<String, Object> s : onlyCaches) {
            Map<String, Object> full = oneUnsized(bySymbol, "builderLeaves");
            if (full != null && "builderLeaves".equals(s.get("symbol"))) {
                check(s.get("const_args").equals(full.get("const_args")),
                        "--files keeps the type-level observations: " + s.get("const_args"));
            }
        }
        long reloaded = onlyCaches.stream()
                .filter(s -> "unsized_construction".equals(siteKind(s))).count();
        check(reloaded == 6, "--files emits the six Caches.java constructions, got " + reloaded);
    }

    static Map<String, Object> oneUnsized(Map<String, List<Map<String, Object>>> bySymbol,
            String symbol) {
        List<Map<String, Object>> recs = bySymbol.get(symbol);
        check(recs != null && recs.size() == 1, "exactly one unsized packet for " + symbol
                + ", got " + (recs == null ? 0 : recs.size()));
        return recs == null || recs.isEmpty() ? null : recs.get(0);
    }

    // seen: the in-scope observations, as sorted "name=value/how".
    static List<String> seen(Map<String, Object> rec) {
        List<String> out = new ArrayList<>();
        for (Object o : (List<?>) rec.get("const_args")) {
            Map<?, ?> a = (Map<?, ?>) o;
            if (!"aggregate".equals(a.get("how")) && !"type".equals(a.get("how"))) {
                out.add(a.get("name") + "=" + a.get("value") + "/" + a.get("how"));
            }
        }
        java.util.Collections.sort(out);
        return out;
    }

    static Set<String> names(Map<String, Object> rec) {
        Set<String> out = new HashSet<>();
        for (Object o : (List<?>) rec.get("const_args")) {
            out.add((String) ((Map<?, ?>) o).get("name"));
        }
        return out;
    }

    static String aggregate(Map<String, Object> rec, String name) {
        for (Object o : (List<?>) rec.get("const_args")) {
            Map<?, ?> a = (Map<?, ?>) o;
            if (name.equals(a.get("name")) && "aggregate".equals(a.get("how"))) {
                return (String) a.get("value");
            }
        }
        return null;
    }

    static void checkSeen(Map<String, List<Map<String, Object>>> bySymbol, String symbol,
            String want) {
        Map<String, Object> rec = oneUnsized(bySymbol, symbol);
        if (rec != null) {
            check(seen(rec).contains(want), symbol + " carries " + want + ": " + seen(rec));
        }
    }

    static void checkEscapes(Map<String, List<Map<String, Object>>> bySymbol, String symbol,
            String how, String typeMethod) {
        Map<String, Object> rec = oneUnsized(bySymbol, symbol);
        if (rec == null) {
            return;
        }
        check(how.equals(aggregate(rec, "bound_escapes")), symbol + " escapes as " + how
                + ", got " + aggregate(rec, "bound_escapes"));
        boolean typed = false;
        for (Object o : (List<?>) rec.get("const_args")) {
            Map<?, ?> a = (Map<?, ?>) o;
            typed |= typeMethod.equals(a.get("name")) && "type".equals(a.get("how"));
        }
        check(typed, symbol + " carries " + typeMethod + " with how: type");
    }

    // --- a file nested too deep for a default thread stack: a 5000-link call
    // chain and a 5000-term concatenation. The other files are still read ---

    static void deepExpressions(List<Map<String, Object>> fixture) throws Exception {
        StringBuilder chain = new StringBuilder("new StringBuilder()");
        StringBuilder concat = new StringBuilder("part");
        for (int i = 0; i < 5000; i++) {
            chain.append(".append(1)");
            if (i > 0) {
                concat.append(" + part");
            }
        }
        String chainSrc = "package com.example.deep;\n\nclass Chain {\n"
                + "    String build() {\n        return " + chain + ".toString();\n    }\n}\n";
        String concatSrc = "package com.example.deep;\n\nclass Concat {\n"
                + "    String join(String part) {\n        return " + concat + ";\n    }\n}\n";
        String fetcherSrc = "package com.example.deep;\n\n"
                + "import java.net.URI;\n"
                + "import java.net.http.HttpClient;\n"
                + "import java.net.http.HttpRequest;\n"
                + "import java.net.http.HttpResponse;\n\n"
                + "class Fetcher {\n"
                + "    String fetch(HttpClient client) throws Exception {\n"
                + "        HttpRequest req = HttpRequest.newBuilder(URI.create(\"https://orders.example.test/v1\")).build();\n"
                + "        return client.send(req, HttpResponse.BodyHandlers.ofString()).body();\n"
                + "    }\n}\n";
        deepBesideNormal("Chain.java", chainSrc, fetcherSrc);
        deepBesideNormal("Concat.java", concatSrc, fetcherSrc);
        tooDeepBesideNormal(fetcherSrc);
        tooDeepAlone();
        pastTheLimitIsNamed(fetcherSrc);

        // The fixture's own packets do not change when a deep file sits
        // beside it.
        Path dir = Files.createTempDirectory("javaindex-deep");
        try {
            Path from = Paths.get("testdata/fixture");
            try (Stream<Path> walk = Files.walk(from)) {
                for (Path f : (Iterable<Path>) walk::iterator) {
                    Path to = dir.resolve(from.relativize(f).toString());
                    if (Files.isDirectory(f)) {
                        Files.createDirectories(to);
                    } else {
                        Files.copy(f, to);
                    }
                }
            }
            Files.createDirectories(dir.resolve("src/com/example/deep"));
            Files.writeString(dir.resolve("src/com/example/deep/Chain.java"), chainSrc);
            List<Map<String, Object>> beside = tryRetrieve("--retrieve", "--root", dir.toString(),
                    "--name", "fx");
            check(withoutStats(fixture).equals(withoutStats(beside)),
                    "the fixture's packets are the same with a deep file beside it");
            // The run's counts take in the one more file, and it is read.
            Map<String, Object> was = statsOf(fixture);
            Map<String, Object> now = statsOf(beside);
            check(was != null && now != null
                            && now.get("files_total").equals((Long) was.get("files_total") + 1)
                            && now.get("files_parsed").equals((Long) was.get("files_parsed") + 1)
                            && new ArrayList<>().equals(now.get("files_failed_paths")),
                    "with a deep file beside the fixture, the run counts it read, got " + now);
        } finally {
            deleteTree(dir);
        }
    }

    static void deepBesideNormal(String deepName, String deepSrc, String normalSrc)
            throws Exception {
        Path dir = Files.createTempDirectory("javaindex-deep");
        try {
            Files.writeString(dir.resolve(deepName), deepSrc);
            Files.writeString(dir.resolve("Fetcher.java"), normalSrc);
            List<Map<String, Object>> sites = new ArrayList<>();
            for (Map<String, Object> rec : tryRetrieve("--retrieve", "--root", dir.toString(),
                    "--name", "deep")) {
                if (!rec.containsKey("kind")) {
                    sites.add(rec);
                }
            }
            Map<String, Object> send = byTypeFunc(sites, "java.net.http.HttpClient", "send");
            check(send != null && "Fetcher.java".equals(send.get("file_path")),
                    "beside a deep " + deepName + ", the call site of Fetcher.java is reported, got "
                            + siteKeys(sites));
        } finally {
            deleteTree(dir);
        }
    }

    // A 200000-link call chain is deeper than the helper reads: it is named
    // on stderr and skipped, the run still succeeds, and the file beside it
    // is reported.
    static void tooDeepBesideNormal(String normalSrc) throws Exception {
        StringBuilder chain = new StringBuilder("new StringBuilder()");
        for (int i = 0; i < 200000; i++) {
            chain.append(".append(1)");
        }
        String deepSrc = "package com.example.deep;\n\nclass Endless {\n"
                + "    String build() {\n        return " + chain + ".toString();\n    }\n}\n";
        Path dir = Files.createTempDirectory("javaindex-deep");
        try {
            Files.writeString(dir.resolve("Endless.java"), deepSrc);
            Files.writeString(dir.resolve("Fetcher.java"), normalSrc);
            String[] outErr;
            try {
                outErr = runCapture("--retrieve", "--root", dir.toString(), "--name", "deep");
            } catch (AssertionError e) {
                String msg = e.getMessage();
                check(false, "beside a 200000-link chain the helper exits 0, got "
                        + (msg.length() > 400 ? msg.substring(0, 400) + "..." : msg));
                return;
            }
            check(outErr[1].contains("parse failed Endless.java: expression nesting too deep"),
                    "the 200000-link chain is named on stderr, got "
                            + (outErr[1].length() > 400 ? outErr[1].substring(0, 400) + "..."
                                    : outErr[1]));
            List<Map<String, Object>> sites = new ArrayList<>();
            for (String line : outErr[0].split("\n")) {
                if (line.trim().isEmpty()) {
                    continue;
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> rec = (Map<String, Object>) new Json(line).parse();
                if (!rec.containsKey("kind")) {
                    sites.add(rec);
                }
            }
            Map<String, Object> send = byTypeFunc(sites, "java.net.http.HttpClient", "send");
            check(send != null && "Fetcher.java".equals(send.get("file_path")),
                    "beside the 200000-link chain, the call site of Fetcher.java is reported, got "
                            + siteKeys(sites));
            check(List.of("Endless.java").equals(unreadOf(outErr[0])),
                    "the retrieval_stats record names Endless.java, got " + unreadOf(outErr[0]));
            // A run asked for the other file alone does not name it.
            String[] fetcherOnly = runCapture("--retrieve", "--root", dir.toString(), "--name",
                    "deep", "--files", "Fetcher.java");
            check(List.of().equals(unreadOf(fetcherOnly[0])),
                    "a --files run that leaves the deep file out names no unread file, got "
                            + unreadOf(fetcherOnly[0]));
        } finally {
            deleteTree(dir);
        }
    }

    // Given one file and able to read none of it, the run read nothing: it
    // exits non-zero and says so.
    static void tooDeepAlone() throws Exception {
        StringBuilder chain = new StringBuilder("new StringBuilder()");
        for (int i = 0; i < 200000; i++) {
            chain.append(".append(1)");
        }
        String deepSrc = "package com.example.deep;\n\nclass Endless {\n"
                + "    String build() {\n        return " + chain + ".toString();\n    }\n}\n";
        Path dir = Files.createTempDirectory("javaindex-alone");
        try {
            Files.writeString(dir.resolve("Endless.java"), deepSrc);
            try {
                runCapture("--retrieve", "--root", dir.toString(), "--name", "alone");
                check(false, "given only a file it cannot read, the helper exits non-zero");
            } catch (AssertionError e) {
                String msg = e.getMessage();
                check(msg.contains("read none of the 1 file(s) it was given"),
                        "the helper says it read none of its files, got "
                                + (msg.length() > 400 ? msg.substring(msg.length() - 400) : msg));
            }
        } finally {
            deleteTree(dir);
        }
    }

    // A 25000-link chain fits the worker's stack, but it nests past the
    // helper's limit: it is named and skipped on every run, not read on a
    // run that happens to have the stack for it. A file it can read sits
    // beside it, so the run itself succeeds.
    static void pastTheLimitIsNamed(String normalSrc) throws Exception {
        StringBuilder chain = new StringBuilder("new StringBuilder()");
        for (int i = 0; i < 25000; i++) {
            chain.append(".append(1)");
        }
        String src = "package com.example.deep;\n\nclass Lengthy {\n"
                + "    String build() {\n        return " + chain + ".toString();\n    }\n}\n";
        Path dir = Files.createTempDirectory("javaindex-deep");
        try {
            Files.writeString(dir.resolve("Lengthy.java"), src);
            Files.writeString(dir.resolve("Fetcher.java"), normalSrc);
            String[] outErr = runCapture("--retrieve", "--root", dir.toString(), "--name", "deep");
            check(List.of("Lengthy.java").equals(unreadOf(outErr[0])),
                    "a chain past the nesting limit is named unread, got " + unreadOf(outErr[0]));
        } finally {
            deleteTree(dir);
        }
    }

    // unreadOf is the files_failed_paths of the retrieval_stats record in a
    // captured stream, or null when the stream has no such record.
    static Object unreadOf(String stream) {
        for (String line : stream.split("\n")) {
            if (line.trim().isEmpty()) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> rec = (Map<String, Object>) new Json(line).parse();
            if ("retrieval_stats".equals(rec.get("kind"))) {
                return rec.get("files_failed_paths");
            }
        }
        return null;
    }

    // withoutStats is a run's records less its retrieval_stats record, whose
    // counts follow the files the run was given.
    static List<Map<String, Object>> withoutStats(List<Map<String, Object>> records) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> rec : records) {
            if (!"retrieval_stats".equals(rec.get("kind"))) {
                out.add(rec);
            }
        }
        return out;
    }

    // statsOf is a run's retrieval_stats record, or null when it has none.
    static Map<String, Object> statsOf(List<Map<String, Object>> records) {
        for (Map<String, Object> rec : records) {
            if ("retrieval_stats".equals(rec.get("kind"))) {
                return rec;
            }
        }
        return null;
    }

    // tryRetrieve is retrieve that counts a failed helper run as a failed
    // check, so the remaining checks still run.
    static List<Map<String, Object>> tryRetrieve(String... helperArgs) throws Exception {
        try {
            return retrieve(helperArgs);
        } catch (AssertionError e) {
            String msg = e.getMessage();
            check(false, msg.length() > 400 ? msg.substring(0, 400) + "..." : msg);
            return new ArrayList<>();
        }
    }

    static void deleteTree(Path dir) throws Exception {
        try (Stream<Path> walk = Files.walk(dir)) {
            List<Path> all = new ArrayList<>();
            walk.forEach(all::add);
            Collections.reverse(all);
            for (Path p : all) {
                Files.delete(p);
            }
        }
    }

    // --- assertions and lookups ---

    static void checkOrder(List<Map<String, Object>> records, String run) {
        int n = records.size();
        check(n >= 2 && "repo_config".equals(records.get(n - 2).get("kind")),
                run + ": the repo_config record follows the site records");
        check(n >= 1 && "retrieval_stats".equals(records.get(n - 1).get("kind")),
                run + ": the retrieval_stats record comes last");
        String prev = "";
        for (int i = 0; i + 2 < n; i++) {
            String path = (String) records.get(i).get("file_path");
            check(path != null && path.compareTo(prev) >= 0,
                    run + ": records follow the file paths, got " + path + " after " + prev);
            prev = path == null ? prev : path;
        }
    }

    static void check(boolean ok, String what) {
        if (!ok) {
            failures++;
            System.err.println("FAIL: " + what);
        }
    }

    static Map<String, Object> byTypeFunc(List<Map<String, Object>> sites, String type,
            String func) {
        for (Map<String, Object> s : sites) {
            if (type.equals(s.get("client_type")) && func.equals(s.get("func"))
                    && !"emission_point".equals(siteKind(s))) {
                return s;
            }
        }
        return null;
    }

    static List<Map<String, Object>> allByType(List<Map<String, Object>> sites, String type) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> s : sites) {
            if (type.equals(s.get("client_type"))) {
                out.add(s);
            }
        }
        return out;
    }

    static Map<String, Object> emissionAgg(List<Map<String, Object>> sites, String framework,
            String category) {
        for (Map<String, Object> s : sites) {
            if (!"emission_point".equals(siteKind(s)) || !framework.equals(s.get("client_type"))) {
                continue;
            }
            for (Object o : (List<?>) s.get("const_args")) {
                Map<?, ?> a = (Map<?, ?>) o;
                if ("emission_category".equals(a.get("name")) && category.equals(a.get("value"))
                        && "aggregate".equals(a.get("how"))) {
                    return s;
                }
            }
        }
        return null;
    }

    static List<String> siteKeys(List<Map<String, Object>> sites) {
        List<String> out = new ArrayList<>();
        for (Map<String, Object> s : sites) {
            out.add((String) s.get("site_key"));
        }
        return out;
    }

    static String constArgValue(Map<String, Object> site, String name, String how) {
        for (Object o : (List<?>) site.get("const_args")) {
            Map<?, ?> a = (Map<?, ?>) o;
            if (name.equals(a.get("name")) && how.equals(a.get("how"))) {
                return (String) a.get("value");
            }
        }
        return null;
    }

    // checkOverbroad: exactly one overbroad_catch aggregate for (symbol,
    // identity), with the fields the misuse contract requires.
    static void checkOverbroad(List<Map<String, Object>> misuse, String symbol,
            String identity, String count, long line) {
        String what = "overbroad_catch " + symbol + "/" + identity;
        Map<String, Object> hit = null;
        int n = 0;
        for (Map<String, Object> s : misuse) {
            if (symbol.equals(s.get("symbol")) && identity.equals(s.get("client_type"))) {
                hit = s;
                n++;
            }
        }
        check(n == 1, what + ": want one packet, got " + n);
        if (hit == null) {
            return;
        }
        check("overbroad_catch".equals(constArgValue(hit, "misuse_class", "aggregate")),
                what + ": misuse_class rides const_args as an aggregate");
        check(count.equals(constArgValue(hit, "misuse_count", "aggregate")),
                what + ": misuse_count is " + count + ", got "
                        + constArgValue(hit, "misuse_count", "aggregate"));
        check(((Long) hit.get("line_number")) == line,
                what + ": line is that of the first occurrence (" + line + "), got "
                        + hit.get("line_number"));
        check("catch".equals(hit.get("func")), what + ": func is `catch`");
        check("".equals(hit.get("receiver")), what + ": no receiver");
        check("".equals(hit.get("enclosing_function_body")),
                what + ": an aggregate carries no function body");
        check(Boolean.TRUE.equals(prov(hit).get("client_type_resolved")),
                what + ": the caught type is checker-resolved");
        check(((String) hit.get("site_key")).endsWith(":" + line + ":" + identity + ":catch"),
                what + ": site_key follows the formula, got " + hit.get("site_key"));
    }

    static String emissionCount(Map<String, Object> agg) {
        for (Object o : (List<?>) agg.get("const_args")) {
            Map<?, ?> a = (Map<?, ?>) o;
            if ("emission_count".equals(a.get("name"))) {
                return (String) a.get("value");
            }
        }
        return null;
    }

    static boolean hasConstArg(Map<String, Object> site, String value, String how) {
        for (Object o : (List<?>) site.get("const_args")) {
            Map<?, ?> a = (Map<?, ?>) o;
            if (value.equals(a.get("value")) && how.equals(a.get("how"))) {
                return true;
            }
        }
        return false;
    }

    static boolean hasNamedConstArg(Map<String, Object> site, String name, String value) {
        for (Object o : (List<?>) site.get("const_args")) {
            Map<?, ?> a = (Map<?, ?>) o;
            if (name.equals(a.get("name")) && value.equals(a.get("value"))) {
                return true;
            }
        }
        return false;
    }

    static boolean hasConstruction(List<?> ctors, String type, String field) {
        for (Object o : ctors) {
            Map<?, ?> c = (Map<?, ?>) o;
            if (type.equals(c.get("type")) && ((List<?>) c.get("fields")).contains(field)) {
                return true;
            }
        }
        return false;
    }

    static Map<?, ?> prov(Map<String, Object> site) {
        return (Map<?, ?>) site.get("provenance");
    }

    static String tier(Map<String, Object> site) {
        return (String) prov(site).get("confidence_tier");
    }

    static String siteKind(Map<String, Object> site) {
        Object k = site.get("site_kind");
        return k == null ? "" : (String) k;
    }

    // --- subprocess plumbing ---

    static String run(String... helperArgs) throws Exception {
        return runCapture(helperArgs)[0];
    }

    // runCapture is run that also returns what the helper wrote to stderr:
    // {stdout, stderr}.
    static String[] runCapture(String... helperArgs) throws Exception {
        Object[] r = runExit(helperArgs);
        if (!Integer.valueOf(0).equals(r[0])) {
            throw new AssertionError("helper exited " + r[0] + ": " + r[2]);
        }
        return new String[] {(String) r[1], (String) r[2]};
    }

    // runExit runs the helper and returns {exit code, stdout, stderr}.
    static Object[] runExit(String... helperArgs) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(System.getProperty("java.home") + "/bin/java");
        cmd.add("javaindex.java");
        cmd.addAll(java.util.Arrays.asList(helperArgs));
        // stderr goes to a file: a long trace there would fill the pipe and
        // block the helper while this side waits on stdout.
        Path errFile = Files.createTempFile("javaindex-stderr", ".txt");
        try {
            Process p = new ProcessBuilder(cmd).redirectError(errFile.toFile()).start();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (InputStream is = p.getInputStream()) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = is.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            int code = p.waitFor();
            return new Object[] {code, out.toString(StandardCharsets.UTF_8.name()),
                    new String(Files.readAllBytes(errFile), StandardCharsets.UTF_8)};
        } finally {
            Files.deleteIfExists(errFile);
        }
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> retrieve(String... helperArgs) throws Exception {
        List<Map<String, Object>> out = new ArrayList<>();
        for (String line : run(helperArgs).split("\n")) {
            if (line.trim().isEmpty()) {
                continue;
            }
            out.add((Map<String, Object>) new Json(line).parse());
        }
        return out;
    }

    // --- a minimal JSON reader (objects, arrays, strings, numbers, bools,
    // null), enough to decode the helper's own output ---

    static class Json {
        final String s;
        int i;

        Json(String s) {
            this.s = s;
        }

        Object parse() {
            skipWs();
            Object v = value();
            skipWs();
            if (i != s.length()) {
                throw new IllegalStateException("trailing JSON at " + i + ": " + s.substring(i));
            }
            return v;
        }

        Object value() {
            skipWs();
            char c = s.charAt(i);
            if (c == '{') {
                return object();
            }
            if (c == '[') {
                return array();
            }
            if (c == '"') {
                return string();
            }
            if (c == 't') {
                expect("true");
                return Boolean.TRUE;
            }
            if (c == 'f') {
                expect("false");
                return Boolean.FALSE;
            }
            if (c == 'n') {
                expect("null");
                return null;
            }
            return number();
        }

        Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            i++; // {
            skipWs();
            if (s.charAt(i) == '}') {
                i++;
                return m;
            }
            while (true) {
                skipWs();
                String k = string();
                skipWs();
                i++; // :
                m.put(k, value());
                skipWs();
                if (s.charAt(i) == ',') {
                    i++;
                    continue;
                }
                i++; // }
                return m;
            }
        }

        List<Object> array() {
            List<Object> l = new ArrayList<>();
            i++; // [
            skipWs();
            if (s.charAt(i) == ']') {
                i++;
                return l;
            }
            while (true) {
                l.add(value());
                skipWs();
                if (s.charAt(i) == ',') {
                    i++;
                    continue;
                }
                i++; // ]
                return l;
            }
        }

        String string() {
            StringBuilder sb = new StringBuilder();
            i++; // "
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case 'n':
                            sb.append('\n');
                            break;
                        case 'r':
                            sb.append('\r');
                            break;
                        case 't':
                            sb.append('\t');
                            break;
                        case 'u':
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                            break;
                        default:
                            sb.append(e);
                    }
                } else {
                    sb.append(c);
                }
            }
        }

        Object number() {
            int start = i;
            while (i < s.length() && "-+.eE0123456789".indexOf(s.charAt(i)) >= 0) {
                i++;
            }
            String n = s.substring(start, i);
            if (n.contains(".") || n.contains("e") || n.contains("E")) {
                return Double.parseDouble(n);
            }
            return Long.parseLong(n);
        }

        void expect(String word) {
            if (!s.startsWith(word, i)) {
                throw new IllegalStateException("bad JSON at " + i);
            }
            i += word.length();
        }

        void skipWs() {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
                i++;
            }
        }
    }
}
