// Run from the tsindex dir:  node --test
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');

const HERE = __dirname;
const TSINDEX = path.join(HERE, '..', 'tsindex.js');
const FIXTURE_ROOT = path.join(HERE, '..', 'testdata', 'fixture');

function run(...args) {
  return execFileSync('node', [TSINDEX, ...args], { encoding: 'utf8' });
}

function retrieveAll(...extra) {
  const out = run('--retrieve', '--root', FIXTURE_ROOT, ...extra);
  return out
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l)); // throws if a line is not valid JSON
}

// Site packets only (the repo_config and retrieval_stats records are
// filtered out).
function retrieveRecords(...extra) {
  return retrieveAll(...extra).filter(
    (r) => r.kind !== 'repo_config' && r.kind !== 'retrieval_stats',
  );
}

function repoConfig(...extra) {
  const cfgs = retrieveAll(...extra).filter((r) => r.kind === 'repo_config');
  assert.strictEqual(cfgs.length, 1, 'exactly one repo_config record per run');
  return cfgs[0];
}

test('--packet-schema prints 2', () => {
  // Line 1 stays the bare schema integer, so a consumer that reads only the
  // first line of the reply keeps working.
  const out = run('--packet-schema');
  assert.strictEqual(out.split('\n')[0], '2');
});

test('--packet-schema reports this file\'s content version', () => {
  // The handshake: rvl compares this value against the copy it
  // ships, and computes it for a script by hashing the file. The two must be
  // the same number or every tsindex reads as drifted.
  const want = crypto
    .createHash('sha256')
    .update(fs.readFileSync(TSINDEX))
    .digest('hex')
    .slice(0, 12);
  const out = run('--packet-schema');
  assert.strictEqual(out.split('\n')[1], 'content-version ' + want);
});

test('retrieval emits records, each with schema and site_key', () => {
  const records = retrieveRecords();
  assert.ok(records.length >= 1, 'expected at least one site');
  for (const rec of records) {
    assert.strictEqual(rec.packet_schema, 2, 'packet_schema must be 2');
    assert.ok(rec.site_key, 'site_key must be stamped on every packet');
    assert.strictEqual(rec.lang, 'typescript');
  }
});

test('const_args carry literal and named-constant evidence; macro flag false', () => {
  const records = retrieveRecords();
  for (const rec of records) {
    assert.ok(Array.isArray(rec.const_args), 'const_args must be on every packet');
    assert.strictEqual(rec.macro_expansion, false, 'macro_expansion must be false');
  }

  // A string-literal SQL argument reports as a literal const arg.
  const pool = records.find(
    (r) => r.client_type === 'pg.Pool' && r.symbol === 'loadUser',
  );
  assert.ok(pool, 'expected the loadUser pool.query site');
  const lit = pool.const_args.find((a) => a.index === 0);
  assert.ok(lit, `expected a const arg at index 0: ${JSON.stringify(pool.const_args)}`);
  assert.strictEqual(lit.how, 'literal');
  assert.ok(lit.value.includes('SELECT * FROM users'), lit.value);
  // The [id] array argument is NOT constant and must not be reported.
  assert.strictEqual(pool.const_args.some((a) => a.index === 1), false);

  // A module-level `const` resolves as a named constant, one hop, no deep
  // constant propagation.
  const status = records.find(
    (r) => r.client_type === 'ioredis.Redis' && r.symbol === 'statusOf',
  );
  assert.ok(status, 'expected the statusOf redis.get site');
  const named = status.const_args.find((a) => a.how === 'named_constant');
  assert.ok(named, `expected a named_constant arg: ${JSON.stringify(status.const_args)}`);
  assert.strictEqual(named.index, 0);
  assert.ok(named.value.includes('status:latest'), named.value);

  // A plain variable/parameter argument yields no const args.
  const raw = records.find((r) => r.func === 'execute' && r.client_type === '');
  assert.ok(raw, 'expected the cursor.execute site');
  assert.deepStrictEqual(raw.const_args, []);
});

test('site_keys are unique and equal the formula', () => {
  const records = retrieveRecords();
  for (const r of records) {
    const want = `${r.file_path}:${r.line_number}:${r.client_type}:${r.func}`;
    assert.strictEqual(r.site_key, want, 'site_key must be file:line:client_type:func');
  }
  const keys = records.map((r) => r.site_key);
  assert.strictEqual(
    new Set(keys).size,
    keys.length,
    `site_key values must be unique: ${JSON.stringify(keys)}`,
  );
});

test('a known pg client resolves high with a package-qualified type', () => {
  const records = retrieveRecords();
  const pg = records.filter(
    (r) => r.client_type === 'pg.Pool' && r.func === 'query',
  );
  assert.ok(pg.length >= 1, 'expected a resolved pg.Pool.query site');
  for (const r of pg) {
    assert.strictEqual(r.provenance.client_type_resolved, true);
    assert.strictEqual(r.provenance.confidence_tier, 'high');
  }
  // version threaded through from the package's package.json.
  assert.strictEqual(pg[0].client_version, '8.11.3');
});

test('axios and ioredis clients resolve high', () => {
  const records = retrieveRecords();
  const axios = records.filter(
    (r) => r.client_type.startsWith('axios.') && r.func === 'get',
  );
  assert.ok(axios.length >= 1, 'expected a resolved axios .get site');
  assert.strictEqual(axios[0].provenance.confidence_tier, 'high');

  const redis = records.filter((r) => r.client_type === 'ioredis.Redis');
  assert.ok(redis.length >= 1, 'expected a resolved ioredis.Redis site');
  assert.strictEqual(redis[0].provenance.client_type_resolved, true);
});

test('two calls on one line with different client types get distinct keys', () => {
  // file:line is NOT unique. The fixture puts redis.get and
  // axios.get on the SAME line, same method `get`, different client_type.
  const records = retrieveRecords();
  const byLine = {};
  for (const r of records) {
    (byLine[r.line_number] = byLine[r.line_number] || []).push(r);
  }
  const shared = Object.values(byLine).find((rs) => new Set(rs.map((r) => r.client_type)).size >= 2);
  assert.ok(shared, 'fixture must have two client calls sharing a line');
  const clientTypes = new Set(shared.map((r) => r.client_type));
  assert.ok(
    clientTypes.size >= 2,
    'the colliding line must carry >=2 distinct client types',
  );
  const keys = new Set(shared.map((r) => r.site_key));
  assert.strictEqual(
    keys.size,
    shared.length,
    'distinct client types on one line must yield distinct site_keys',
  );
});

test('a hoisted monorepo does not trip the missing-node_modules abstain', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-hoist-'));
  try {
    fs.mkdirSync(path.join(tmp, 'node_modules'));
    fs.mkdirSync(path.join(tmp, 'packages', 'app'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'packages', 'app', 'package.json'),
      JSON.stringify({ name: 'app', dependencies: { axios: '^1.0.0' } }),
    );
    const out = run('--retrieve', '--root', tmp);
    // The run must complete (no sites is fine); before the fix it exited 3.
    assert.ok(typeof out === 'string');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('a repo with no node_modules no longer abstains for that alone', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-uninstalled-'));
  try {
    fs.mkdirSync(path.join(tmp, 'packages', 'app'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'packages', 'app', 'package.json'),
      JSON.stringify({ name: 'app', dependencies: { axios: '^1.0.0' } }),
    );
    const out = run('--retrieve', '--root', tmp);
    assert.ok(typeof out === 'string');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('a chained LLM SDK call on a constructed client resolves and emits', () => {
  // an earlier change: `const client = new OpenAI()` then
  // `client.chat.completions.create(...)`. The checker resolves the chained
  // receiver; the site was invisible because "create" was in neither method
  // allowlist. It rides the weak set, so only a RESOLVED receiver emits it.
  const records = retrieveRecords();
  const sites = records.filter(
    (r) =>
      r.func === 'create' &&
      r.client_type.startsWith('openai.') &&
      r.provenance.client_type_resolved === true,
  );
  assert.ok(sites.length >= 1, 'expected a resolved openai chained create site');
});

test('an unresolved receiver still emits a STRONG verb at low confidence', () => {
  const records = retrieveRecords();
  const raw = records.filter(
    (r) => r.func === 'execute' && r.client_type === '',
  );
  assert.ok(raw.length >= 1, 'expected the cursor.execute low-tier site');
  assert.strictEqual(raw[0].provenance.client_type_resolved, false);
  assert.strictEqual(raw[0].provenance.confidence_tier, 'low');
});

test('construction of a resolved client is retrievable', () => {
  const records = retrieveRecords();
  // service.ts constructs its pool in-file; crossmodule.ts imports one.
  const pool = records.find(
    (r) => r.client_type === 'pg.Pool' && r.func === 'query' && r.file_path === 'src/service.ts',
  );
  assert.ok(pool, 'expected the pool.query site');
  const sources = pool.client_construction.map((c) => c.source);
  assert.ok(
    sources.some((s) => s.includes('new Pool(')),
    'construction of the pool client must be retrievable',
  );
});

test('background-job registrations carry site_kind', () => {
  // G3: scheduler/queue registrations ride the same packet
  // stream marked site_kind="background_job"; classic call sites keep an
  // empty site_kind. Detection is type-driven through the checker.
  const records = retrieveRecords();
  for (const rec of records) {
    assert.ok('site_kind' in rec, 'site_kind must be on every packet');
  }
  const jobs = records.filter((r) => r.site_kind === 'background_job');

  // bullmq dispatches: the bounded one carries its timeout option in the
  // snippet, the bare one does not.
  const adds = jobs.filter(
    (r) => r.client_type === 'bullmq.Queue' && r.func === 'add',
  );
  assert.ok(adds.length >= 3, `want the bullmq add dispatches: ${JSON.stringify(jobs.map((j) => j.site_key))}`);
  assert.ok(
    adds.some((r) => r.snippet.includes('timeout: 5000')),
    'the bounded dispatch must be visible in its snippet',
  );

  // The Worker construction IS the handler registration.
  const worker = jobs.find(
    (r) => r.client_type === 'bullmq.Worker' && r.func === 'constructor',
  );
  assert.ok(worker, `new Worker(...) must be a background_job site: ${JSON.stringify(jobs.map((j) => j.site_key))}`);
  assert.strictEqual(worker.symbol, 'startWorker');
  assert.ok(worker.provenance.client_type_resolved, 'worker registration resolves');

  // node-cron schedule.
  const cronSite = jobs.find(
    (r) => r.client_type.startsWith('node-cron.') && r.func === 'schedule',
  );
  assert.ok(cronSite, `node-cron schedule must be kinded: ${JSON.stringify(jobs.map((j) => j.site_key))}`);

  // Classic sites stay classic.
  const pool = records.find((r) => r.client_type === 'pg.Pool' && r.func === 'query');
  assert.strictEqual(pool.site_kind, '');
});

test('untyped job lookalikes are never guessed at', () => {
  // registry.schedule(...) on an `any` receiver: type-driven means the site
  // is not emitted at all, let alone kinded.
  const records = retrieveRecords();
  assert.ok(
    !records.some((r) => r.symbol === 'notAJob'),
    'a lookalike on an untyped receiver must not become a site',
  );
});

test('non-client noise is not emitted', () => {
  const records = retrieveRecords();
  const methods = new Set(records.map((r) => r.func));
  for (const noise of ['push', 'map', 'toString']) {
    assert.ok(!methods.has(noise), `noise method ${noise} must not be a site`);
  }
});

test('server-entry registrations are inventoried and never leak into G1', () => {
  // G2: express route/middleware registrations and NestJS route
  // decorators emit as site_kind "server_entry" with the framework identity
  // as client_type and the route path riding const_args.
  const records = retrieveRecords();
  const entries = records.filter((r) => r.site_kind === 'server_entry');
  const g1 = records.filter((r) => !r.site_kind);
  assert.ok(g1.length >= 1, 'G1 sites must still be emitted alongside entries');

  // express app.get('/healthz', ...) on a resolved express.Express receiver.
  const health = entries.find(
    (r) => r.client_type === 'express.Express' && r.func === 'get',
  );
  assert.ok(health, `expected the app.get healthz entry: ${JSON.stringify(entries)}`);
  assert.ok(
    health.const_args.some((a) => a.value.includes('/healthz')),
    `route path must ride const_args: ${JSON.stringify(health.const_args)}`,
  );
  assert.strictEqual(health.packet_schema, 2);
  assert.ok(health.site_key, 'site_key must be stamped on server entries');

  // express middleware attachment + a Router-typed registration.
  assert.ok(
    entries.some((r) => r.client_type === 'express.Express' && r.func === 'use'),
    'expected the app.use middleware attachment',
  );
  assert.ok(
    entries.some((r) => r.client_type === 'express.Router' && r.func === 'post'),
    'expected the router.post registration',
  );

  // NestJS route decorator, attributed to @nestjs/common with the decorated
  // method as the symbol.
  const nest = entries.find((r) => r.client_type === '@nestjs/common.Get');
  assert.ok(nest, 'expected the @Get route decorator entry');
  assert.strictEqual(nest.symbol, 'list');
  assert.ok(nest.const_args.some((a) => a.value.includes('/orders')));

  // The registrations never ALSO emit as G1 client calls.
  for (const r of g1) {
    const isServerType =
      r.client_type.startsWith('express.') ||
      r.client_type.startsWith('@nestjs/common.');
    const verb = r.func.toLowerCase();
    assert.ok(
      !(isServerType && (verb === 'get' || verb === 'post' || verb === 'use')),
      `server registration leaked into G1: ${JSON.stringify(r)}`,
    );
  }
});

// ---- Unsized constructions ----------------------------------
// A pg Pool and an lru-cache ride the same stream, one packet per
// construction, stamped site_kind: "unsized_construction". The class and every
// option written at the construction ride const_args. A constant is a value;
// anything else is a NAME (how: "name") and is never resolved.

// Keyed by enclosing function, over the fixture file written for this lane
// (the other fixture files construct their pools at module scope).
function unsizedBySymbol(records) {
  const out = new Map();
  for (const r of records) {
    if (r.site_kind !== 'unsized_construction' || r.file_path !== 'src/bounds.ts') continue;
    assert.ok(!out.has(r.symbol), `two unsized packets for ${r.symbol}: one per construction`);
    out.set(r.symbol, r);
  }
  return out;
}

function unsizedOne(symbol) {
  const rec = unsizedBySymbol(retrieveRecords()).get(symbol);
  assert.ok(rec, `no unsized_construction packet for ${symbol}`);
  return rec;
}

function seen(rec) {
  return rec.const_args
    .filter((a) => a.how !== 'aggregate')
    .map((a) => `${a.name}=${a.value}/${a.how}`)
    .sort();
}

function aggregateOf(rec, name) {
  const a = rec.const_args.find((c) => c.name === name && c.how === 'aggregate');
  return a ? a.value : null;
}

test('a pg Pool with no max is one unsized_construction packet with the contract fields', () => {
  const rec = unsizedOne('unsizedPool');
  assert.strictEqual(rec.client_type, 'pg.Pool');
  assert.strictEqual(rec.func, 'Pool');
  assert.strictEqual(rec.receiver, '');
  assert.strictEqual(rec.file_path, 'src/bounds.ts');
  assert.strictEqual(rec.packet_schema, 2);
  assert.strictEqual(rec.site_key, `${rec.file_path}:${rec.line_number}:pg.Pool:Pool`);
  assert.strictEqual(rec.lang, 'typescript');
  assert.strictEqual(rec.macro_expansion, false);
  assert.ok(rec.snippet.startsWith('new Pool('), rec.snippet);
  assert.deepStrictEqual(rec.callers, []);
  assert.deepStrictEqual(rec.callees, []);
  assert.deepStrictEqual(rec.client_construction, []);
  assert.strictEqual(rec.provenance.client_type_resolved, true);
  assert.strictEqual(rec.provenance.confidence_tier, 'high');
  assert.strictEqual(aggregateOf(rec, 'bound_class'), 'pool');
  assert.strictEqual(aggregateOf(rec, 'bound_opaque'), null);
  // No `max` among what was seen: the spec reads that as no bound written.
  assert.deepStrictEqual(seen(rec), ['connectionString=\'postgres://localhost/app\'/literal']);

  // No options at all is the same fact with nothing seen.
  const bare = unsizedOne('defaultPool');
  assert.strictEqual(aggregateOf(bare, 'bound_class'), 'pool');
  assert.deepStrictEqual(seen(bare), []);
});

test('an lru-cache with no max or maxSize is one unsized_construction packet', () => {
  const rec = unsizedOne('unsizedCache');
  assert.strictEqual(rec.client_type, 'lru-cache.LRUCache');
  assert.strictEqual(rec.func, 'LRUCache');
  assert.strictEqual(rec.site_key, `${rec.file_path}:${rec.line_number}:lru-cache.LRUCache:LRUCache`);
  assert.strictEqual(aggregateOf(rec, 'bound_class'), 'cache');
  assert.deepStrictEqual(seen(rec), ['ttl=60000/literal']);

  // The default import is the same class under the same key.
  const viaDefault = unsizedOne('defaultImportCache');
  assert.strictEqual(viaDefault.client_type, 'lru-cache.LRUCache');
  assert.strictEqual(viaDefault.func, 'LRUCache');
  assert.deepStrictEqual(seen(viaDefault), []);
});

test('the bounded form of each never reads as unsized: its bound is in the packet', () => {
  // The retriever does not judge, so "no packet for the bounded form" is
  // stated as what the contract can say: no packet WITHOUT its bound.
  const by = unsizedBySymbol(retrieveRecords());
  const boundNames = { pool: ['max'], cache: ['max', 'maxSize', 'arg0'] };
  const unsized = [...by.values()]
    .filter((r) => {
      const names = boundNames[aggregateOf(r, 'bound_class')];
      return (
        aggregateOf(r, 'bound_opaque') === null &&
        !r.const_args.some((a) => a.how !== 'aggregate' && names.includes(a.name))
      );
    })
    .map((r) => r.symbol)
    .sort();
  assert.deepStrictEqual(unsized, ['defaultImportCache', 'defaultPool', 'unsizedCache', 'unsizedPool']);

  assert.ok(seen(by.get('boundedPool')).includes('max=10/literal'));
  assert.deepStrictEqual(seen(by.get('boundedCache')), ['max=500/literal']);
  assert.ok(seen(by.get('sizedCache')).includes('maxSize=1048576/literal'));
  // lru-cache before v7 takes the limit as a bare number.
  assert.deepStrictEqual(seen(by.get('numericCache')), ['arg0=500/literal']);
});

test('a constant option is a value and a non-constant one is a name', () => {
  const constant = unsizedOne('constantPool');
  assert.strictEqual(constant.client_type, 'pg.Pool', 'new pg.Pool(...) through a namespace import');
  assert.deepStrictEqual(seen(constant), ['max=20/named_constant']);
  assert.deepStrictEqual(seen(unsizedOne('namedPool')), ['max=settings.poolSize/name']);
  assert.deepStrictEqual(seen(unsizedOne('shorthandCache')), ['max=max/name']);
});

test('options that are not written out are reported as opaque', () => {
  const spread = unsizedOne('hiddenPoolOptions');
  assert.strictEqual(aggregateOf(spread, 'bound_opaque'), '...base');
  assert.deepStrictEqual(seen(spread), []);
  const passed = unsizedOne('passedCacheOptions');
  assert.strictEqual(aggregateOf(passed, 'bound_opaque'), 'settings.cacheOptions');
  assert.deepStrictEqual(seen(passed), []);
});

test('a local lookalike class is never an unsized construction', () => {
  assert.ok(!unsizedBySymbol(retrieveRecords()).has('notAConstruction'));
});

test('unsized constructions keep their keys on an uninstalled tree', (t) => {
  const records = retrieveFrom(fixtureWithoutNodeModules(t)).sites;
  const by = unsizedBySymbol(records);
  for (const [symbol, type] of [
    ['unsizedPool', 'pg.Pool'],
    ['constantPool', 'pg.Pool'],
    ['unsizedCache', 'lru-cache.LRUCache'],
    ['defaultImportCache', 'lru-cache.LRUCache'],
  ]) {
    assert.ok(by.has(symbol), `no packet for ${symbol} on an uninstalled tree`);
    assert.strictEqual(by.get(symbol).client_type, type);
    assert.strictEqual(by.get(symbol).provenance.confidence_tier, 'medium');
  }
  assert.ok(!by.has('notAConstruction'));
});

test('--files restricts output to the listed file (exact path)', () => {
  const records = retrieveRecords('--files', 'src/service.ts');
  assert.ok(records.length >= 1);
  for (const r of records) {
    assert.strictEqual(r.file_path, 'src/service.ts');
  }
  // a non-existent file yields no SITES (not an error, not everything). The
  // repo-scoped repo_config line is always emitted, so filter to site packets.
  const sites = retrieveRecords('--files', 'does_not_exist.ts');
  assert.strictEqual(sites.length, 0);
});

// --- G4 emission packets ---
//
// Emission points ride the same stream as AGGREGATES — one packet per
// (enclosing function, framework, category), never one per log line — stamped
// site_kind: "emission_point" with category and count riding const_args.

function emissionRecords() {
  return retrieveRecords().filter((r) => r.site_kind === 'emission_point');
}

function constByName(rec, name) {
  const a = rec.const_args.find((x) => x.name === name);
  return a ? a.value : null;
}

test('log statements aggregate per function/framework/category', () => {
  const emissions = emissionRecords();
  assert.ok(emissions.length >= 1, 'expected emission packets from the fixture');
  const noisy = emissions.filter(
    (r) => r.symbol === 'noisy' && r.client_type === 'winston.Logger',
  );
  assert.strictEqual(
    noisy.length,
    1,
    `four logger calls in one function must be ONE aggregate: ${JSON.stringify(noisy)}`,
  );
  assert.strictEqual(constByName(noisy[0], 'emission_category'), 'log');
  assert.strictEqual(constByName(noisy[0], 'emission_count'), '4');
  // Shared packet invariants hold for emission packets too.
  assert.strictEqual(noisy[0].packet_schema, 2);
  assert.ok(noisy[0].site_key);
});

test('span instrumentation is a trace-category emission', () => {
  const emissions = emissionRecords();
  const spans = emissions.filter(
    (r) => r.symbol === 'traced' && r.client_type === '@opentelemetry/api.Tracer',
  );
  assert.strictEqual(spans.length, 1, JSON.stringify(emissions));
  assert.strictEqual(constByName(spans[0], 'emission_category'), 'trace');
});

test('a log emission inside a catch is error_capture, and not a swallow', () => {
  const emissions = emissionRecords();
  const inCatch = emissions.filter(
    (r) => r.symbol === 'catches' && r.client_type === 'winston.Logger',
  );
  assert.strictEqual(inCatch.length, 1, JSON.stringify(emissions));
  assert.strictEqual(constByName(inCatch[0], 'emission_category'), 'error_capture');
  for (const r of emissions) {
    if (r.client_type === 'catch_clause') {
      assert.notStrictEqual(r.symbol, 'catches', 'a logging catch is not a swallow');
      assert.notStrictEqual(r.symbol, 'rethrows', 'a re-throwing catch is not a swallow');
    }
  }
});

test('a catch that neither emits nor re-throws is a catch_clause swallow', () => {
  const emissions = emissionRecords();
  const swallows = emissions.filter((r) => r.client_type === 'catch_clause');
  assert.strictEqual(swallows.length, 1, JSON.stringify(swallows));
  assert.strictEqual(swallows[0].symbol, 'swallows');
  assert.strictEqual(constByName(swallows[0], 'emission_category'), 'error_capture');
});

test('console calls emit under the console identity', () => {
  const emissions = emissionRecords();
  const consoles = emissions.filter(
    (r) => r.symbol === 'consoleUser' && r.client_type === 'console',
  );
  assert.strictEqual(consoles.length, 1, JSON.stringify(emissions));
  assert.strictEqual(constByName(consoles[0], 'emission_count'), '2');
});

test('emission calls are routed OUT of the G1 site list; anchors stay in', () => {
  const g1 = retrieveRecords().filter((r) => !r.site_kind);
  // logger.info etc must not double-count as G1 client calls.
  assert.ok(
    !g1.some((r) => r.client_type === 'winston.Logger'),
    'logger calls leaked into the G1 site list',
  );
  // The LLM SDK call is a G1 anchor (the RC-061 call-site half rides G1).
  assert.ok(
    g1.some((r) => r.client_type === 'openai.Completions' && r.func === 'create'),
    `expected the openai.Completions.create G1 site: ${JSON.stringify(
      g1.map((r) => r.client_type),
    )}`,
  );
});

test('retrieval_stats counts the files given and the files read', () => {
  const stats = (...extra) => {
    const recs = retrieveAll(...extra).filter((r) => r.kind === 'retrieval_stats');
    assert.strictEqual(recs.length, 1, 'exactly one retrieval_stats record per run');
    return recs[0];
  };
  const all = stats();
  assert.ok(all.files_total > 0, JSON.stringify(all));
  assert.strictEqual(all.files_parsed, all.files_total);
  const listed = retrieveRecords();
  const one = listed[0].file_path;
  const only = stats('--files', one);
  assert.strictEqual(only.files_total, 1);
  assert.strictEqual(only.files_parsed, 1);
});

test('a --files entry the program never reads is given and not read', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-unread-'));
  try {
    fs.mkdirSync(path.join(tmp, 'src'));
    fs.writeFileSync(path.join(tmp, 'src', 'lantern.ts'), 'export const wick = 1;\n');
    fs.writeFileSync(path.join(tmp, 'notes.txt'), 'not a source file\n');
    const out = run('--retrieve', '--root', tmp, '--files', 'notes.txt');
    const stats = out
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l))
      .filter((r) => r.kind === 'retrieval_stats');
    assert.strictEqual(stats.length, 1);
    assert.strictEqual(stats[0].files_total, 1);
    assert.strictEqual(stats[0].files_parsed, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('repo_config packet is emitted, well-formed, and repo-scoped', () => {
  const cfg = repoConfig();
  assert.strictEqual(cfg.kind, 'repo_config', 'kind must be the literal repo_config');
  assert.strictEqual(cfg.packet_schema, 2);
  assert.ok(cfg.snapshot_id, 'snapshot_id must be set');
  assert.ok(Array.isArray(cfg.constructions), 'constructions must be an array');
});

test('repo_config records timeout-ish constructions and skips no-timeout ones', () => {
  const cfg = repoConfig();
  const byType = new Map(cfg.constructions.map((c) => [c.type, c.fields]));

  // TypeORM DataSource with a NESTED extra.query_timeout, resolved to <pkg>.<Type>.
  const ds = byType.get('typeorm.DataSource');
  assert.ok(ds, `expected a typeorm.DataSource construction: ${JSON.stringify([...byType.keys()])}`);
  assert.ok(ds.includes('query_timeout'), 'DataSource fields must include query_timeout');

  // node-postgres Pool with a top-level connection timeout.
  const pool = byType.get('pg.Pool');
  assert.ok(pool, `expected a pg.Pool construction: ${JSON.stringify([...byType.keys()])}`);
  assert.ok(
    pool.includes('connectionTimeoutMillis'),
    'pg.Pool fields must include connectionTimeoutMillis',
  );

  // The no-timeout `new Pool({})` must NOT add a bare field-less pg.Pool entry:
  // pg.Pool is present only because a DIFFERENT construction set a timeout, and
  // its fields never include an empty/no-timeout marker.
  assert.ok(pool.length >= 1, 'a recorded construction always carries >=1 field');

  // Each construction is {type, fields} and where it is.
  for (const c of cfg.constructions) {
    assert.strictEqual(typeof c.type, 'string');
    assert.ok(Array.isArray(c.fields) && c.fields.length >= 1);
    assert.ok(c.file.startsWith('src/'), c.file);
    assert.ok(Number.isInteger(c.line) && c.line >= 1, String(c.line));
  }
});

// ---------------------------------------------------------------------------
// client_type must never carry a filesystem path.
//
// Specs also key on client_type, so a path-qualified type can never be matched
// by any published spec.
//
// This only fires when node_modules is present -- on a bare clone the external
// resolution fails silently and the fallback never runs -- which is why it went
// unnoticed until a dependency-installed probe.
// ---------------------------------------------------------------------------

const { stableTypeName } = require('../tsindex.js');

test('stableTypeName leaves an ordinary type name alone', () => {
  const pkg = { pkg: 'pg', dir: '/w/node_modules/pg' };
  assert.strictEqual(stableTypeName('Pool', pkg, '/w/node_modules/pg/lib/index.d.ts'), 'Pool');
  assert.strictEqual(stableTypeName('AxiosStatic', pkg, '/w/node_modules/pg/x.d.ts'), 'AxiosStatic');
});

test('stableTypeName replaces an absolute module path with the package subpath', () => {
  // The observed real case: zod's re-export module has no nameable symbol, so
  // the checker falls back to the module's absolute path.
  const pkg = { pkg: 'zod', dir: '/home/someone/repo/backend/node_modules/zod' };
  const decl = '/home/someone/repo/backend/node_modules/zod/v3/external.d.ts';
  const got = stableTypeName('"/home/someone/repo/backend/node_modules/zod/v3/external"', pkg, decl);
  assert.strictEqual(got, 'v3/external');
});

test('stableTypeName handles the typeof import(...) spelling', () => {
  const pkg = { pkg: 'zod', dir: '/a/node_modules/zod' };
  const decl = '/a/node_modules/zod/lib/external.d.ts';
  const got = stableTypeName('typeof import("/a/node_modules/zod/lib/external")', pkg, decl);
  assert.strictEqual(got, 'lib/external');
});

test('stableTypeName is identical for the same package at different checkouts', () => {
  // The property that actually matters: the name must not depend on where the
  // repo happens to live on disk.
  const a = stableTypeName('"/tmp/scratch/x/node_modules/zod/v3/external"',
    { pkg: 'zod', dir: '/tmp/scratch/x/node_modules/zod' },
    '/tmp/scratch/x/node_modules/zod/v3/external.d.ts');
  const b = stableTypeName('"/home/ci/build/node_modules/zod/v3/external"',
    { pkg: 'zod', dir: '/home/ci/build/node_modules/zod' },
    '/home/ci/build/node_modules/zod/v3/external.d.ts');
  assert.strictEqual(a, b, 'same package+module must name identically on any host');
});

test('stableTypeName fails closed when it cannot derive a stable name', () => {
  // Better to drop the site than to emit a machine-dependent key. '' tells the
  // caller to treat the receiver as unresolved.
  assert.strictEqual(stableTypeName('"/some/where/else/mod"', null, '/some/where/else/mod.d.ts'), '');
  assert.strictEqual(
    stableTypeName('"/a/node_modules/zod/v3/x"', { pkg: 'zod', dir: '/completely/other' }, '/nope.d.ts'),
    '');
});

test('no emitted client_type contains a filesystem path', () => {
  for (const rec of retrieveAll()) {
    const ct = rec.client_type;
    if (!ct) continue;
    assert.ok(!ct.includes('/node_modules/'),
      `client_type embeds a node_modules path: ${ct}`);
    assert.ok(!/(^|[.("])\//.test(ct),
      `client_type embeds an absolute path: ${ct}`);
    assert.ok(!ct.includes('import('),
      `client_type carries an unresolved import() spelling: ${ct}`);
  }
});

// ---------------------------------------------------------------------------
// Resolving to an external package does not make a call a CLIENT call.
//
// The old rule was "a resolved external client emits regardless of method
// name".
//
// A package blocklist is the wrong axis, because knex is BOTH a real query
// client and a schema builder (`knex.ColumnBuilder.notNullable`). The test that
// separates them is structural: a call that crosses a process, network or disk
// boundary is awaitable, and a synchronous fluent builder is not.
// ---------------------------------------------------------------------------

test('synchronous fluent builder calls are not emitted as client sites', () => {
  const recs = retrieveAll().filter((r) => (r.file_path || '').endsWith('schemas.ts'));
  const emitted = recs.filter((r) => !r.kind && r.client_type);
  assert.deepStrictEqual(
    emitted.map((r) => `${r.client_type}.${r.func}`),
    [],
    'schema-builder chains must not appear as client call sites',
  );
});

test('awaitable client calls are still emitted', () => {
  // The guard against over-dropping: the real clients in the fixture must
  // survive the builder exclusion untouched.
  const all = retrieveAll().filter((r) => !r.kind && r.client_type);
  const pkgs = new Set(all.map((r) => r.client_type.split('.')[0]));
  for (const want of ['pg', 'axios', 'ioredis']) {
    assert.ok(pkgs.has(want), `real client package ${want} must still be retrieved`);
  }
});

// identical code yielded 30 sites named .ts and 0 named .js, with
// no abstention and exit 0. Express/Node backends without TypeScript were
// entirely invisible. Client types survive the rename because they come from
// the DEPENDENCY's type declarations, not from annotations in the file.
test('plain JavaScript is retrieved, with client types resolved', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-js-'));
  fs.mkdirSync(path.join(dir, 'node_modules', 'pg'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'node_modules', 'pg', 'package.json'),
    JSON.stringify({ name: 'pg', version: '8.11.3', types: 'index.d.ts' }),
  );
  fs.writeFileSync(
    path.join(dir, 'node_modules', 'pg', 'index.d.ts'),
    'export declare class Pool { query(text: string, values?: unknown[]): Promise<unknown>; }\n',
  );
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', dependencies: { pg: '^8.11.3' } }));
  fs.writeFileSync(
    path.join(dir, 'server.js'),
    "import { Pool } from 'pg';\nconst p = new Pool({});\nexport async function go() { return await p.query('SELECT 1'); }\n",
  );
  const lines = run('--retrieve', '--root', dir, '--name', 'js')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
  const sites = lines.filter((r) => r.site_key);
  assert.ok(sites.length >= 1, 'a .js file must produce sites: ' + JSON.stringify(lines));
  assert.ok(
    sites.some((s) => s.client_type === 'pg.Pool'),
    'the client type must still resolve from the dependency types: ' + JSON.stringify(sites.map((s) => s.client_type)),
  );
});

// --- test-path skip ---

const TESTS_FIXTURE_ROOT = path.join(HERE, '..', 'testdata', 'fixture-tests');

// Every test-convention file in the fixture; each carries one strong-verb
// call, so a file that is scanned is a file that produces a site.
const FIXTURE_TEST_FILES = [
  'src/service.test.ts',
  'src/service.spec.ts',
  'src/login.cy.ts',
  'tests/helpers.ts',
  'test/unit.ts',
  '__tests__/a.ts',
  '__mocks__/client.ts',
  'e2e/login.ts',
  'spec/b.ts',
  'fixtures/c.ts',
  'testdata/d.ts',
  'cypress/support/e.ts',
  'playwright.config.ts',
  'jest.config.js',
  'vitest.setup.ts',
  'setupTests.ts',
];
const FIXTURE_PRODUCTION_FILES = [
  'lib/contest/index.ts',
  'src/attestation.ts',
  'src/service.ts',
];

function retrieveFrom(root, ...extra) {
  const out = run('--retrieve', '--root', root, ...extra);
  const all = out
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
  const cfgs = all.filter((r) => r.kind === 'repo_config');
  assert.strictEqual(cfgs.length, 1, 'exactly one repo_config record per run');
  return { sites: all.filter((r) => !r.kind), cfg: cfgs[0] };
}

// retrieveFrom, without the unsized-construction inventory: for a test that
// states exactly which CALL sites a tree yields. A `new Pool()` in that tree
// is a packet of its own kind, and is asserted in its own tests.
function callSitesFrom(root, ...extra) {
  const { sites, cfg } = retrieveFrom(root, ...extra);
  return { sites: sites.filter((r) => r.site_kind !== 'unsized_construction'), cfg };
}

function scannedFiles(sites) {
  return [...new Set(sites.map((r) => r.file_path))].sort();
}

// A --file-list file holding `files`, NUL-ended, removed by the caller.
function writeFileList(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsindex-list-'));
  const file = path.join(dir, 'list');
  fs.writeFileSync(file, files.map((f) => f + '\0').join(''));
  return { file, dir };
}

test('--file-list is read instead of the tree, and skips none of it', () => {
  // One production file and one test file: no other file is read, and the
  // listed test file is not skipped, because the caller chose it.
  const list = writeFileList(['src/service.ts', 'testdata/d.ts']);
  try {
    const { sites, cfg } = callSitesFrom(TESTS_FIXTURE_ROOT, '--file-list', list.file);
    assert.deepStrictEqual(scannedFiles(sites), ['src/service.ts', 'testdata/d.ts']);
    assert.strictEqual(cfg.test_files_skipped, 0);
  } finally {
    fs.rmSync(list.dir, { recursive: true, force: true });
  }
});

test('an empty --file-list reads nothing', () => {
  const list = writeFileList([]);
  try {
    const { sites, cfg } = retrieveFrom(TESTS_FIXTURE_ROOT, '--file-list', list.file);
    assert.strictEqual(sites.length, 0);
    assert.deepStrictEqual(cfg.constructions, []);
  } finally {
    fs.rmSync(list.dir, { recursive: true, force: true });
  }
});

test('isTestPath matches the documented conventions and nothing else', () => {
  const { isTestPath } = require('../tsindex.js');
  for (const p of FIXTURE_TEST_FILES) {
    assert.strictEqual(isTestPath(p), true, `${p} is test material`);
  }
  // Exact path segments and exact basename shapes: a substring is not a
  // convention. These are the false positives a looser rule would produce.
  for (const p of [
    ...FIXTURE_PRODUCTION_FILES,
    'src/latest.ts',
    'src/spectrum.ts',
    'src/testify.ts',
    'packages/test-utils/index.ts',
    'vite.config.ts',
    'src/e2e-client.ts',
  ]) {
    assert.strictEqual(isTestPath(p), false, `${p} is production code`);
  }
});

test('test paths are skipped by default, counted, and reported on repo_config', () => {
  const { sites, cfg } = retrieveFrom(TESTS_FIXTURE_ROOT);
  assert.deepStrictEqual(scannedFiles(sites), FIXTURE_PRODUCTION_FILES);
  assert.strictEqual(
    cfg.test_files_skipped,
    FIXTURE_TEST_FILES.length,
    `the skip must be counted, never silent: ${JSON.stringify(cfg)}`,
  );
  // NAMED as well as counted: rvl's packet index flags each skipped file so
  // a warm scan can report the repository-wide number from reused entries,
  // not just the files one invocation re-parsed.
  assert.deepStrictEqual(
    [...cfg.test_files_skipped_paths].sort(),
    [...FIXTURE_TEST_FILES].sort(),
  );
  // A construction inside a test file is not a repo-wide fact either: a
  // timeout set in test scaffolding must not credit a bound to production.
  assert.deepStrictEqual(cfg.constructions, []);
});

test('--include-tests scans test paths and reports zero skipped', () => {
  const { sites, cfg } = retrieveFrom(TESTS_FIXTURE_ROOT, '--include-tests');
  assert.deepStrictEqual(
    scannedFiles(sites),
    [...FIXTURE_PRODUCTION_FILES, ...FIXTURE_TEST_FILES].sort(),
  );
  assert.strictEqual(cfg.test_files_skipped, 0);
  assert.deepStrictEqual(cfg.test_files_skipped_paths, []);
  // With tests in scope the test-file construction IS visible.
  assert.ok(
    cfg.constructions.some((c) => c.fields.includes('connectionTimeoutMillis')),
    JSON.stringify(cfg.constructions),
  );
});

test('--files naming only a test file emits no sites and still counts the skip', () => {
  // The incremental path asks for exactly the changed files; a commit that
  // touches only a test must not produce test sites, and must not read as a
  // helper that silently dropped a requested file.
  const { sites, cfg } = retrieveFrom(TESTS_FIXTURE_ROOT, '--files', 'src/service.test.ts');
  assert.strictEqual(sites.length, 0);
  assert.strictEqual(cfg.test_files_skipped, 1);
  assert.deepStrictEqual(cfg.test_files_skipped_paths, ['src/service.test.ts']);
  const included = retrieveFrom(
    TESTS_FIXTURE_ROOT,
    '--files',
    'src/service.test.ts',
    '--include-tests',
  );
  assert.deepStrictEqual(scannedFiles(included.sites), ['src/service.test.ts']);
  assert.strictEqual(included.cfg.test_files_skipped, 0);
});

// --- resolution WITHOUT an installed node_modules -------------
//
// The durable fix is that a spec key does not need the module on disk. An
// import statement names the package, and a `new Pool()`, a `db: Pool`
// annotation or a `private db: Pool` property names the type -- so
// `pg.Pool` is recoverable from syntax alone, identically to what the
// TypeChecker reports when the package IS installed.
//
// The fixture is copied WITHOUT node_modules so the two runs differ in exactly
// one thing, which is the property the whole lane turns on.

function fixtureWithoutNodeModules(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-nodeps-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.cpSync(FIXTURE_ROOT, dir, {
    recursive: true,
    filter: (src) => path.basename(src) !== 'node_modules',
  });
  assert.strictEqual(
    fs.existsSync(path.join(dir, 'node_modules')),
    false,
    'the uninstalled copy must have no node_modules',
  );
  return dir;
}

test('an uninstalled checkout scans instead of abstaining', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const { sites, cfg } = retrieveFrom(dir);
  // Before the fix this run exited 3 and produced nothing; bypassing the
  // abstain produced 6 sites against the installed run's 32.
  assert.ok(
    sites.length >= 20,
    `an uninstalled checkout must still retrieve its client sites, got ${sites.length}`,
  );
  // The degradation is on the wire, never ambient: this run resolved from
  // syntax because the tree is uninstalled, and the record says so.
  assert.ok(cfg.dependency_trees_uninstalled >= 1, JSON.stringify(cfg));
  assert.ok(
    cfg.dependency_trees_uninstalled_paths.includes('.'),
    JSON.stringify(cfg.dependency_trees_uninstalled_paths),
  );
});

test('uninstalled resolution yields the SAME spec keys the checker does', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const bare = retrieveFrom(dir).sites;
  const installed = retrieveRecords();
  for (const type of ['pg.Pool', 'ioredis.Redis', 'bullmq.Queue']) {
    const want = installed
      .filter((r) => r.client_type === type)
      .map((r) => r.site_key)
      .sort();
    const got = bare
      .filter((r) => r.client_type === type)
      .map((r) => r.site_key)
      .sort();
    assert.ok(want.length > 0, `the installed run must have ${type} sites`);
    assert.deepStrictEqual(got, want, `${type} keys must survive an uninstalled tree`);
  }
});

test('a syntactically resolved site reports tier medium, not high', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const { sites } = retrieveFrom(dir);
  const pool = sites.filter((r) => r.client_type === 'pg.Pool');
  assert.ok(pool.length >= 1);
  for (const r of pool) {
    // Resolved: the weak-verb gate needs this, or every pool.query and
    // redis.get is dropped as container noise.
    assert.strictEqual(r.provenance.client_type_resolved, true);
    // But NOT high: the type came from import syntax, not the TypeChecker,
    // and a reader must be able to tell those apart.
    assert.strictEqual(r.provenance.confidence_tier, 'medium');
    // No package on disk means no package.json to read a version from.
    assert.strictEqual(r.client_version, '');
  }
  // The installed run is untouched: the fallback runs only after the checker.
  for (const r of retrieveRecords().filter((x) => x.client_type === 'pg.Pool')) {
    assert.strictEqual(r.provenance.confidence_tier, 'high');
  }
});

test('a module object used directly resolves to the bare import path', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const { sites } = retrieveFrom(dir);
  // `import axios from 'axios'; axios.get(...)`. The module object's TYPE
  // name (AxiosStatic) lives in the package, so syntax cannot recover it --
  // but the import path can, and that is the key shape a spec author writes.
  const axios = sites.filter((r) => r.client_type === 'axios' && r.func === 'get');
  assert.ok(axios.length >= 1, JSON.stringify(sites.map((s) => s.client_type)));
  assert.strictEqual(axios[0].provenance.confidence_tier, 'medium');
  // A bare package name must still reach the framework tables that key on
  // `<pkg>.<Type>`: express routes and node-cron schedules are registrations
  // whether or not the type name resolved.
  assert.ok(
    sites.some((r) => r.site_kind === 'server_entry' && r.client_type === 'express'),
    'an express route registration must survive: ' +
      JSON.stringify(sites.filter((s) => s.site_kind === 'server_entry')),
  );
  assert.ok(
    sites.some((r) => r.site_kind === 'background_job' && r.client_type === 'node-cron'),
    'a node-cron schedule must survive',
  );
});

test('repo_config construction types survive an uninstalled tree', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const { cfg } = retrieveFrom(dir);
  const types = cfg.constructions.map((c) => c.type);
  // Without this the config lane sees `Pool`/`DataSource`/`axios.create` --
  // bare identifier text that no ConfigSpec is keyed on, and that
  // rvl_spec::client_family cannot classify into an I/O family.
  for (const t2 of ['pg.Pool', 'ioredis.Redis', 'typeorm.DataSource']) {
    assert.ok(types.includes(t2), `${t2} missing from ${JSON.stringify(types)}`);
  }
});

test('a bare checkout with a resolvable import scans; site keys stay unique', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-bare-'));
  try {
    fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'app', dependencies: { pg: '^8.0.0' } }),
    );
    fs.writeFileSync(
      path.join(tmp, 'src', 'db.ts'),
      "import { Pool } from 'pg';\n" +
        'const pool = new Pool({ connectionTimeoutMillis: 5000 });\n' +
        'export class Repo {\n' +
        '  constructor(private readonly db: Pool) {}\n' +
        '  find(sql: string) { return this.db.query(sql); }\n' +
        '}\n' +
        'export function load(id: number) { return pool.query("SELECT 1", [id]); }\n',
    );
    const { sites, cfg } = retrieveFrom(tmp);
    const keys = sites.map((r) => r.site_key);
    assert.strictEqual(new Set(keys).size, keys.length, JSON.stringify(keys));
    // Both the module-scope const and the constructor-parameter property
    // resolve: the annotation names the type, and the import names the package.
    assert.deepStrictEqual(
      sites.filter((r) => r.client_type === 'pg.Pool' && r.func === 'query').length,
      2,
      JSON.stringify(sites.map((s) => [s.client_type, s.func, s.receiver])),
    );
    assert.deepStrictEqual(cfg.constructions, [
      { type: 'pg.Pool', fields: ['connectionTimeoutMillis'], file: 'src/db.ts', line: 2 },
    ]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('a tree whose only external imports are tsconfig path aliases abstains', () => {
  // The residue the syntactic path genuinely cannot cross. `@app/db` is a
  // path alias onto a workspace directory, so the specifier names no package
  // and following it needs the package CONTENTS the tree does not have.
  // Reporting a near-empty scan as a complete one is the failure the original
  // abstain existed to prevent, so this case still abstains -- and names the
  // aliases, which is the only actionable thing to say about it.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-alias-'));
  try {
    fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'app', dependencies: { '@app/db': '*' } }),
    );
    fs.writeFileSync(
      path.join(tmp, 'tsconfig.json'),
      JSON.stringify({
        compilerOptions: { baseUrl: '.', paths: { '@app/*': ['packages/*/src'] } },
      }),
    );
    fs.writeFileSync(
      path.join(tmp, 'src', 'use.ts'),
      "import { db } from '@app/db';\nexport function load() { return db.query('SELECT 1'); }\n",
    );
    let err;
    try {
      run('--retrieve', '--root', tmp);
    } catch (e) {
      err = e;
    }
    assert.ok(err, 'expected the abstain exit');
    assert.strictEqual(err.status, 3, String(err.stderr));
    assert.match(String(err.stderr), /@app\/db/, 'the abstain must NAME the specifier');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('an uninstalled tree does not flood with builder calls', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const { sites } = retrieveFrom(dir);
  // The awaitability gate is a TYPE test: with no package it answers "yes" to
  // everything, so leaving it in would emit every property call in the file.
  // At tier medium a named I/O verb is required instead.
  const types = sites.map((r) => `${r.client_type}.${r.func}`);
  for (const noise of ['zodlike.string', 'zodlike.object', 'axios.create', 'express.Router']) {
    assert.strictEqual(
      types.includes(noise),
      false,
      `${noise} is a builder/factory call, not a site: ${JSON.stringify(types)}`,
    );
  }
  // And the real calls are still there, so this is a filter rather than a
  // retreat to the old near-empty scan.
  assert.ok(types.filter((t2) => t2 === 'pg.Pool.query').length >= 4, JSON.stringify(types));
});

test('an uninstalled tree still routes emissions out of the client lane', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const { sites } = retrieveFrom(dir);
  // A logger reaching the G1 client lane is a wrong KIND of site, not just a
  // coarser key: `logger.error(...)` would read as an unbounded client call.
  // The emission tables key on the package, so the syntactic `winston`
  // reaches the same arm as the checker's `winston.Logger`.
  const winston = sites.filter((r) => r.client_type === 'winston');
  assert.ok(winston.length >= 1, JSON.stringify(sites.map((s) => s.client_type)));
  for (const r of winston) {
    assert.strictEqual(r.site_kind, 'emission_point');
  }
  const otel = sites.filter((r) => r.client_type === '@opentelemetry/api');
  assert.ok(otel.length >= 1, 'an otel span must stay an emission point');
  assert.strictEqual(otel[0].site_kind, 'emission_point');
});

test('path aliases beside real imports do not poison the run', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-mixed-'));
  try {
    fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'package.json'),
      JSON.stringify({ name: 'm', dependencies: { pg: '^8.0.0', axios: '^1.0.0' } }),
    );
    fs.writeFileSync(
      path.join(tmp, 'tsconfig.json'),
      JSON.stringify({
        compilerOptions: { baseUrl: '.', paths: { '@app/*': ['packages/*/src'] } },
        include: ['src/**/*.ts'],
      }),
    );
    fs.writeFileSync(
      path.join(tmp, 'src', 'app.ts'),
      "import { Pool } from 'pg';\n" +
        "import axios from 'axios';\n" +
        "import { helper } from '@app/db';\n" +
        'const pool = new Pool({ connectionTimeoutMillis: 3000 });\n' +
        'export async function go(id: number) {\n' +
        "  const r = await pool.query('SELECT 1', [id]);\n" +
        "  const h = await helper.query('SELECT 2');\n" +
        "  const u = await axios.get('/x');\n" +
        '  return [r, h, u];\n' +
        '}\n',
    );
    const { sites, cfg } = callSitesFrom(tmp);
    assert.deepStrictEqual(
      sites.map((r) => `${r.client_type}.${r.func}`).sort(),
      ['axios.get', 'pg.Pool.constructor', 'pg.Pool.query'],
      JSON.stringify(sites.map((r) => [r.client_type, r.func, r.receiver])),
    );
    assert.deepStrictEqual(cfg.unmappable_specifiers, ['@app/db']);
    assert.strictEqual(cfg.dependency_trees_uninstalled, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- following the repo's OWN modules without node_modules ---
//
// A client is usually constructed in one module and imported everywhere else,
// so the specifier at the call site is `./db`, not `pg`. The TypeChecker
// follows that import whether or not node_modules exists -- the repo's own
// modules are in the program -- and syntax has to follow it too, through
// named exports, barrels and default exports, down to the import of the
// package that names the type.

function writeTree(t, prefix, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return dir;
}

test('a client imported from a sibling module keeps its key on an uninstalled tree', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const keysIn = (sites) =>
    sites
      .filter((r) => r.file_path === 'src/crossmodule.ts')
      .map((r) => r.site_key)
      .sort();
  const want = keysIn(retrieveRecords());
  // Named export, namespace import, barrel re-export, default export of a
  // construction, and a type re-exported under another name.
  assert.strictEqual(want.length, 5, JSON.stringify(want));
  assert.deepStrictEqual(keysIn(retrieveFrom(dir).sites), want);
});

test('an awaited SDK call keeps its site on an uninstalled tree', (t) => {
  const dir = fixtureWithoutNodeModules(t);
  const { sites } = retrieveFrom(dir);
  // `client.chat.completions.create(...)` carries no I/O verb, so the installed
  // run admits it through the checker's awaitability test, which cannot run
  // without the package. The source says the same thing syntactically: the
  // call's result is awaited or returned from an async function. The member
  // type (`Completions`) lives in the package, so the key is one level coarser.
  const creates = sites.filter((r) => r.func === 'create' && r.client_type === 'openai');
  assert.deepStrictEqual(
    creates.map((r) => `${r.file_path}:${r.line_number}`).sort(),
    ['src/emitters.ts:58', 'src/llm.ts:11'],
    JSON.stringify(sites.map((r) => [r.client_type, r.func, r.file_path, r.line_number])),
  );
  for (const r of creates) assert.strictEqual(r.provenance.confidence_tier, 'medium');
});

test('a wildcard re-export of a package is named, never guessed', (t) => {
  // `export * from 'ioredis'` in a local barrel: whether `Redis` comes from
  // ioredis is a fact about the package's CONTENTS, which the tree does not
  // have. Guessing would be right here and wrong beside a second `export *`,
  // so the receiver stays unattributed and the specifier is named.
  const dir = writeTree(t, 'tsx-star-', {
    'package.json': { name: 's', dependencies: { pg: '^8', ioredis: '^5' } },
    'src/clients.ts': "export * from 'ioredis';\n",
    'src/use.ts':
      "import { Pool } from 'pg';\n" +
      "import { Redis } from './clients';\n" +
      'const pool = new Pool();\n' +
      'const redis = new Redis();\n' +
      "export async function go() { return [await pool.query('x'), await redis.get('k')]; }\n",
  });
  const { sites, cfg } = callSitesFrom(dir);
  assert.deepStrictEqual(
    sites.map((r) => `${r.client_type}.${r.func}`),
    ['pg.Pool.constructor', 'pg.Pool.query'],
    JSON.stringify(sites.map((r) => [r.client_type, r.func])),
  );
  assert.deepStrictEqual(cfg.unmappable_specifiers, ["export * from 'ioredis'"]);
});

test('a tree reachable only through wildcard re-exports abstains and names them', (t) => {
  const dir = writeTree(t, 'tsx-staronly-', {
    'package.json': { name: 's', dependencies: { ioredis: '^5' } },
    'src/clients.ts': "export * from 'ioredis';\n",
    'src/use.ts':
      "import { Redis } from './clients';\n" +
      'const redis = new Redis();\n' +
      "export async function go() { return redis.get('k'); }\n",
  });
  let err;
  try {
    run('--retrieve', '--root', dir);
  } catch (e) {
    err = e;
  }
  assert.ok(err, 'expected the abstain exit');
  assert.strictEqual(err.status, 3, String(err.stderr));
  assert.match(String(err.stderr), /export \* from 'ioredis'/);
});

test('path aliases declared in a nested workspace tsconfig are unmappable', (t) => {
  // Monorepos declare `paths` per workspace. An alias the root tsconfig does
  // not know is otherwise attributed to a package named `~`, which counts as
  // attributed and can hold off the abstain on a tree that resolved nothing.
  const dir = writeTree(t, 'tsx-nested-', {
    'package.json': { name: 'root', private: true },
    'packages/api/package.json': { name: 'api', dependencies: { pg: '^8' } },
    'packages/api/tsconfig.json': {
      compilerOptions: { baseUrl: '.', paths: { '~/*': ['src/*'] } },
    },
    'packages/api/src/use.ts':
      "import { db } from '~/db';\nexport async function go() { return db.query('x'); }\n",
  });
  let err;
  try {
    run('--retrieve', '--root', dir);
  } catch (e) {
    err = e;
  }
  assert.ok(err, 'every external import is an alias, so this must abstain');
  assert.strictEqual(err.status, 3, String(err.stderr));
  assert.match(String(err.stderr), /~\/db/);
});

test('a path alias from an extended tsconfig is honored', (t) => {
  const dir = writeTree(t, 'tsx-extends-', {
    'package.json': { name: 'e', dependencies: { pg: '^8' } },
    'tsconfig.base.json': {
      compilerOptions: { baseUrl: '.', paths: { '@app/*': ['packages/*/src'] } },
    },
    'tsconfig.json': { extends: './tsconfig.base.json', include: ['src/**/*.ts'] },
    'src/use.ts':
      "import { Pool } from 'pg';\n" +
      "import { helper } from '@app/db';\n" +
      'const pool = new Pool();\n' +
      "export async function go() { return [await pool.query('x'), await helper.query('y')]; }\n",
  });
  const { sites, cfg } = callSitesFrom(dir);
  assert.deepStrictEqual(sites.map((r) => `${r.client_type}.${r.func}`), ['pg.Pool.constructor', 'pg.Pool.query']);
  assert.deepStrictEqual(cfg.unmappable_specifiers, ['@app/db']);
});

test('a path alias onto in-repo source resolves through it', (t) => {
  // The alias names a workspace directory, and that directory is right here:
  // it is the package CONTENTS that are missing, not the repo's own source.
  // Following the alias into it is what the checker does too.
  const dir = writeTree(t, 'tsx-inrepo-', {
    'package.json': { name: 'i', dependencies: { pg: '^8' } },
    'tsconfig.json': {
      compilerOptions: { baseUrl: '.', paths: { '@app/*': ['packages/*/src'] } },
    },
    'packages/db/src/index.ts': "import { Pool } from 'pg';\nexport const pool = new Pool();\n",
    'src/use.ts':
      "import { pool } from '@app/db';\nexport async function go() { return pool.query('x'); }\n",
  });
  const { sites, cfg } = callSitesFrom(dir);
  assert.deepStrictEqual(
    sites.map((r) => `${r.file_path}:${r.client_type}.${r.func}`),
    ['packages/db/src/index.ts:pg.Pool.constructor', 'src/use.ts:pg.Pool.query'],
    JSON.stringify(sites.map((r) => [r.file_path, r.client_type, r.func])),
  );
  assert.deepStrictEqual(cfg.unmappable_specifiers, []);
});

// --- the abstain's install advice ---
//
// tsindex reads node_modules for TYPE RESOLUTION only: it never loads or runs
// a package. So the install it asks for must not be one that runs every
// package's install scripts.

// A tree that abstains (its only external import is a wildcard re-export)
// beside the package it depends on, whose install script cannot succeed.
function treeWithUnbuildableDependency(t) {
  const dir = writeTree(t, 'tsx-native-', {
    'dep/package.json': {
      name: 'nativeclient',
      version: '1.0.0',
      types: 'index.d.ts',
      scripts: { install: 'node -e "process.exit(1)"' },
    },
    'dep/index.d.ts': 'export class Client { query(sql: string): Promise<string>; }\n',
    'app/package.json': { name: 'app', dependencies: { nativeclient: 'file:../dep' } },
    'app/src/clients.ts': "export * from 'nativeclient';\n",
    'app/src/use.ts':
      "import { Client } from './clients';\n" +
      'const client = new Client();\n' +
      "export async function go() { return client.query('SELECT 1'); }\n",
  });
  return path.join(dir, 'app');
}

function abstainMessage(root) {
  try {
    run('--retrieve', '--root', root);
  } catch (e) {
    assert.strictEqual(e.status, 3, String(e.stderr));
    return String(e.stderr);
  }
  return assert.fail('expected the abstain exit');
}

test('the abstain advises the script-free install first, and says why', (t) => {
  const msg = abstainMessage(treeWithUnbuildableDependency(t));
  for (const form of [
    'npm ci --ignore-scripts',
    'pnpm install --frozen-lockfile --ignore-scripts',
    'yarn install --immutable --mode=skip-build',
  ]) {
    assert.ok(msg.includes(form), `the abstain must name \`${form}\`: ${msg}`);
  }
  // The reason, in one line: what makes skipping the scripts safe to advise.
  assert.match(msg, /only to resolve types/);
  // The plain form survives as the FALLBACK, after the script-free one.
  const plain = msg.search(/npm ci(?! --ignore-scripts)/);
  assert.ok(plain > msg.indexOf('npm ci --ignore-scripts'), msg);
});

test('a script-free install resolves the abstain where the plain install fails', (t) => {
  const app = treeWithUnbuildableDependency(t);
  const npm = (...args) => {
    try {
      execFileSync(
        'npm',
        ['install', '--install-links', '--offline', '--no-audit', '--no-fund', ...args],
        { cwd: app, encoding: 'utf8', stdio: 'pipe' },
      );
      return 0;
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      return e.status;
    }
  };
  const plain = npm();
  if (plain === null) {
    // CI provisions npm and sets this, so there a skip is a lane nobody ran.
    const required = process.env.RVLSCAN_REQUIRE_ENGINES;
    assert.ok(!required || required === '0', 'npm is not on PATH and RVLSCAN_REQUIRE_ENGINES is set');
    return t.skip('npm is not on PATH');
  }
  assert.notStrictEqual(plain, 0, 'the dependency must fail to build for this to prove anything');
  abstainMessage(app);

  assert.strictEqual(npm('--ignore-scripts'), 0);
  const { sites, cfg } = retrieveFrom(app);
  assert.deepStrictEqual(
    sites.map((r) => `${r.client_type}.${r.func}`),
    ['nativeclient.Client.query'],
  );
  assert.strictEqual(cfg.dependency_trees_uninstalled, 0);
});

// --- Misuse shapes: missing_await ------------------------------
//
// A call whose type is a thenable, made as a statement, is the missing_await
// fact. It rides the same stream as an AGGREGATE stamped
// site_kind: "misuse_shape": one packet per (enclosing function, class,
// identity), with the class and the count in const_args.

function misuseRecords(root) {
  const recs = root ? retrieveFrom(root).sites : retrieveRecords();
  return recs.filter((r) => r.site_kind === 'misuse_shape');
}

function misuseIn(records, symbol, identity) {
  return records.filter((r) => r.symbol === symbol && r.client_type === identity);
}

test('a floating promise is one missing_await packet per function and identity', () => {
  const misuse = misuseRecords();
  const promise = misuseIn(misuse, 'floats', 'promise');
  assert.strictEqual(promise.length, 1, JSON.stringify(misuse));
  const rec = promise[0];
  assert.strictEqual(constByName(rec, 'misuse_class'), 'missing_await');
  // save(id), audit('saved'), (save(id + 1)), and the one-argument .then
  assert.strictEqual(constByName(rec, 'misuse_count'), '4');
  for (const a of rec.const_args) assert.strictEqual(a.how, 'aggregate');
  // The line and the snippet are those of the first occurrence.
  assert.strictEqual(rec.file_path, 'src/floating.ts');
  assert.strictEqual(rec.snippet, 'save(id)');
  assert.strictEqual(rec.func, 'save');
  const src = fs.readFileSync(path.join(FIXTURE_ROOT, 'src', 'floating.ts'), 'utf8').split('\n');
  assert.strictEqual(src[rec.line_number - 1].trim(), 'save(id);');
  // An aggregate carries no body and no call graph, and it is not a client.
  assert.strictEqual(rec.receiver, '');
  assert.strictEqual(rec.enclosing_function_body, '');
  assert.deepStrictEqual(rec.callers, []);
  assert.deepStrictEqual(rec.callees, []);
  assert.deepStrictEqual(rec.client_construction, []);
  assert.strictEqual(rec.macro_expansion, false);
  assert.strictEqual(rec.packet_schema, 2);
  assert.strictEqual(rec.lang, 'typescript');
  assert.strictEqual(rec.provenance.client_type_resolved, true);
  assert.strictEqual(rec.site_key, `${rec.file_path}:${rec.line_number}:promise:save`);
});

test('a floating thenable that is not a Promise has its own identity', () => {
  const misuse = misuseRecords();
  const thenable = misuseIn(misuse, 'floats', 'thenable');
  assert.strictEqual(thenable.length, 1, JSON.stringify(misuse));
  assert.strictEqual(constByName(thenable[0], 'misuse_class'), 'missing_await');
  assert.strictEqual(constByName(thenable[0], 'misuse_count'), '1');
  assert.strictEqual(thenable[0].snippet, "rows('users')");
  assert.strictEqual(thenable[0].func, 'rows');
});

test('a floating promise from a method call is reported in its own function', () => {
  const close = misuseIn(misuseRecords(), 'close', 'promise');
  assert.strictEqual(close.length, 1);
  assert.strictEqual(constByName(close[0], 'misuse_count'), '1');
  assert.strictEqual(close[0].func, 'flush');
});

test('a promise that is awaited, returned, assigned, voided or handled is not a fact', () => {
  const misuse = misuseRecords();
  // `bounded` holds the bounded form of each identity, a call that is not a
  // thenable, and a call with no type. `settled` returns from an arrow body.
  for (const symbol of ['bounded', 'settled']) {
    assert.deepStrictEqual(misuse.filter((r) => r.symbol === symbol), []);
  }
  // The fixture has no other floating call: these four packets are all.
  assert.deepStrictEqual(
    misuse.map((r) => `${r.symbol}:${r.client_type}`).sort(),
    ['close:promise', 'floats:promise', 'floats:thenable', 'generic:promise'],
  );
});

test('a generic callee is judged at each call, not by the first call seen', () => {
  // pass(id) comes first and is not a thenable; pass(save(id)) is. An answer
  // cached for the callee would make the result depend on the order.
  const generic = misuseIn(misuseRecords(), 'generic', 'promise');
  assert.strictEqual(generic.length, 1);
  assert.strictEqual(constByName(generic[0], 'misuse_count'), '1');
  assert.strictEqual(generic[0].snippet, 'pass(save(id))');
});

test('misuse packets do not leak into the client lane or the emission lane', () => {
  const others = retrieveRecords().filter(
    (r) => r.file_path === 'src/floating.ts' && r.site_kind !== 'misuse_shape',
  );
  assert.deepStrictEqual(others, []);
});

test('an uninstalled tree reports the same floating promises of in-repo functions', (t) => {
  const got = misuseRecords(fixtureWithoutNodeModules(t));
  assert.deepStrictEqual(
    got.map((r) => `${r.symbol}:${r.client_type}:${constByName(r, 'misuse_count')}`).sort(),
    ['close:promise:1', 'floats:promise:4', 'floats:thenable:1', 'generic:promise:1'],
  );
});

// A construction whose arguments are the security setting is a classic call
// site (no site_kind): a weak hash or cipher, a TLS option that skips
// verification, a database client built with a credential. The request or
// query that later uses the value does not show it.
const CONSTRUCTIONS_ROOT = path.join(HERE, '..', 'testdata', 'fixture-constructions');

function constructionSites() {
  const out = run('--retrieve', '--root', CONSTRUCTIONS_ROOT);
  return out
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l))
    .filter((r) => r.kind !== 'repo_config' && r.site_kind === '');
}

test('weak crypto constructions are call sites of their builtin module, however imported', () => {
  const got = constructionSites().map((r) => `${r.symbol} ${r.client_type}.${r.func}`);
  for (const want of [
    'weakDigest crypto.createHash',
    'namedDigest crypto.createHash',
    'desCipher crypto.createCipheriv',
  ]) {
    assert.ok(got.includes(want), `${want} missing from ${got}`);
  }
  assert.ok(!got.some((g) => g.startsWith('strongDigest')), 'sha256 is not selected');
  assert.ok(!got.some((g) => g.startsWith('notAConstruction')), 'a lookalike is never guessed');
});

test('TLS and database settings carry the value as const_args', () => {
  const sites = constructionSites();
  const one = (cls) => {
    const recs = sites.filter((r) => `${r.client_type}.${r.func}` === cls);
    assert.strictEqual(recs.length, 1, `${cls}: ${JSON.stringify(recs)}`);
    return recs[0];
  };
  const tls = one('tls.ConnectionOptions.rejectUnauthorized');
  assert.deepStrictEqual(tls.const_args, [
    { index: 0, name: 'rejectUnauthorized', value: 'false', how: 'literal' },
  ]);
  assert.strictEqual(tls.provenance.client_type_resolved, false);
  assert.strictEqual(tls.site_key, `${tls.file_path}:${tls.line_number}:tls.ConnectionOptions:rejectUnauthorized`);
  const client = one('pg.Client.constructor');
  assert.ok(client.const_args.some((a) => a.name === 'password' && a.value === "'hunter2'"));
  const pool = one('pg.Pool.constructor');
  assert.ok(pool.const_args.some((a) => a.name === 'connectionString'));
  assert.deepStrictEqual(one('process.env.NODE_TLS_REJECT_UNAUTHORIZED').const_args, [
    { index: 0, name: 'NODE_TLS_REJECT_UNAUTHORIZED', value: 'reject', how: 'name' },
  ]);
});

// ---- A request timeout set in a client's custom fetch ----------------------

// One repository with a stub client package and one client module, whose
// source is `client`. Returns the repo_config constructions of a run over it.
function customFetchConstructions(client) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-fetch-'));
  try {
    const pkg = path.join(dir, 'node_modules', 'apiwire');
    fs.mkdirSync(pkg, { recursive: true });
    fs.writeFileSync(
      path.join(pkg, 'package.json'),
      JSON.stringify({ name: 'apiwire', version: '2.4.0', types: 'index.d.ts' }),
    );
    fs.writeFileSync(
      path.join(pkg, 'index.d.ts'),
      [
        'export type Fetcher = (input: Request, init?: RequestInit) => Promise<Response>;',
        'export interface ClientOptions { baseUrl?: string; fetch?: Fetcher; }',
        'export interface Client<P> { GET(path: string): Promise<unknown>; }',
        'export declare function vendorFetch(input: Request, init?: RequestInit): Promise<Response>;',
        'export default function createClient<P>(options?: ClientOptions): Client<P>;',
        '',
      ].join('\n'),
    );
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'shelf-app', dependencies: { apiwire: '2.4.0' } }),
    );
    fs.mkdirSync(path.join(dir, 'src', 'routes'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'client.ts'), client);
    fs.writeFileSync(
      path.join(dir, 'src', 'routes', 'items.ts'),
      'import { api } from "../client";\nexport async function listItems() {\n  return api.GET("/items");\n}\n',
    );
    const recs = run('--retrieve', '--root', dir)
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l))
      .filter((r) => r.kind === 'repo_config');
    assert.strictEqual(recs.length, 1);
    return recs[0].constructions;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const CLIENT_HEAD = 'import createClient from "apiwire";\nconst SHELF_MS = 12_000;\n';
const CLIENT_TAIL = 'export const api = createClient<{}>({ baseUrl: "/api", fetch: shelfFetch });\n';

test('a client whose fetch function times out each request records a timeout', () => {
  for (const [form, fn, line, at] of [
    [
      'function declaration',
      'function shelfFetch(input: Request): Promise<Response> {\n  return fetch(input, { signal: AbortSignal.timeout(SHELF_MS) });\n}\n',
      3,
      6,
    ],
    [
      'const arrow function',
      'const shelfFetch = (input: Request) =>\n  fetch(input, { signal: AbortSignal.timeout(SHELF_MS) });\n',
      3,
      5,
    ],
    [
      'AbortSignal.any',
      'const shelfFetch = async (input: Request, init?: RequestInit) => {\n  const signal = AbortSignal.any([init?.signal, AbortSignal.timeout(SHELF_MS)]);\n  return fetch(input, { ...init, signal });\n};\n',
      3,
      7,
    ],
    [
      'AbortSignal.any written inline',
      'const shelfFetch = function (input: Request, init: RequestInit) {\n  return fetch(input, { ...init, signal: AbortSignal.any([init.signal!, AbortSignal.timeout(SHELF_MS)]) });\n};\n',
      3,
      6,
    ],
  ]) {
    const got = customFetchConstructions(CLIENT_HEAD + fn + CLIENT_TAIL);
    assert.deepStrictEqual(
      got,
      [
        {
          type: 'apiwire.Client',
          fields: [],
          timeout_via: [{ file: 'src/client.ts', line, symbol: 'fetch' }],
          file: 'src/client.ts',
          line: at,
        },
      ],
      form,
    );
  }
});

test('a fetch function that passes no timeout signal records no timeout', () => {
  for (const [form, fn] of [
    [
      'a controller with no timer',
      'function shelfFetch(input: Request): Promise<Response> {\n  return fetch(input, { signal: new AbortController().signal });\n}\n',
    ],
    [
      'a timeout signal never passed',
      'function shelfFetch(input: Request): Promise<Response> {\n  const unused = AbortSignal.timeout(SHELF_MS);\n  void unused;\n  return fetch(input);\n}\n',
    ],
    [
      'a function from a package',
      'import { vendorFetch as shelfFetch } from "apiwire";\n',
    ],
  ]) {
    const got = customFetchConstructions(CLIENT_HEAD + fn + CLIENT_TAIL);
    assert.deepStrictEqual(got, [], form);
  }
});

// ---- One construction fact per construction, with its file and line --------

// An invented repository with a stub client package and the given source
// files ({ 'src/a.ts': '...' }), removed by the caller.
function constructionRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsx-ctor-'));
  const pkg = path.join(dir, 'node_modules', 'quillwire');
  fs.mkdirSync(pkg, { recursive: true });
  fs.writeFileSync(
    path.join(pkg, 'package.json'),
    JSON.stringify({ name: 'quillwire', version: '3.1.0', types: 'index.d.ts' }),
  );
  fs.writeFileSync(
    path.join(pkg, 'index.d.ts'),
    [
      'export type Fetcher = (input: Request, init?: RequestInit) => Promise<Response>;',
      'export interface ClientOptions { baseUrl?: string; fetch?: Fetcher; requestTimeout?: number; }',
      'export interface Client { GET(path: string): Promise<unknown>; }',
      'export default function createClient(options?: ClientOptions): Client;',
      '',
    ].join('\n'),
  );
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'larkspur-app', dependencies: { quillwire: '3.1.0' } }),
  );
  for (const [rel, src] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), src);
  }
  return dir;
}

const BOUNDED_FETCH_FILES = {
  'src/clients.ts':
    'const LARK_MS = 7_500;\n' +
    'export function larkFetch(input: Request): Promise<Response> {\n' +
    '  return fetch(input, { signal: AbortSignal.timeout(LARK_MS) });\n' +
    '}\n',
  'src/handler.ts':
    'import createClient from "quillwire";\n' +
    'import { larkFetch } from "./clients";\n' +
    'export const lark = createClient({ baseUrl: "/lark", fetch: larkFetch });\n' +
    'export async function listNests() {\n' +
    '  return lark.GET("/nests");\n' +
    '}\n',
};

test('a listed file keeps the timeout of a fetch function from an unlisted import', () => {
  const dir = constructionRepo(BOUNDED_FETCH_FILES);
  const want = {
    type: 'quillwire.Client',
    fields: [],
    timeout_via: [{ file: 'src/clients.ts', line: 2, symbol: 'fetch' }],
    file: 'src/handler.ts',
    line: 3,
  };
  const handlerFacts = (listedFiles) => {
    const list = writeFileList(listedFiles);
    try {
      const { sites, cfg } = retrieveFrom(dir, '--file-list', list.file);
      // Sites are still emitted for the listed files only.
      for (const s of sites) assert.ok(listedFiles.includes(s.file_path), s.file_path);
      return cfg.constructions.filter((c) => c.file === 'src/handler.ts');
    } finally {
      fs.rmSync(list.dir, { recursive: true, force: true });
    }
  };
  try {
    const narrowed = handlerFacts(['src/handler.ts']);
    assert.deepStrictEqual(narrowed, [want]);
    assert.deepStrictEqual(handlerFacts(['src/handler.ts', 'src/clients.ts']), narrowed);
    // And the same as a run over the whole tree.
    const { cfg } = retrieveFrom(dir);
    assert.deepStrictEqual(cfg.constructions, [want]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('two constructions of one type in two files are two facts', () => {
  const dir = constructionRepo({
    'src/nests.ts':
      'import createClient from "quillwire";\n' +
      '\n' +
      'export const nests = createClient({ requestTimeout: 4_000 });\n',
    'src/perches.ts':
      'import createClient from "quillwire";\n' +
      'export const perches = createClient({ baseUrl: "/perches", requestTimeout: 9_000 });\n',
  });
  try {
    const { cfg } = retrieveFrom(dir);
    const byFile = [...cfg.constructions].sort((a, b) => a.file.localeCompare(b.file));
    assert.deepStrictEqual(byFile, [
      { type: 'quillwire.Client', fields: ['requestTimeout'], file: 'src/nests.ts', line: 3 },
      { type: 'quillwire.Client', fields: ['requestTimeout'], file: 'src/perches.ts', line: 2 },
    ]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
