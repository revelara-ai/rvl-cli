#!/usr/bin/env node
// tsindex -- TypeScript retriever helper for rvl.
//
// Retrieval mode: emit the SOURCE that bears on a call site, never a verdict.
// This is the TypeScript sibling of helpers/goindex and helpers/pyindex. It
// emits the SAME versioned packet stream rvl consumes, for TypeScript
// source instead of Go/Python.
//
// The split this enforces
//
//   Per-language work is RETRIEVAL: mechanical, semantically neutral, no
//   reliability opinion. "Here is the call site." "Here is the client this
//   receiver was constructed from." That is compiler-frontend work. Nothing
//   here decides whether a call is bounded, retried, or safe. It only reports
//   what exists and where, and how confident the resolution was.
//
// Engine: the official TypeScript compiler API (`typescript` npm package) and
// its TypeChecker. Unlike Python, TypeScript ships a real type system, so we
// lean on it: a receiver's type is resolved through the checker rather than
// guessed from imports. The tradeoff is a Node runtime in the toolchain (the
// helper is a `.js` run under `node`, discovered by rvl the same way
// pyindex.py is discovered and run under `python3`). We deliberately use the
// stable `typescript` compiler API rather than the pre-release native port.
//
// callers/callees are empty in v1: this helper reports per-site evidence and
// in-scope construction, not a cross-module call graph. The keys are emitted
// (as empty arrays) so the packet shape is stable and a later version can fill
// them without a schema bump.

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// The `typescript` package is this helper's PREREQUISITE, not part of it: the
// script is embedded in the rvl binary and extracted to
// ~/.revelara/helpers/<version>/, and the compiler is 9 MB that would have to
// be carried for every target. rvl points NODE_PATH at the
// scanned repository, so a project with its own `node_modules` needs nothing;
// anything else gets ONE command rather than a raw module-resolution stack.
// rvl names the directory that command installs into (RVL_TS_INSTALL_DIR):
// one that outlives this versioned copy of the script, and is on NODE_PATH.
//
// Exit 4 is rvl's HELPER_EXIT_PREREQ_MISSING: "not set up yet", which
// degrades this language and scans the rest of the repo, as distinct from
// "broken" (which asks the reader to file a bug).
// The version is PINNED, and the pin is load-bearing: npm's `typescript` now
// resolves to the 7.x native port, whose JS surface has no `ts.sys` and no
// `createProgram`. Suggesting a bare `npm install typescript` would hand the
// reader a package that fails differently.
const TS_REQUIREMENT = '^5.9.3';

function missingTypeScript(detail) {
  process.stderr.write(
    'tsindex: ' + detail + '\n' +
    '  (searched from ' + __dirname + ', NODE_PATH=' + (process.env.NODE_PATH || '') + ')\n' +
    'tsindex: install a compatible compiler with: npm install --no-audit --no-fund --prefix ' +
    (process.env.RVL_TS_INSTALL_DIR || __dirname) + ' "typescript@' + TS_REQUIREMENT + '"\n'
  );
  process.exit(4);
}

let ts;
try {
  ts = require('typescript');
} catch (e) {
  missingTypeScript('the `typescript` package is not installed where node can find it');
}
// Checked by CAPABILITY rather than by version string: rvl points NODE_PATH
// at the repository being scanned, so the compiler that answers here is
// whatever that project depends on, and "does it expose the API we drive"
// survives a version scheme changing under us. Without this the 7.x port
// crashes mid-run with a raw module stack, which reads as a broken scanner
// rather than a machine that needs one command.
if (!ts || typeof ts.createProgram !== 'function' || !ts.sys) {
  missingTypeScript(
    'the `typescript` package found (version ' + ((ts && ts.version) || 'unknown') +
    ') does not expose the compiler API this helper drives'
  );
}

// PACKET_SCHEMA is the version of the emitted packet contract. rvl absorbs
// helper churn behind this number: a consumer that does not know a version
// refuses the stream rather than guessing at its shape. It MUST agree with
// goindex's PacketSchema, pyindex's PACKET_SCHEMA, and rvl_core::PACKET_SCHEMA.
//
// v2 adds const_args (constant-valued arguments at the call site) and
// macro_expansion (always false for TypeScript, which has no macros;
// mechanical for C/C++). v2 is a strict superset of v1.
const PACKET_SCHEMA = 2;

// contentVersion is the second line of the --packet-schema reply: which
// tsindex this is. The schema integer says what SHAPE the stream has. It does
// not move when the helper learns a new client surface, so a week-old tsindex
// and today's answer the same "2" and scan differently. This is the first 12
// hex digits of the sha256 of this file. rvl computes the same value for the
// copy it ships and warns when the helper it found is a different one.
function contentVersion() {
  return crypto
    .createHash('sha256')
    .update(fs.readFileSync(__filename))
    .digest('hex')
    .slice(0, 12);
}

// Byte cap per emitted snippet, mirroring goindex's maxSnippetBytes and
// pyindex's MAX_SNIPPET_BYTES. A pathologically long function body should not
// blow up a packet line.
const MAX_SNIPPET_BYTES = 2400;

// Construction snippets to include per site (mirrors goindex maxCtorsEmitted).
const MAX_CTORS_EMITTED = 2;

// ---------------------------------------------------------------------------
// Client-detection heuristic.
//
// TypeScript is typed, so the primary signal is the RESOLVED RECEIVER TYPE: a
// call whose receiver resolves to a concrete named type from an external npm
// package is a client call and is emitted regardless of the method name. That
// is the strong, high-confidence path (`pool.query`, `axios.get`, `redis.get`
// all resolve even though `query`/`get` are otherwise ambiguous verbs).
//
// But TypeScript is also gradually typed: receivers land as `any`/`unknown`,
// come from untyped modules, or resolve only to a built-in lib type. For those
// we fall back to the same method-name allowlist pyindex uses, split by how
// likely the name is to be an ordinary container/string method:
//
//   STRONG_IO_METHODS -- verbs almost never found on Array/Map/Promise/string
//     (execute, request, fetchall, ...). Emitted whether or not the receiver
//     resolved: an `cur.execute(sql)` on an `any` cursor is still a real DB
//     call site, it just lands at low confidence.
//
//   WEAK_IO_METHODS -- verbs that collide with builtins (`Map.get`, `Set.delete`,
//     `arr.fetch`... `get`, `send`, `query`, `delete`, `read`, `write`, ...).
//     Emitted ONLY when the receiver resolves to an external client, so
//     `redis.get(k)` survives but `someMap.get(k)` is dropped as noise.
//
// NOISE_METHODS are suppressed even on a resolved external client: chainable /
// event / container methods (`.then`, `.map`, `.on`, `.toString`, ...) that a
// real client object also carries but are not I/O calls.
//
// Everything else -- `items.push(x)`, `s.trim()`, `obj.toString()` -- has a
// method name in neither allowlist and an unresolved-or-builtin receiver, and
// is never emitted. A deliberately conservative, documented allowlist.
// ---------------------------------------------------------------------------

const STRONG_IO_METHODS = new Set([
  // DB drivers / cursors / ORMs
  'execute', 'executemany', 'fetchone', 'fetchall', 'fetchmany',
  // HTTP verbs that are almost never container methods
  'request', 'post', 'put', 'patch', 'head', 'options',
  // messaging / rpc
  'publish', 'subscribe',
  // sockets
  'sendall', 'recv', 'recvfrom',
]);

const WEAK_IO_METHODS = new Set([
  // ambiguous with builtin containers/strings -- require a resolved receiver
  'get', 'send', 'connect', 'call', 'run', 'query', 'invoke',
  'read', 'write', 'delete', 'fetch', 'exec', 'do',
]);

// ---------------------------------------------------------------------------
// G3 background-job registration surfaces.
//
// Schedulers, cron registrations, dispatchers, and worker handler
// registrations ride the SAME packet stream, marked
// site_kind="background_job". Like the I/O-method allowlists this is a
// RETRIEVAL selection table, not a judgment: it picks which sites to mark;
// whether a registration needs a bound is spec knowledge downstream
// (ApiSpec.site_kinds). Detection is TYPE-driven through the checker — the
// receiver (or constructed class) must resolve into the framework's npm
// package — so an untyped lookalike is never guessed at (abstain-by-omission).
// ---------------------------------------------------------------------------

// Method calls that register/dispatch background work, keyed on the resolved
// `<pkg>.<Type>` client type. `type: null` accepts any type from the package
// (typings vary across cron libraries; the package identity is the signal).
const JOB_REGISTRATIONS = [
  { pkg: 'bullmq', type: 'Queue', methods: new Set(['add', 'addBulk']) },
  { pkg: 'agenda', type: null, methods: new Set(['define', 'every', 'schedule']) },
  { pkg: 'node-cron', type: null, methods: new Set(['schedule']) },
];

// Constructions that ARE registrations: `new Worker(name, processor)` hands
// bullmq the handler, so the new-expression is the registration site.
const JOB_CTOR_TYPES = [{ pkg: 'bullmq', type: 'Worker' }];

// clientPackage splits the package off a client type: `bullmq` from
// `bullmq.Queue`, and `express` from the bare `express` a syntactically
// resolved module object carries. The framework tables below key
// on the PACKAGE, so both spellings have to reach them.
function clientPackage(clientType) {
  if (!clientType) return '';
  const i = clientType.lastIndexOf('.');
  return i < 0 ? clientType : clientType.slice(0, i);
}

// isJobRegistration reports whether a RESOLVED client method call registers
// background work: `<pkg>.<Type>` must match an entry's package (and type,
// when the entry pins one) and the method its set. An entry with `type: null`
// also accepts the bare package, since the package identity is its signal.
function isJobRegistration(clientType, method) {
  for (const entry of JOB_REGISTRATIONS) {
    if (!entry.methods.has(method)) continue;
    if (entry.type === null) {
      if (clientType === entry.pkg || clientType.startsWith(entry.pkg + '.')) return true;
    } else if (clientType === entry.pkg + '.' + entry.type) {
      return true;
    }
  }
  return false;
}

// isJobCtor reports whether a resolved constructed type is a handler
// registration (see JOB_CTOR_TYPES).
function isJobCtor(clientType) {
  return JOB_CTOR_TYPES.some((e) => clientType === e.pkg + '.' + e.type);
}

// ---------------------------------------------------------------------------
// Unsized-construction inventory.
//
// A connection pool or a cache was built here. One packet per construction,
// on the SAME stream, stamped site_kind: "unsized_construction". The
// retrieval/judgment split holds: the packet lists the constructor's options
// as OBSERVED, and a construction-bound spec downstream says which of them is
// a bound and which values of it mean "no limit". So a bounded construction
// is still a packet: one that lists its bound.
//
// TypeScript has no keyword arguments; these constructors take an options
// object, and each property written in it is reported under its own name
// (`max`), the way pyindex reports a keyword. A constant is reported as a
// value. Anything else (max: settings.poolSize) is reported with how: "name"
// -- its source text, never a resolved value.
//
// Detection is TYPE-RESOLVED: the constructed class must resolve to a table
// entry. A local class that only looks like one is skipped.
// ---------------------------------------------------------------------------

// Mirrors rvl_core::SITE_KIND_UNSIZED.
const SITE_KIND_UNSIZED = 'unsized_construction';

// Constructed `<pkg>.<Type>` -> class. Like the I/O-method allowlists this
// selects WHICH sites to surface, never what they mean.
const BOUND_CONSTRUCTORS = new Map([
  ['pg.Pool', 'pool'],
  ['lru-cache.LRUCache', 'cache'],
]);

// Packages whose default export IS a table entry. On an uninstalled tree a
// default import has only its local name (`import LRU from 'lru-cache'`
// resolves to `lru-cache.LRU`), so the package names the class and the key
// stays the one the checker gives.
const BOUND_DEFAULT_EXPORTS = new Map([['lru-cache', 'lru-cache.LRUCache']]);

// boundConstructorType returns the table key a `new` expression's class
// resolves to, with its resolution, or null when it is not in the table.
function boundConstructorType(node, checker, program) {
  const callee = node.expression;
  if (!callee) return null;
  // Resolved on the new-expression, not the callee: syntax then names the
  // class through a namespace import too (`new pg.Pool()` -> pg.Pool).
  const res = resolveClientType(node, checker, program);
  if (!res.resolved) return null;
  if (BOUND_CONSTRUCTORS.has(res.clientType)) return res;
  if (res.tier !== 'medium' || !ts.isIdentifier(callee)) return null;
  const target = aliasTarget(symbolAt(callee, checker), checker);
  const bind = target && target.bind;
  if (!bind || bind.kind !== 'default') return null;
  const clientType = BOUND_DEFAULT_EXPORTS.get(bind.pkg);
  return clientType ? { ...res, clientType } : null;
}

// boundObservation reports one option as an observation: a value when it is
// a constant, a NAME (its source text) when it is not.
function boundObservation(index, name, node, checker) {
  const lit = literalText(node);
  if (lit !== null) return { index, name, value: lit, how: 'literal' };
  const named = namedConstantText(node, checker);
  if (named !== null) return { index, name, value: named, how: 'named_constant' };
  return { index, name, value: cap(node.getText()), how: 'name' };
}

// isNumberTyped reports whether the checker types an expression as a number:
// the bare-number form of a limit (`new LRU(n)`), as opposed to an options
// object held in a variable.
function isNumberTyped(node, checker) {
  try {
    return !!(checker.getTypeAtLocation(node).flags & ts.TypeFlags.NumberLike);
  } catch (_e) {
    return false;
  }
}

// boundConstArgs lists what a construction's arguments say, after the
// bound_class entry. Options that are not written out (a spread, a computed
// key, an options object built somewhere else) cannot be listed, so they are
// named in one bound_opaque entry: a bound may be among them.
function boundConstArgs(cls, node, checker) {
  const out = [{ index: 0, name: 'bound_class', value: cls, how: 'aggregate' }];
  const opaque = [];
  const args = node.arguments || [];
  for (let i = 0; i < args.length; i++) {
    const arg = ts.isParenthesizedExpression(args[i]) ? args[i].expression : args[i];
    if (ts.isSpreadElement(arg)) {
      opaque.push(arg.getText());
    } else if (ts.isObjectLiteralExpression(arg)) {
      for (const p of arg.properties) {
        const written = !ts.isSpreadAssignment(p) && !(p.name && ts.isComputedPropertyName(p.name));
        const name = written ? propertyName(p) : '';
        if (!name) {
          opaque.push(p.getText());
        } else if (ts.isPropertyAssignment(p)) {
          out.push(boundObservation(i, name, p.initializer, checker));
        } else if (ts.isShorthandPropertyAssignment(p)) {
          out.push(boundObservation(i, name, p.name, checker));
        } else {
          // A method or an accessor: the option is set, to nothing constant.
          out.push({ index: i, name, value: cap(p.getText()), how: 'name' });
        }
      }
    } else {
      const seen = boundObservation(i, 'arg' + i, arg, checker);
      if (seen.how !== 'name' || isNumberTyped(arg, checker)) out.push(seen);
      else opaque.push(arg.getText());
    }
  }
  if (opaque.length) {
    out.push({ index: 0, name: 'bound_opaque', value: cap(opaque.join(', ')), how: 'aggregate' });
  }
  return out;
}

// G2 server-entry detection.
//
// Server-entry sites (HTTP handler registrations, route definitions,
// middleware attachments) ride the SAME packet stream, distinguished by the
// additive `site_kind` field. Detection is deliberately conservative and
// TYPED: a registration is emitted only when the receiver RESOLVES to a type
// from a known server framework package (express, fastify), or a route
// decorator's identifier resolves to @nestjs/common. An unresolved
// `app.get(...)` could as easily be an HTTP client, so it abstains from this
// lane (and falls through to the ordinary G1 rules).
// ---------------------------------------------------------------------------

// Mirrors rvl_core::SITE_KIND_SERVER_ENTRY.
const SITE_KIND_SERVER_ENTRY = 'server_entry';

// npm packages whose resolved types are server frameworks.
const SERVER_PACKAGES = new Set(['express', 'fastify']);

// Route-registration verbs on a server framework receiver (lowercased).
const SERVER_ROUTE_METHODS = new Set([
  'get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'all', 'route',
]);

// Middleware-chain attachment verbs on a server framework receiver
// (lowercased; `register`/`addhook` are fastify's plugin/hook surface).
const SERVER_MIDDLEWARE_METHODS = new Set(['use', 'register', 'addhook']);

// NestJS route decorators, matched by name AND by the identifier resolving to
// @nestjs/common (a local helper named Get never matches).
const NEST_ROUTE_DECORATORS = new Set([
  'Get', 'Post', 'Put', 'Delete', 'Patch', 'Options', 'Head', 'All',
]);

// isServerFrameworkType reports whether a resolved `<pkg>.<Type>` client type
// belongs to a known server framework package.
function isServerFrameworkType(clientType) {
  return SERVER_PACKAGES.has(clientPackage(clientType));
}

const NOISE_METHODS = new Set([
  // chainable / promise
  'then', 'catch', 'finally',
  // object / string
  'toString', 'valueOf', 'hasOwnProperty',
  // event emitter
  'on', 'once', 'off', 'emit', 'addListener', 'removeListener',
  // array-ish
  'map', 'filter', 'forEach', 'reduce', 'push', 'pop', 'slice', 'concat',
]);

// ---------------------------------------------------------------------------
// Repo-level config retrieval (the `repo_config` packet).
//
// A DI-injected pool/DataSource carries its `query_timeout` in a central module,
// nowhere near the call sites that use it, so per-site retrieval can never reach
// it. Mirroring goindex's RepoConfig, we emit ONE repo-scoped record per run
// listing DB/HTTP client CONSTRUCTIONS that set a timeout-ish config field. This
// is RETRIEVAL ONLY: we report the observed fact (which type set which timeout
// fields), never whether that field actually bounds anything -- that judgement
// is the spec author's, downstream.
//
// TIMEOUT_FIELD_SUBSTRINGS is matched case-insensitively as a SUBSTRING against
// each construction-literal property name. `timeout`/`deadline` subsume most of
// the list; the explicit long names (`maxQueryExecutionTime`, ...) cover the few
// that carry no `timeout`/`deadline` substring. The ORIGINAL property name is
// what we record, not the matched substring.
// ---------------------------------------------------------------------------

const TIMEOUT_FIELD_SUBSTRINGS = [
  'query_timeout', 'statement_timeout', 'statementtimeout',
  'maxqueryexecutiontime', 'connectiontimeoutmillis', 'connecttimeout',
  'commandtimeout', 'requesttimeout', 'idletimeoutmillis', 'sockettimeout',
  'timeout', 'deadline',
];

// Factory calls whose first object-literal argument configures a constructed
// client, so `axios.create({timeout})`, `got.extend({timeout})`,
// `createPool({...})`, `mysql.createPool({...})` are covered alongside
// `new Pool({...})`. Matched on the last name of the callee.
const FACTORY_CALL_NAMES = new Set([
  'create', 'extend', 'createPool', 'createConnection', 'createClient',
]);

function isTimeoutish(name) {
  if (!name) return false;
  const lc = name.toLowerCase();
  return TIMEOUT_FIELD_SUBSTRINGS.some((s) => lc.includes(s));
}

// propertyName returns the source name of an object-literal member, for both
// `{ query_timeout: X }` (PropertyAssignment) and `{ timeout }` (shorthand).
function propertyName(p) {
  if (!p.name) return '';
  if (ts.isStringLiteral(p.name)) return p.name.text;
  if (typeof p.name.getText === 'function') return p.name.getText();
  return '';
}

// collectTimeoutFields scans an object literal for timeout-ish property names,
// descending ONE level into nested object literals (TypeORM's `extra`, a
// dialect's `pool`, ...). `depth` guards that single level. Found names are
// added to `out` (a Set, so duplicates across a literal collapse).
function collectTimeoutFields(objLiteral, depth, out) {
  if (!objLiteral || !ts.isObjectLiteralExpression(objLiteral)) return;
  for (const p of objLiteral.properties) {
    const name = propertyName(p);
    if (name && isTimeoutish(name)) out.add(name);
    if (
      depth < 1 &&
      ts.isPropertyAssignment(p) &&
      p.initializer &&
      ts.isObjectLiteralExpression(p.initializer)
    ) {
      collectTimeoutFields(p.initializer, depth + 1, out);
    }
  }
}

// firstObjectArg returns the first argument of a new/call expression when it is
// an object literal (the config literal), else null.
function firstObjectArg(node) {
  const args = node.arguments;
  if (!args || args.length === 0) return null;
  return ts.isObjectLiteralExpression(args[0]) ? args[0] : null;
}

// A config property can bound every request without naming a timeout: a
// client's `fetch: boundedFetch`, where the function wraps each request in
// `AbortSignal.timeout(ms)`. requestTimeoutVia reads the function a property
// names, ONE hop: a function declaration or a `const` bound to an arrow
// function or function expression, declared in a repository file the program
// loaded (a dependency's function is never read), or a function written
// inline. It returns, for each
// property whose function passes a timeout signal to a request, `{file, line,
// symbol: <property name>}` locating that function.
function requestTimeoutVia(objLiteral, checker, isLoaded, relPathOf) {
  const out = [];
  if (!objLiteral || !ts.isObjectLiteralExpression(objLiteral)) return out;
  for (const p of objLiteral.properties) {
    let fn = null;
    if (ts.isPropertyAssignment(p)) {
      fn = functionOf(p.initializer, checker, false);
    } else if (ts.isShorthandPropertyAssignment(p)) {
      fn = functionOf(p.name, checker, true);
    }
    if (!fn || !isLoaded(fn.getSourceFile()) || !passesTimeoutSignal(fn, checker)) continue;
    const sf = fn.getSourceFile();
    const { line } = sf.getLineAndCharacterOfPosition(fn.getStart());
    out.push({ file: relPathOf(sf.fileName), line: line + 1, symbol: propertyName(p) });
  }
  return out;
}

// functionOf resolves a property value to the function it names: an inline
// arrow/function expression, or an identifier declared as a function or as a
// `const` holding one (through an import alias). `shorthand` reads the value
// symbol of `{ fetch }`. Null for anything else.
function functionOf(expr, checker, shorthand) {
  if (!expr) return null;
  if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) return expr;
  if (!ts.isIdentifier(expr)) return null;
  let sym;
  try {
    sym = shorthand
      ? checker.getShorthandAssignmentValueSymbol(expr.parent)
      : checker.getSymbolAtLocation(expr);
    if (sym && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  } catch (_e) {
    return null;
  }
  const decl = sym && (sym.valueDeclaration || (sym.declarations && sym.declarations[0]));
  if (!decl) return null;
  if (ts.isFunctionDeclaration(decl) && decl.body) return decl;
  if (
    ts.isVariableDeclaration(decl) &&
    decl.initializer &&
    (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer)) &&
    ts.isVariableDeclarationList(decl.parent) &&
    decl.parent.flags & ts.NodeFlags.Const
  ) {
    return decl.initializer;
  }
  return null;
}

// passesTimeoutSignal reports whether a function's body gives a request a
// signal that times out: an object literal argument of a call or `new` whose
// `signal` is `AbortSignal.timeout(...)`, `AbortSignal.any([...])` holding
// one, or a `const` declared in the body holding either. A timeout signal
// that is built and never passed as a request's `signal` does not count.
function passesTimeoutSignal(fn, checker) {
  let found = false;
  const visit = (node) => {
    if (found) return;
    if ((ts.isCallExpression(node) || ts.isNewExpression(node)) && node.arguments) {
      for (const arg of node.arguments) {
        if (!ts.isObjectLiteralExpression(arg)) continue;
        for (const p of arg.properties) {
          if (propertyName(p) !== 'signal') continue;
          const value = ts.isPropertyAssignment(p)
            ? p.initializer
            : ts.isShorthandPropertyAssignment(p)
              ? localConstValue(p.name, fn, checker, true)
              : null;
          if (isTimeoutSignal(value) || isTimeoutSignal(localConstValue(value, fn, checker, false))) {
            found = true;
            return;
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  if (fn.body) visit(fn.body);
  return found;
}

// localConstValue returns the initializer of the `const` an identifier names
// when that const is declared inside `fn`, else null.
function localConstValue(id, fn, checker, shorthand) {
  if (!id || !ts.isIdentifier(id)) return null;
  let sym;
  try {
    sym = shorthand ? checker.getShorthandAssignmentValueSymbol(id.parent) : checker.getSymbolAtLocation(id);
  } catch (_e) {
    return null;
  }
  const decl = sym && sym.valueDeclaration;
  if (
    !decl ||
    !ts.isVariableDeclaration(decl) ||
    !decl.initializer ||
    !ts.isVariableDeclarationList(decl.parent) ||
    !(decl.parent.flags & ts.NodeFlags.Const) ||
    decl.pos < fn.pos ||
    decl.end > fn.end
  ) {
    return null;
  }
  return decl.initializer;
}

// isTimeoutSignal: `AbortSignal.timeout(...)`, or `AbortSignal.any([...])`
// with one among its elements.
function isTimeoutSignal(expr) {
  if (!expr || !ts.isCallExpression(expr)) return false;
  const callee = expr.expression;
  if (
    !ts.isPropertyAccessExpression(callee) ||
    !ts.isIdentifier(callee.expression) ||
    callee.expression.text !== 'AbortSignal'
  ) {
    return false;
  }
  if (callee.name.text === 'timeout') return true;
  if (callee.name.text !== 'any') return false;
  const list = expr.arguments[0];
  return !!list && ts.isArrayLiteralExpression(list) && list.elements.some(isTimeoutSignal);
}

// isFactoryCall reports whether a CallExpression is a known client factory
// (`axios.create`, `got.extend`, `createPool`, ...), keyed on the callee's last
// name so both `createPool(...)` and `mysql.createPool(...)` qualify.
function isFactoryCall(node) {
  const callee = node.expression;
  let name = '';
  if (ts.isIdentifier(callee)) name = callee.text;
  else if (ts.isPropertyAccessExpression(callee)) name = callee.name.text;
  return FACTORY_CALL_NAMES.has(name);
}

// constructedType resolves the type a construction produces to `<pkg>.<Type>`,
// reusing the same package-identity resolver the site packets use (so pnpm's
// `.pnpm/` path layer is already collapsed by packageFromDeclPath's lastIndexOf
// on `/node_modules/`). Falls back to the constructor/factory identifier text
// (`DataSource`, `Pool`, `axios.create`) when the type cannot be attributed to
// an external package.
function constructedType(node, checker, program) {
  const { clientType, resolved } = resolveClientType(node, checker, program);
  // Guard against a degenerate pnpm path with no inner node_modules leaking a
  // `.pnpm` pseudo-package into the type; normal pnpm layouts resolve cleanly.
  if (resolved && clientType && !clientType.startsWith('.pnpm')) {
    return clientType;
  }
  const callee = node.expression;
  return callee && typeof callee.getText === 'function' ? callee.getText() : '';
}

function cap(text) {
  if (text == null) return '';
  if (text.length > MAX_SNIPPET_BYTES) {
    return text.slice(0, MAX_SNIPPET_BYTES) + '\n// ... truncated';
  }
  return text;
}

// ---------------------------------------------------------------------------
// Package-identity inference.
//
// A resolved type's declaration usually lives in a `.d.ts` under
// `node_modules/<pkg>/`. We map that back to the npm package: `pg` for
// `node_modules/pg/lib/index.d.ts`, `@scope/name` for a scoped package. The
// package's own `package.json` gives a version, emitted as `client_version`.
// ---------------------------------------------------------------------------

// packageFromDeclPath extracts the npm package name (and its dir) from a
// declaration file path that lives under node_modules. Handles scoped packages
// (@scope/name). Returns null when the path is not under node_modules.
function packageFromDeclPath(fileName) {
  const norm = fileName.replace(/\\/g, '/');
  const marker = '/node_modules/';
  const idx = norm.lastIndexOf(marker);
  if (idx < 0) return null;
  const after = norm.slice(idx + marker.length);
  const parts = after.split('/');
  if (parts.length === 0 || !parts[0]) return null;
  let pkg;
  let dir;
  if (parts[0].startsWith('@')) {
    if (parts.length < 2) return null;
    pkg = parts[0] + '/' + parts[1];
    dir = norm.slice(0, idx + marker.length) + parts[0] + '/' + parts[1];
  } else {
    pkg = parts[0];
    dir = norm.slice(0, idx + marker.length) + parts[0];
  }
  return { pkg, dir };
}

// When a module has no nameable symbol, the checker falls back to spelling the
// type as the module's ABSOLUTE path (`"/abs/.../zod/v3/external"`, or the
// `typeof import("...")` form). That path is machine-local, and client_type is
// part of site_key (`file:line:client_type:method`) -- so letting it through
// makes the key depend on where the repo happens to sit on disk, and no
// published spec can ever match it. It is also a shape leak: reports carry
// client_type, and an absolute path exposes the caller's directory layout.
//
// Rewrite such a name to the package-relative module subpath, which names the
// same module identically on every host. Returns '' when no stable name can be
// derived, which the caller treats as unresolved: dropping the site is strictly
// better than emitting a machine-dependent key.
function stableTypeName(typeName, pkgInfo, declFileName) {
  if (!typeName) return '';
  const looksLikePath = typeName.includes('/') || typeName.includes('import(');
  if (!looksLikePath) return typeName;

  if (!pkgInfo || !pkgInfo.dir || !declFileName) return '';
  const dir = pkgInfo.dir.replace(/\\/g, '/').replace(/(?<!\/)\/+$/, '');
  const decl = declFileName.replace(/\\/g, '/');
  if (!decl.startsWith(dir + '/')) return '';

  // Package-relative, minus the declaration extension: `v3/external`.
  const sub = decl
    .slice(dir.length + 1)
    .replace(/\.d\.[cm]?ts$/, '')
    .replace(/\.[cm]?tsx?$/, '');
  return sub || '';
}

// Cache package.json version lookups by package dir.
const _versionCache = new Map();
function packageVersion(pkgDir) {
  if (_versionCache.has(pkgDir)) return _versionCache.get(pkgDir);
  let version = '';
  try {
    const raw = fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8');
    const meta = JSON.parse(raw);
    if (meta && typeof meta.version === 'string') version = meta.version;
  } catch (_e) {
    version = '';
  }
  _versionCache.set(pkgDir, version);
  return version;
}

// packageFromImport is the fallback when a resolved type's declaration is not
// under node_modules (path mappings, re-exports, a monorepo package). It walks
// the receiver's symbol back to the import that bound its root identifier and
// reads the bare module specifier. Weaker than the path signal but recovers a
// package name the compiler could not attribute to a node_modules directory.
function packageFromImport(symbol) {
  if (!symbol || !symbol.declarations) return null;
  for (const decl of symbol.declarations) {
    let node = decl;
    while (node && !ts.isSourceFile(node)) {
      if (
        ts.isImportSpecifier(node) ||
        ts.isImportClause(node) ||
        ts.isNamespaceImport(node)
      ) {
        // climb to the ImportDeclaration
        let imp = node;
        while (imp && !ts.isImportDeclaration(imp)) imp = imp.parent;
        if (imp && ts.isStringLiteral(imp.moduleSpecifier)) {
          const spec = imp.moduleSpecifier.text;
          if (spec && !spec.startsWith('.') && !spec.startsWith('/')) {
            // strip a subpath: `@scope/name/sub` -> `@scope/name`, `pkg/sub` -> `pkg`
            const parts = spec.split('/');
            const pkg = spec.startsWith('@')
              ? parts.slice(0, 2).join('/')
              : parts[0];
            return { pkg };
          }
        }
      }
      node = node.parent;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Syntactic package attribution: resolution WITHOUT an installed node_modules.
//
// The TypeChecker needs the package on disk. A SPEC KEY does not.
//
//     import { Pool } from 'pg';          //          -> package `pg`
//     const pool = new Pool({ ... });     // pool     -> pg.Pool
//     constructor(private db: Pool) {}    // this.db  -> pg.Pool
//     import axios from 'axios';          // axios    -> axios
//
// The fourth cannot -- a module object's type name (`AxiosStatic`) is declared
// inside the package -- so it falls back to the bare import path, which names
// the same thing at lower resolution and still classifies through
// `rvl_spec::client_family`.
//
// This runs ONLY after the checker has failed, so an installed tree behaves
// exactly as it did. Local symbol lookup still goes through the checker: what
// is missing is node_modules, not the program, so `getSymbolAtLocation` finds
// locals, parameters and class members as usual.
// ---------------------------------------------------------------------------

// Node's own modules are the module system's default lib, the analogue of the
// TypeScript lib types `resolveClientType` already refuses: `node:fs` is not
// an npm package and no package identity can be claimed for it. Read from the
// runtime rather than hardcoded, so the list cannot drift.
const NODE_BUILTINS = new Set(require('module').builtinModules);

// tsconfig `compilerOptions.paths` patterns for THIS run. A path alias points
// at a workspace directory, so attributing `@app/db` to a package named
// `@app/db` would invent one. Reset per run (runRetrieve), because the test
// harness drives several roots in one process.
//
// Read off the built program's options AND every tsconfig.json under the root
// (see workspacePathAliases): monorepos declare `paths` per workspace, and the
// root tsconfig -- the only one the program is built from -- often has none.
// `extends` is followed in both, by parseJsonConfigFileContent.
let _pathAliases = [];
// Specifiers this run declined to attribute, for the abstain: path aliases the
// chase could not follow into source, and wildcard re-exports of a package.
let _unmappableSpecifiers = new Set();
// Specifiers this run DID attribute to a package. The two together are what
// says whether syntax could see anything at all.
let _mappedSpecifiers = new Set();

function resetSyntacticState(options, root) {
  const aliases = new Set(options && options.paths ? Object.keys(options.paths) : []);
  if (root) for (const a of workspacePathAliases(root)) aliases.add(a);
  _pathAliases = [...aliases];
  _unmappableSpecifiers = new Set();
  _mappedSpecifiers = new Set();
}

// Directories neither workspace walk descends into: installed and vendored
// trees, VCS state and build output.
const WORKSPACE_WALK_SKIP = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', 'target', 'vendor',
]);

// workspacePathAliases collects the `paths` patterns of every tsconfig.json
// under root, to the same depth and with the same skips as
// missingDependencyTrees. Only the OPTIONS are wanted, so the host lists no
// files: parsing must not glob a workspace's whole `include` for each config.
function workspacePathAliases(root) {
  const host = Object.assign({}, ts.sys, { readDirectory: () => [] });
  const skip = WORKSPACE_WALK_SKIP;
  const out = [];
  const walk = (dir, depth) => {
    if (depth > 4) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    if (entries.some((e) => e.isFile() && e.name === 'tsconfig.json')) {
      const cfg = ts.readConfigFile(path.join(dir, 'tsconfig.json'), ts.sys.readFile);
      if (cfg.config) {
        const parsed = ts.parseJsonConfigFileContent(cfg.config, host, dir);
        out.push(...Object.keys(parsed.options.paths || {}));
      }
    }
    for (const e of entries) {
      if (e.isDirectory() && !skip.has(e.name)) walk(path.join(dir, e.name), depth + 1);
    }
  };
  walk(root, 0);
  return out;
}

// A tsconfig path pattern holds at most one `*`, per the TypeScript contract.
function matchesPathAlias(spec) {
  for (const pat of _pathAliases) {
    const star = pat.indexOf('*');
    if (star < 0) {
      if (spec === pat) return true;
      continue;
    }
    const head = pat.slice(0, star);
    const tail = pat.slice(star + 1);
    if (
      spec.length >= head.length + tail.length &&
      spec.startsWith(head) &&
      spec.endsWith(tail)
    ) {
      return true;
    }
  }
  return false;
}

// externalPackageOf maps a module specifier to the npm package it names, or
// null when it names something else: a relative/absolute path, a Node builtin,
// a `#` subpath import, or a tsconfig path alias. Subpaths are stripped the
// same way `packageFromImport` strips them, so the two agree on the key.
//
// It also RECORDS each package it attributes, deliberately: every specifier
// syntax considers passes through here exactly once per use, so this is the
// one place that can say whether the run attributed anything at all -- which
// is what the abstain in main() turns on. A path alias is NOT recorded as
// unmappable here: it may land on in-repo source that aliasTarget can follow,
// so only a chase that fails (noteUnfollowable) records it.
function externalPackageOf(spec) {
  if (!spec) return null;
  if (spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('#')) return null;
  const bare = spec.startsWith('node:') ? spec.slice('node:'.length) : spec;
  if (NODE_BUILTINS.has(bare) || NODE_BUILTINS.has(bare.split('/')[0])) return null;
  if (matchesPathAlias(spec)) return null;
  const parts = spec.split('/');
  let pkg;
  if (spec.startsWith('@')) {
    if (parts.length < 2) return null;
    pkg = parts[0] + '/' + parts[1];
  } else {
    pkg = parts[0];
  }
  if (!pkg) return null;
  _mappedSpecifiers.add(pkg);
  return pkg;
}

// importBindingOf reports how a symbol was bound by an import -- or a
// re-export (`export { Pool as PgPool } from 'pg'`) -- of an external package:
// `{pkg, name, kind}` with kind `named` | `default` | `namespace`. `name` is
// the EXPORTED name for a named binding (`{ Pool as P }` is still `Pool`,
// which is what the checker would have reported) and the local name
// otherwise, because a default export's own name is not written anywhere else.
function importBindingOf(sym) {
  if (!sym || !sym.declarations) return null;
  for (const decl of sym.declarations) {
    let kind = null;
    let name = '';
    if (ts.isImportSpecifier(decl) || ts.isExportSpecifier(decl)) {
      const exported = (decl.propertyName || decl.name).text;
      kind = exported === 'default' ? 'default' : 'named';
      name = kind === 'default' ? decl.name.text : exported;
    } else if (ts.isImportClause(decl)) {
      kind = 'default';
      name = decl.name ? decl.name.text : '';
    } else if (
      ts.isNamespaceImport(decl) ||
      ts.isNamespaceExport(decl) ||
      ts.isImportEqualsDeclaration(decl)
    ) {
      // `import fsx = require('fs-extra')` is the TS form of a CommonJS import.
      kind = 'namespace';
      name = decl.name.text;
    } else {
      continue;
    }
    const spec = moduleSpecifierOf(decl);
    const pkg = spec ? externalPackageOf(spec.text) : null;
    if (!pkg) continue;
    return { pkg, name, kind };
  }
  return null;
}

// moduleSpecifierOf is the string literal an import or re-export declaration
// names, or null (a local `export { x }`, or a non-module `import x = N.y`).
function moduleSpecifierOf(decl) {
  if (ts.isImportEqualsDeclaration(decl)) {
    const ref = decl.moduleReference;
    return ts.isExternalModuleReference(ref) && ts.isStringLiteral(ref.expression)
      ? ref.expression
      : null;
  }
  let n = decl;
  while (n && !ts.isImportDeclaration(n) && !ts.isExportDeclaration(n)) n = n.parent;
  return n && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier) ? n.moduleSpecifier : null;
}

// aliasTarget follows an import/export alias THROUGH THE REPO'S OWN MODULES:
// `import { pool } from './db'`, a barrel's
// `export { Pool as PgPool } from 'pg'`, `export default pool`. The checker
// resolves each hop whether or not node_modules exists, because these modules
// are in the program -- only the last hop, into the package, is missing.
//
// Returns `{bind}` when the chain ends at an external package's import or
// re-export, `{sym}` when it ends at a local declaration the caller can read
// (a variable, a parameter, an `export default <expr>`), and null when a hop
// cannot be followed, which noteUnfollowable records.
function aliasTarget(sym, checker) {
  let cur = sym;
  for (let hop = 0; cur && hop < 8; hop++) {
    const bind = importBindingOf(cur);
    if (bind) return { bind };
    if (!(cur.flags & ts.SymbolFlags.Alias)) return { sym: cur };
    let next;
    try {
      next = checker.getImmediateAliasedSymbol(cur);
    } catch (_e) {
      next = undefined;
    }
    if (!next || next === cur || !next.declarations || next.declarations.length === 0) {
      noteUnfollowable(cur, checker);
      return null;
    }
    cur = next;
  }
  return null;
}

// noteUnfollowable names what stopped a chase, when it is one of the two
// things only package CONTENTS could cross: a tsconfig path alias with no
// in-repo source behind it, or a local module whose `export * from '<pkg>'`
// might (or might not) be where the name comes from. Guessing the package in
// the second case would be right beside one `export *` and wrong beside two,
// so the receiver stays unattributed and the re-export is named instead.
function noteUnfollowable(sym, checker) {
  for (const decl of sym.declarations || []) {
    const spec = moduleSpecifierOf(decl);
    if (!spec) continue;
    if (matchesPathAlias(spec.text)) {
      _unmappableSpecifiers.add(spec.text);
    } else {
      const mod = symbolAt(spec, checker);
      for (const pkg of packageStarExports(mod && mod.valueDeclaration, checker, new Set())) {
        _unmappableSpecifiers.add(`export * from '${pkg}'`);
      }
    }
  }
}

// packageStarExports lists the external specifiers a local module re-exports
// with `export *`, following local `export * from './x'` chains.
function packageStarExports(sf, checker, seen) {
  if (!sf || !ts.isSourceFile(sf) || seen.has(sf)) return [];
  seen.add(sf);
  const out = [];
  for (const st of sf.statements) {
    if (!ts.isExportDeclaration(st) || st.exportClause) continue;
    if (!st.moduleSpecifier || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    const text = st.moduleSpecifier.text;
    if (text.startsWith('.') || text.startsWith('/')) {
      const mod = symbolAt(st.moduleSpecifier, checker);
      out.push(...packageStarExports(mod && mod.valueDeclaration, checker, seen));
    } else if (!NODE_BUILTINS.has(text.replace(/^node:/, ''))) {
      out.push(text);
    }
  }
  return out;
}

function symbolAt(node, checker) {
  try {
    return checker.getSymbolAtLocation(node);
  } catch (_e) {
    return undefined;
  }
}

// syntacticQualifiedName resolves a TYPE reference or a constructor expression
// -- `Pool`, `pg.Pool`, `Redis` -- to `<pkg>.<TypeName>`, following the root
// identifier's import binding. Returns '' when the root is not imported from an
// external package (a local class, an alias, an unresolvable name).
function syntacticQualifiedName(entity, checker) {
  const trail = [];
  let root = entity;
  for (;;) {
    if (ts.isQualifiedName(root)) {
      trail.unshift(root.right.text);
      root = root.left;
    } else if (ts.isPropertyAccessExpression(root)) {
      trail.unshift(root.name.text);
      root = root.expression;
    } else {
      break;
    }
  }
  if (!ts.isIdentifier(root)) return '';
  // `db.Pool` on a LOCAL namespace import names a re-export inside ./db, which
  // the checker can find even though the package it points at is missing.
  if (trail.length > 0) {
    const whole = aliasTarget(symbolAt(entity, checker), checker);
    if (whole && whole.bind && whole.bind.kind !== 'namespace') {
      return whole.bind.pkg + '.' + whole.bind.name;
    }
  }
  const target = aliasTarget(symbolAt(root, checker), checker);
  const bind = target && target.bind;
  if (!bind) return '';
  // `pg.Pool` through a namespace import: the package comes from the import,
  // the type name from what was written after it.
  if (trail.length > 0) return bind.pkg + '.' + trail.join('.');
  // A named import carries the exported name; a default import's local name IS
  // the only name the class has here, and by convention it is the class name
  // (`import Redis from 'ioredis'` -> ioredis.Redis).
  return bind.name ? bind.pkg + '.' + bind.name : '';
}

// The declaration a receiver resolves to, when it is one that can carry a type:
// a variable, a parameter (including a constructor parameter property), or a
// class property/signature.
function typedDeclarationOf(sym) {
  if (!sym || !sym.declarations) return null;
  for (const d of sym.declarations) {
    if (
      ts.isVariableDeclaration(d) ||
      ts.isParameter(d) ||
      ts.isPropertyDeclaration(d) ||
      ts.isPropertySignature(d)
    ) {
      return d;
    }
  }
  return null;
}

// syntacticClientType is the fallback resolver: `<pkg>.<Type>` when the source
// names the type, the bare `<pkg>` when only the module object is in hand, and
// '' when neither. `depth` bounds the chase -- through declarations, callee
// chains and property chains -- and also breaks the cycle a pair of
// mutually-initialised declarations would otherwise make.
function syntacticClientType(node, checker, depth) {
  if (!node || depth > 6) return '';
  if (ts.isParenthesizedExpression(node) || ts.isAwaitExpression(node)) {
    return syntacticClientType(node.expression, checker, depth);
  }
  if (ts.isNewExpression(node)) {
    return node.expression ? syntacticQualifiedName(node.expression, checker) : '';
  }
  if (ts.isCallExpression(node)) {
    // The RESULT of a call on a module object: `express()`, `axios.create()`,
    // `mysql.createPool()`, `express.Router()`. The returned type is declared
    // inside the package, so the package is what syntax can name. Noise is
    // not this function's job -- a call on an imported root is attributed
    // whether or not it produces a client, and the I/O-verb allowlist in
    // siteFromCall is what decides whether a call on the result is a site.
    return clientPackage(syntacticClientType(node.expression, checker, depth + 1));
  }
  if (!ts.isIdentifier(node) && !ts.isPropertyAccessExpression(node)) return '';

  // A property access usually has NO symbol here: resolving `axios.create` or
  // `client.chat.completions` means reading the package's declarations, which
  // is the thing that is missing. Fall through to the chain root rather than
  // giving up.
  const sym = symbolAt(node, checker);
  if (!sym) return chainRootPackage(node, checker, depth);
  // Through the repo's own modules to where the receiver was really bound.
  const target = aliasTarget(sym, checker);
  if (!target) return chainRootPackage(node, checker, depth);
  // The receiver IS the import: a module object or namespace. Its type name
  // lives in the package, so the bare import path is the most this can say.
  const bind = target.bind;
  if (bind) return bind.kind === 'named' ? bind.pkg + '.' + bind.name : bind.pkg;

  const decls = target.sym.declarations || [];
  // `export default new Redis()`, reached from `import cache from './clients'`.
  const assigned = decls.find((d) => ts.isExportAssignment(d));
  if (assigned) return syntacticClientType(assigned.expression, checker, depth + 1);
  const decl = typedDeclarationOf(target.sym);
  if (!decl) return chainRootPackage(node, checker, depth);
  // An annotation is the strongest signal and the one that reproduces the
  // checker's key: `private db: Pool` -> pg.Pool.
  if (decl.type && ts.isTypeReferenceNode(decl.type)) {
    const named = syntacticQualifiedName(decl.type.typeName, checker);
    if (named) return named;
  }
  if (decl.initializer) return syntacticClientType(decl.initializer, checker, depth + 1);
  return chainRootPackage(node, checker, depth);
}

// A property chain INTO a package: `client.chat.completions` on a
// `new OpenAI()`. The member's own type name (`Completions`) is declared
// inside the package, so syntax cannot reach it -- but the chain's root can
// still be attributed, and the package is the receiver's identity one level
// coarser. Returns '' for anything whose root is not a package (a local
// object, `this` with no annotation), so no site is invented.
function chainRootPackage(node, checker, depth) {
  if (!ts.isPropertyAccessExpression(node)) return '';
  return clientPackage(syntacticClientType(node.expression, checker, depth + 1));
}

// ---------------------------------------------------------------------------
// Receiver type resolution via the TypeChecker.
//
// Returns { clientType, resolved, version }:
//   resolved   -- true when the checker resolved a concrete named type from an
//                 identifiable EXTERNAL package (the high-confidence tier).
//   clientType -- "<pkg>.<TypeName>" when resolved, else "".
//   version    -- the package version, when readable from its package.json.
//
// A type that is `any`/`unknown`, unresolved, or declared only in a TypeScript
// default lib (Array, Map, Promise, string, ...) is NOT an external client:
// resolved=false, clientType="". The site may still be emitted at low
// confidence via the method-name allowlist, but it is never claimed as a
// resolved package client.
// ---------------------------------------------------------------------------

// Does this call return something awaitable?
//
// Resolving to an external package is not sufficient to make a call a CLIENT
// call.
//
// A package blocklist is the wrong axis -- knex is both a real query client
// (`knex.raw`) and a schema builder (`knex.ColumnBuilder.notNullable`), so the
// package name cannot separate them. What does separate them is structural: a
// call that crosses a process, network or disk boundary is awaitable in
// TypeScript, and a synchronous fluent builder is not. knex's query builders
// are thenable and stay in; its ColumnBuilder is not and drops out.
//
// Fails OPEN (returns true) on any uncertainty. Dropping a site is the
// destructive direction -- it silently costs recall -- so an unreadable or
// unresolved type keeps the site rather than guessing it away. Keyed by
// `<client_type>.<method>`, not by call site: whether a method returns
// something awaitable is a property of its signature, so the answer is the
// same at every call. Overloads that differ in awaitability by argument type
// would be collapsed here; that is vanishingly rare and worth the ~70x
// reduction in checker work.
const _thenableCache = new Map();

function callReturnsThenable(call, checker, cacheKey) {
  if (cacheKey && _thenableCache.has(cacheKey)) return _thenableCache.get(cacheKey);
  const answer = _computeReturnsThenable(call, checker);
  if (cacheKey) _thenableCache.set(cacheKey, answer);
  return answer;
}

function _computeReturnsThenable(call, checker) {
  let t;
  try {
    t = checker.getTypeAtLocation(call);
  } catch (_e) {
    return true;
  }
  if (!t) return true;
  if (t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return true;
  try {
    // A union counts as awaitable when any constituent is: `T | Promise<T>`
    // still performs I/O on the branch that matters.
    const parts = t.isUnion && t.isUnion() ? t.types : [t];
    return parts.some((p) => !!checker.getPropertyOfType(p, 'then'));
  } catch (_e) {
    return true;
  }
}

// awaitedInSource is the medium-tier stand-in for callReturnsThenable, which
// needs the package's declarations: the source's own statement that a call is
// asynchronous. Its result is awaited, chained with `.then`, or returned from
// an async function -- `return client.chat.completions.create(...)`, which
// carries no I/O verb and is the LLM invocation surface. A synchronous builder
// (`z.object()`, `axios.create()`, `express.Router()`) is none of these.
function awaitedInSource(call) {
  let n = call;
  while (n.parent && ts.isParenthesizedExpression(n.parent)) n = n.parent;
  const p = n.parent;
  if (!p) return false;
  if (ts.isAwaitExpression(p)) return true;
  if (ts.isPropertyAccessExpression(p) && p.expression === n && p.name.text === 'then') return true;
  let fn = null;
  if (ts.isReturnStatement(p)) fn = enclosingFunction(p).node;
  else if (ts.isArrowFunction(p) && p.body === n) fn = p;
  return !!(fn && fn.modifiers && fn.modifiers.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword));
}

// checkerClientType is the primary resolver: the TypeChecker's answer, or null
// when it has none. Null is the signal to try syntax (see resolveClientType),
// so every give-up point below is one place, not a scattered policy.
function checkerClientType(receiver, checker, program) {
  const unresolved = null;
  let type;
  try {
    type = checker.getTypeAtLocation(receiver);
  } catch (_e) {
    return unresolved;
  }
  if (!type) return unresolved;
  if (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return unresolved;

  let sym = type.getSymbol() || type.aliasSymbol;
  if (!sym) return unresolved;

  const decls = sym.getDeclarations && sym.getDeclarations();
  if (!decls || decls.length === 0) {
    // No declaration to attribute to a package: try the import specifier of the
    // receiver's own symbol as a last resort.
    return unresolved;
  }
  const declFile = decls[0].getSourceFile();
  // Built-in lib types (Array/Map/Promise/string/...) are not external clients.
  if (program.isSourceFileDefaultLibrary(declFile)) return unresolved;

  let typeName = sym.getName();
  if (!typeName || typeName === '__type' || typeName === '__object') {
    try {
      typeName = checker.typeToString(type);
    } catch (_e) {
      typeName = '';
    }
  }
  if (!typeName) return unresolved;

  // Primary: declaration under node_modules/<pkg>/.
  const pkgInfo = packageFromDeclPath(declFile.fileName);
  if (pkgInfo) {
    // Never let a machine-local path reach client_type; see stableTypeName.
    const stable = stableTypeName(typeName, pkgInfo, declFile.fileName);
    if (!stable) return unresolved;
    return {
      clientType: pkgInfo.pkg + '.' + stable,
      version: packageVersion(pkgInfo.dir),
    };
  }
  // Fallback: attribute via the receiver's binding import specifier. Only a
  // best-effort recovery; still counts as resolved when a bare package name is
  // found, since the type itself was concrete and named.
  let recvSym;
  try {
    recvSym = checker.getSymbolAtLocation(receiver);
  } catch (_e) {
    recvSym = undefined;
  }
  const imp = packageFromImport(recvSym) || packageFromImport(sym);
  if (imp) {
    // No package dir here to make a subpath from, so a path-shaped name has no
    // stable spelling available: fail closed rather than emit a local path.
    const stable = stableTypeName(typeName, null, null);
    if (!stable) return unresolved;
    return { clientType: imp.pkg + '.' + stable, version: '' };
  }
  return unresolved;
}

// resolveClientType returns `{clientType, resolved, version, tier}`:
//   tier `high`   -- the TypeChecker resolved a concrete named type from an
//                    identifiable external package.
//   tier `medium` -- the checker could not, but the source's imports and
//                    annotations name the package and the type.
//                    The usual cause is an uninstalled node_modules, where the
//                    checker fails SILENTLY rather than erroring.
//   tier `low`    -- neither; `resolved` is false and `clientType` is ''.
//
// `resolved` is true for both high and medium, and it has to be: it is the
// gate that lets a WEAK I/O verb through, so a false here drops every
// `pool.query` and `redis.get` on an uninstalled tree as container noise. The
// tier is how the two are told apart.
function resolveClientType(receiver, checker, program) {
  const byChecker = checkerClientType(receiver, checker, program);
  if (byChecker) {
    return {
      clientType: byChecker.clientType,
      resolved: true,
      version: byChecker.version,
      tier: 'high',
    };
  }
  const bySyntax = syntacticClientType(receiver, checker, 0);
  if (bySyntax) {
    // No package on disk means no package.json, so no version to report.
    return { clientType: bySyntax, resolved: true, version: '', tier: 'medium' };
  }
  return { clientType: '', resolved: false, version: '', tier: 'low' };
}

// ---------------------------------------------------------------------------
// Enclosing function + construction retrieval
// ---------------------------------------------------------------------------

// enclosingFunction returns {name, node} for the innermost function-like
// ancestor of `node`, or {name:"", node:null} at module scope.
function enclosingFunction(node) {
  let cur = node.parent;
  while (cur) {
    if (
      ts.isFunctionDeclaration(cur) ||
      ts.isMethodDeclaration(cur) ||
      ts.isConstructorDeclaration(cur) ||
      ts.isFunctionExpression(cur) ||
      ts.isArrowFunction(cur) ||
      ts.isGetAccessorDeclaration(cur) ||
      ts.isSetAccessorDeclaration(cur)
    ) {
      return { name: functionName(cur), node: cur };
    }
    cur = cur.parent;
  }
  return { name: '', node: null };
}

function functionName(fn) {
  if (ts.isConstructorDeclaration(fn)) return 'constructor';
  if (fn.name && typeof fn.name.getText === 'function') return fn.name.getText();
  // Anonymous function/arrow: name it after what it is assigned to, if anything.
  const p = fn.parent;
  if (p && ts.isVariableDeclaration(p) && p.name) return p.name.getText();
  if (p && ts.isPropertyAssignment(p) && p.name) return p.name.getText();
  if (p && ts.isPropertyDeclaration(p) && p.name) return p.name.getText();
  return '';
}

// constructionFor returns the in-scope construction of a simple identifier
// receiver ({file,line,symbol,source}), so a construction-time timeout/config
// is retrievable. Best-effort: only a variable/parameter/property declaration
// with an initializer, in a loaded repository file, is emitted. Property-access
// receivers (`this.http`) are not traced in v1.
function constructionFor(receiver, checker, root, relPathOf, isLoaded) {
  if (!ts.isIdentifier(receiver)) return [];
  let sym;
  try {
    sym = checker.getSymbolAtLocation(receiver);
  } catch (_e) {
    return [];
  }
  if (!sym) return [];
  const decl = sym.valueDeclaration || (sym.declarations && sym.declarations[0]);
  if (!decl) return [];
  const declFile = decl.getSourceFile();
  if (!isLoaded(declFile)) return [];
  const isCtorShape =
    (ts.isVariableDeclaration(decl) && decl.initializer) ||
    (ts.isPropertyDeclaration(decl) && decl.initializer) ||
    ts.isParameter(decl);
  if (!isCtorShape) return [];
  const { line } = declFile.getLineAndCharacterOfPosition(decl.getStart());
  return [
    {
      file: relPathOf(declFile.fileName),
      line: line + 1,
      symbol: ts.isIdentifier(receiver) ? receiver.getText() : '',
      source: cap(decl.getText()),
    },
  ].slice(0, MAX_CTORS_EMITTED);
}

// ---------------------------------------------------------------------------
// G4 emission-point inventory.
//
// Log statements, span/trace instrumentation, and error-handling sites ride
// the SAME packet stream, stamped site_kind: "emission_point". VOLUME CONTROL
// is the load-bearing constraint: emission packets are AGGREGATES -- one per
// (enclosing function, framework identity, category), with the category and
// call count riding const_args (emission_category / emission_count, how:
// "aggregate") -- never one packet per log line.
//
// Classification is type-driven like G1: a call is an emission only when the
// checker resolves its receiver into a known telemetry package (winston,
// pino, @opentelemetry, @sentry), plus the two mechanical identities `console`
// (receiver text) and `catch_clause` (the swallow fact below). The framework
// list is the candidate extractor: it decides what gets inventoried, never
// what a match means -- that is the spec layer's job (EmissionSpec).
//
// Recognized emission calls are routed OUT of the G1 site list: a logger.info
// must not double-count as a client call site.
// ---------------------------------------------------------------------------

const SITE_KIND_EMISSION = 'emission_point';

const EMISSION_LOG_METHODS = new Set([
  'debug', 'info', 'warn', 'error', 'verbose', 'silly', 'fatal', 'trace', 'log',
]);
const CONSOLE_LOG_METHODS = new Set(['log', 'info', 'warn', 'error', 'debug', 'trace']);
const EMISSION_TRACE_METHODS = new Set(['startSpan', 'startActiveSpan']);
const EMISSION_CAPTURE_METHODS = new Set([
  'captureException', 'captureMessage', 'captureEvent',
]);

// emissionIdentity classifies a call as an emission point, returning
// {framework, category} or null. `clientType`/`resolved` come from the same
// resolveClientType pass the G1 heuristic uses.
function emissionIdentity(receiver, method, clientType, resolved, checker) {
  const recvText = typeof receiver.getText === 'function' ? receiver.getText() : '';
  if (recvText === 'console' && CONSOLE_LOG_METHODS.has(method)) {
    return { framework: 'console', category: 'log' };
  }
  if (resolved && clientType) {
    // Keyed on the PACKAGE, so a syntactically resolved `winston` reaches the
    // same arm as the checker's `winston.Logger`. Without this a
    // logger on an uninstalled tree routes into the G1 client lane instead of
    // the emission lane -- a wrong KIND of site, not merely a coarser key.
    const pkg = clientPackage(clientType);
    if ((pkg === 'winston' || pkg === 'pino') && EMISSION_LOG_METHODS.has(method)) {
      return { framework: clientType, category: 'log' };
    }
    if (pkg.startsWith('@opentelemetry/') && EMISSION_TRACE_METHODS.has(method)) {
      return { framework: clientType, category: 'trace' };
    }
    if (pkg.startsWith('@sentry/') && EMISSION_CAPTURE_METHODS.has(method)) {
      return { framework: clientType, category: 'error_capture' };
    }
    return null;
  }
  // Namespace imports (import * as Sentry from '@sentry/node'): the receiver
  // is a namespace whose TYPE does not resolve; attribute via the import.
  if (EMISSION_CAPTURE_METHODS.has(method)) {
    let sym;
    try {
      sym = checker.getSymbolAtLocation(receiver);
    } catch (_e) {
      sym = undefined;
    }
    const imp = packageFromImport(sym);
    if (imp && imp.pkg.startsWith('@sentry/')) {
      return { framework: imp.pkg, category: 'error_capture' };
    }
  }
  return null;
}

// enclosingCatchClause returns the catch clause LEXICALLY containing `node`,
// or null. Purely structural containment (no function-boundary stop): a log
// written inside a catch -- directly or via a callback -- is on the error
// path, and the same containment marks the catch as instrumented.
function enclosingCatchClause(node) {
  let cur = node.parent;
  while (cur && !ts.isSourceFile(cur)) {
    if (ts.isCatchClause(cur)) return cur;
    cur = cur.parent;
  }
  return null;
}

// containsThrow reports whether a catch clause re-throws: a propagating
// handler is NOT a swallow.
function containsThrow(node) {
  let found = false;
  const scan = (n) => {
    if (ts.isThrowStatement(n)) found = true;
    else ts.forEachChild(n, scan);
  };
  scan(node);
  return found;
}

// emissionRecord builds one aggregate packet. Function bodies are omitted on
// purpose (volume); the category and count ride const_args.
function emissionRecord(agg, relPath, snapshot) {
  return {
    packet_schema: PACKET_SCHEMA,
    site_key: '', // stamped in emit(), like every packet
    site_kind: SITE_KIND_EMISSION,
    snapshot_id: snapshot,
    file_path: relPath,
    line_number: agg.line,
    symbol: agg.symbol,
    func: agg.method,
    receiver: '',
    client_type: agg.framework,
    snippet: agg.snippet,
    enclosing_function_body: '',
    callers: [],
    callees: [],
    client_construction: [],
    const_args: [
      { index: 0, name: 'emission_category', value: agg.category, how: 'aggregate' },
      { index: 0, name: 'emission_count', value: String(agg.count), how: 'aggregate' },
    ],
    macro_expansion: false,
    provenance: {
      client_type_resolved:
        agg.framework !== 'catch_clause' && agg.framework !== 'console',
      confidence_tier: 'high',
      callers_total: 0,
      callers_included: 0,
      callees_total: 0,
      callees_included: 0,
    },
    lang: 'typescript',
  };
}

// ---------------------------------------------------------------------------
// Misuse-shape inventory.
//
// A shape of code that is wrong where it stands rides the SAME packet stream,
// stamped site_kind: "misuse_shape", as an AGGREGATE like an emission point:
// one packet per (enclosing function, class, identity), with the class and
// the count in const_args (misuse_class / misuse_count, how: "aggregate").
//
// tsindex reads one class, `missing_await`: a call made as a statement whose
// type is a thenable. Nothing holds the result, so its rejection has no
// handler and its work is not finished when the caller continues. The
// identity is `promise` for the Promise of the standard library and
// `thenable` for any other type with a `then` member (a query builder), so
// a spec can judge one and allow the other.
//
// A promise that is awaited, returned, assigned or marked with `void` is not
// a statement call, and is not a fact. A chain that ends in a rejection
// handler -- `.catch(fn)` or `.then(ok, fail)` -- is not a fact either.
// Whether the shape is a finding is a misuse spec downstream.
// ---------------------------------------------------------------------------

// Mirrors rvl_core::SITE_KIND_MISUSE.
const SITE_KIND_MISUSE = 'misuse_shape';

// thenableIdentity names the awaitable in a type: `promise`, `thenable`, or
// null. Unlike callReturnsThenable this fails CLOSED. There a wrong "no"
// drops a client site; here a wrong "yes" is a false report, so `any`,
// `unknown` and an unreadable type are not a fact. A union counts when any
// constituent is awaitable (`T | Promise<T>`, and `Promise<T> | undefined`
// from an optional call).
function thenableIdentity(type, program, checker) {
  if (!type || type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return null;
  let identity = null;
  try {
    const parts = type.isUnion && type.isUnion() ? type.types : [type];
    for (const part of parts) {
      if (!checker.getPropertyOfType(part, 'then')) continue;
      const sym = part.getSymbol && part.getSymbol();
      const std =
        sym &&
        (sym.name === 'Promise' || sym.name === 'PromiseLike') &&
        (sym.declarations || []).some((d) =>
          program.isSourceFileDefaultLibrary(d.getSourceFile()),
        );
      if (std) return 'promise';
      identity = 'thenable';
    }
  } catch (_e) {
    return null;
  }
  return identity;
}

// Keyed by the callee's symbol. The checker materializes a type per call
// site, and that is the cost callReturnsThenable's cache exists to avoid.
// The answer is reused only where it cannot differ between calls: the callee
// has one declaration, and its declared return type has no type parameter in
// it. A generic or overloaded callee is computed at each call, so the result
// never depends on which call the helper saw first.
const _floatingCache = new Map();

function floatingIdentity(call, program, checker) {
  const callee = call.expression;
  const nameNode = ts.isPropertyAccessExpression(callee) ? callee.name : callee;
  let sym = null;
  try {
    if (ts.isIdentifier(nameNode) || ts.isPrivateIdentifier(nameNode)) {
      sym = checker.getSymbolAtLocation(nameNode) || null;
      if (sym && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
    }
  } catch (_e) {
    sym = null;
  }
  if (sym && _floatingCache.has(sym)) return _floatingCache.get(sym);
  try {
    const decls = (sym && sym.declarations) || [];
    if (decls.length === 1 && ts.isFunctionLike(decls[0])) {
      const sig = checker.getSignatureFromDeclaration(decls[0]);
      const ret = sig && checker.getReturnTypeOfSignature(sig);
      const parts = ret && ret.isUnion && ret.isUnion() ? ret.types : [ret];
      if (ret && !parts.some((p) => p.flags & ts.TypeFlags.Instantiable)) {
        const answer = thenableIdentity(ret, program, checker);
        _floatingCache.set(sym, answer);
        return answer;
      }
    }
    return thenableIdentity(checker.getTypeAtLocation(call), program, checker);
  } catch (_e) {
    return null;
  }
}

// rejectionHandled reports whether a statement call is the end of a chain
// that handles the rejection: `.catch(fn)`, `.then(ok, fail)`, or a
// `.finally(fn)` on such a chain.
function rejectionHandled(call) {
  const callee = call.expression;
  if (!ts.isPropertyAccessExpression(callee)) return false;
  const name = callee.name.text;
  if (name === 'catch') return call.arguments.length >= 1;
  if (name === 'then') return call.arguments.length >= 2;
  if (name === 'finally') {
    let inner = callee.expression;
    while (ts.isParenthesizedExpression(inner)) inner = inner.expression;
    return ts.isCallExpression(inner) && rejectionHandled(inner);
  }
  return false;
}

// floatingCall returns {call, identity, method} when an expression statement
// is a call that leaves a thenable unheld, or null.
function floatingCall(stmt, program, checker) {
  let expr = stmt.expression;
  while (ts.isParenthesizedExpression(expr)) expr = expr.expression;
  if (!ts.isCallExpression(expr) || rejectionHandled(expr)) return null;
  const identity = floatingIdentity(expr, program, checker);
  if (!identity) return null;
  const callee = expr.expression;
  const method = ts.isPropertyAccessExpression(callee)
    ? callee.name.text
    : ts.isIdentifier(callee)
      ? callee.text
      : '';
  return { call: expr, identity, method };
}

// misuseRecord builds one aggregate packet, in the shape of emissionRecord.
function misuseRecord(agg, relPath, snapshot) {
  return {
    packet_schema: PACKET_SCHEMA,
    site_key: '', // stamped in emit(), like every packet
    site_kind: SITE_KIND_MISUSE,
    snapshot_id: snapshot,
    file_path: relPath,
    line_number: agg.line,
    symbol: agg.symbol,
    func: agg.method,
    receiver: '',
    client_type: agg.identity,
    snippet: agg.snippet,
    enclosing_function_body: '',
    callers: [],
    callees: [],
    client_construction: [],
    const_args: [
      { index: 0, name: 'misuse_class', value: agg.cls, how: 'aggregate' },
      { index: 0, name: 'misuse_count', value: String(agg.count), how: 'aggregate' },
    ],
    macro_expansion: false,
    provenance: {
      // The identity is the checker's answer, never a guess from the text.
      client_type_resolved: true,
      confidence_tier: 'high',
      callers_total: 0,
      callers_included: 0,
      callees_total: 0,
      callees_included: 0,
    },
    lang: 'typescript',
  };
}

// ---------------------------------------------------------------------------
// Program construction + file discovery
// ---------------------------------------------------------------------------

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', 'out', 'coverage',
]);

// The skip is by PATH CONVENTION, exact segments and exact basename shapes,
// never a substring: `attestation.ts` and `lib/contest/` are production code.
// It is counted and reported on the repo_config record (`test_files_skipped`),
// and `--include-tests` turns it off for a caller who wants test code scanned.
const TEST_DIR_SEGMENTS = new Set([
  'tests', 'test', '__tests__', '__mocks__', 'e2e', 'spec', 'fixtures',
  'testdata', 'cypress',
]);
// service.test.ts, service.spec.tsx, login.cy.ts (Cypress).
const TEST_BASENAME = /\.(test|spec|cy)\./;
// The standard Playwright / Cypress / Vitest / Jest config and setup files.
const TEST_CONFIG_BASENAME =
  /^(?:(?:playwright|cypress|vitest|jest)\.config|(?:vitest|jest)\.setup|vitest\.workspace|setupTests)\.[cm]?[jt]sx?$/;

// isTestPath reports whether a root-relative, forward-slashed path is test
// material by the conventions above.
function isTestPath(rel) {
  const parts = rel.split('/');
  const base = parts[parts.length - 1];
  if (parts.slice(0, -1).some((seg) => TEST_DIR_SEGMENTS.has(seg))) return true;
  return TEST_BASENAME.test(base) || TEST_CONFIG_BASENAME.test(base);
}

// buildProgram creates a type-checked Program over `root`. If a tsconfig.json
// is present it is honored (files + compilerOptions); otherwise every non-.d.ts
// source under root (skipping vendored/build dirs) is a root file with
// conservative default options.
//
// JAVASCRIPT IS INCLUDED. It used to be excluded at two layers
// at once -- discoverSources took only *.ts/*.tsx and allowJs was explicitly
// false -- so identical code yielded 30 sites named .ts and 0 named .js, with
// no abstention and exit 0. Express/Node backends without TypeScript were
// simply invisible.
//
// Resolution survives because the client type comes from the DEPENDENCY's type
// declarations, not from annotations in the file, so untyped JS does not mean
// unresolved receivers.
//
// A tsconfig's own file list is UNIONED with discovered JS rather than
// replaced: a project may legitimately exclude .js from its build while still
// shipping .js that makes I/O calls, and this is a reliability scan, not a
// compile.
//
// With `listed` (--file-list, repo-relative paths) the caller chose the files:
// they are the root files, the tsconfig is read for its options only, and
// nothing under root is globbed or walked.
function buildProgram(root, listed) {
  const tsconfigPath = path.join(root, 'tsconfig.json');
  const listedAbs = listed ? listed.map((f) => path.join(root, f)) : null;
  if (fs.existsSync(tsconfigPath)) {
    const configFile = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    const host = listedAbs
      ? Object.assign({}, ts.sys, { readDirectory: () => [] })
      : ts.sys;
    const parsed = ts.parseJsonConfigFileContent(
      configFile.config || {},
      host,
      root,
    );
    const options = Object.assign({}, parsed.options, {
      noEmit: true,
      allowJs: true,
    });
    if (listedAbs) return ts.createProgram({ rootNames: listedAbs, options });
    const known = new Set(parsed.fileNames);
    for (const f of discoverSources(root)) {
      if (!known.has(f)) known.add(f);
    }
    return ts.createProgram({ rootNames: Array.from(known), options });
  }
  const options = {
    target: ts.ScriptTarget.ES2020,
    module: ts.ModuleKind.CommonJS,
    moduleResolution: ts.ModuleResolutionKind.NodeJs,
    allowJs: true,
    skipLibCheck: true,
    noEmit: true,
    strict: false,
  };
  const rootNames = listedAbs || discoverSources(root);
  return ts.createProgram({ rootNames, options });
}

// discoverSources walks root for scannable sources (never *.d.ts), skipping
// vendored and build dirs, returning absolute paths.
function discoverSources(root) {
  const out = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_e) {
      continue;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (e.isFile()) {
        if (e.name.endsWith('.d.ts')) continue;
        // JavaScript included: .js is the majority of the Node
        // ecosystem, and excluding it made those repos silently unscanned.
        if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(e.name)) out.push(full);
      }
    }
  }
  return out;
}

function siteKey(rec) {
  return `${rec.file_path}:${rec.line_number}:${rec.client_type}:${rec.func}`;
}

// ---------------------------------------------------------------------------
// Retrieval
// ---------------------------------------------------------------------------

// readFileList returns the repo-relative paths in a --file-list file, each
// ended by a NUL.
function readFileList(file) {
  return fs
    .readFileSync(file, 'utf8')
    .split('\0')
    .filter(Boolean)
    .map((p) => p.split(path.sep).join('/'));
}

// With `listed` (--file-list) only those files are read for sites and
// constructions, and none is skipped as test material: the caller decided.
function runRetrieve(root, snapshot, filesArg, includeTests, listed) {
  const program = buildProgram(root, listed);
  const listedSet = listed ? new Set(listed) : null;
  if (listedSet) includeTests = true;
  const checker = program.getTypeChecker();
  // Syntactic attribution reads the program's `paths` plus every workspace
  // tsconfig's, so a repo with no tsconfig anywhere simply has no aliases. Reset per run rather than per process: the
  // test harness drives several roots in one node.
  resetSyntacticState(program.getCompilerOptions(), root);
  const rootReal = fs.realpathSync(root);

  const relPathOf = (abs) => {
    let rel = path.relative(rootReal, fs.existsSync(abs) ? realOr(abs) : abs);
    return rel.split(path.sep).join('/');
  };

  // A source file of the repository the program loaded: under root, not a
  // declaration file, not a default lib, not vendored. Its declarations are
  // read, and its constructions reported, even when it was not listed: a
  // listed file's client can take its fetch function from an imported one.
  const isLoaded = (sf) => {
    if (sf.isDeclarationFile) return false;
    if (program.isSourceFileDefaultLibrary(sf)) return false;
    const fn = sf.fileName.replace(/\\/g, '/');
    if (fn.includes('/node_modules/')) return false;
    const real = realOr(sf.fileName);
    return real.startsWith(rootReal + path.sep) || real === rootReal;
  };
  // A loaded file we retrieve sites from: with --file-list, a listed one.
  const isScanned = (sf) =>
    isLoaded(sf) && (!listedSet || listedSet.has(relPathOf(sf.fileName)));

  // Incremental filter: restrict emitted files to this exact-path set.
  let wanted = null;
  if (filesArg) {
    wanted = new Set(
      filesArg
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((p) => p.split(path.sep).join('/')),
    );
  }

  // Test material is skipped AFTER the --files filter, so the count says
  // what THIS invocation declined to read: the whole tree on a full load,
  // the changed files on an incremental one. A Set, because a file is
  // counted once however many times it is visited.
  const skippedTests = new Set();
  const isProduction = (relPath) => includeTests || !isTestPath(relPath);

  const records = [];
  // The files this run read: rvl fails the lane when it read none of the
  // files it was given.
  const read = new Set();
  for (const sf of program.getSourceFiles()) {
    if (!isScanned(sf)) continue;
    const relPath = relPathOf(sf.fileName);
    if (wanted && !wanted.has(relPath)) continue;
    if (!isProduction(relPath)) {
      skippedTests.add(relPath);
      continue;
    }
    read.add(relPath);

    // Per-file G4 emission state: aggregates keyed (function, framework,
    // category), plus the catch clauses seen and which of them emit.
    const aggs = new Map();
    const catchClauses = [];
    const emittingCatches = new Set();
    const aggregate = (node, framework, category, method) => {
      const enc = enclosingFunction(node);
      const key = `${enc.name}\0${framework}\0${category}`;
      let agg = aggs.get(key);
      if (!agg) {
        const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
        agg = {
          line: line + 1,
          method,
          snippet: method === 'catch' ? '' : cap(node.getText()),
          framework,
          category,
          symbol: enc.name,
          count: 0,
        };
        aggs.set(key, agg);
      }
      agg.count++;
    };

    // Per-file misuse state: aggregates keyed (function, class, identity).
    const misuse = new Map();
    const noteMisuse = (node, cls, identity, method) => {
      const enc = enclosingFunction(node);
      const key = `${enc.name}\0${cls}\0${identity}`;
      let agg = misuse.get(key);
      if (!agg) {
        const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
        agg = {
          line: line + 1,
          method,
          snippet: cap(node.getText()),
          cls,
          identity,
          symbol: enc.name,
          count: 0,
        };
        misuse.set(key, agg);
      }
      agg.count++;
    };

    const visit = (node) => {
      if (ts.isCatchClause(node)) catchClauses.push(node);
      // A construction is checked on every node: it is a call, a `new`, an
      // options property or an assignment, and none of them is otherwise a
      // site (a builtin receiver never resolves for the I/O walk).
      const construction = constructionSite(node, sf, relPath, snapshot, checker, program);
      if (construction) records.push(construction);
      if (ts.isExpressionStatement(node)) {
        const fl = floatingCall(node, program, checker);
        if (fl) noteMisuse(fl.call, 'missing_await', fl.identity, fl.method);
      }
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression)
      ) {
        // G4: emission calls are aggregated per (function,
        // framework, category) and routed OUT of the G1 site list; anything
        // else falls through to the ordinary call-site retrieval.
        const prop = node.expression;
        const receiver = prop.expression;
        const method = prop.name.getText();
        const { clientType, resolved } = resolveClientType(receiver, checker, program);
        const em = emissionIdentity(receiver, method, clientType, resolved, checker);
        if (em) {
          let category = em.category;
          const cc = enclosingCatchClause(node);
          if (cc) {
            emittingCatches.add(cc);
            // A log emission ON an error path is the capture fact.
            if (category === 'log') category = 'error_capture';
          }
          aggregate(node, em.framework, category, method);
        } else {
          const rec = siteFromCall(node, sf, relPath, snapshot, checker, program, rootReal, relPathOf, isLoaded);
          if (rec) records.push(rec);
        }
      } else if (ts.isNewExpression(node)) {
        // G3: some constructions ARE handler registrations (bullmq Worker).
        const rec = jobSiteFromNew(node, sf, relPath, snapshot, checker, program);
        if (rec) records.push(rec);
        // Unsized-construction inventory: pools and caches.
        const unsized = unsizedSiteFromNew(node, sf, relPath, snapshot, checker, program);
        if (unsized) records.push(unsized);
      } else if (ts.isMethodDeclaration(node)) {
        // G2: NestJS route decorators register the decorated class method.
        records.push(...nestRouteRecords(node, sf, relPath, snapshot, checker));
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);

    // Swallowed error paths: a catch that neither emits anything recognized
    // nor re-throws, aggregated per enclosing function.
    for (const cc of catchClauses) {
      if (emittingCatches.has(cc) || containsThrow(cc)) continue;
      aggregate(cc, 'catch_clause', 'error_capture', 'catch');
    }
    for (const agg of [...aggs.values()].sort((a, b) => a.line - b.line)) {
      records.push(emissionRecord(agg, relPath, snapshot));
    }
    for (const agg of [...misuse.values()].sort((a, b) => a.line - b.line)) {
      records.push(misuseRecord(agg, relPath, snapshot));
    }
  }

  // A construction inside a test file is not a repo-wide fact: a timeout
  // set in test scaffolding must not credit a bound to production calls.
  const repoConfig = collectRepoConfig(
    program,
    checker,
    snapshot,
    (sf) => isLoaded(sf) && isProduction(relPathOf(sf.fileName)),
    relPathOf,
  );
  repoConfig.test_files_skipped = skippedTests.size;
  // NAMED, not just counted: rvl's packet index flags each skipped file so a
  // warm scan can report the repository-wide number from reused entries.
  repoConfig.test_files_skipped_paths = [...skippedTests].sort();

  // The dependency state this run saw, carried on the wire.
  // Retrieval statistics, like test_files_skipped, riding the one line the
  // helper writes on every run. An uninstalled tree resolves from SYNTAX, at
  // tier `medium` and without client_version, and that is a fact about the
  // scan rather than an ambient property of the machine that ran it -- the
  // whole reason this used to abstain instead.
  const uninstalled = missingDependencyTrees(root);
  repoConfig.dependency_trees_uninstalled = uninstalled.length;
  repoConfig.dependency_trees_uninstalled_paths = [...uninstalled].sort();
  // Import specifiers syntax could not map to a package: tsconfig path
  // aliases with no in-repo source behind them, and wildcard re-exports of a
  // package (`export * from 'ioredis'`), whose names only its contents list.
  repoConfig.unmappable_specifiers = [..._unmappableSpecifiers].sort();
  // What the run was given: the --files set, else the --file-list, else
  // every file it found. Test material and files not on disk are not given.
  let given = [...read];
  if (wanted || listed) {
    given = [...(wanted || listed)].filter(
      (rel) => isProduction(rel) && fs.existsSync(path.join(root, rel)),
    );
  }
  const retrievalStats = {
    packet_schema: PACKET_SCHEMA,
    kind: 'retrieval_stats',
    snapshot_id: snapshot,
    lang: 'typescript',
    files_total: given.length,
    files_parsed: given.filter((rel) => read.has(rel)).length,
  };
  return {
    records,
    repoConfig,
    retrievalStats,
    // Not emitted: what main() needs to tell "resolved less than it would
    // have" from "could not resolve anything at all".
    attribution: {
      packages: _mappedSpecifiers.size,
      unmappable: [..._unmappableSpecifiers].sort(),
    },
  };
}

// collectRepoConfig walks EVERY repository file the program loaded
// (repo-scoped, so never restricted by the incremental --files filter, and
// with --file-list the imports of the listed files too) for client
// CONSTRUCTIONS whose config literal sets a timeout-ish field or names a
// function that puts a timeout on every request. Each such construction is
// one `{type, fields, timeout_via, file, line}` entry, `file` and `line`
// locating the construction (`timeout_via` is left off when empty); rvl folds
// the entries of one type together before it judges a bound. Entries are in
// type order, then in the order the program reads them. Returns the
// repo_config packet the config lane consumes. A construction with neither is
// dropped; a run with none yields an empty array.
function collectRepoConfig(program, checker, snapshot, isLoaded, relPathOf) {
  const constructions = [];
  for (const sf of program.getSourceFiles()) {
    if (!isLoaded(sf)) continue;
    const visit = (node) => {
      let objArg = null;
      if (ts.isNewExpression(node)) {
        objArg = firstObjectArg(node);
      } else if (ts.isCallExpression(node) && isFactoryCall(node)) {
        objArg = firstObjectArg(node);
      }
      if (objArg) {
        const fields = new Set();
        collectTimeoutFields(objArg, 0, fields);
        const via = requestTimeoutVia(objArg, checker, isLoaded, relPathOf);
        if (fields.size > 0 || via.length > 0) {
          const type = constructedType(node, checker, program);
          if (type) {
            const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
            const c = { type, fields: [...fields] };
            if (via.length > 0) c.timeout_via = via;
            c.file = relPathOf(sf.fileName);
            c.line = line + 1;
            constructions.push(c);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  // Array.prototype.sort is stable, so one type keeps the program's order.
  constructions.sort((a, b) => a.type.localeCompare(b.type));
  return {
    packet_schema: PACKET_SCHEMA,
    kind: 'repo_config',
    snapshot_id: snapshot,
    constructions,
  };
}

function realOr(p) {
  try {
    return fs.realpathSync(p);
  } catch (_e) {
    return p;
  }
}

// ---------------------------------------------------------------------------
// Constant-valued arguments (schema v2).
//
// Evidence, never a verdict: the emitter reports that an argument's value is
// knowable without running the program, and how it was determined. What the
// value MEANS is spec-layer knowledge. Only literal tokens and one-hop named
// constants (a `const` with a literal initializer, an enum member the checker
// folds) are resolved — no deep constant propagation.
// ---------------------------------------------------------------------------

// literalText returns the source text of a literal expression, or null when
// the expression is not a literal. Template literals WITH substitutions are
// not literals; `-1` (a prefix minus on a numeric literal) is.
function literalText(node) {
  if (
    ts.isStringLiteralLike(node) ||
    ts.isNumericLiteral(node) ||
    node.kind === ts.SyntaxKind.TrueKeyword ||
    node.kind === ts.SyntaxKind.FalseKeyword ||
    node.kind === ts.SyntaxKind.NullKeyword
  ) {
    return node.getText();
  }
  if (
    ts.isPrefixUnaryExpression(node) &&
    node.operator === ts.SyntaxKind.MinusToken &&
    ts.isNumericLiteral(node.operand)
  ) {
    return node.getText();
  }
  return null;
}

// namedConstantText resolves a reference one hop to its constant value:
// an enum member access via the checker's own constant folding, or an
// identifier declared `const` with a literal initializer. Returns the value's
// source-level rendering, or null when the reference is not a constant.
function namedConstantText(node, checker) {
  if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
    let cv;
    try {
      cv = checker.getConstantValue(node);
    } catch (_e) {
      cv = undefined;
    }
    if (cv === undefined) return null;
    return typeof cv === 'string' ? JSON.stringify(cv) : String(cv);
  }
  if (!ts.isIdentifier(node)) return null;
  let sym;
  try {
    sym = checker.getSymbolAtLocation(node);
  } catch (_e) {
    return null;
  }
  if (!sym) return null;
  const decl = sym.valueDeclaration;
  if (!decl || !ts.isVariableDeclaration(decl) || !decl.initializer) return null;
  if (!(ts.getCombinedNodeFlags(decl) & ts.NodeFlags.Const)) return null;
  return literalText(decl.initializer);
}

// constArgsOf reports the constant-valued arguments of a call, as
// {index, name, value, how}. `index` is the zero-based position as written;
// `name` is always "" (TypeScript has no keyword arguments); `how` is
// "literal" or "named_constant".
function constArgsOf(node, checker) {
  const out = [];
  const args = node.arguments || [];
  for (let i = 0; i < args.length; i++) {
    const lit = literalText(args[i]);
    if (lit !== null) {
      out.push({ index: i, name: '', value: lit, how: 'literal' });
      continue;
    }
    const named = namedConstantText(args[i], checker);
    if (named !== null) {
      out.push({ index: i, name: '', value: named, how: 'named_constant' });
    }
  }
  return out;
}

function siteFromCall(node, sf, relPath, snapshot, checker, program, rootReal, relPathOf, isLoaded) {
  const prop = node.expression; // PropertyAccessExpression
  const receiver = prop.expression;
  const method = prop.name.getText();

  const { clientType, resolved, version, tier: typeTier } = resolveClientType(
    receiver,
    checker,
    program,
  );

  // G2 server-entry registrations are checked FIRST: `app.get('/x', h)` on a
  // resolved express receiver would otherwise emit as a G1 client call. A
  // matched registration emits one server_entry record and never a G1 site.
  if (resolved && isServerFrameworkType(clientType)) {
    const lower = method.toLowerCase();
    if (SERVER_ROUTE_METHODS.has(lower) || SERVER_MIDDLEWARE_METHODS.has(lower)) {
      const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
      const enc = enclosingFunction(node);
      return {
        packet_schema: PACKET_SCHEMA,
        site_key: '', // stamped in emit()
        snapshot_id: snapshot,
        file_path: relPath,
        line_number: line + 1,
        symbol: enc.name,
        func: method,
        receiver: receiver.getText(),
        client_type: clientType,
        client_version: version,
        snippet: cap(node.getText()),
        enclosing_function_body: enc.node ? cap(enc.node.getText()) : '',
        callers: [],
        callees: [],
        // The route path (a literal in the mainstream frameworks) rides the
        // existing const_args machinery.
        const_args: constArgsOf(node, checker),
        macro_expansion: false,
        client_construction: [],
        site_kind: SITE_KIND_SERVER_ENTRY,
        provenance: {
          client_type_resolved: true,
          confidence_tier: typeTier,
          callers_total: 0,
          callers_included: 0,
          callees_total: 0,
          callees_included: 0,
        },
        lang: 'typescript',
      };
    }
  }

  // Emission decision (documented in the header):
  //   * a resolved external client emits regardless of method name, unless the
  //     method is obvious non-I/O noise (.then/.map/.on/...);
  //   * otherwise, a STRONG I/O verb emits at low confidence;
  //   * a WEAK verb on an unresolved receiver, and everything else, is dropped.
  let emit = false;
  let tier = 'low';
  if (resolved && !NOISE_METHODS.has(method)) {
    // A named I/O verb is evidence enough on its own; otherwise the call must
    // at least be awaitable to count as crossing a boundary. See
    // callReturnsThenable for why the package name cannot make this call.
    //
    // G3 background-job REGISTRATIONS are exempt: `cron.schedule(...)` and
    // friends are registrations, not I/O, and are usually synchronous. That
    // altitude has its own type-driven selection table (isJobRegistration), so
    // a G1 awaitability heuristic must not silently veto it.
    //
    // At tier `medium` the awaitability arm is SKIPPED. A gate that cannot
    // evaluate must not wave things through: at `medium` the SOURCE has to say
    // the call is asynchronous instead (awaitedInSource), or carry a named I/O
    // verb.
    const namedIO = STRONG_IO_METHODS.has(method) || WEAK_IO_METHODS.has(method);
    const awaitable =
      typeTier === 'high'
        ? callReturnsThenable(node, checker, clientType + '.' + method)
        : awaitedInSource(node);
    if (namedIO || isJobRegistration(clientType, method) || awaitable) {
      emit = true;
      tier = typeTier;
    }
  } else if (STRONG_IO_METHODS.has(method)) {
    emit = true;
    tier = resolved ? typeTier : 'low';
  }
  if (!emit) return null;

  const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
  const enc = enclosingFunction(node);

  const rec = {
    packet_schema: PACKET_SCHEMA,
    site_key: '', // stamped in emit()
    snapshot_id: snapshot,
    file_path: relPath,
    line_number: line + 1,
    symbol: enc.name,
    func: method,
    receiver: receiver.getText(),
    client_type: clientType,
    client_version: version,
    snippet: cap(node.getText()),
    enclosing_function_body: enc.node ? cap(enc.node.getText()) : '',
    callers: [], // empty (no cross-module call graph yet)
    callees: [], // empty
    // Schema v2: constant-valued arguments as evidence, and the macro flag
    // (TypeScript has no macros; C/C++ sets it mechanically).
    const_args: constArgsOf(node, checker),
    macro_expansion: false,
    // G3: a resolved scheduler/queue registration is a background-job site;
    // everything else stays the classic call site.
    site_kind: resolved && isJobRegistration(clientType, method) ? 'background_job' : '',
    client_construction: constructionFor(
      receiver,
      checker,
      rootReal,
      relPathOf,
      isLoaded,
    ),
    provenance: {
      client_type_resolved: resolved,
      confidence_tier: tier,
      callers_total: 0,
      callers_included: 0,
      callees_total: 0,
      callees_included: 0,
    },
    lang: 'typescript',
  };
  return rec;
}

// jobSiteFromNew emits the background-job site for a construction that IS a
// handler registration (`new Worker(name, processor)` in bullmq). The
// constructed class must RESOLVE to a known framework package; any other
// new-expression returns null and is not a site. `func` is "constructor",
// matching how enclosingFunction names constructor bodies.
function jobSiteFromNew(node, sf, relPath, snapshot, checker, program) {
  const callee = node.expression;
  if (!callee) return null;
  const { clientType, resolved, version, tier } = resolveClientType(
    callee,
    checker,
    program,
  );
  if (!resolved || !isJobCtor(clientType)) return null;

  const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
  const enc = enclosingFunction(node);
  return {
    packet_schema: PACKET_SCHEMA,
    site_key: '', // stamped in emit()
    snapshot_id: snapshot,
    file_path: relPath,
    line_number: line + 1,
    symbol: enc.name,
    func: 'constructor',
    receiver: callee.getText(),
    client_type: clientType,
    client_version: version,
    snippet: cap(node.getText()),
    enclosing_function_body: enc.node ? cap(enc.node.getText()) : '',
    callers: [],
    callees: [],
    const_args: constArgsOf(node, checker),
    macro_expansion: false,
    site_kind: 'background_job',
    client_construction: [],
    provenance: {
      client_type_resolved: true,
      confidence_tier: tier,
      callers_total: 0,
      callers_included: 0,
      callees_total: 0,
      callees_included: 0,
    },
    lang: 'typescript',
  };
}

// unsizedSiteFromNew emits the unsized-construction record for a `new` of a
// class in BOUND_CONSTRUCTORS, or null for any other new-expression. `func`
// is the class name, as in goindex and pyindex; `receiver` is empty, since a
// construction has none.
function unsizedSiteFromNew(node, sf, relPath, snapshot, checker, program) {
  const res = boundConstructorType(node, checker, program);
  if (!res) return null;

  const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
  return {
    packet_schema: PACKET_SCHEMA,
    site_key: '', // stamped in emit()
    snapshot_id: snapshot,
    file_path: relPath,
    line_number: line + 1,
    symbol: enclosingFunction(node).name,
    func: res.clientType.slice(res.clientType.lastIndexOf('.') + 1),
    receiver: '',
    client_type: res.clientType,
    client_version: res.version,
    snippet: cap(node.getText()),
    enclosing_function_body: '',
    callers: [],
    callees: [],
    const_args: boundConstArgs(BOUND_CONSTRUCTORS.get(res.clientType), node, checker),
    macro_expansion: false,
    site_kind: SITE_KIND_UNSIZED,
    client_construction: [],
    provenance: {
      client_type_resolved: true,
      confidence_tier: res.tier,
      callers_total: 0,
      callers_included: 0,
      callees_total: 0,
      callees_included: 0,
    },
    lang: 'typescript',
  };
}

// ---------------------------------------------------------------------------
// Constructions that are call sites.
//
// A weak hash or cipher, a TLS option that skips verification and a database
// client built with a credential violate at the line that builds them; the
// request or query that later uses the value shows none of it. These are
// classic call sites (no site_kind). Like the I/O-method allowlists the tables
// select what to surface, never what it means.
// ---------------------------------------------------------------------------

// Node builtin module -> function -> the algorithms (first argument) selected.
// A non-literal algorithm is selected too: what it names is unknown.
const CONSTRUCTION_BUILTIN_CALLS = new Map([
  ['crypto', new Map([
    ['createHash', (alg) => /^(md5|sha1)$/i.test(alg)],
    ['createCipheriv', (alg) => /^(des|rc4)|-ecb$/i.test(alg)],
    ['createDecipheriv', (alg) => /^(des|rc4)|-ecb$/i.test(alg)],
  ])],
]);

// Constructed `<pkg>.<Type>` whose options carry the credential.
const CONSTRUCTION_NEW_TYPES = new Set(['pg.Pool', 'pg.Client']);

// An options property that is the setting, with the type it belongs to.
const CONSTRUCTION_PROPERTIES = new Map([['rejectUnauthorized', 'tls.ConnectionOptions']]);

// builtinBinding names the Node builtin an identifier is imported from, and
// under what name: `crypto` in `import * as crypto from 'node:crypto'` or
// `const crypto = require('crypto')` is {mod: 'crypto', name: ''};
// `createHash` in `import { createHash } from 'crypto'` is
// {mod: 'crypto', name: 'createHash'}. Builtins are never attributed as a
// package (externalPackageOf), so this table is the only place they resolve.
function builtinBinding(id, checker) {
  const sym = symbolAt(id, checker);
  for (const decl of (sym && sym.declarations) || []) {
    let spec = null;
    let name = '';
    if (ts.isVariableDeclaration(decl) && decl.initializer && ts.isCallExpression(decl.initializer)) {
      const call = decl.initializer;
      if (ts.isIdentifier(call.expression) && call.expression.text === 'require' &&
          call.arguments.length === 1 && ts.isStringLiteral(call.arguments[0])) {
        spec = call.arguments[0].text;
      }
    } else if (ts.isImportSpecifier(decl)) {
      spec = moduleSpecifierOf(decl.parent.parent.parent);
      spec = spec && spec.text;
      name = (decl.propertyName || decl.name).text;
    } else if (ts.isImportClause(decl) || ts.isNamespaceImport(decl)) {
      const imp = ts.isImportClause(decl) ? decl.parent : decl.parent.parent;
      spec = imp.moduleSpecifier && ts.isStringLiteral(imp.moduleSpecifier) ? imp.moduleSpecifier.text : null;
    }
    if (!spec) continue;
    const mod = spec.startsWith('node:') ? spec.slice('node:'.length) : spec;
    if (CONSTRUCTION_BUILTIN_CALLS.has(mod)) return { mod, name };
  }
  return null;
}

// builtinConstruction returns [module, function] when a call is in
// CONSTRUCTION_BUILTIN_CALLS and its algorithm is selected, else null.
function builtinConstruction(node, checker) {
  const callee = node.expression;
  let bind = null;
  let fn = '';
  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
    bind = builtinBinding(callee.expression, checker);
    fn = callee.name.text;
  } else if (ts.isIdentifier(callee)) {
    bind = builtinBinding(callee, checker);
    fn = bind ? bind.name : '';
  }
  if (!bind || (bind.name && bind.name !== fn)) return null;
  const select = CONSTRUCTION_BUILTIN_CALLS.get(bind.mod).get(fn);
  if (!select) return null;
  const alg = node.arguments[0];
  if (alg && ts.isStringLiteralLike(alg) && !select(alg.text)) return null;
  return [bind.mod, fn];
}

// constructionSite returns the call-site record for a node that is a
// construction (a selected builtin call, a `new` of a selected type, a
// selected options property, an assignment to NODE_TLS_REJECT_UNAUTHORIZED),
// or null.
function constructionSite(node, sf, relPath, snapshot, checker, program) {
  let clientType = '';
  let method = '';
  let receiver = '';
  let constArgs = [];
  let resolved = true;
  let tier = 'medium';
  let version = '';
  if (ts.isCallExpression(node)) {
    const hit = builtinConstruction(node, checker);
    if (!hit) return null;
    [clientType, method] = hit;
    constArgs = constArgsOf(node, checker);
  } else if (ts.isNewExpression(node)) {
    const res = resolveClientType(node, checker, program);
    if (!res.resolved || !CONSTRUCTION_NEW_TYPES.has(res.clientType)) return null;
    ({ clientType, tier, version } = res);
    method = 'constructor';
    constArgs = boundConstArgs('', node, checker).slice(1);
  } else if (ts.isPropertyAssignment(node)) {
    method = propertyName(node);
    if (!CONSTRUCTION_PROPERTIES.has(method)) return null;
    clientType = CONSTRUCTION_PROPERTIES.get(method);
    constArgs = [boundObservation(0, method, node.initializer, checker)];
    // The type is the table's: an options literal names no type syntax proves.
    resolved = false;
    tier = 'low';
  } else if (
    ts.isBinaryExpression(node) &&
    node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
    ts.isPropertyAccessExpression(node.left) &&
    node.left.name.text === 'NODE_TLS_REJECT_UNAUTHORIZED' &&
    node.left.expression.getText() === 'process.env'
  ) {
    clientType = 'process.env';
    method = 'NODE_TLS_REJECT_UNAUTHORIZED';
    receiver = 'process.env';
    constArgs = [boundObservation(0, method, node.right, checker)];
  } else {
    return null;
  }
  const { line } = sf.getLineAndCharacterOfPosition(node.getStart());
  const enc = enclosingFunction(node);
  return {
    packet_schema: PACKET_SCHEMA,
    site_key: '', // stamped in emit()
    snapshot_id: snapshot,
    file_path: relPath,
    line_number: line + 1,
    symbol: enc.name,
    func: method,
    receiver,
    client_type: clientType,
    client_version: version,
    snippet: cap(node.getText()),
    enclosing_function_body: enc.node ? cap(enc.node.getText()) : '',
    callers: [],
    callees: [],
    const_args: constArgs,
    macro_expansion: false,
    site_kind: '',
    client_construction: [],
    provenance: {
      client_type_resolved: resolved,
      confidence_tier: tier,
      callers_total: 0,
      callers_included: 0,
      callees_total: 0,
      callees_included: 0,
    },
    lang: 'typescript',
  };
}

// nestRouteRecords emits one server-entry record per NestJS route decorator
// (`@Get('/x')`) on a class method. Conservative and typed: the decorator's
// identifier must RESOLVE to @nestjs/common through its import binding; a
// same-named local decorator abstains. The record's symbol is the decorated
// handler method; the route path rides const_args like every other literal.
function nestRouteRecords(node, sf, relPath, snapshot, checker) {
  const out = [];
  const decorators =
    typeof ts.canHaveDecorators === 'function' && ts.canHaveDecorators(node)
      ? ts.getDecorators(node)
      : node.decorators;
  if (!decorators) return out;
  for (const dec of decorators) {
    const expr = dec.expression;
    if (!ts.isCallExpression(expr) || !ts.isIdentifier(expr.expression)) {
      continue;
    }
    const name = expr.expression.text;
    if (!NEST_ROUTE_DECORATORS.has(name)) continue;
    let sym;
    try {
      sym = checker.getSymbolAtLocation(expr.expression);
    } catch (_e) {
      sym = undefined;
    }
    const imp = packageFromImport(sym);
    if (!imp || imp.pkg !== '@nestjs/common') continue;
    const { line } = sf.getLineAndCharacterOfPosition(dec.getStart());
    out.push({
      packet_schema: PACKET_SCHEMA,
      site_key: '', // stamped in emit()
      snapshot_id: snapshot,
      file_path: relPath,
      line_number: line + 1,
      symbol:
        node.name && typeof node.name.getText === 'function'
          ? node.name.getText()
          : '',
      func: name,
      receiver: '',
      client_type: '@nestjs/common.' + name,
      client_version: '',
      snippet: cap(dec.getText()),
      enclosing_function_body: cap(node.getText()),
      callers: [],
      callees: [],
      const_args: constArgsOf(expr, checker),
      macro_expansion: false,
      client_construction: [],
      site_kind: SITE_KIND_SERVER_ENTRY,
      provenance: {
        client_type_resolved: true,
        confidence_tier: 'high',
        callers_total: 0,
        callers_included: 0,
        callees_total: 0,
        callees_included: 0,
      },
      lang: 'typescript',
    });
  }
  return out;

}

// Write a string to fd 1 (stdout) SYNCHRONOUSLY and completely. process.exit()
// discards whatever process.stdout.write() has buffered, and on a PIPE (how
// rvl captures the helper via std::process .output()) large writes buffer
// heavily -- so an async write + process.exit truncates the tail
// nondeterministically (an earlier change: identical scans returned 14k/5k/2k/463
// sites). A blocking fd write with an EAGAIN retry loop cannot be truncated:
// it does not return until the pipe has taken every byte.
function writeStdoutSync(str) {
  const buf = Buffer.from(str, 'utf8');
  let off = 0;
  while (off < buf.length) {
    try {
      off += fs.writeSync(1, buf, off, buf.length - off);
    } catch (e) {
      if (e.code === 'EAGAIN') continue; // pipe momentarily full; retry
      throw e;
    }
  }
}

function emit(records, out) {
  if (out) {
    // File-stream sink (in-process test harness): its own drain is awaited.
    for (const rec of records) {
      rec.packet_schema = PACKET_SCHEMA;
      rec.site_key = siteKey(rec);
      out.write(JSON.stringify(rec));
      out.write('\n');
    }
    return;
  }
  const lines = [];
  for (const rec of records) {
    rec.packet_schema = PACKET_SCHEMA;
    rec.site_key = siteKey(rec);
    lines.push(JSON.stringify(rec));
  }
  if (lines.length) writeStdoutSync(lines.join('\n') + '\n');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const args = {
    packetSchema: false,
    retrieve: false,
    root: '.',
    name: null,
    files: '',
    fileList: null,
    includeTests: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '--packet-schema':
        args.packetSchema = true;
        break;
      case '--retrieve':
        args.retrieve = true;
        break;
      case '--root':
        args.root = argv[++i];
        break;
      case '--name':
        args.name = argv[++i];
        break;
      case '--files':
        args.files = argv[++i] || '';
        break;
      case '--file-list':
        args.fileList = argv[++i] || '';
        break;
      case '--include-tests':
        args.includeTests = true;
        break;
      default:
        // ignore unknown flags for forward-compat with the sibling helpers
        break;
    }
  }
  return args;
}

// One uninstalled workspace silently removes its whole subtree from
// resolution.
//
// A package.json with no dependencies and no devDependencies needs no install,
// so it is not reported. Skips node_modules itself and the usual vendored trees.
// True when `dir` or any ancestor up to (and including) `root` has an
// installed node_modules — the resolvability the TypeScript module resolver
// actually uses, which is also how hoisted monorepos are laid out.
function hasNodeModulesUpTo(dir, root) {
  let cur = path.resolve(dir);
  const stop = path.resolve(root);
  for (;;) {
    if (fs.existsSync(path.join(cur, 'node_modules'))) return true;
    if (cur === stop) return false;
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

function missingDependencyTrees(root) {
  const skip = WORKSPACE_WALK_SKIP;
  const missing = [];
  const walk = (dir, depth) => {
    if (depth > 4) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const hasPkg = entries.some((e) => e.isFile() && e.name === 'package.json');
    if (hasPkg) {
      let declares = false;
      try {
        const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
        declares =
          Object.keys(pkg.dependencies || {}).length > 0 ||
          Object.keys(pkg.devDependencies || {}).length > 0;
      } catch {
        // An unreadable package.json is not evidence of anything; leave it.
        declares = false;
      }
      // Hoisting-aware: yarn/pnpm workspaces install a workspace's deps into
      // an ANCESTOR's node_modules (usually the repo root), and a local dir
      // exists only for version conflicts. Unresolvable means: neither this
      // dir nor any ancestor up to the scanned root has node_modules.
      if (declares && !hasNodeModulesUpTo(dir, root)) {
        missing.push(path.relative(root, dir) || '.');
      }
    }
    for (const e of entries) {
      if (e.isDirectory() && !skip.has(e.name)) walk(path.join(dir, e.name), depth + 1);
    }
  };
  walk(root, 0);
  return missing;
}

function main(argv) {
  const args = parseArgs(argv || process.argv.slice(2));

  // Let a consumer negotiate the contract before paying for a load.
  if (args.packetSchema) {
    writeStdoutSync(
      String(PACKET_SCHEMA) + '\n' + 'content-version ' + contentVersion() + '\n'
    );
    return 0;
  }

  if (args.retrieve) {
    const root = path.resolve(args.root);
    const snapshot = args.name || path.basename(root) || root;

    // AN UNINSTALLED DEPENDENCY TREE IS A DEGRADATION, NOT AN ABSTAIN
    // (narrowed by).
    //
    // The durable answer is that a SPEC KEY does not need the module on disk:
    // the import names the package and the source names the type, so `pg.Pool`
    // is recoverable from syntax (see syntacticClientType). The run below now
    // does that, reports tier `medium` for what it recovered that way, and
    // carries the dependency state on its repo_config record so the
    // degradation is never silent.
    //
    // What syntax genuinely cannot cross is a tsconfig PATH ALIAS with no
    // in-repo source behind it, and a local `export * from '<pkg>'` whose
    // names only the package contents list. When those are the
    // only external imports there is nothing left to recover, and the
    // original argument applies unchanged -- so that case still abstains, and
    // names them, which is the only actionable thing to say about it. Exit 3
    // is the helper ABSTAIN code rvl reads, surfacing as a
    // COVERAGE line.
    //
    // The install it then asks for is the SCRIPT-FREE one.
    // Type resolution needs the packages' declaration files and nothing an
    // install script builds, so a plain `npm ci` is both more than the scan
    // needs and less likely to work: it exits 1 on a repo whose native
    // dependency cannot build on the user's toolchain, and it runs code from
    // every package in the tree for someone who only asked for a scan.
    const { records, repoConfig, retrievalStats, attribution } = runRetrieve(
      root,
      snapshot,
      args.files,
      args.includeTests,
      args.fileList !== null ? readFileList(args.fileList) : null,
    );
    if (
      repoConfig.dependency_trees_uninstalled > 0 &&
      attribution.packages === 0 &&
      attribution.unmappable.length > 0
    ) {
      process.stderr.write(
        `tsindex: ${repoConfig.dependency_trees_uninstalled} workspace(s) declare ` +
          `dependencies but have no installed node_modules, and every external ` +
          `import goes through a tsconfig path alias or a wildcard re-export ` +
          `(${attribution.unmappable.slice(0, 3).join(', ')}` +
          `${attribution.unmappable.length > 3 ? ', ...' : ''}), which only the ` +
          `package contents can resolve. Nothing here can be ` +
          `attributed to a package without the installed tree, so tsindex ` +
          `abstains rather than reporting a near-empty scan as a complete one. ` +
          `Install dependencies without their install scripts ` +
          `(npm ci --ignore-scripts / pnpm install --frozen-lockfile ` +
          `--ignore-scripts / yarn install --immutable --mode=skip-build) and ` +
          `re-run: tsindex reads node_modules only to resolve types and runs ` +
          `no package code, so native modules need not build. If the scan ` +
          `still abstains because a package generates its types at install, ` +
          `use the plain form (npm ci / pnpm install --frozen-lockfile / ` +
          `yarn install --immutable).\n`,
      );
      return 3;
    }

    emit(records);
    // One repo-scoped record per run, after the site packets. rvl_core's
    // parse_stream keys on kind:"repo_config" to route it away from sites.
    writeStdoutSync(JSON.stringify(repoConfig) + '\n');
    writeStdoutSync(JSON.stringify(retrievalStats) + '\n');
    process.stderr.write(
      `${snapshot}: ${records.length} retrieved sites, ` +
        `${repoConfig.constructions.length} config constructions, ` +
        `${repoConfig.test_files_skipped} test files skipped` +
        (repoConfig.dependency_trees_uninstalled > 0
          ? `, ${repoConfig.dependency_trees_uninstalled} uninstalled ` +
            `workspace(s) resolved from import syntax (tier medium, no versions)`
          : '') +
        `\n`,
    );
    return 0;
  }

  process.stderr.write(
    'usage: tsindex --packet-schema | --retrieve --root <dir> [--name <snap>] ' +
      '[--files a.ts,b.ts] [--file-list <file>] [--include-tests]\n',
  );
  return 2;
}

// Exports for the in-process test harness.
module.exports = {
  PACKET_SCHEMA,
  parseArgs,
  runRetrieve,
  siteKey,
  main,
  STRONG_IO_METHODS,
  WEAK_IO_METHODS,
  NOISE_METHODS,
  isTimeoutish,
  collectTimeoutFields,
  stableTypeName,
  isTestPath,
};

if (require.main === module) {
  process.exit(main());
}
