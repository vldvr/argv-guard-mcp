#!/usr/bin/env node
/*
 * TS/JS extractor for argv-guard.
 *
 * Parses a TypeScript/JavaScript MCP server with @babel/parser, finds exec sites
 * (child_process execFile/spawn, execa), taints tool-handler parameters into argv,
 * records each tainted element's role and any in-handler mitigations, then prints
 * argv-guard "Candidate" JSON on stdout. The Python detect.py + KB turn these into
 * findings, so there is one decision engine and one knowledge base.
 *
 * Intraprocedural and name-based, like the Python slice. Not a full type resolver.
 */
"use strict";
const fs = require("fs");
const parser = require("@babel/parser");
const traverseMod = require("@babel/traverse");
const traverse = traverseMod.default || traverseMod;
const q3Extract = require("./q3_extract");

const SINKS = {
  // callee name -> index of the argv array argument
  execFile: 1, execFileSync: 1, spawn: 1, spawnSync: 1,
  execa: 1, execaSync: 1, execaCommandSync: null,
};

const BASE_PLUGINS = [
  "typescript", "classProperties", "decorators-legacy",
  "topLevelAwait", "optionalChaining", "nullishCoalescingOperator",
  "explicitResourceManagement", "importAttributes", "importAssertions",
];

function parse(code, filePath) {
  const ext = typeof filePath === "string" ? filePath.toLowerCase() : "";
  const isPureTs = ext.endsWith(".ts") || ext.endsWith(".mts") || ext.endsWith(".cts");
  const primaryPlugins = isPureTs ? BASE_PLUGINS : [...BASE_PLUGINS, "jsx"];
  const fallbackPlugins = isPureTs ? [...BASE_PLUGINS, "jsx"] : BASE_PLUGINS;
  const opts = {
    sourceType: "unambiguous",
    errorRecovery: true,
    ranges: true,
  };
  try {
    return parser.parse(code, { ...opts, plugins: primaryPlugins });
  } catch (primaryErr) {
    try {
      return parser.parse(code, { ...opts, plugins: fallbackPlugins });
    } catch (_fallbackErr) {
      throw primaryErr;
    }
  }
}

function calleeName(node) {
  // returns [objectName, propName] best effort
  const c = node.callee;
  if (!c) return [null, null];
  if (c.type === "Identifier") return [null, c.name];
  if (c.type === "MemberExpression") {
    const prop = c.property && c.property.name;
    const obj = c.object && (c.object.name || (c.object.property && c.object.property.name));
    return [obj || null, prop || null];
  }
  return [null, null];
}

function litStr(node) {
  if (!node) return null;
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0 && node.quasis.length === 1)
    return node.quasis[0].value.cooked;
  return null;
}

function src(code, node) {
  if (node && typeof node.start === "number") return code.slice(node.start, node.end);
  return "";
}

// ===========================================================================
// Project-local exec wrappers (the "wrappers" half of verify-fix + wrappers).
//
// A wrapper is a user function that forwards (binary, argv) to a real sink, so
// a tool calling it (`execFileSyncSafe(cmd, args, opts)`) is an exec site the
// per-file sink scan would otherwise miss. We read what the wrapper does to the
// argv — a leading-dash reject, a flag denylist/allowlist, or nothing — so the
// Python engine can diff that policy against the KB instead of silently
// trusting (or silently ignoring) the wrapper. Everything a real guard needs
// (the flag Sets, the guard functions) lives in one module in the targets we
// have seen, so this resolves per-file; Python then merges across files.
// ===========================================================================
const RAW_SINK_NAMES = new Set([
  "execFile", "execFileSync", "spawn", "spawnSync", "execa", "execaSync",
]);

// string / no-substitution template literal
function strLit(node) {
  if (!node) return null;
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0 && node.quasis.length === 1)
    return node.quasis[0].value.cooked;
  return null;
}

// Collect top-level `const NAME = new Set([...])` / `const NAME = [...]` and
// resolve each to a flat string set, following `new Set([...A, ...B].filter(x => x !== "c"))`.
function buildSetResolver(ast) {
  const defs = new Map();      // name -> init node (module-level OR function-local)
  walk(ast, (n) => {
    if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier" && n.init
        && (n.init.type === "NewExpression" || n.init.type === "ArrayExpression"
            || n.init.type === "CallExpression")) {
      // first definition of a name wins (module consts take precedence over any
      // same-named local); good enough for the flag Sets we read.
      if (!defs.has(n.id.name)) defs.set(n.id.name, n.init);
    }
  });
  const cache = new Map();     // name -> {strings:Set, complete:bool}
  const inProgress = new Set();

  function excluded(fn) {
    const out = new Set();
    if (!fn || !fn.body) return out;
    let expr = fn.body;
    if (expr.type === "BlockStatement") {
      const ret = expr.body.find((s) => s.type === "ReturnStatement");
      expr = ret && ret.argument;
    }
    (function collect(e) {
      if (!e) return;
      if (e.type === "LogicalExpression") { collect(e.left); collect(e.right); return; }
      if (e.type === "BinaryExpression" && e.operator === "!==") {
        const s = strLit(e.left) !== null ? strLit(e.left) : strLit(e.right);
        if (s !== null) out.add(s);
      }
    })(expr);
    return out;
  }

  function resolve(node) {
    const strings = new Set();
    let complete = true;
    function add(n) {
      if (!n) { complete = false; return; }
      if (n.type === "NewExpression" && n.callee && n.callee.name === "Set") { add(n.arguments[0]); return; }
      if (n.type === "ArrayExpression") {
        for (const el of n.elements) {
          if (!el) continue;
          if (el.type === "SpreadElement") {
            const r = resolve(el.argument);
            r.strings.forEach((s) => strings.add(s));
            if (!r.complete) complete = false;
          } else {
            const s = strLit(el);
            if (s !== null) strings.add(s); else complete = false;
          }
        }
        return;
      }
      if (n.type === "CallExpression" && n.callee.type === "MemberExpression"
          && n.callee.property && n.callee.property.name === "filter") {
        const base = resolve(n.callee.object);
        base.strings.forEach((s) => strings.add(s));
        if (!base.complete) complete = false;
        excluded(n.arguments[0]).forEach((e) => strings.delete(e));
        return;
      }
      if (n.type === "Identifier") {
        const r = getSet(n.name);
        if (r) { r.strings.forEach((s) => strings.add(s)); if (!r.complete) complete = false; }
        else complete = false;
        return;
      }
      const s = strLit(n);
      if (s !== null) { strings.add(s); return; }
      complete = false;
    }
    add(node);
    return { strings, complete };
  }

  function getSet(name) {
    if (cache.has(name)) return cache.get(name);
    if (!defs.has(name) || inProgress.has(name)) return null;
    inProgress.add(name);
    const r = resolve(defs.get(name));
    inProgress.delete(name);
    cache.set(name, r);
    return r;
  }
  return getSet;
}

// Map each local name inside a guard function to the PARAMETER INDEX its value
// derives from, so a dash/`.has` test can be credited only when the tested token
// actually comes from the argv parameter the guard governs (finding #1/#2). A
// token derives from param i when it IS that param, an element of it
// (`for (const a of args)` / `args.some(a => ...)` / `.forEach`/`.every`/`.map`),
// an index into it (`args[i]`), a member of it (`tok.foo`), or a transform of any
// of those (`normalizeFlagName(tok)`, `tok.replace(...)`, a template/concat). The
// return value `exprParam(node)` reports the originating param index for an
// expression, or null when it does not trace back to a parameter.
function paramTokenOrigins(fn, params) {
  // Name binding is tracked by NAME, not by scope, so a name that is declared
  // more than once anywhere in the function (a shadowing callback param, a
  // rebinding) is POISONED: we cannot tell which binding a later use refers to,
  // so it credits nothing (review finding: scope-unaware binding).
  const declCounts = new Map();
  const bump = (nm) => { if (nm) declCounts.set(nm, (declCounts.get(nm) || 0) + 1); };
  params.forEach((p) => bump(p));
  walk(fn.body || fn, (n) => {
    // every const/let/var declarator — this already covers for-of / for-in loop
    // variables (their `left` is a VariableDeclaration), so they are NOT counted
    // again below, which would wrongly poison every loop variable.
    if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier") bump(n.id.name);
    if ((n.type === "FunctionDeclaration" || n.type === "FunctionExpression"
         || n.type === "ArrowFunctionExpression"))
      for (const p of n.params || []) {
        if (p.type === "Identifier") bump(p.name);
        else if (p.type === "AssignmentPattern" && p.left.type === "Identifier") bump(p.left.name);
      }
    if (n.type === "CatchClause" && n.param && n.param.type === "Identifier") bump(n.param.name);
    // a REASSIGNMENT also makes a later use ambiguous: `tok = strip(tok)` then a
    // dash test on tok would inspect the transformed value (review finding), so
    // count assignment/update targets too.
    if (n.type === "AssignmentExpression" && n.left && n.left.type === "Identifier") bump(n.left.name);
    if (n.type === "UpdateExpression" && n.argument && n.argument.type === "Identifier") bump(n.argument.name);
  });
  const poisoned = new Set([...declCounts].filter(([, c]) => c > 1).map(([nm]) => nm));

  // Index variables of a C-style `for (let i = 0; i < X.length; i++)` loop, mapped
  // to the array expression X they cover. Only such a counter makes `X[i]` a
  // whole-array element; any other identifier index (`a[k]` for an arbitrary k)
  // is a single slot and credits nothing (review finding).
  const loopCounters = new Map();   // counter name -> array object node
  walk(fn.body || fn, (n) => {
    if (n.type !== "ForStatement" || !n.test) return;
    let iname = null;
    if (n.init && n.init.type === "VariableDeclaration" && n.init.declarations[0]
        && n.init.declarations[0].id.type === "Identifier")
      iname = n.init.declarations[0].id.name;
    else if (n.init && n.init.type === "AssignmentExpression" && n.init.left.type === "Identifier")
      iname = n.init.left.name;
    const t = n.test;
    if (iname && t.type === "BinaryExpression" && (t.operator === "<" || t.operator === "<=")
        && t.left.type === "Identifier" && t.left.name === iname
        && t.right.type === "MemberExpression" && !t.right.computed
        && t.right.property && t.right.property.name === "length")
      loopCounters.set(iname, t.right.object);
  });

  // tp: name -> originating param index (any derivation, incl. prefix-altering
  // transforms such as normalizeFlagName). raw: subset whose value is a
  // PREFIX-PRESERVING token of a param (the param itself, an element, a variable
  // index) — only these may back a leading-dash test.
  const tp = new Map();
  const raw = new Set();
  params.forEach((p, i) => { if (p != null && !poisoned.has(p)) { tp.set(p, i); raw.add(p); } });

  // Param origin of an expression, following transforms (for `.has(arg)`, whose
  // arg is a normalized token). Never through a string concat/template, where a
  // literal prefix would make the test meaningless (review finding).
  function exprParam(node) {
    if (!node || typeof node !== "object") return null;
    switch (node.type) {
      case "Identifier":
        return poisoned.has(node.name) ? null : (tp.has(node.name) ? tp.get(node.name) : null);
      case "MemberExpression":
        // a[i] is a whole-array element only when i is a confirmed loop counter
        // over that same array; a[0]/a[k]/a.foo is a single slot or a property.
        if (node.computed && node.property.type === "Identifier"
            && loopCounters.has(node.property.name)) {
          const oi = exprParam(node.object);
          if (oi !== null && oi === exprParam(loopCounters.get(node.property.name))) return oi;
        }
        return null;
      case "CallExpression": {          // normalizeFlagName(tok) / tok.replace(...)
        if (node.callee.type === "MemberExpression") {
          const r = exprParam(node.callee.object);
          if (r !== null) return r;
        }
        for (const a of node.arguments) { const r = exprParam(a); if (r !== null) return r; }
        return null;
      }
      default:
        return null;                    // no Template/Binary propagation
    }
  }

  // Param origin ONLY through prefix-preserving forms (param, element, variable
  // index). Backs `.startsWith('-')`, where a transform could strip the dash.
  function rawParam(node) {
    if (!node || typeof node !== "object") return null;
    if (node.type === "Identifier")
      return (!poisoned.has(node.name) && raw.has(node.name)) ? tp.get(node.name) : null;
    if (node.type === "MemberExpression" && node.computed && node.property.type === "Identifier"
        && loopCounters.has(node.property.name)) {
      const oi = rawParam(node.object);
      if (oi !== null && oi === rawParam(loopCounters.get(node.property.name))) return oi;
    }
    return null;
  }

  const ARRAY_ITER = new Set(["forEach", "some", "every", "map", "filter", "find"]);
  let changed = true;
  while (changed) {
    changed = false;
    const mark = (name, origin, isRaw) => {
      if (name == null || poisoned.has(name) || tp.has(name) || origin === null) return;
      tp.set(name, origin); if (isRaw) raw.add(name); changed = true;
    };
    walk(fn.body || fn, (n) => {
      // for (const a of <array>)  -> a is an element; raw only if the iterated
      // array is itself raw (iterating a transform like args.map(f) is not).
      if (n.type === "ForOfStatement" && n.left && n.left.type === "VariableDeclaration") {
        const d = n.left.declarations[0];
        if (d && d.id && d.id.type === "Identifier")
          mark(d.id.name, exprParam(n.right), rawParam(n.right) !== null);
      }
      // <array>.some(a => ...) / .forEach(...) -> callback param is an element;
      // raw only if the receiver array is raw.
      if (n.type === "CallExpression" && n.callee.type === "MemberExpression"
          && n.callee.property && ARRAY_ITER.has(n.callee.property.name)) {
        const origin = exprParam(n.callee.object);
        const cb = n.arguments[0];
        if (cb && (cb.type === "ArrowFunctionExpression" || cb.type === "FunctionExpression")
            && cb.params[0] && cb.params[0].type === "Identifier")
          mark(cb.params[0].name, origin, rawParam(n.callee.object) !== null);
      }
      if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier" && n.init) {
        const init = n.init;
        if (init.type === "Identifier")                 // pure alias: stays raw iff source is raw
          mark(n.id.name, exprParam(init), raw.has(init.name));
        else if (init.type === "MemberExpression")       // args[i]: raw element only if
          mark(n.id.name, exprParam(init), rawParam(init) !== null);  // i covers the array
        else if (init.type === "CallExpression")         // transform: derived but NOT raw
          mark(n.id.name, exprParam(init), false);
      }
    });
  }
  return { exprParam, rawParam };
}

// Classify a function as an argv guard by WHAT CONDITION actually governs its
// reject — control-flow aware, not by the mere presence of a dash/`.has` test:
//   deny_dash  the reject fires exactly on a leading-dash token (`if (tok
//              .startsWith('-')) throw`, or `if (!tok.startsWith('-')) return`
//              before an unconditional throw).
//   denylist   the reject fires on positive membership in a readable flag Set,
//              tested on a NORMALIZED token.
//   allowlist  the reject fires on NON-membership (`if (!ALLOWED.has(n)) throw`).
//   unknown    a reject exists but a helper predicate, a conjunction, or an
//              un-normalized raw-token membership governs it — never cleared.
// A `.has` on a raw token (no normalize/replace/split) only matches exact
// spellings, so "--server=x"/"-s" slip past it; such a set is not credited.
function classifyGuard(fn, getSet) {
  const params = paramIdentNames(fn);
  const { exprParam, rawParam } = paramTokenOrigins(fn, params);
  const calls = new Set();
  const derived = new Set();   // vars assigned from a call == normalized tokens
  walk(fn.body || fn, (n) => {
    if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier"
        && n.init && n.init.type === "CallExpression") derived.add(n.id.name);
    if (n.type === "CallExpression" && n.callee.type === "Identifier") calls.add(n.callee.name);
  });

  // paramsTested collects which parameter index each CREDITED dash/`.has` test
  // traces back to. A guard that tests a value not derived from any parameter
  // (a local literal, an unrelated variable) credits nothing — the whole point
  // of #1/#2 — and one that tests more than one parameter is unreadable.
  const acc = { dash: false, denyL: new Set(), denyS: new Set(),
                allowL: new Set(), allowS: new Set(),
                anyDeny: false, inspects: false, unreadable: false,
                paramsTested: new Set() };

  function isDashCall(n) {
    return n && n.type === "CallExpression" && n.callee.type === "MemberExpression"
      && n.callee.property && n.callee.property.name === "startsWith" && strLit(n.arguments[0]) === "-";
  }
  function isHasCall(n) {
    return n && n.type === "CallExpression" && n.callee.type === "MemberExpression"
      && n.callee.property && n.callee.property.name === "has" && n.callee.object.type === "Identifier";
  }
  // classify ONE predicate (no top-level ||): dash | ndash | has | nhas | other
  function classifyPredicate(node) {
    if (!node) return { kind: "other" };
    if (node.type === "UnaryExpression" && node.operator === "!") {
      const inner = classifyPredicate(node.argument);
      const inv = { dash: "ndash", ndash: "dash", has: "nhas", nhas: "has", other: "other" }[inner.kind];
      return { kind: inv, longs: inner.longs, shorts: inner.shorts, normalized: inner.normalized, resolved: inner.resolved };
    }
    if (node.type === "LogicalExpression" && node.operator === "&&" && isDashCall(node.right)) {
      const lidx = rawParam(node.left);
      const ridx = rawParam(node.right.callee.object);
      if (lidx !== null && lidx === ridx) {
        acc.inspects = true; acc.paramsTested.add(ridx);
        return { kind: "dash" };
      }
    }
    if (isDashCall(node)) {
      // the token tested is the receiver of `.startsWith('-')`; credit only when
      // it is a PREFIX-PRESERVING token of a parameter (not a transform that
      // could strip the dash), and remember which parameter.
      const pidx = rawParam(node.callee.object);
      if (pidx === null) return { kind: "other" };
      acc.inspects = true; acc.paramsTested.add(pidx);
      return { kind: "dash" };
    }
    if (isHasCall(node)) {
      const arg = node.arguments[0];
      const pidx = exprParam(arg);
      if (pidx === null) return { kind: "other" };   // membership test on a non-argv token
      acc.inspects = true; acc.paramsTested.add(pidx);
      const r = getSet(node.callee.object.name);
      const normalized = !!(arg && (arg.type === "CallExpression"
        || (arg.type === "Identifier" && derived.has(arg.name))));
      const longs = new Set(), shorts = new Set();
      if (r) { r.strings.forEach((s) => (s.length === 1 ? shorts : longs).add(s)); if (!r.complete) acc.unreadable = true; }
      else acc.unreadable = true;
      return { kind: "has", longs, shorts, normalized, resolved: !!r };
    }
    return { kind: "other" };
  }
  function disjuncts(node) {
    if (node && node.type === "LogicalExpression" && node.operator === "||")
      return [...disjuncts(node.left), ...disjuncts(node.right)];
    return [node];
  }
  // credit the condition governing a reject. inverted=true for a guard clause
  // (`if (C) return; throw` -> throw fires on !C).
  function credit(test, inverted) {
    for (const d of disjuncts(test)) {
      let p = classifyPredicate(d);
      let kind = p.kind;
      if (inverted) kind = { dash: "ndash", ndash: "dash", has: "nhas", nhas: "has", other: "other" }[kind];
      if (kind === "dash") acc.dash = true;
      else if (kind === "has" && p.normalized && p.resolved) {
        p.longs.forEach((s) => acc.denyL.add(s)); p.shorts.forEach((s) => acc.denyS.add(s));
      } else if (kind === "nhas" && p.normalized && p.resolved) {
        p.longs.forEach((s) => acc.allowL.add(s)); p.shorts.forEach((s) => acc.allowS.add(s));
      }
      // ndash / other / un-normalized: no coverage credited (fails safe to unknown)
    }
  }

  function isDenyStmt(s) {
    return s && (s.type === "ThrowStatement"
      || (s.type === "ExpressionStatement" && s.expression && s.expression.type === "CallExpression"
          && s.expression.callee.type === "Identifier" && /^reject/i.test(s.expression.callee.name))
      || (s.type === "ReturnStatement" && s.argument && s.argument.type === "CallExpression"
          && s.argument.callee.type === "Identifier" && /^reject/i.test(s.argument.callee.name)));
  }
  function isGuardClause(s) {
    if (!s || s.type !== "IfStatement" || s.alternate) return false;
    let ret = false, deny = false;
    walk(s.consequent, (n) => {
      if (n.type === "ReturnStatement" || n.type === "ContinueStatement") ret = true;
      if (n.type === "ThrowStatement") deny = true;
    });
    return ret && !deny;
  }
  function recordDeny(directTest, guards) {
    acc.anyDeny = true;
    if (directTest) credit(directTest, false);
    else for (const g of guards) credit(g, true);
  }

  // directTest = the If test governing denies directly in this node's scope.
  function visit(node, directTest) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) { for (const c of node) visit(c, directTest); return; }
    if (node.type === "IfStatement") {
      visit(node.test, null);
      visit(node.consequent, node.test);
      if (node.alternate) visit(node.alternate, null);
      return;
    }
    if (node.type === "BlockStatement") {
      const guards = [];
      for (const s of node.body) {
        if (isGuardClause(s)) { guards.push(s.test); visit(s.test, null); continue; }
        if (isDenyStmt(s)) { recordDeny(directTest, guards); visit(s.expression || s.argument || s.type, null); continue; }
        visit(s, null);   // a fresh block scope; nested Ifs set their own directTest
      }
      return;
    }
    if (isDenyStmt(node)) { recordDeny(directTest, []); }
    for (const k of Object.keys(node)) {
      if (k === "loc" || k === "start" || k === "end" || k === "range") continue;
      visit(node[k], directTest);
    }
  }
  visit(fn.body || fn, null);

  if (!acc.anyDeny || !acc.inspects) return null;
  // A guard that tests tokens from more than one parameter cannot be bound to a
  // single argv parameter, so it is unreadable (never cleared).
  if (acc.paramsTested.size > 1)
    return { kind: "unknown", flags: [], short: [], testsParam: null, _calls: [...calls] };
  const testsParam = acc.paramsTested.size === 1 ? [...acc.paramsTested][0] : null;
  const hasDeny = acc.denyL.size || acc.denyS.size;
  const hasAllow = acc.allowL.size || acc.allowS.size;
  if (hasDeny && hasAllow)
    return { kind: "unknown", flags: [], short: [], testsParam, _calls: [...calls] };
  if (hasDeny)
    return { kind: "denylist", flags: [...acc.denyL], short: [...acc.denyS], testsParam, _calls: [...calls], _unreadable: acc.unreadable };
  if (hasAllow)
    return { kind: "allowlist", flags: [...acc.allowL], short: [...acc.allowS], testsParam, _calls: [...calls], _unreadable: acc.unreadable };
  if (acc.dash)
    return { kind: "deny_dash", flags: [], short: [], testsParam, _calls: [...calls] };
  return { kind: "unknown", flags: [], short: [], testsParam, _calls: [...calls] };
}

function fnName(node, path) {
  if (node.id && node.id.name) return node.id.name;
  return node.__name || null;
}

// param Identifier names, in order (null for non-Identifier params)
function paramIdentNames(fn) {
  return (fn.params || []).map((p) => (p.type === "Identifier" ? p.name
    : p.type === "AssignmentPattern" && p.left.type === "Identifier" ? p.left.name : null));
}

// Walk every top-level / exported function declaration with a name.
function eachNamedFunction(ast, cb) {
  for (const stmt of ast.program.body) {
    const decl = stmt.type === "ExportNamedDeclaration" || stmt.type === "ExportDefaultDeclaration"
      ? stmt.declaration : stmt;
    if (decl && decl.type === "FunctionDeclaration" && decl.id) cb(decl, decl.id.name);
    if (decl && decl.type === "VariableDeclaration") {
      for (const d of decl.declarations) {
        if (d.id && d.id.type === "Identifier" && d.init
            && (d.init.type === "FunctionExpression" || d.init.type === "ArrowFunctionExpression"))
          cb(d.init, d.id.name);
      }
    }
  }
}

function composePolicies(policies) {
  if (policies.length === 0) return { kind: "passthrough", flags: [], short: [], detail: "no argv validation" };
  if (policies.some((p) => p.kind === "unknown"))
    return { kind: "unknown", flags: [], short: [], detail: "guard present, policy unreadable" };
  const real0 = policies.filter((p) => p.kind !== "passthrough");
  if (real0.length === 1 && real0[0].kind === "allowlist") return real0[0];
  if (real0.some((p) => p.kind === "allowlist"))
    return { kind: "unknown", flags: [], short: [], detail: "allowlist combined with another policy" };
  if (policies.every((p) => p.kind === "deny_dash"))
    return { kind: "deny_dash", flags: [], short: [], detail: "rejects any token starting with '-'" };
  // merge all denylist contributions (deny_dash's broad coverage is dropped: under-claim is safe)
  const flags = new Set(), short = new Set();
  const names = [];
  for (const p of policies) {
    (p.flags || []).forEach((f) => flags.add(f));
    (p.short || []).forEach((s) => short.add(s));
    if (p._unreadable) return { kind: "unknown", flags: [], short: [], detail: "denylist partially unreadable" };
  }
  return { kind: "denylist", flags: [...flags], short: [...short], detail: "flag-name denylist" };
}

// Find wrapper functions and resolve their argv policy for the whole module.
function collectWrappers(ast) {
  const getSet = buildSetResolver(ast);
  const guards = new Map();
  eachNamedFunction(ast, (fn, name) => {
    const g = classifyGuard(fn, getSet);
    if (g) guards.set(name, g);
  });
  // transitive fold: a guard that calls another guard inherits its denylist
  let changed = true;
  while (changed) {
    changed = false;
    for (const [, g] of guards) {
      if (g.kind !== "denylist") continue;
      for (const c of g._calls || []) {
        const sub = guards.get(c);
        if (!sub || sub.kind !== "denylist") continue;
        for (const f of sub.flags) if (!g.flags.includes(f)) { g.flags.push(f); changed = true; }
        for (const s of sub.short) if (!g.short.includes(s)) { g.short.push(s); changed = true; }
      }
    }
  }

  const wrappers = {};
  eachNamedFunction(ast, (fn, name) => {
    const params = paramIdentNames(fn);
    // every call that forwards this function's own (binary, argv) params onward,
    // to a child_process sink OR to another function (a wrapper-of-a-wrapper).
    // Python resolves the chain and keeps only forwards that reach a raw sink,
    // so a `debugLog(file, args)` before the real exec cannot hijack the wrapper.
    const forwards = [];
    walk(fn.body || fn, (n) => {
      if (n.type !== "CallExpression" || n.callee.type !== "Identifier") return;
      const a0 = n.arguments[0], a1 = n.arguments[1];
      const bi = a0 && a0.type === "Identifier" ? params.indexOf(a0.name) : -1;
      const ai = a1 && a1.type === "Identifier" ? params.indexOf(a1.name) : -1;
      if (bi >= 0 && ai >= 0 && bi !== ai)
        forwards.push({ binIdx: bi, argvIdx: ai, argvParam: params[ai],
                        forwardsTo: n.callee.name, rawSink: RAW_SINK_NAMES.has(n.callee.name) });
    });
    if (forwards.length === 0) return;
    const primary = forwards.find((f) => f.rawSink) || forwards[0];
    const applied = [];
    // inline validation counts only when the guard tests the SAME parameter the
    // wrapper forwards as argv (not some other argument of the wrapper).
    const own = guards.get(name);
    if (own && own.testsParam === primary.argvIdx) applied.push(own);
    walk(fn.body || fn, (n) => {
      if (n.type === "CallExpression" && n.callee.type === "Identifier" && guards.has(n.callee.name)
          && n.callee.name !== name) {
        // the guard must be called with the wrapper's argv param at the exact
        // argument index the guard actually tests (finding #1/#2): a dash/`.has`
        // guard on some other argument does not protect the forwarded argv.
        const g = guards.get(n.callee.name);
        const tp = g.testsParam;
        const arg = tp != null ? n.arguments[tp] : null;
        if (arg && arg.type === "Identifier" && arg.name === primary.argvParam) applied.push(g);
      }
    });
    wrappers[name] = {
      forwards: forwards.map((f) => ({ binIdx: f.binIdx, argvIdx: f.argvIdx,
                                       forwardsTo: f.forwardsTo, rawSink: f.rawSink })),
      ownPolicy: composePolicies(applied),
    };
  });
  // guards that are also wrappers must not be offered as standalone guards
  const guardsOut = {};
  for (const [k, v] of guards) if (!(k in wrappers)) guardsOut[k] = v;
  return { wrappers, guards: guardsOut };
}

// Collect interprocedural helper summaries for pass 1:
// 1. guardCalls: unconditional top-level calls inside a function that pass a
//    param (or param.prop) into another function (for transitive guard wrappers
//    like assertOperandsNotFlagLike(params) -> assertNotFlagLike(params.name)).
// 2. argvHelpers: functions returning an array (or conditional array / []) of
//    string literals and param refs (like helmContextArgs(ctx) -> ["--kube-context", ctx]).
// 3. returnDeps: subset of param indices that can flow into a function's return
//    value (like writeTempFile(name, contents) -> [0]).
function collectHelpers(ast) {
  const guardCalls = {};
  const argvHelpers = {};
  const returnDeps = {};

  function extractArrayTemplate(expr, params) {
    if (!expr) return null;
    let arr = null;
    if (expr.type === "ArrayExpression") {
      arr = expr;
    } else if (expr.type === "ConditionalExpression") {
      const cArr = expr.consequent && expr.consequent.type === "ArrayExpression" ? expr.consequent : null;
      const aArr = expr.alternate && expr.alternate.type === "ArrayExpression" ? expr.alternate : null;
      if (cArr && aArr) {
        if (aArr.elements.length === 0) arr = cArr;
        else if (cArr.elements.length === 0) arr = aArr;
      }
    }
    if (!arr || arr.elements.length === 0) return null;
    const tpl = [];
    for (const el of arr.elements) {
      if (!el) return null;
      const s = litStr(el);
      if (s !== null) {
        tpl.push({ kind: "lit", value: s });
      } else if (el.type === "Identifier") {
        const idx = params.indexOf(el.name);
        if (idx < 0) return null;
        tpl.push({ kind: "param", idx });
      } else {
        return null;
      }
    }
    return tpl;
  }

  function computeReturnDeps(fn, params) {
    if ((fn.params || []).some((p) => p && p.type === "RestElement")) return null;
    const deps = new Map();
    params.forEach((p, i) => { if (p) deps.set(p, new Set([i])); });

    function exprDeps(node) {
      if (!node || typeof node !== "object") return new Set();
      if (node.type === "Identifier") return new Set(deps.get(node.name) || []);
      if (node.type === "StringLiteral" || node.type === "NumericLiteral"
          || node.type === "BooleanLiteral" || node.type === "NullLiteral") return new Set();
      if (node.type === "ConditionalExpression") {
        const out = exprDeps(node.consequent);
        for (const d of exprDeps(node.alternate)) out.add(d);
        return out;
      }
      const out = new Set();
      for (const k of Object.keys(node)) {
        if (k === "loc" || k === "start" || k === "end" || k === "range"
            || k === "leadingComments" || k === "trailingComments" || k === "__name") continue;
        const v = node[k];
        if (Array.isArray(v)) {
          for (const c of v) if (c && typeof c.type === "string") for (const d of exprDeps(c)) out.add(d);
        } else if (v && typeof v.type === "string") {
          for (const d of exprDeps(v)) out.add(d);
        }
      }
      return out;
    }

    if (fn.body && fn.body.type !== "BlockStatement") {
      return [...exprDeps(fn.body)].sort((a, b) => a - b);
    }
    if (!fn.body) return null;

    // Collect assignments and return statements within this function (skipping nested fns)
    const assigns = [];
    const returns = [];
    const isFnType = (t) => t === "FunctionDeclaration" || t === "FunctionExpression"
      || t === "ArrowFunctionExpression" || t === "ObjectMethod" || t === "ClassMethod";
    (function scan(node) {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) { for (const c of node) scan(c); return; }
      if (node !== fn && isFnType(node.type)) return;
      if (node.type === "VariableDeclarator" && node.id && node.id.type === "Identifier" && node.init)
        assigns.push([node.id.name, node.init]);
      else if (node.type === "AssignmentExpression" && node.left && node.left.type === "Identifier")
        assigns.push([node.left.name, node.right]);
      else if (node.type === "AssignmentExpression" && node.left && node.left.type === "MemberExpression"
          && node.left.object && node.left.object.type === "Identifier")
        assigns.push([node.left.object.name, node.right]);
      else if (node.type === "CallExpression" && node.callee && node.callee.type === "MemberExpression"
          && node.callee.object && node.callee.object.type === "Identifier"
          && node.callee.property && node.callee.property.type === "Identifier"
          && ["push", "unshift", "splice", "add", "set", "assign"].includes(node.callee.property.name)) {
        for (const a of node.arguments) assigns.push([node.callee.object.name, a]);
      } else if (node.type === "ReturnStatement" && node.argument)
        returns.push(node.argument);
      for (const k of Object.keys(node)) {
        if (k === "loc" || k === "start" || k === "end" || k === "range"
            || k === "leadingComments" || k === "trailingComments" || k === "__name") continue;
        scan(node[k]);
      }
    })(fn.body);

    if (returns.length === 0) return null;
    let changed = true;
    while (changed) {
      changed = false;
      for (const [name, rhs] of assigns) {
        const d = exprDeps(rhs);
        let cur = deps.get(name);
        if (!cur) { cur = new Set(); deps.set(name, cur); }
        for (const x of d) if (!cur.has(x)) { cur.add(x); changed = true; }
      }
    }
    const ret = new Set();
    for (const r of returns) for (const d of exprDeps(r)) ret.add(d);
    return [...ret].sort((a, b) => a - b);
  }

  eachNamedFunction(ast, (fn, name) => {
    const params = paramIdentNames(fn);

    // 1. Unconditional top-level calls inside fn.body for transitive guard wrappers
    if (fn.body && fn.body.type === "BlockStatement") {
      const calls = [];
      for (const stmt of fn.body.body) {
        if (stmt.type !== "ExpressionStatement" || !stmt.expression
            || stmt.expression.type !== "CallExpression") continue;
        const call = stmt.expression;
        if (call.callee.type !== "Identifier") continue;
        call.arguments.forEach((arg, argIdx) => {
          if (arg && arg.type === "Identifier") {
            const pIdx = params.indexOf(arg.name);
            if (pIdx >= 0) calls.push({ callee: call.callee.name, argIdx, paramIdx: pIdx, prop: null });
          } else if (arg && arg.type === "MemberExpression" && !arg.computed
              && arg.object && arg.object.type === "Identifier"
              && arg.property && arg.property.type === "Identifier") {
            const pIdx = params.indexOf(arg.object.name);
            if (pIdx >= 0) calls.push({ callee: call.callee.name, argIdx, paramIdx: pIdx, prop: arg.property.name });
          }
        });
      }
      if (calls.length > 0) guardCalls[name] = calls;
    }

    // 2. argv-template helpers
    if (fn.body) {
      let templates = [];
      let ok = true;
      if (fn.body.type !== "BlockStatement") {
        const t = extractArrayTemplate(fn.body, params);
        if (t) templates.push(t);
        else ok = false;
      } else {
        const rets = [];
        walk(fn.body, (n) => { if (n.type === "ReturnStatement") rets.push(n); });
        if (rets.length === 0) ok = false;
        for (const r of rets) {
          if (!r.argument) { ok = false; break; }
          if (r.argument.type === "ArrayExpression" && r.argument.elements.length === 0) continue;
          const t = extractArrayTemplate(r.argument, params);
          if (!t) { ok = false; break; }
          templates.push(t);
        }
      }
      if (ok && templates.length === 1) {
        argvHelpers[name] = { template: templates[0] };
      }
    }

    // 3. returnDeps
    const rd = computeReturnDeps(fn, params);
    if (rd !== null) returnDeps[name] = rd;
  });

  return { guardCalls, argvHelpers, returnDeps };
}

function isFixedExecSink(call) {
  const callee = call.node.callee;
  if (callee.type === "Identifier") {
    const sink = call.scope.getBinding(callee.name)?.path;
    if (!sink || sink.node.importKind === "type" || sink.parentPath?.node?.importKind === "type")
      return false;
    const source = sink.parentPath?.node?.source?.value;
    if (sink.isImportSpecifier()
        && ["node:child_process", "child_process"].includes(source)
        && ["execFile", "execFileSync", "spawn", "spawnSync"].includes(sink.node.imported.name))
      return true;
    if (source === "cross-spawn") {
      if (sink.isImportDefaultSpecifier()) return true;
      if (sink.isImportSpecifier() && sink.node.imported.name === "sync") return true;
    }
    return false;
  }
  if (callee.type === "MemberExpression" && !callee.computed
      && callee.object.type === "Identifier" && callee.property.type === "Identifier") {
    const sink = call.scope.getBinding(callee.object.name)?.path;
    if (!sink || sink.node.importKind === "type" || sink.parentPath?.node?.importKind === "type")
      return false;
    const source = sink.parentPath?.node?.source?.value;
    if (source === "cross-spawn" && sink.isImportDefaultSpecifier() && callee.property.name === "sync")
      return true;
    if (["node:child_process", "child_process"].includes(source)
        && (sink.isImportNamespaceSpecifier() || sink.isImportDefaultSpecifier())
        && ["execFile", "execFileSync", "spawn", "spawnSync"].includes(callee.property.name))
      return true;
  }
  return false;
}

function fixedParamName(param) {
  if (param.type === "Identifier" && param.name !== "this") return param.name;
  if (param.type === "AssignmentPattern" && param.left.type === "Identifier" && param.left.name !== "this")
    return param.left.name;
  return null;
}

function fixedArgvParamName(argNode) {
  if (!argNode) return null;
  if (argNode.type === "Identifier") return argNode.name;
  if (argNode.type === "CallExpression" && argNode.callee.type === "MemberExpression"
      && !argNode.callee.computed && argNode.callee.property.type === "Identifier"
      && argNode.callee.property.name === "slice" && argNode.callee.object.type === "Identifier")
    return argNode.callee.object.name;
  return null;
}

// Summarize direct forwards of a single argv parameter to a fixed executable.
// Use binding offsets so a shadowed helper or import cannot match at a call site.
function collectFixedWrappers(ast) {
  const local = {}, exported = Object.create(null), imports = [];
  traverse(ast, {
    Program(path) {
      for (const binding of Object.values(path.scope.bindings)) {
        if (!binding.constant) continue;
        const p = binding.path;
        if (p.isImportSpecifier()) {
          const name = p.node.imported.name;
          if (name && p.node.importKind !== "type" && p.parentPath.node.importKind !== "type")
            imports.push({ offset: binding.identifier.start, name, spec: p.parentPath.node.source.value });
          continue;
        }
        const fn = p.isVariableDeclarator() ? p.get("init") : p;
        if (!fn.isFunctionDeclaration() && !fn.isArrowFunctionExpression()
            && !fn.isFunctionExpression()) continue;
        const pNames = fn.node.params.map(fixedParamName);
        if (fn.node.generator || pNames.some(n => n === null)) continue;
        const body = fn.get("body");
        let call = body;
        if (body.isBlockStatement()) {
          const stmts = body.get("body");
          if (stmts.length !== 1) continue;
          if (stmts[0].isReturnStatement()) call = stmts[0].get("argument");
          else if (stmts[0].isExpressionStatement()) call = stmts[0].get("expression");
          else continue;
        }
        if (!call || !call.node || !call.isCallExpression()) continue;
        const { arguments: args } = call.node;
        if (args.length < 2 || args.length > 4) continue;
        const argvParam = fixedArgvParamName(args[1]);
        if (!argvParam || !isFixedExecSink(call)) continue;
        const binary = litStr(args[0]);
        const argvIdx = pNames.indexOf(argvParam);
        if (!binary || argvIdx < 0) continue;
        const wrapper = { binary, argvIdx };
        local[binding.identifier.start] = wrapper;
        const declaration = p.isVariableDeclarator() ? p.parentPath : p;
        if (declaration.parentPath.isExportNamedDeclaration())
          exported[binding.identifier.name] = wrapper;
      }
      path.stop();
    },
  });
  return { local, exported, imports };
}

// ===========================================================================
// Tool-REACHABILITY (cross-function / cross-file).
//
// Most real servers do not put the exec inside the decorated/inline handler; a
// low-level-SDK dispatch (`setRequestHandler(CallToolRequestSchema, ...)`, often
// wrapped in withTelemetry(...)) calls named handler functions that live in other
// files, and those call exec helpers. So "is this function reached from a tool
// entry point?" is a call-graph question spanning files. We EMIT the raw graph
// here (per file) and let the Python layer resolve edges by (file, name) + import
// bindings and take the closure — name-only unioning would tag every same-named
// `run` in a monorepo.
// ===========================================================================

// Every outgoing reference of a function that could be a call to, or a handoff of,
// another function: call callees (`foo(...)`, `obj.foo(...)`, `this.handleX()`) and
// identifiers passed as arguments (`withTelemetry(fn)`, a dispatch-table value).
// `nonLiteral` marks a call that passes at least one non-literal argument — only
// edges that can carry tainted data promote confidence downstream.
function collectEdges(fnNode) {
  const edges = [];
  walk(fnNode.body, (n) => {
    if (n.type !== "CallExpression") return;
    const c = n.callee;
    const nonLiteral = (n.arguments || []).some((a) => litStr(a) === null);
    if (c && c.type === "Identifier") edges.push({ callee: c.name, nonLiteral });
    else if (c && c.type === "MemberExpression" && c.property && c.property.name)
      edges.push({ callee: c.property.name, nonLiteral });
    for (const a of (n.arguments || []))
      if (a && a.type === "Identifier") edges.push({ callee: a.name, nonLiteral: true });
  });
  return edges;
}

// A function passed to setRequestHandler, unwrapping wrapper calls like
// withTelemetry(async req => ...) to reach the inner function node.
function unwrapToFunction(node) {
  if (!node) return null;
  if (node.type === "FunctionExpression" || node.type === "ArrowFunctionExpression") return node;
  if (node.type === "CallExpression")
    for (const a of (node.arguments || [])) { const f = unwrapToFunction(a); if (f) return f; }
  return null;
}

// Tool entry points in this file. ONLY the narrow, unambiguous roots — tool
// decorators, `.tool`/`.registerTool`/`.addTool`, and `setRequestHandler` whose
// FIRST argument is CallToolRequestSchema. The broad /handler|command/ shape is
// deliberately excluded: a ListTools callback or a commander `.command()` would
// otherwise seed the whole repo as tool-reachable.
function toolEntries(ast) {
  const entries = [];
  const line = (nd) => (nd && nd.loc && nd.loc.start.line) || 0;
  walk(ast.program, (node) => {
    if (node.type !== "CallExpression" || !node.callee) return;
    const c = node.callee;
    const prop = c.type === "MemberExpression" ? (c.property && c.property.name)
               : c.type === "Identifier" ? c.name : null;
    if (!prop) return;
    const p = prop.toLowerCase();
    if (p === "tool" || p === "registertool" || p === "addtool") {
      for (const a of (node.arguments || [])) {
        if (a.type === "FunctionExpression" || a.type === "ArrowFunctionExpression")
          entries.push({ root: `${FILE}#reg@${line(a)}`, edges: collectEdges(a), line: line(a) });
        else if (a.type === "Identifier")   // register-by-reference: .tool("x", schema, handleX)
          entries.push({ root: `${FILE}#regref@${line(node)}`, edges: [{ callee: a.name, nonLiteral: true }], line: line(node) });
      }
    } else if (prop === "setRequestHandler") {
      const first = node.arguments && node.arguments[0];
      const firstName = first && (first.type === "Identifier" ? first.name
        : first.type === "MemberExpression" && first.property ? first.property.name : null);
      if (firstName !== "CallToolRequestSchema") return;
      const handlerArg = node.arguments[1];
      const fnNode = unwrapToFunction(handlerArg);
      if (fnNode) entries.push({ root: `${FILE}#calltool@${line(fnNode)}`, edges: collectEdges(fnNode), line: line(fnNode) });
      else if (handlerArg && handlerArg.type === "Identifier")
        entries.push({ root: `${FILE}#calltoolref@${line(node)}`, edges: [{ callee: handlerArg.name, nonLiteral: true }], line: line(node) });
    }
  });
  eachNamedFunction(ast, (fn, name) => {
    if (hasToolDecorator(fn)) entries.push({ root: name, named: true, edges: collectEdges(fn), line: (fn.loc && fn.loc.start.line) || 0 });
  });
  return entries;
}

function collectReachability(ast) {
  const defs = [], edges = {};
  eachNamedFunction(ast, (fn, name) => {
    defs.push({ name, line: (fn.loc && fn.loc.start.line) || 0 });
    edges[name] = collectEdges(fn);   // last def of a duplicated name wins; Python keys by (file,name)
  });
  const imports = {};
  for (const stmt of ast.program.body) {
    if (stmt.type !== "ImportDeclaration" || !stmt.source) continue;
    for (const s of (stmt.specifiers || []))
      if (s.local && s.local.name) imports[s.local.name] = stmt.source.value;
  }
  return { file: FILE, fnDefs: defs, fnEdges: edges, imports, entries: toolEntries(ast) };
}

// Collect the source param names of a handler function node.
function handlerParams(fn) {
  const names = new Set();
  const identParams = new Set();
  for (const p of fn.params || []) {
    if (p.type === "Identifier") identParams.add(p.name);
    else if (p.type === "ObjectPattern") {
      for (const pr of p.properties) {
        if (pr.type === "ObjectProperty" && pr.key && pr.key.name) names.add(pr.key.name);
        if (pr.type === "RestElement" && pr.argument && pr.argument.name) identParams.add(pr.argument.name);
      }
    } else if (p.type === "AssignmentPattern" && p.left.type === "Identifier") {
      identParams.add(p.left.name);
    }
  }
  return { names, identParams };
}

// Is this function a plausible MCP tool handler? (arg of server.tool/registerTool,
// or decorated, or just a top-level exported fn we still analyze at lower confidence)
// Safe non-dash regex checker (mirrors Python `_is_safe_non_dash_regex`):
// True iff `pattern` is anchored at `^` and its first required token cannot match '-'.
function isSafeNonDashRegex(pattern) {
  if (!pattern || typeof pattern !== "string" || !pattern.startsWith("^")) return false;
  let rest = pattern.slice(1);
  if (!rest) return false;
  let inClass = false;
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i];
    if (ch === "\\" && i + 1 < rest.length) { i++; continue; }
    if (ch === "[" && !inClass) inClass = true;
    else if (ch === "]" && inClass) inClass = false;
    else if (ch === "|" && !inClass) return false;
  }
  while (rest.startsWith("(?:") || (rest.startsWith("(") && !rest.startsWith("(?"))) {
    rest = rest.startsWith("(?:") ? rest.slice(3) : rest.slice(1);
  }
  if (!rest) return false;
  const nextOptional = (after) => !!(after && (after[0] === "*" || after[0] === "?" || after.startsWith("{0")));

  if (rest[0] === "[") {
    const negated = rest.length > 1 && rest[1] === "^";
    const start = negated ? 2 : 1;
    let end = start;
    while (end < rest.length) {
      if (rest[end] === "\\" && end + 1 < rest.length) { end += 2; continue; }
      if (rest[end] === "]" && end > start) break;
      end++;
    }
    if (end >= rest.length || rest[end] !== "]") return false;
    const body = rest.slice(start, end);
    const after = rest.slice(end + 1);
    if (nextOptional(after)) return false;
    if (negated) return body.includes("-");
    if (body.startsWith("-") || body.endsWith("-") || body.includes("\\-")) return false;
    for (let j = 0; j < body.length; j++) {
      if (body[j] === "\\" && j + 1 < body.length) { j++; continue; }
      if (j + 2 < body.length && body[j + 1] === "-") {
        if (body.charCodeAt(j) <= 45 && 45 <= body.charCodeAt(j + 2)) return false;
        j += 2;
      }
    }
    return body.length > 0;
  }
  if (rest.startsWith("\\w") || rest.startsWith("\\d")) return !nextOptional(rest.slice(2));
  if (!"-.\\^$*+?{}[]()|".includes(rest[0])) return !nextOptional(rest.slice(1));
  return false;
}

function regexPatternOf(node) {
  if (!node) return null;
  if (node.type === "RegExpLiteral" && typeof node.pattern === "string") return node.pattern;
  if (node.type === "NewExpression" && node.callee && node.callee.type === "Identifier"
      && node.callee.name === "RegExp" && node.arguments[0]) {
    return strLit(node.arguments[0]);
  }
  return null;
}

function resolveRegexPattern(node, body, moduleRegexes) {
  const direct = regexPatternOf(node);
  if (direct !== null) return direct;
  if (node && node.type === "Identifier") {
    if (moduleRegexes && moduleRegexes.has(node.name)) return moduleRegexes.get(node.name);
    if (!body) return null;
    let found = null, count = 0;
    walk(body, (m) => {
      if (m.type === "VariableDeclarator" && m.id && m.id.type === "Identifier"
          && m.id.name === node.name && m.init) {
        const p = regexPatternOf(m.init);
        if (p !== null) { found = p; count++; }
      }
    });
    if (count === 1) return found;
  }
  return null;
}

function classifyZodExpr(node, moduleRegexes) {
  let cur = node;
  let hasSafeRegex = false;
  let hasNonNeg = false;
  for (let depth = 0; depth < 12 && cur && cur.type === "CallExpression"; depth++) {
    const callee = cur.callee;
    if (callee && callee.type === "MemberExpression" && !callee.computed && callee.property) {
      const m = callee.property.name;
      if (m === "optional" || m === "nullable" || m === "nullish" || m === "default"
          || m === "describe" || m === "readonly" || m === "brand" || m === "trim" || m === "int") {
        cur = callee.object;
        continue;
      }
      if (m === "regex" && cur.arguments[0]) {
        const pat = resolveRegexPattern(cur.arguments[0], null, moduleRegexes);
        if (pat && isSafeNonDashRegex(pat)) hasSafeRegex = true;
        cur = callee.object;
        continue;
      }
      if (m === "nonnegative" || m === "positive") {
        hasNonNeg = true;
        cur = callee.object;
        continue;
      }
      if (m === "min" && cur.arguments[0] && cur.arguments[0].type === "NumericLiteral"
          && cur.arguments[0].value >= 0) {
        hasNonNeg = true;
        cur = callee.object;
        continue;
      }
      if (m === "enum" && cur.arguments[0] && cur.arguments[0].type === "ArrayExpression") {
        const elts = cur.arguments[0].elements;
        if (elts.length > 0 && elts.every((e) => { const s = strLit(e); return s !== null && !s.startsWith("-"); }))
          return "constrained";
        return null;
      }
      if (m === "literal" && cur.arguments[0]) {
        const a0 = cur.arguments[0];
        if (a0.type === "BooleanLiteral") return "constrained";
        if (a0.type === "NumericLiteral" && a0.value >= 0) return "constrained";
        const s = strLit(a0);
        if (s !== null && !s.startsWith("-")) return "constrained";
        return null;
      }
      if (m === "boolean") return "constrained";
      if (m === "union" && cur.arguments[0] && cur.arguments[0].type === "ArrayExpression") {
        const elts = cur.arguments[0].elements;
        if (elts.length > 0 && elts.every((e) => classifyZodExpr(e, moduleRegexes) === "constrained"))
          return "constrained";
        return null;
      }
      if (m === "string") return hasSafeRegex ? "dash_guarded" : null;
      if (m === "number") return hasNonNeg ? "dash_guarded" : null;
    }
    break;
  }
  return null;
}

function collectFileSchemas(ast) {
  const moduleRegexes = new Map();
  const zodObjects = new Map();
  const handlerSchemas = new Map();

  function extractObjectSchema(objExpr) {
    if (!objExpr || objExpr.type !== "ObjectExpression") return null;
    const constrained = new Set();
    const dashGuarded = new Set();
    for (const prop of objExpr.properties || []) {
      if (prop.type !== "ObjectProperty" || prop.computed) continue;
      const key = prop.key && (prop.key.name || strLit(prop.key));
      if (!key) continue;
      const cls = classifyZodExpr(prop.value, moduleRegexes);
      if (cls === "constrained") constrained.add(key);
      else if (cls === "dash_guarded") dashGuarded.add(key);
    }
    if (constrained.size === 0 && dashGuarded.size === 0) return null;
    return { constrained, dashGuarded };
  }

  function resolveSchemaExpr(expr) {
    if (!expr) return null;
    if (expr.type === "ObjectExpression") return extractObjectSchema(expr);
    if (expr.type === "Identifier" && zodObjects.has(expr.name)) return zodObjects.get(expr.name);
    if (expr.type === "MemberExpression" && !expr.computed && expr.object && expr.object.type === "Identifier"
        && expr.property && expr.property.name === "shape" && zodObjects.has(expr.object.name)) {
      return zodObjects.get(expr.object.name);
    }
    if (expr.type === "CallExpression" && expr.callee && expr.callee.type === "MemberExpression"
        && expr.callee.property && expr.callee.property.name === "object" && expr.arguments[0]) {
      return extractObjectSchema(expr.arguments[0]);
    }
    return null;
  }

  for (const stmt of ast.program.body) {
    const decl = stmt.type === "ExportNamedDeclaration" ? stmt.declaration : stmt;
    if (!decl || decl.type !== "VariableDeclaration") continue;
    for (const d of decl.declarations || []) {
      if (!d.id || d.id.type !== "Identifier" || !d.init) continue;
      const pat = regexPatternOf(d.init);
      if (pat !== null) moduleRegexes.set(d.id.name, pat);
    }
  }
  for (const stmt of ast.program.body) {
    const decl = stmt.type === "ExportNamedDeclaration" ? stmt.declaration : stmt;
    if (!decl || decl.type !== "VariableDeclaration") continue;
    for (const d of decl.declarations || []) {
      if (!d.id || d.id.type !== "Identifier" || !d.init) continue;
      const sc = resolveSchemaExpr(d.init);
      if (sc) zodObjects.set(d.id.name, sc);
    }
  }

  walk(ast, (n) => {
    if (n.type !== "CallExpression") return;
    const [, prop] = calleeNameFromNode(n);
    if (!prop || !/^(tool|registerTool)$/.test(prop)) return;
    const args = n.arguments || [];
    const last = args[args.length - 1];
    const fn = unwrapToFunction(last);
    if (!fn) return;
    let schema = null;
    if (prop === "registerTool" && args[1] && args[1].type === "ObjectExpression") {
      const inp = args[1].properties.find((p) => p.type === "ObjectProperty" && p.key && p.key.name === "inputSchema");
      if (inp) schema = resolveSchemaExpr(inp.value);
    } else if (args.length >= 3) {
      for (let i = 1; i < args.length - 1; i++) {
        const sc = resolveSchemaExpr(args[i]);
        if (sc) { schema = sc; break; }
      }
    }
    if (schema) handlerSchemas.set(fn, schema);
  });

  return { moduleRegexes, zodObjects, handlerSchemas };
}

function analyzeFunction(code, fn, isMcpTool, fixedCalls, inheritedGuards = [], fileSchemas = null) {
  const { names, identParams } = handlerParams(fn);
  // tainted identifiers and a map alias -> originating source param
  const tainted = new Set([...names, ...identParams]);
  const paramOf = new Map();
  for (const n of names) paramOf.set(n, n);
  for (const n of identParams) paramOf.set(n, n);

  const arrayElems = new Map();   // varName -> [elem nodes]
  const stringConsts = new Map(); // varName -> literal string (binary resolution)
  const mitigations = inheritedGuards.map((g) => ({ ...g, inherited: true }));
  const constrained = new Set();
  const fnSchema = fileSchemas && fileSchemas.handlerSchemas.get(fn);
  if (fnSchema) {
    for (const p of fnSchema.constrained) constrained.add(p);
    for (const p of fnSchema.dashGuarded) {
      mitigations.push({ kind: "dash_check", detail: `Zod schema regex/min constraint on ${p}`, param: p, inherited: true });
    }
  }

  // Parent map over the handler body, for dominance/ordering of inline guards
  // (so a guard runs on the path to the sink, like the Python backend).
  const parent = new Map();
  walk(fn.body, (node) => {
    for (const k of Object.keys(node)) {
      if (k === "loc" || k === "start" || k === "end" || k === "range") continue;
      const v = node[k];
      if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === "string") parent.set(c, node); }
      else if (v && typeof v.type === "string") parent.set(v, node);
    }
  });
  const isFunctionNode = (t) => t === "FunctionDeclaration" || t === "FunctionExpression"
    || t === "ArrowFunctionExpression" || t === "ObjectMethod" || t === "ClassMethod"
    || t === "ClassPrivateMethod" || t === "TSDeclareMethod";

  // Is `block` reached unconditionally from the handler entry? Only blocks and
  // try-BLOCKS on the way up (the real guards sit in a top-level `try { … }`);
  // an if/loop/switch/catch/finally/labeled/nested-function in between means not.
  function blockUnconditional(block) {
    let cur = block;
    while (cur && cur !== fn.body) {
      const par = parent.get(cur);
      if (!par) return false;
      const pt = par.type;
      if (pt === "IfStatement" || pt === "SwitchStatement" || pt === "SwitchCase"
          || pt === "ForStatement" || pt === "ForInStatement" || pt === "ForOfStatement"
          || pt === "WhileStatement" || pt === "DoWhileStatement" || pt === "CatchClause"
          || pt === "LabeledStatement" || isFunctionNode(pt)) return false;
      if (pt === "TryStatement" && (par.handler === cur || par.finalizer === cur)) return false;
      cur = par;
    }
    return true;
  }
  // If `guardNode` runs UNCONDITIONALLY on entry, return the block statement that
  // carries it; else null. One climb rejects every conditional between the guard
  // and its block — a branch body (incl. a brace-less `if (c) guard()`), a
  // short-circuit `&&`/`||`/`??` / `?:` operand, an optional call/member, a
  // default-value pattern, a try handler/finalizer, or a nested function — and
  // then requires the enclosing block itself to be reached unconditionally.
  function guardStatement(guardNode) {
    let cur = guardNode;
    while (cur) {
      const par = parent.get(cur);
      if (!par) return null;
      const pt = par.type;
      if (pt === "BlockStatement" || pt === "Program")
        return blockUnconditional(par) ? cur : null;
      if (pt === "IfStatement" || pt === "SwitchStatement" || pt === "SwitchCase"
          || pt === "ForStatement" || pt === "ForInStatement" || pt === "ForOfStatement"
          || pt === "WhileStatement" || pt === "DoWhileStatement" || pt === "CatchClause"
          || pt === "LabeledStatement" || isFunctionNode(pt)) return null;
      if (pt === "LogicalExpression" && par.right === cur) return null;
      if (pt === "ConditionalExpression" && (par.consequent === cur || par.alternate === cur)) return null;
      if (pt === "OptionalCallExpression" || pt === "OptionalMemberExpression") return null;
      if (pt === "AssignmentPattern" && par.right === cur) return null;
      if (pt === "TryStatement" && (par.handler === cur || par.finalizer === cur)) return null;
      cur = par;
    }
    return null;
  }
  // Does the guard at statement `gstmt` dominate `sinkNode`? The sink must lie in
  // the SAME block as the guard (so a throw there skips it — a `try`/`catch` that
  // swallows the throw only matters for sinks OUTSIDE that block, which this
  // rejects), after the guard, and not inside a nested function.
  function guardDominatesSink(gstmt, sinkNode) {
    const gb = parent.get(gstmt);
    if (!gb || !gb.body) return false;
    let cur = sinkNode, child = null;
    while (cur) {
      const par = parent.get(cur);
      if (!par) return false;
      if (par === gb) { child = cur; break; }
      if (isFunctionNode(par.type)) return false;   // sink in a nested function
      cur = par;
    }
    const gi = gb.body.indexOf(gstmt), si = gb.body.indexOf(child);
    return gi !== -1 && si !== -1 && gi < si;
  }

  function taintSource(node) {
    if (!node || typeof node !== "object") return null;
    if (Array.isArray(node)) {
      for (const c of node) {
        const r = taintSource(c);
        if (r) return r;
      }
      return null;
    }
    if (node.type === "StringLiteral" || node.type === "NumericLiteral"
        || node.type === "BooleanLiteral" || node.type === "NullLiteral") return null;
    if (node.type === "Identifier") {
      return tainted.has(node.name) ? (paramOf.get(node.name) || node.name) : null;
    }
    if (node.type === "MemberExpression" && node.object && node.object.type === "Identifier"
        && tainted.has(node.object.name) && node.property && node.property.name) {
      return node.property.name;
    }
    if (node.type === "ConditionalExpression") {
      return taintSource(node.consequent) || taintSource(node.alternate);
    }
    if (node.type === "CallExpression" && node.callee && node.callee.type === "Identifier"
        && Object.prototype.hasOwnProperty.call(RETURN_DEPS, node.callee.name)) {
      const deps = RETURN_DEPS[node.callee.name];
      if (Array.isArray(deps)) {
        for (const idx of deps) {
          const r = taintSource(node.arguments[idx]);
          if (r) return r;
        }
        return null;
      }
    }
    for (const k of Object.keys(node)) {
      if (k === "loc" || k === "start" || k === "end" || k === "range"
          || k === "leadingComments" || k === "trailingComments" || k === "__name") continue;
      const r = taintSource(node[k]);
      if (r) return r;
    }
    return null;
  }

  function litInt(node) {
    if (!node) return null;
    if (node.type === "NumericLiteral" && Number.isInteger(node.value)) return node.value;
    if (node.type === "UnaryExpression" && node.operator === "-"
        && node.argument.type === "NumericLiteral" && Number.isInteger(node.argument.value))
      return -node.argument.value;
    return null;
  }

  function expandElements(elements, depth, allowTaintedFallback) {
    const out = [];
    for (const el of elements) {
      if (!el) continue;
      if (el.type === "SpreadElement") {
        const sub = resolveArrayExpr(el.argument, depth + 1, allowTaintedFallback);
        if (sub) out.push(...sub);
        else out.push(el.argument);
      } else {
        out.push(el);
      }
    }
    return out;
  }

  function resolveArrayExpr(node, depth = 0, allowTaintedFallback = false) {
    if (!node || depth > 8) return null;
    if (node.type === "ArrayExpression")
      return expandElements(node.elements, depth, allowTaintedFallback);
    if (node.type === "Identifier" && arrayElems.has(node.name))
      return expandElements(arrayElems.get(node.name), depth, allowTaintedFallback);
    if (node.type === "CallExpression" && node.callee && node.callee.type === "Identifier"
        && ARGV_HELPERS[node.callee.name]) {
      const helper = ARGV_HELPERS[node.callee.name];
      if (helper && Array.isArray(helper.template)) {
        const out = [];
        for (const item of helper.template) {
          if (item.kind === "lit") {
            out.push({ type: "StringLiteral", value: item.value });
          } else if (item.kind === "param") {
            const arg = node.arguments[item.idx];
            if (arg) out.push(arg);
          }
        }
        return out;
      }
    }
    if (node.type === "CallExpression" && node.callee.type === "MemberExpression"
        && !node.callee.computed && node.callee.property.type === "Identifier") {
      const m = node.callee.property.name;
      if (m === "slice") {
        const base = resolveArrayExpr(node.callee.object, depth + 1, allowTaintedFallback);
        if (base) {
          if (node.arguments.length === 0) return base.slice();
          const start = litInt(node.arguments[0]);
          const end = node.arguments.length >= 2 ? litInt(node.arguments[1]) : undefined;
          if (start !== null && (node.arguments.length < 2 || end !== null))
            return base.slice(start, end);
          return base.slice();
        }
        if (allowTaintedFallback && taintSource(node.callee.object) !== null)
          return [node.callee.object];
      }
      if (m === "concat") {
        const base = resolveArrayExpr(node.callee.object, depth + 1, allowTaintedFallback);
        if (base) {
          const out = base.slice();
          for (const arg of node.arguments) {
            const sub = resolveArrayExpr(arg, depth + 1, allowTaintedFallback);
            if (sub) out.push(...sub);
            else out.push(arg);
          }
          return out;
        }
      }
    }
    return null;
  }

  // ---- pass 1: array var tracking + aliases + mitigations ----
  const assignments = [];
  walk(fn.body, (n) => {
    if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier" && n.init) {
      const resolved = resolveArrayExpr(n.init, 0, false);
      if (resolved) arrayElems.set(n.id.name, resolved);
      else {
        const sv = litStr(n.init);
        if (sv !== null) stringConsts.set(n.id.name, sv);
        assignments.push(n);
      }
    }
    if (n.type === "AssignmentExpression" && n.left.type === "Identifier") assignments.push(n);
    // push/unshift
    if (n.type === "CallExpression" && n.callee.type === "MemberExpression"
        && n.callee.object.type === "Identifier") {
      const arr = n.callee.object.name;
      const m = n.callee.property && n.callee.property.name;
      if (m === "push" && arrayElems.has(arr)) arrayElems.get(arr).push(...n.arguments);
      else if (m === "unshift" && arrayElems.has(arr)) arrayElems.get(arr).unshift(...n.arguments);
    }
    // (inline startsWith/includes mitigations are collected after taint
    // propagation, control-flow- and polarity-aware — see collectInlineMitigations)
    // a project-local guard FUNCTION called on a tainted value, e.g.
    // assertNotFlagLike(input.name, "name"): a deny_dash guard is a leading-dash
    // check on that param, exactly like an inline value.startsWith("-") guard.
    if (n.type === "CallExpression" && n.callee.type === "Identifier"
        && GUARDS[n.callee.name] && GUARDS[n.callee.name].kind === "deny_dash") {
      // credit ONLY the argument passed at the index the guard actually tests, so
      // assertNotFlagLike(input.name, "name") protects 'name' and nothing else
      // (finding #1/#2). A guard whose tested index we don't know credits nothing.
      // `gstmt` is the guard's statement (null if it does not run unconditionally,
      // e.g. nested in an if/loop/catch, a `&&`/`?:` branch, or a nested function);
      // pass 2 credits it only for sinks that statement dominates.
      const gstmt = guardStatement(n);
      const tp = GUARDS[n.callee.name].testsParam;
      const a = gstmt && tp != null ? n.arguments[tp] : null;
      if (a) {
        const p = memberTaintParam(a, tainted, paramOf) ||
                  (a.type === "Identifier" && tainted.has(a.name) ? (paramOf.get(a.name) || a.name) : null);
        if (p) mitigations.push({ kind: "dash_check", detail: `${n.callee.name}() leading-dash guard`,
                                  param: p, gstmt });
      }
    }
    // Transitive custom guard wrapper (e.g. assertOperandsNotFlagLike(params)
    // calling assertNotFlagLike(params.name), ...).
    if (n.type === "CallExpression" && n.callee.type === "Identifier"
        && Array.isArray(GUARD_WRAPPERS[n.callee.name])) {
      const gstmt = guardStatement(n);
      if (gstmt) {
        for (const entry of GUARD_WRAPPERS[n.callee.name]) {
          const a = n.arguments[entry.paramIdx];
          if (!a) continue;
          if (entry.prop) {
            if (a.type === "Identifier" && tainted.has(a.name)) {
              mitigations.push({
                kind: "dash_check",
                detail: `${n.callee.name}() leading-dash guard on .${entry.prop}`,
                param: entry.prop,
                gstmt,
              });
            }
          } else {
            const p = memberTaintParam(a, tainted, paramOf) ||
                      (a.type === "Identifier" && tainted.has(a.name) ? (paramOf.get(a.name) || a.name) : null);
            if (p) mitigations.push({
              kind: "dash_check",
              detail: `${n.callee.name}() leading-dash guard`,
              param: p,
              gstmt,
            });
          }
        }
      }
    }
    // Explicit Zod `.parse(args)` inside handler: credit constrained & dashGuarded fields
    if (fileSchemas && n.type === "CallExpression" && n.callee && n.callee.type === "MemberExpression"
        && n.callee.object && n.callee.object.type === "Identifier"
        && n.callee.property && n.callee.property.name === "parse"
        && fileSchemas.zodObjects.has(n.callee.object.name)) {
      const gstmt = guardStatement(n);
      if (gstmt) {
        const sc = fileSchemas.zodObjects.get(n.callee.object.name);
        for (const p of sc.constrained) constrained.add(p);
        for (const p of sc.dashGuarded) {
          mitigations.push({ kind: "dash_check", detail: `Zod ${n.callee.object.name}.parse() constraint on ${p}`, param: p, gstmt });
        }
      }
    }
  });
  // alias propagation (simple fixpoint)
  let changed = true;
  while (changed) {
    changed = false;
    for (const a of assignments) {
      const rhs = a.init || a.right;
      const tgt = (a.id && a.id.name) || (a.left && a.left.name);
      if (!tgt || tainted.has(tgt)) continue;
      const s = taintSource(rhs);
      if (s) { tainted.add(tgt); paramOf.set(tgt, s); changed = true; }
    }
  }

  // inline mitigations, control-flow- and polarity-aware (TS #5/#8): an inline
  // `x.startsWith('-')` / `ALLOWED.includes(x)` clears a param only when it
  // GOVERNS A THROW with the right polarity. `if (x.startsWith('-')) log(x)`
  // (no throw) and `if (BLOCKED.includes(x)) throw` (a denylist, not an
  // allowlist) no longer clear. Mirrors the Python backend.
  collectInlineMitigations(fn.body, tainted, paramOf, mitigations, guardStatement, fileSchemas && fileSchemas.moduleRegexes);

  // ---- pass 2: find sinks ----
  const cands = [];
  walk(fn.body, (n) => {
    if (n.type !== "CallExpression") return;
    const [, prop] = calleeName(n);
    let argvIdx, binIdx = 0, viaWrapper = null, sinkKind;
    const matched = fixedCalls.get(n);
    const fixed = matched?.fn === fn ? matched.wrapper : null;
    if (fixed) {
      argvIdx = fixed.argvIdx;
      sinkKind = `wrapper.${prop}`;
    } else if (prop in SINKS) {
      argvIdx = SINKS[prop];
      if (argvIdx === null) return; // shell-command form, out of CWE-88 scope
      sinkKind = `child_process.${prop}`;
    } else if (prop && WRAPPERS[prop]) {
      const w = WRAPPERS[prop];
      argvIdx = w.argvIdx; binIdx = w.binIdx; viaWrapper = w.policy;
      sinkKind = `wrapper.${prop}`;
    } else {
      return;
    }
    const binNode = fixed ? null : n.arguments[binIdx];
    let binary = fixed ? fixed.binary : litStr(binNode);
    if (binary === null && binNode && binNode.type === "Identifier" && stringConsts.has(binNode.name))
      binary = stringConsts.get(binNode.name);
    const elts = resolveArrayExpr(n.arguments[argvIdx], 0, true);
    if (!elts) return;

    // argv[0] is the binary (execFile("git",[...]) => binary is arg0, argv array is args)
    // Model it the same as Python: synthesize argv = [binary, ...elts]
    const full = [binNode, ...elts];
    const argv = [];
    let prevFlag = null;
    full.forEach((el, i) => {
      const lit = fixed && i === 0 ? fixed.binary : litStr(el);
      const tsrc = lit !== null ? null : taintSource(el);
      let role = "unknown";
      if (tsrc !== null) role = roleFor(el, prevFlag, code);
      argv.push({
        index: i, is_literal: lit !== null, literal_value: lit,
        tainted: tsrc !== null, source_param: tsrc, role, src: fixed && i === 0 ? fixed.binary : src(code, el),
      });
      prevFlag = (lit !== null && lit.startsWith("-")) ? lit : null;
    });
    let sub = null, subIdx = null;
    for (let i = 1; i < argv.length; i++) {
      if (argv[i].is_literal && argv[i].literal_value && !argv[i].literal_value.startsWith("-")) {
        sub = argv[i].literal_value; subIdx = i; break;
      }
    }
    // a guard mitigates this sink only when its statement dominates the sink
    // (same block, before it, not swallowed by a try/catch, not across a nested
    // function). Emit clean objects — the guard AST node must not be serialized.
    const sinkLine = (n.loc && n.loc.start.line) || 0;
    const applicable = mitigations
      .filter((m) => m.inherited || (m.gstmt && guardDominatesSink(m.gstmt, n)))
      .map((m) => ({ kind: m.kind, detail: m.detail, param: m.param }));
    const R = (fn.__name && REACHABLE[fn.__name]) || null;
    cands.push({
      tool: { name: fn.__name || "<anonymous>", params: [...names, ...identParams],
              is_mcp_tool: !!isMcpTool, file: FILE, line: (fn.loc && fn.loc.start.line) || 0,
              tool_reachable: !!isMcpTool || !!(R && R.reachable),
              reach_grade: R && R.reachable ? R.grade : "",
              reach_chain: R && R.reachable ? (R.chain || []) : [] },
      site: { kind: sinkKind, binary, binary_dynamic: binary === null,
              file: FILE, line: sinkLine, argv },
      subcommand: sub, subcommand_index: subIdx,
      mitigations: applicable, constrained_params: [...constrained],
      via_wrapper: viaWrapper,
    });
  });
  return cands;
}

function memberTaintParam(node, tainted, paramOf) {
  if (!node) return null;
  if (node.type === "Identifier" && tainted.has(node.name)) return paramOf.get(node.name) || node.name;
  if (node.type === "MemberExpression" && node.object && node.object.type === "Identifier"
      && tainted.has(node.object.name) && node.property && node.property.name)
    return node.property.name;
  return null;
}

// Control-flow- and polarity-aware inline guards (TS #5/#8), mirroring the Python
// backend: an `if (TEST) { ... throw ... }` whose TEST — on its own, as an OR
// disjunct (an AND conjunct governs nothing alone) — rejects a tainted value is
// a mitigation. `x.startsWith('-')` (positive) is a dash guard; `!ALLOWED.includes
// (x)` (reject non-members of a constant non-dash array) is an allowlist, while
// `BLOCKED.includes(x)` (positive) is a DENYLIST and does NOT clear. A TEST that
// governs only a log/no-throw body clears nothing.
function collectInlineMitigations(body, tainted, paramOf, out, guardStatement, moduleRegexes = null) {
  function safeAllowArray(node) {
    // a constant array of string literals, none starting with '-'
    let arr = node;
    if (arr && arr.type === "Identifier") {
      let found = null, count = 0;
      walk(body, (m) => {
        if (m.type === "VariableDeclarator" && m.id && m.id.type === "Identifier"
            && m.id.name === arr.name && m.init) { found = m.init; count++; }
      });
      if (count !== 1) return false;
      arr = found;
    }
    if (!arr || arr.type !== "ArrayExpression" || arr.elements.length === 0) return false;
    return arr.elements.every((e) => {
      const s = strLit(e);
      return s !== null && !s.startsWith("-");
    });
  }
  // classify one predicate (true => reject); `negated` folds an enclosing `!`.
  // `gstmt` is the guard's statement, used by pass 2 for dominance/ordering.
  function credit(pred, negated, gstmt) {
    if (!pred) return;
    if (pred.type === "UnaryExpression" && pred.operator === "!") { credit(pred.argument, !negated, gstmt); return; }
    const isCall = pred.type === "CallExpression" && pred.callee.type === "MemberExpression"
      && pred.callee.property;
    if (!isCall) return;
    const m = pred.callee.property.name;
    // dash guard: positive x.startsWith('-')
    if (!negated && m === "startsWith" && strLit(pred.arguments[0]) === "-") {
      const p = memberTaintParam(pred.callee.object, tainted, paramOf);
      if (p) out.push({ kind: "dash_check", detail: "startsWith('-') guard governing a throw", param: p, gstmt });
      return;
    }
    // allowlist: reject NON-members => `!ALLOWED.includes(x)` (negated includes)
    if (negated && m === "includes") {
      const p = memberTaintParam(pred.arguments[0], tainted, paramOf);
      if (p && safeAllowArray(pred.callee.object))
        out.push({ kind: "allowlist", detail: "includes() allowlist governing a throw", param: p, gstmt });
      return;
    }
    // regex guard: `if (!/^[a-zA-Z0-9]+$/.test(x)) throw ...` or `if (!RE.test(x)) throw ...`
    if (negated && m === "test" && pred.arguments[0]) {
      const pat = resolveRegexPattern(pred.callee.object, body, moduleRegexes);
      if (pat && isSafeNonDashRegex(pat)) {
        const p = memberTaintParam(pred.arguments[0], tainted, paramOf);
        if (p) out.push({ kind: "dash_check", detail: "regex .test() guard governing a throw", param: p, gstmt });
      }
    }
    // positive BLOCKED.includes(x) is a denylist on a raw value: not credited.
  }
  // disjuncts of `||` each independently trigger the reject; `&&` does not,
  // EXCEPT the idiomatic `x && x.startsWith('-')` where falsy x cannot start with '-'.
  function rejectors(test) {
    if (test.type === "LogicalExpression" && test.operator === "||")
      return [...rejectors(test.left), ...rejectors(test.right)];
    if (test.type === "LogicalExpression" && test.operator === "&&") {
      const r = test.right;
      if (r && r.type === "CallExpression" && r.callee && r.callee.type === "MemberExpression"
          && r.callee.property && r.callee.property.name === "startsWith"
          && strLit(r.arguments[0]) === "-") {
        const lParam = memberTaintParam(test.left, tainted, paramOf);
        const rParam = memberTaintParam(r.callee.object, tainted, paramOf);
        if (lParam && lParam === rParam) return [r];
      }
      return [];
    }
    return [test];
  }
  function throwsUnconditionally(node) {
    if (!node) return false;
    if (node.type === "ThrowStatement" || node.type === "ReturnStatement") return true;
    if (node.type === "BlockStatement")
      return node.body.some((s) => s.type === "ThrowStatement" || s.type === "ReturnStatement");
    return false;
  }
  // An `if (TEST) { … throw … }` is a guard only when it is reached
  // UNCONDITIONALLY from the handler entry (guardStatement returns its statement
  // only when every ancestor up to the body is a block or try-block, never an
  // outer if/loop/catch or a nested function) — matching the Python backend. Its
  // statement is recorded so pass 2 credits it only for the sinks it dominates.
  walk(body, (s) => {
    if (s.type === "IfStatement" && !s.alternate && throwsUnconditionally(s.consequent)) {
      const gstmt = guardStatement(s);
      if (gstmt) for (const pred of rejectors(s.test)) credit(pred, false, gstmt);
    }
  });
}

function roleFor(el, prevFlag, code) {
  if (el.type === "TemplateLiteral" && el.quasis[0] && el.quasis[0].value.cooked) {
    if (el.quasis[0].value.cooked.startsWith("-")) return "option_form";
    if (prevFlag === null) return "unknown";
  }
  if (el.type === "BinaryExpression" && el.operator === "+" ) {
    const left = litStr(el.left);
    if (left) {
      if (left.startsWith("-")) return "option_form";
      if (prevFlag === null) return "unknown";
    }
  }
  if (prevFlag !== null) return "option_value";
  return "positional";
}

// minimal recursive AST walker
function walk(node, visit) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) { for (const c of node) walk(c, visit); return; }
  if (typeof node.type === "string") visit(node);
  for (const k of Object.keys(node)) {
    if (k === "loc" || k === "start" || k === "end" || k === "range" || k === "leadingComments"
        || k === "trailingComments" || k === "__name") continue;
    walk(node[k], visit);
  }
}

// Tag functions with a name + whether they look like MCP tool handlers.
function collectHandlers(ast, fixedWrappers, fixedCalls) {
  const found = []; // {fn, isMcpTool}
  traverse(ast, {
    CallExpression(path) {
      const callee = path.node.callee;
      if (callee.type !== "Identifier") return;
      const binding = path.scope.getBinding(callee.name);
      const wrapper = binding && fixedWrappers[binding.identifier.start];
      if (wrapper && !path.node.arguments.slice(0, wrapper.argvIdx + 1).some(arg => arg.type === "SpreadElement"))
        fixedCalls.set(path.node, { wrapper, fn: path.getFunctionParent()?.node });
    },
    FunctionDeclaration(path) { path.node.__name = path.node.id && path.node.id.name;
      found.push({ fn: path.node, isMcpTool: hasToolDecorator(path.node) }); },
    FunctionExpression(path) { tagNamed(path); found.push({ fn: path.node, isMcpTool: inToolRegistration(path) }); },
    ArrowFunctionExpression(path) { tagNamed(path); found.push({ fn: path.node, isMcpTool: inToolRegistration(path) }); },
  });
  return found;
}

function tagNamed(path) {
  const p = path.parentPath;
  if (p.isVariableDeclarator() && p.node.id.name) path.node.__name = p.node.id.name;
  else if (p.isObjectProperty() && p.node.key && p.node.key.name) path.node.__name = p.node.key.name;
  else if (p.isCallExpression()) {
    // server.tool("name", schema, handler) -> use the string name arg
    const strArg = p.node.arguments.find((a) => a.type === "StringLiteral");
    if (strArg) path.node.__name = strArg.value;
  }
}

function hasToolDecorator(fn) {
  return (fn.decorators || []).some((d) => JSON.stringify(d).toLowerCase().includes("tool"));
}

function inToolRegistration(path) {
  const p = path.parentPath;
  if (p && p.isCallExpression()) {
    const [, prop] = calleeNameFromNode(p.node);
    if (prop && /tool|registertool|command|handler/i.test(prop)) return true;
  }
  return false;
}

function calleeNameFromNode(node) {
  const c = node.callee;
  if (!c) return [null, null];
  if (c.type === "Identifier") return [null, c.name];
  if (c.type === "MemberExpression") return [null, c.property && c.property.name];
  return [null, null];
}

let FILE = "<stdin>";
let WRAPPERS = {};
let GUARDS = {};
let GUARD_WRAPPERS = {};
let ARGV_HELPERS = {};
let RETURN_DEPS = {};
// name -> { reachable: bool, grade: "resolved"|"ambiguous", chain: [names] } for
// the functions defined in THIS file, computed cross-file by the Python layer.
let REACHABLE = {};
let Q3_HELPERS = {};
let Q3_CALLER_SAFE = {};

// Compute guards inherited by private (non-exported) top-level functions when
// EVERY call site in this file passes an argument already dominated by a
// leading-dash guard in the caller (e.g. installHelmChart calling
// assertOperandsNotFlagLike(params) before installHelmChartTemplate(params)).
function computePrivateInheritedGuards(ast) {
  const privateFns = new Map(); // name -> FunctionDeclaration
  const exportedNames = new Set();
  for (const stmt of ast.program.body) {
    if (stmt.type === "FunctionDeclaration" && stmt.id && stmt.id.name) {
      privateFns.set(stmt.id.name, stmt);
    } else if (stmt.type === "ExportNamedDeclaration") {
      for (const spec of stmt.specifiers || []) {
        if (spec.local && spec.local.name) exportedNames.add(spec.local.name);
      }
    } else if (stmt.type === "ExportDefaultDeclaration" && stmt.declaration && stmt.declaration.type === "Identifier") {
      exportedNames.add(stmt.declaration.name);
    }
  }
  for (const nm of exportedNames) privateFns.delete(nm);
  if (privateFns.size === 0) return new Map();

  // Quick helper: collect dominating top-level guard calls inside a caller block
  // returning [{ stmtIndex, targetIdent, guardedParams: Set<string> }]
  function callerGuardsForBlock(bodyStmts) {
    const out = [];
    bodyStmts.forEach((stmt, idx) => {
      if (stmt.type !== "ExpressionStatement" || !stmt.expression
          || stmt.expression.type !== "CallExpression") return;
      const call = stmt.expression;
      if (call.callee.type !== "Identifier") return;
      const cname = call.callee.name;
      if (Array.isArray(GUARD_WRAPPERS[cname])) {
        for (const entry of GUARD_WRAPPERS[cname]) {
          const arg = call.arguments[entry.paramIdx];
          if (!arg || arg.type !== "Identifier") continue;
          if (entry.prop) {
            out.push({ idx, ident: arg.name, param: entry.prop, detail: `${cname}() in caller` });
          } else {
            out.push({ idx, ident: arg.name, param: arg.name, detail: `${cname}() in caller` });
          }
        }
      } else if (GUARDS[cname] && GUARDS[cname].kind === "deny_dash" && GUARDS[cname].testsParam != null) {
        const arg = call.arguments[GUARDS[cname].testsParam];
        if (arg && arg.type === "Identifier") {
          out.push({ idx, ident: arg.name, param: arg.name, detail: `${cname}() in caller` });
        } else if (arg && arg.type === "MemberExpression" && !arg.computed
            && arg.object && arg.object.type === "Identifier" && arg.property && arg.property.name) {
          out.push({ idx, ident: arg.object.name, param: arg.property.name, detail: `${cname}() in caller` });
        }
      }
    });
    return out;
  }

  // Track every call site of each private function across the file
  const callSites = new Map(); // fnName -> [Set<string> of guarded params at this call site]
  for (const name of privateFns.keys()) callSites.set(name, []);

  // Build parent map for the whole AST to find enclosing function & top-level stmt index
  const callers = [];
  eachNamedFunction(ast, (fn) => callers.push(fn));

  const seenCalls = new Set();
  for (const caller of callers) {
    if (!caller.body || caller.body.type !== "BlockStatement") continue;
    const bodyStmts = caller.body.body;
    const guards = callerGuardsForBlock(bodyStmts);
    bodyStmts.forEach((stmt, sIdx) => {
      walk(stmt, (n) => {
        if (n.type !== "CallExpression" || n.callee.type !== "Identifier") return;
        const targetName = n.callee.name;
        if (!privateFns.has(targetName)) return;
        seenCalls.add(n);
        const a0 = n.arguments[0];
        const guardedHere = new Map(); // param -> detail
        if (a0 && a0.type === "Identifier") {
          for (const g of guards) {
            if (g.idx < sIdx && g.ident === a0.name) {
              guardedHere.set(g.param, g.detail);
            }
          }
        }
        callSites.get(targetName).push(guardedHere);
      });
    });
  }

  // Any call to a private function outside the tracked callers invalidates inheritance
  walk(ast, (n) => {
    if (n.type === "CallExpression" && n.callee.type === "Identifier"
        && privateFns.has(n.callee.name) && !seenCalls.has(n)) {
      callSites.get(n.callee.name).push(new Map());
    }
  });

  const inherited = new Map(); // fnNode -> [{ kind, detail, param }]
  for (const [name, fnNode] of privateFns.entries()) {
    const sites = callSites.get(name);
    if (!sites || sites.length === 0) continue;
    let common = new Map(sites[0]);
    for (let i = 1; i < sites.length; i++) {
      for (const k of [...common.keys()]) {
        if (!sites[i].has(k)) common.delete(k);
      }
    }
    if (common.size > 0) {
      inherited.set(fnNode, [...common.entries()].map(([param, detail]) => ({
        kind: "dash_check",
        detail: `caller-validated (${detail})`,
        param,
      })));
    }
  }
  return inherited;
}

// argv:  extract.js <file> [--collect] [--wrappers <json>] [--guards <json>]
//        extract.js --batch   (reads JSON request from stdin, writes JSON results to stdout)
//   --collect            emit this file's wrapper/guard summary (pass 1)
//   --wrappers <file>    merged wrapper registry to treat as extra sinks (pass 2)
//   --guards <file>      merged guard registry, for handler-level guard calls
//   --fixed-wrappers <file>   literal-binary wrappers keyed by local binding offset
function parseArgs(argv) {
  const rest = argv.slice(2);
  let file = null, collect = false, batch = false, wrappersFile = null, guardsFile = null, reachableFile = null;
  let fixedWrappersFile = null;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "--collect") collect = true;
    else if (rest[i] === "--batch") batch = true;
    else if (rest[i] === "--wrappers") wrappersFile = rest[++i];
    else if (rest[i] === "--fixed-wrappers") fixedWrappersFile = rest[++i];
    else if (rest[i] === "--guards") guardsFile = rest[++i];
    else if (rest[i] === "--tool-reachable") reachableFile = rest[++i];
    else if (!file) file = rest[i];
  }
  return { file: file || "<stdin>", collect, batch, wrappersFile, guardsFile, reachableFile, fixedWrappersFile };
}

function readSource(filePath) {
  return fs.readFileSync(filePath === "<stdin>" ? 0 : filePath, "utf8");
}

function collectOne(filePath) {
  FILE = filePath;
  let code, ast;
  try {
    code = readSource(filePath);
    ast = parse(code, filePath);
  } catch (e) {
    return { file: FILE, wrappers: {}, guards: {}, error: String(e) };
  }
  let res;
  try { res = { ...collectWrappers(ast), fixedWrappers: collectFixedWrappers(ast), ...collectHelpers(ast) }; }
  catch (e) { res = { wrappers: {}, guards: {}, error: String(e) }; }
  let reach;
  try { reach = collectReachability(ast); }
  catch (e) { reach = { file: FILE, fnDefs: [], fnEdges: {}, imports: {}, entries: [], reachError: String(e) }; }
  let q3Info;
  try { q3Info = q3Extract.collectFileQ3Info(ast, code); }
  catch (e) { q3Info = { helpers: {}, calls: [] }; }
  return { file: FILE, ...res, reach, q3Info };
}

function analyzeOne(filePath, fixedWrappers) {
  FILE = filePath;
  let code, ast;
  try {
    code = readSource(filePath);
    ast = parse(code, filePath);
  } catch (e) {
    return { candidates: [], error: String(e) };
  }
  const out = [];
  const fnErrors = [];
  const fixedCalls = new WeakMap();
  const inheritedGuards = computePrivateInheritedGuards(ast);
  const fileSchemas = collectFileSchemas(ast);
  const fileQ3Ctx = q3Extract.collectFileQ3Context(ast);
  for (const { fn, isMcpTool } of collectHandlers(ast, fixedWrappers || {}, fixedCalls)) {
    try {
      out.push(...analyzeFunction(code, fn, isMcpTool, fixedCalls, inheritedGuards.get(fn) || [], fileSchemas));
      out.push(...q3Extract.analyzeFunctionQ3(code, fn, isMcpTool, filePath, REACHABLE, fileSchemas, fileQ3Ctx, Q3_HELPERS, Q3_CALLER_SAFE));
    }
    catch (e) { fnErrors.push(`${fn.__name || "<fn>"}: ${String(e)}`); }
  }
  try {
    out.push(...q3Extract.analyzeFileTransport(code, ast, filePath));
  }
  catch (e) { fnErrors.push(`<transport>: ${String(e)}`); }
  return { candidates: out, fnErrors };
}

function main() {
  const { file, collect, batch, wrappersFile, guardsFile, reachableFile, fixedWrappersFile } = parseArgs(process.argv);

  if (batch) {
    const req = JSON.parse(fs.readFileSync(0, "utf8"));
    const files = Array.isArray(req.files) ? req.files : [];
    const results = Object.create(null);
    if (req.mode === "collect") {
      for (const f of files) results[f] = collectOne(f);
    } else {
      WRAPPERS = req.wrappers || {};
      GUARDS = req.guards || {};
      GUARD_WRAPPERS = req.guard_wrappers || {};
      ARGV_HELPERS = req.argv_helpers || {};
      RETURN_DEPS = req.return_deps || {};
      Q3_HELPERS = req.q3_helpers || {};
      Q3_CALLER_SAFE = req.q3_caller_safe || {};
      const reachByFile = req.reachable || {};
      const fixedByFile = req.fixed_wrappers || {};
      for (const f of files) {
        REACHABLE = reachByFile[f] || {};
        results[f] = analyzeOne(f, fixedByFile[f] || {});
      }
    }
    process.stdout.write(JSON.stringify({ results }));
    return;
  }

  if (collect) {
    process.stdout.write(JSON.stringify(collectOne(file)));
    return;
  }

  if (wrappersFile) {
    try { WRAPPERS = JSON.parse(fs.readFileSync(wrappersFile, "utf8")) || {}; }
    catch (e) { WRAPPERS = {}; }
  }
  if (guardsFile) {
    try { GUARDS = JSON.parse(fs.readFileSync(guardsFile, "utf8")) || {}; }
    catch (e) { GUARDS = {}; }
  }
  if (reachableFile) {
    try { REACHABLE = JSON.parse(fs.readFileSync(reachableFile, "utf8")) || {}; }
    catch (e) { REACHABLE = {}; }
  }
  const fixedWrappers = fixedWrappersFile ? JSON.parse(fs.readFileSync(fixedWrappersFile, "utf8")) : {};
  process.stdout.write(JSON.stringify(analyzeOne(file, fixedWrappers)));
}
main();
