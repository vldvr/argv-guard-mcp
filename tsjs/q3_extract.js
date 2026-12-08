"use strict";
// Q3 static extractors for TypeScript / JavaScript MCP servers:
//   - CWE-78: OS Command Injection (exec, execSync, spawn/execFile with shell: true, sh -c)
//   - CWE-22: Path Traversal (fs read/write/delete sinks)
//   - CWE-918: SSRF (fetch, axios, http/https, got, undici)
//   - CWE-200 / CWE-209: Trust boundaries & sensitive data / stack trace leaks in MCP tool outputs

const SKIP_PARAMS = new Set(["req", "res", "ctx", "context", "extra", "signal", "_"]);
const SHELL_SINKS = new Set(["exec", "execSync", "execAsync"]);
const SHELL_OPT_SINKS = new Set(["spawn", "spawnSync", "execFile", "execFileSync", "execa", "execaSync"]);
const SHELL_BINARIES = new Set(["sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"]);
const SHELL_C_FLAGS = new Set(["-c", "/c", "/C", "-Command", "-command"]);
const SHELL_QUOTE_FNS = new Set(["shellEscape", "escapeShellArg", "shellQuote", "quote"]);
const FS_READ_SINKS = new Set(["readFile", "readFileSync", "readdir", "readdirSync", "createReadStream"]);
const FS_WRITE_SINKS = new Set([
  "writeFile", "writeFileSync", "appendFile", "appendFileSync",
  "unlink", "unlinkSync", "rm", "rmSync", "rmdir", "rmdirSync",
  "mkdir", "mkdirSync", "rename", "renameSync", "copyFile", "copyFileSync",
  "createWriteStream",
]);
const HTTP_METHODS = new Set(["get", "post", "put", "delete", "patch", "head", "request", "fetch"]);
const HTTP_CLIENTS = new Set(["axios", "got", "http", "https", "undici", "superagent", "ky"]);
const HARDCODED_HOST_RE = /^https?:\/\/[^/\s{}$]+\//i;
const HARDCODED_BASE_URL_RE = /^https?:\/\/[^/\s{}$]+/i;
const FS_MODULE_SOURCES = new Set(["fs", "node:fs", "fs/promises", "node:fs/promises", "fs-extra"]);
const SECRET_ENV_KEY_RE = /(SECRET|TOKEN|API_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY|ACCESS_?KEY|DATABASE_?URL)/i;
const SENSITIVE_FILE_RE = /(^|\/)(\.env(\.[a-z0-9_-]+)?|id_rsa|id_ed25519|\.aws\/credentials|\/etc\/shadow|\.npmrc|\.netrc)$/i;
const REDACT_FN_RE = /(redact|mask|sanitize|scrub|filterEnv|safeEnv)/i;
const REDACT_VALUE_TOKENS = ["redacted", "***", "[masked]", "<redacted>", "****"];

function isFunctionNode(n) {
  return (
    n &&
    (n.type === "FunctionDeclaration" ||
      n.type === "FunctionExpression" ||
      n.type === "ArrowFunctionExpression" ||
      n.type === "ObjectMethod" ||
      n.type === "ClassMethod")
  );
}

// Walk AST nodes belonging to `fn` without descending into nested function bodies.
function walkScope(node, visit) {
  if (!node || typeof node !== "object") return;
  visit(node);
  for (const key of Object.keys(node)) {
    if (key === "loc" || key === "start" || key === "end" || key === "extra" || key === "tokens" || key === "comments") {
      continue;
    }
    const val = node[key];
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item && typeof item === "object" && typeof item.type === "string") {
          if (isFunctionNode(item)) continue;
          walkScope(item, visit);
        }
      }
    } else if (val && typeof val === "object" && typeof val.type === "string") {
      if (isFunctionNode(val)) continue;
      walkScope(val, visit);
    }
  }
}

function snippet(code, node, maxLen = 80) {
  if (!node || typeof node.start !== "number" || typeof node.end !== "number") return "";
  const s = code.slice(node.start, node.end).replace(/\s+/g, " ").trim();
  return s.length <= maxLen ? s : s.slice(0, maxLen - 3) + "...";
}

function constStr(node) {
  if (!node) return null;
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0 && node.quasis.length === 1) {
    return node.quasis[0].value.cooked;
  }
  return null;
}

function memberChain(node) {
  const parts = [];
  let cur = node;
  while (cur && cur.type === "MemberExpression" && !cur.computed) {
    if (cur.property && cur.property.type === "Identifier") parts.push(cur.property.name);
    cur = cur.object;
  }
  if (cur && cur.type === "Identifier") parts.push(cur.name);
  else if (cur && cur.type === "ThisExpression") parts.push("this");
  return parts.reverse().join(".");
}

function extractParams(fn) {
  const params = [];
  const collectPat = (p) => {
    if (!p) return;
    if (p.type === "Identifier") {
      if (!SKIP_PARAMS.has(p.name)) params.push(p.name);
    } else if (p.type === "AssignmentPattern") {
      collectPat(p.left);
    } else if (p.type === "RestElement") {
      collectPat(p.argument);
    } else if (p.type === "ObjectPattern") {
      for (const prop of p.properties || []) {
        if (prop.type === "ObjectProperty") collectPat(prop.value);
        else if (prop.type === "RestElement") collectPat(prop.argument);
      }
    } else if (p.type === "ArrayPattern") {
      for (const el of p.elements || []) collectPat(el);
    }
  };
  for (const p of fn.params || []) collectPat(p);
  return params;
}

function hasShellTrueOpt(args) {
  for (const a of args) {
    if (a && a.type === "ObjectExpression") {
      for (const prop of a.properties || []) {
        if (prop.type === "ObjectProperty") {
          const k = prop.key && (prop.key.name || prop.key.value);
          if (k === "shell" && prop.value && prop.value.type === "BooleanLiteral" && prop.value.value === true) {
            return true;
          }
        }
      }
    }
  }
  return false;
}

function strictRegexKind(pattern) {
  if (!pattern || !pattern.startsWith("^") || !pattern.endsWith("$")) return null;
  const body = pattern.slice(1, -1);
  for (const bad of [".*", ".+", "/", ";", "|", "&", "`", "$", "(", ")", "<", ">", " ", "\\s"]) {
    if (body.includes(bad)) return null;
  }
  if (!/^\^(?:(?:\[[a-zA-Z0-9_.\-]+\]|\\w|\\d|[a-zA-Z0-9_\-])(?:[*+?]?|\{[0-9,]+\}))+\$$/.test(pattern)) {
    return null;
  }
  return body.includes(".") ? "regex_strict" : "regex_path_safe";
}

function isHashDigestCall(node) {
  if (!node || node.type !== "CallExpression") return false;
  if (node.callee && node.callee.type === "MemberExpression" && !node.callee.computed) {
    if (node.callee.property && node.callee.property.name === "digest") {
      return constStr(node.arguments && node.arguments[0]) === "hex";
    }
  }
  return false;
}

function extractZodEnumKeys(node, outSet) {
  if (!node || typeof node !== "object") return;
  let objExpr = null;
  if (node.type === "ObjectExpression") {
    objExpr = node;
  } else if (
    node.type === "CallExpression" &&
    node.callee &&
    node.callee.type === "MemberExpression" &&
    node.callee.property &&
    node.callee.property.name === "object" &&
    node.arguments &&
    node.arguments[0] &&
    node.arguments[0].type === "ObjectExpression"
  ) {
    objExpr = node.arguments[0];
  }
  if (!objExpr) return;
  for (const prop of objExpr.properties || []) {
    if (prop.type !== "ObjectProperty") continue;
    const key = prop.key && (prop.key.name || prop.key.value);
    if (!key) continue;
    // Detect z.enum([...]) or z.literal(...) anywhere in the chain (e.g. z.enum([...]).describe(...))
    let cur = prop.value;
    while (cur && cur.type === "CallExpression") {
      const ch = memberChain(cur.callee);
      const last = ch.split(".").pop();
      if (last === "enum" || last === "nativeEnum" || last === "literal") {
        outSet.add(key);
        break;
      }
      if (cur.callee && cur.callee.type === "MemberExpression") {
        cur = cur.callee.object;
      } else {
        break;
      }
    }
  }
}

function collectFileQ3Context(ast) {
  const urlConsts = new Set();
  const regexConsts = new Map();
  const nonFsBindings = new Set();
  const inlineEnumParams = new WeakMap();

  const body = (ast && ast.program && ast.program.body) || [];
  for (const stmt of body) {
    // Track imports from non-fs modules so custom helpers like `readFile(sessionId, ...)` aren't mistaken for fs.readFile
    if (stmt.type === "ImportDeclaration" && stmt.source && typeof stmt.source.value === "string") {
      if (!FS_MODULE_SOURCES.has(stmt.source.value)) {
        for (const spec of stmt.specifiers || []) {
          if (spec.local && spec.local.name) nonFsBindings.add(spec.local.name);
        }
      }
    }
    if (stmt.type === "FunctionDeclaration" && stmt.id && stmt.id.name) {
      nonFsBindings.add(stmt.id.name);
    }
    if (stmt.type === "ExportNamedDeclaration" && stmt.declaration) {
      const decl = stmt.declaration;
      if (decl.type === "FunctionDeclaration" && decl.id && decl.id.name) {
        nonFsBindings.add(decl.id.name);
      }
      if (decl.type === "VariableDeclaration") {
        for (const d of decl.declarations || []) {
          if (d.id && d.id.type === "Identifier" && d.init) {
            const s = constStr(d.init);
            if (s && HARDCODED_BASE_URL_RE.test(s)) urlConsts.add(d.id.name);
            if (d.init.type === "RegExpLiteral" && d.init.pattern) regexConsts.set(d.id.name, d.init.pattern);
          }
        }
      }
    }
    if (stmt.type === "VariableDeclaration") {
      for (const d of stmt.declarations || []) {
        if (d.id && d.id.type === "Identifier" && d.init) {
          const s = constStr(d.init);
          if (s && HARDCODED_BASE_URL_RE.test(s)) urlConsts.add(d.id.name);
          if (d.init.type === "RegExpLiteral" && d.init.pattern) regexConsts.set(d.id.name, d.init.pattern);
          if (isFunctionNode(d.init)) nonFsBindings.add(d.id.name);
        }
        // CommonJS destructured require from non-fs module
        if (
          d.id &&
          d.id.type === "ObjectPattern" &&
          d.init &&
          d.init.type === "CallExpression" &&
          d.init.callee &&
          d.init.callee.type === "Identifier" &&
          d.init.callee.name === "require" &&
          d.init.arguments &&
          d.init.arguments[0]
        ) {
          const modName = constStr(d.init.arguments[0]);
          if (modName && !FS_MODULE_SOURCES.has(modName)) {
            for (const prop of d.id.properties || []) {
              if (prop.type === "ObjectProperty" && prop.value && prop.value.type === "Identifier") {
                nonFsBindings.add(prop.value.name);
              }
            }
          }
        }
      }
    }
  }

  // Walk entire AST to link inline z.enum(...) schemas in server.registerTool / server.tool to their handler functions
  function walkAll(node) {
    if (!node || typeof node !== "object") return;
    if (node.type === "CallExpression" && node.callee && node.callee.type === "MemberExpression") {
      const m = node.callee.property && node.callee.property.name;
      if ((m === "registerTool" || m === "tool") && Array.isArray(node.arguments) && node.arguments.length >= 2) {
        const handler = node.arguments[node.arguments.length - 1];
        if (isFunctionNode(handler)) {
          const enums = new Set();
          for (let i = 1; i < node.arguments.length - 1; i++) {
            const arg = node.arguments[i];
            if (arg && arg.type === "ObjectExpression") {
              // Check both direct schema props `{ source: z.enum(...) }` and `{ inputSchema: z.object({ source: z.enum(...) }) }`
              extractZodEnumKeys(arg, enums);
              for (const prop of arg.properties || []) {
                if (prop.type === "ObjectProperty") {
                  const k = prop.key && (prop.key.name || prop.key.value);
                  if (k === "inputSchema" || k === "schema" || k === "parameters") {
                    extractZodEnumKeys(prop.value, enums);
                  }
                }
              }
            }
          }
          if (enums.size > 0) inlineEnumParams.set(handler, enums);
        }
      }
    }
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end" || key === "extra" || key === "tokens" || key === "comments") continue;
      const val = node[key];
      if (Array.isArray(val)) {
        for (const item of val) {
          if (item && typeof item === "object" && typeof item.type === "string") walkAll(item);
        }
      } else if (val && typeof val === "object" && typeof val.type === "string") {
        walkAll(val);
      }
    }
  }
  walkAll(ast);

  return { urlConsts, regexConsts, nonFsBindings, inlineEnumParams };
}

function collectFileQ3Info(ast, code) {
  const fileQ3Ctx = collectFileQ3Context(ast);
  const helpers = Object.create(null);
  const calls = [];

  // Collect all named functions and all function bodies (including anonymous handlers)
  const namedFns = [];
  const allFns = [];
  function walkFns(node, parentName) {
    if (!node || typeof node !== "object") return;
    if (isFunctionNode(node)) {
      const name = (node.id && node.id.name) || parentName || null;
      allFns.push({ fn: node, name });
      if (name) namedFns.push({ fn: node, name });
    }
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end" || key === "extra" || key === "tokens" || key === "comments") continue;
      const val = node[key];
      if (Array.isArray(val)) {
        for (const item of val) {
          if (item && typeof item === "object" && typeof item.type === "string") walkFns(item, null);
        }
      } else if (val && typeof val === "object" && typeof val.type === "string") {
        let nextName = null;
        if (node.type === "VariableDeclarator" && key === "init" && node.id && node.id.type === "Identifier") {
          nextName = node.id.name;
        } else if ((node.type === "ClassMethod" || node.type === "ObjectMethod") && node.key && node.key.type === "Identifier") {
          nextName = node.key.name;
        }
        walkFns(val, nextName);
      }
    }
  }
  walkFns(ast, null);

  // Build intraprocedural summary for each named function
  for (const { fn, name } of namedFns) {
    const params = extractParams(fn);
    const pIndex = new Map(params.map((p, i) => [p, i]));
    const guarded = Object.create(null);
    const predicate = Object.create(null);
    let hasThrow = false;
    let isRedactor = REDACT_FN_RE.test(name);

    const addMap = (m, idx, kind) => {
      if (!m[idx]) m[idx] = [];
      if (!m[idx].includes(kind)) m[idx].push(kind);
    };

    const resolvedVars = new Set();
    const taint = new Map(params.map((p) => [p, p]));
    const localTaint = (n) => {
      if (!n) return null;
      if (n.type === "Identifier") return taint.get(n.name) || null;
      if (n.type === "MemberExpression") return localTaint(n.object);
      if (n.type === "CallExpression" || n.type === "NewExpression") {
        if (n.callee && n.callee.type === "MemberExpression") {
          const bt = localTaint(n.callee.object);
          if (bt) return bt;
        }
        for (const a of n.arguments || []) {
          const t = localTaint(a);
          if (t) return t;
        }
      }
      if (n.type === "AwaitExpression" || n.type === "TSAsExpression" || n.type === "TSNonNullExpression") {
        return localTaint(n.argument || n.expression);
      }
      return null;
    };

    walkScope(fn.body, (n) => {
      if (n.type === "ThrowStatement") hasThrow = true;
      if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier" && n.init) {
        const t = localTaint(n.init);
        if (t) {
          taint.set(n.id.name, t);
          if (isPathResolveCall(n.init)) resolvedVars.add(n.id.name);
        }
      }
      if (n.type === "StringLiteral" && n.value) {
        const low = n.value.trim().toLowerCase();
        if (REDACT_VALUE_TOKENS.some((tok) => low.includes(tok))) isRedactor = true;
      }
      if (n.type === "CallExpression" && n.callee) {
        const ch = memberChain(n.callee);
        const last = ch.split(".").pop();
        if (REDACT_FN_RE.test(last)) isRedactor = true;
      }
      if (n.type === "IfStatement" && n.test) {
        const test = n.test.type === "UnaryExpression" && n.test.operator === "!" ? n.test.argument : n.test;
        if (test.type === "CallExpression" && test.callee && test.callee.type === "MemberExpression") {
          const prop = test.callee.property && test.callee.property.name;
          if (prop === "startsWith" && test.arguments && test.arguments.length >= 1) {
            const recv = test.callee.object;
            if (recv.type === "CallExpression" && (memberChain(recv.callee) === "path.relative" || memberChain(recv.callee) === "relative")) {
              const t = localTaint(recv);
              if (t && pIndex.has(t) && constStr(test.arguments[0]) === "..") addMap(guarded, pIndex.get(t), "path_confinement");
            } else {
              const isRes = (recv.type === "Identifier" && resolvedVars.has(recv.name)) || isPathResolveCall(recv);
              const t = localTaint(recv);
              if (t && pIndex.has(t) && isRes) addMap(guarded, pIndex.get(t), "path_confinement");
            }
          }
          if (prop === "test" && test.arguments && test.arguments.length >= 1) {
            let pat = null;
            if (test.callee.object.type === "RegExpLiteral") pat = test.callee.object.pattern;
            else if (test.callee.object.type === "Identifier" && fileQ3Ctx.regexConsts.has(test.callee.object.name)) {
              pat = fileQ3Ctx.regexConsts.get(test.callee.object.name);
            }
            const t = localTaint(test.arguments[0]);
            const rkind = pat ? strictRegexKind(pat) : null;
            if (t && pIndex.has(t) && rkind) addMap(guarded, pIndex.get(t), rkind);
          }
          if ((prop === "includes" || prop === "has") && test.arguments && test.arguments.length >= 1) {
            const t = localTaint(test.arguments[0]);
            const arg0 = test.arguments[0];
            const isHost = arg0 && arg0.type === "MemberExpression" && arg0.property && (arg0.property.name === "hostname" || arg0.property.name === "host");
            if (t && pIndex.has(t)) addMap(guarded, pIndex.get(t), isHost ? "url_host_allowlist" : "allowlist");
          }
        }
        const testSrc = snippet(code, n.test, 200);
        if (/(isPrivate|isLoopback|169\.254\.|127\.0\.0\.|isInternalHost|blockPrivate)/i.test(testSrc)) {
          const t = localTaint(n.test);
          if (t && pIndex.has(t)) addMap(guarded, pIndex.get(t), "private_ip_block");
        }
      }
      if (n.type === "ReturnStatement" && n.argument) {
        const ret = n.argument;
        if (isShellQuoteCall(ret)) {
          const t = localTaint(ret);
          if (t && pIndex.has(t)) addMap(guarded, pIndex.get(t), "shlex_quote");
        }
        if (isPathBasenameCall(ret)) {
          const t = localTaint(ret);
          if (t && pIndex.has(t)) addMap(guarded, pIndex.get(t), "path_basename");
        }
        if (ret.type === "CallExpression" && ret.callee && ret.callee.type === "MemberExpression") {
          const prop = ret.callee.property && ret.callee.property.name;
          if (prop === "test" && ret.arguments && ret.arguments.length >= 1) {
            let pat = null;
            if (ret.callee.object.type === "RegExpLiteral") pat = ret.callee.object.pattern;
            else if (ret.callee.object.type === "Identifier" && fileQ3Ctx.regexConsts.has(ret.callee.object.name)) {
              pat = fileQ3Ctx.regexConsts.get(ret.callee.object.name);
            }
            const t = localTaint(ret.arguments[0]);
            const rkind = pat ? strictRegexKind(pat) : null;
            if (t && pIndex.has(t) && rkind) addMap(predicate, pIndex.get(t), rkind);
          }
          if (prop === "startsWith" && ret.arguments && ret.arguments.length >= 1) {
            const recv = ret.callee.object;
            const isRes = (recv.type === "Identifier" && resolvedVars.has(recv.name)) || isPathResolveCall(recv);
            const t = localTaint(recv);
            if (t && pIndex.has(t) && isRes) addMap(predicate, pIndex.get(t), "path_confinement");
          }
          if ((prop === "includes" || prop === "has") && ret.arguments && ret.arguments.length >= 1) {
            const t = localTaint(ret.arguments[0]);
            const arg0 = ret.arguments[0];
            const isHost = arg0 && arg0.type === "MemberExpression" && arg0.property && (arg0.property.name === "hostname" || arg0.property.name === "host");
            if (t && pIndex.has(t)) addMap(predicate, pIndex.get(t), isHost ? "url_host_allowlist" : "allowlist");
          }
        }
      }
    });

    const finalGuarded = Object.create(null);
    for (const [idx, kinds] of Object.entries(guarded)) {
      const kept = kinds.filter((k) => hasThrow || k === "path_basename" || k === "shlex_quote");
      if (kept.length > 0) finalGuarded[idx] = kept;
    }

    if (Object.keys(finalGuarded).length > 0 || Object.keys(predicate).length > 0 || isRedactor) {
      helpers[name] = { params, guarded: finalGuarded, predicate, isRedactor };
    }
  }

  // Collect call-site argument safety for caller-safety propagation
  for (const { fn, name: callerName } of allFns) {
    const params = extractParams(fn);
    const taint = new Map(params.map((p) => [p, p]));
    const hardcodedVars = new Set();
    const isHardcoded = (n) => {
      if (!n) return false;
      if (n.type === "Identifier" && (hardcodedVars.has(n.name) || fileQ3Ctx.urlConsts.has(n.name))) return true;
      if (n.type === "TemplateLiteral" && n.quasis && n.quasis.length > 0) {
        const prefix = n.quasis[0].value && n.quasis[0].value.cooked;
        if (prefix && HARDCODED_HOST_RE.test(prefix)) return true;
        if (!prefix && n.expressions && n.expressions.length > 0) {
          const e0 = n.expressions[0];
          if (e0 && e0.type === "Identifier" && (fileQ3Ctx.urlConsts.has(e0.name) || hardcodedVars.has(e0.name))) return true;
        }
      }
      if (n.type === "BinaryExpression" && n.operator === "+") {
        const l = constStr(n.left);
        if (l && HARDCODED_HOST_RE.test(l)) return true;
        if (n.left && n.left.type === "Identifier" && (fileQ3Ctx.urlConsts.has(n.left.name) || hardcodedVars.has(n.left.name))) return true;
      }
      return false;
    };
    const argTaint = (n) => {
      if (!n) return null;
      if (isHashDigestCall(n)) return null;
      if (n.type === "Identifier") return taint.get(n.name) || null;
      if (n.type === "MemberExpression") return argTaint(n.object);
      if (n.type === "TemplateLiteral") {
        for (const ex of n.expressions || []) { const t = argTaint(ex); if (t) return t; }
        return null;
      }
      if (n.type === "BinaryExpression" || n.type === "LogicalExpression") return argTaint(n.left) || argTaint(n.right);
      if (n.type === "CallExpression" || n.type === "NewExpression") {
        if (n.callee && n.callee.type === "MemberExpression") { const bt = argTaint(n.callee.object); if (bt) return bt; }
        for (const a of n.arguments || []) { const t = argTaint(a); if (t) return t; }
        return null;
      }
      if (n.type === "AwaitExpression" || n.type === "TSAsExpression" || n.type === "TSNonNullExpression") {
        return argTaint(n.argument || n.expression);
      }
      return null;
    };
    walkScope(fn.body, (n) => {
      if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier" && n.init) {
        const t = argTaint(n.init);
        if (t) {
          taint.set(n.id.name, t);
          if (isHardcoded(n.init)) hardcodedVars.add(n.id.name);
        }
      }
    });
    walkScope(fn.body, (n) => {
      if (n.type !== "CallExpression") return;
      const callee = n.callee && n.callee.type === "Identifier" ? n.callee.name : null;
      if (!callee || callee === callerName) return;
      const argTags = (n.arguments || []).map((a) => {
        const t = argTaint(a);
        if (!t) return ["const_arg"];
        const tags = [];
        if (isHardcoded(a)) tags.push("hardcoded_url");
        if (isPathBasenameCall(a)) tags.push("path_basename");
        if (isShellQuoteCall(a)) tags.push("shlex_quote");
        return tags;
      });
      calls.push({ callee, args: argTags });
    });
  }

  return { helpers, calls };
}

function isShellQuoteCall(node) {
  if (!node || node.type !== "CallExpression") return false;
  const chain = memberChain(node.callee);
  const last = chain.split(".").pop();
  return SHELL_QUOTE_FNS.has(last);
}

function isPathBasenameCall(node) {
  if (!node || node.type !== "CallExpression") return false;
  const chain = memberChain(node.callee);
  return chain === "path.basename" || chain === "basename";
}

function isPathResolveCall(node) {
  if (!node || node.type !== "CallExpression") return false;
  const chain = memberChain(node.callee);
  return (
    chain === "path.resolve" ||
    chain === "path.normalize" ||
    chain === "fs.realpathSync" ||
    chain === "fs.promises.realpath" ||
    chain === "realpathSync" ||
    chain === "realpath" ||
    chain === "resolve"
  );
}

function analyzeFunctionQ3(code, fn, isMcpTool, filePath, reachableMap, fileSchemas, fileQ3Ctx, q3Helpers, q3CallerSafe) {
  const urlConsts = (fileQ3Ctx && fileQ3Ctx.urlConsts) || new Set();
  const regexConsts = (fileQ3Ctx && fileQ3Ctx.regexConsts) || new Map();
  const nonFsBindings = (fileQ3Ctx && fileQ3Ctx.nonFsBindings) || new Set();
  const inlineEnums = (fileQ3Ctx && fileQ3Ctx.inlineEnumParams && fileQ3Ctx.inlineEnumParams.get(fn)) || null;
  const helpersMap = q3Helpers || {};
  const callerSafeMap = q3CallerSafe || {};
  const params = extractParams(fn);
  const fnName = fn.__name || (fn.id && fn.id.name) || "<anonymous>";
  const fnLine = (fn.loc && fn.loc.start && fn.loc.start.line) || 1;
  const reachInfo = (reachableMap && reachableMap[fnName]) || null;
  const tool = {
    name: fnName,
    params,
    is_mcp_tool: Boolean(isMcpTool),
    file: filePath,
    line: fnLine,
    tool_reachable: Boolean(isMcpTool || (reachInfo && reachInfo.reachable)),
    reach_grade: (reachInfo && reachInfo.grade) || "",
    reach_chain: (reachInfo && reachInfo.chain) || [],
  };

  // Collect Zod/enum constrained params if available
  const constrained = new Set();
  if (fileSchemas && fileSchemas.enumParams) {
    for (const p of fileSchemas.enumParams) constrained.add(p);
  }
  if (inlineEnums) {
    for (const p of inlineEnums) constrained.add(p);
  }

  // Intraprocedural taint map: varName -> originating param
  const taint = new Map();
  for (const p of params) taint.set(p, p);
  const shellSafeVars = new Set();
  const pathSafeVars = new Set();
  const resolvedPathVars = new Set();
  const hardcodedHostVars = new Set();
  const parsedUrlVars = new Map();
  const secretVars = new Map();
  const errorVars = new Map();
  const mitigations = [];

  // Apply interprocedural caller-safety guarantees for non-tool helper functions
  if (!isMcpTool && fnName && callerSafeMap[fnName]) {
    for (const [idxStr, tags] of Object.entries(callerSafeMap[fnName])) {
      const idx = Number(idxStr);
      if (idx >= 0 && idx < params.length && Array.isArray(tags)) {
        const pname = params[idx];
        if (tags.includes("const_arg")) {
          taint.delete(pname);
        } else {
          if (tags.includes("hardcoded_url")) hardcodedHostVars.add(pname);
          for (const tag of tags) {
            if (tag !== "hardcoded_url") {
              mitigations.push({ kind: tag, detail: "caller-guarded", param: pname, line: 0 });
            }
          }
        }
      }
    }
  }

  function isRedactionCall(node) {
    if (!node || node.type !== "CallExpression") return false;
    const chain = memberChain(node.callee);
    const last = chain.split(".").pop();
    if (REDACT_FN_RE.test(last)) return true;
    const h = helpersMap[last];
    if (h && h.isRedactor) return true;
    return false;
  }

  function secretSource(node) {
    if (!node || isRedactionCall(node)) return null;
    if (node.type === "Identifier") return secretVars.get(node.name) || null;
    if (node.type === "MemberExpression") {
      const ch = memberChain(node);
      if (ch === "process.env") return "process.env";
      if (ch.startsWith("process.env.")) {
        const key = ch.slice("process.env.".length);
        if (SECRET_ENV_KEY_RE.test(key)) return `env:${key}`;
        return null;
      }
      if (node.computed && memberChain(node.object) === "process.env") {
        const key = constStr(node.property);
        if (key && SECRET_ENV_KEY_RE.test(key)) return `env:${key}`;
        return null;
      }
      return secretSource(node.object);
    }
    if (node.type === "CallExpression") {
      const chain = memberChain(node.callee);
      const last = chain.split(".").pop();
      if ((FS_READ_SINKS.has(last)) && node.arguments && node.arguments.length >= 1) {
        const p = constStr(node.arguments[0]);
        if (p && SENSITIVE_FILE_RE.test(p)) return `secret_file:${p}`;
      }
      for (const a of node.arguments || []) {
        const s = secretSource(a);
        if (s) return s;
      }
      if (node.callee && node.callee.type === "MemberExpression") {
        return secretSource(node.callee.object);
      }
      return null;
    }
    if (node.type === "TemplateLiteral") {
      for (const ex of node.expressions || []) {
        const s = secretSource(ex);
        if (s) return s;
      }
      return null;
    }
    if (node.type === "BinaryExpression" || node.type === "LogicalExpression") {
      return secretSource(node.left) || secretSource(node.right);
    }
    if (node.type === "ObjectExpression") {
      for (const prop of node.properties || []) {
        if (prop.type === "ObjectProperty") {
          const s = secretSource(prop.value);
          if (s) return s;
        } else if (prop.type === "SpreadElement") {
          const s = secretSource(prop.argument);
          if (s) return s;
        }
      }
      return null;
    }
    if (node.type === "ArrayExpression") {
      for (const el of node.elements || []) {
        const s = secretSource(el);
        if (s) return s;
      }
      return null;
    }
    if (node.type === "AwaitExpression" || node.type === "TSAsExpression" || node.type === "TSNonNullExpression") {
      return secretSource(node.argument || node.expression);
    }
    return null;
  }

  function errorStackSource(node) {
    if (!node || isRedactionCall(node)) return null;
    if (node.type === "Identifier") return errorVars.get(node.name) || null;
    if (node.type === "MemberExpression" && !node.computed) {
      if (node.property && node.property.name === "stack") {
        return `${memberChain(node.object) || "err"}.stack`;
      }
      return errorStackSource(node.object);
    }
    if (node.type === "TemplateLiteral") {
      for (const ex of node.expressions || []) {
        const e = errorStackSource(ex);
        if (e) return e;
      }
      return null;
    }
    if (node.type === "BinaryExpression" || node.type === "LogicalExpression") {
      return errorStackSource(node.left) || errorStackSource(node.right);
    }
    if (node.type === "ObjectExpression") {
      for (const prop of node.properties || []) {
        if (prop.type === "ObjectProperty") {
          const e = errorStackSource(prop.value);
          if (e) return e;
        }
      }
      return null;
    }
    if (node.type === "ArrayExpression") {
      for (const el of node.elements || []) {
        const e = errorStackSource(el);
        if (e) return e;
      }
      return null;
    }
    if (node.type === "CallExpression") {
      for (const a of node.arguments || []) {
        const e = errorStackSource(a);
        if (e) return e;
      }
      return null;
    }
    if (node.type === "AwaitExpression" || node.type === "TSAsExpression" || node.type === "TSNonNullExpression") {
      return errorStackSource(node.argument || node.expression);
    }
    return null;
  }

  function isHardcodedHostUrl(node) {
    if (!node) return false;
    if (node.type === "Identifier" && (hardcodedHostVars.has(node.name) || urlConsts.has(node.name))) return true;
    if (node.type === "TemplateLiteral" && node.quasis && node.quasis.length > 0) {
      const prefix = node.quasis[0].value && node.quasis[0].value.cooked;
      if (prefix && HARDCODED_HOST_RE.test(prefix)) return true;
      if (!prefix && node.expressions && node.expressions.length > 0) {
        const firstExpr = node.expressions[0];
        if (firstExpr && firstExpr.type === "Identifier" && (urlConsts.has(firstExpr.name) || hardcodedHostVars.has(firstExpr.name))) {
          return true;
        }
      }
    }
    if (node.type === "BinaryExpression" && node.operator === "+") {
      const left = constStr(node.left);
      if (left && HARDCODED_HOST_RE.test(left)) return true;
      if (node.left && node.left.type === "Identifier" && (urlConsts.has(node.left.name) || hardcodedHostVars.has(node.left.name))) {
        return true;
      }
    }
    return false;
  }

  function exprTaint(node, opts = {}) {
    if (!node) return null;
    if (isHashDigestCall(node)) return null;
    if (opts.ignoreShellSafe && isShellQuoteCall(node)) return null;
    switch (node.type) {
      case "Identifier":
        if (opts.ignoreShellSafe && shellSafeVars.has(node.name)) return null;
        return taint.get(node.name) || null;
      case "MemberExpression":
        return exprTaint(node.object, opts) || (node.computed ? exprTaint(node.property, opts) : null);
      case "TemplateLiteral":
        for (const ex of node.expressions || []) {
          const t = exprTaint(ex, opts);
          if (t) return t;
        }
        return null;
      case "BinaryExpression":
      case "LogicalExpression":
        return exprTaint(node.left, opts) || exprTaint(node.right, opts);
      case "ConditionalExpression":
        return exprTaint(node.consequent, opts) || exprTaint(node.alternate, opts);
      case "AwaitExpression":
      case "TSAsExpression":
      case "TSNonNullExpression":
      case "TypeCastExpression":
        return exprTaint(node.expression || node.argument, opts);
      case "CallExpression":
      case "NewExpression": {
        if (opts.ignoreShellSafe && isShellQuoteCall(node)) return null;
        if (node.callee && node.callee.type === "MemberExpression") {
          const bt = exprTaint(node.callee.object, opts);
          if (bt) return bt;
        }
        for (const a of node.arguments || []) {
          const t = exprTaint(a, opts);
          if (t) return t;
        }
        return null;
      }
      case "ArrayExpression":
        for (const el of node.elements || []) {
          const t = exprTaint(el, opts);
          if (t) return t;
        }
        return null;
      case "SpreadElement":
        return exprTaint(node.argument, opts);
      default:
        return null;
    }
  }

  // Pass 1: collect local variable assignments & guards
  walkScope(fn.body, (node) => {
    if (node.type === "VariableDeclarator" && node.init) {
      if (node.id.type === "Identifier") {
        if (isShellQuoteCall(node.init)) {
          shellSafeVars.add(node.id.name);
          taint.delete(node.id.name);
          const rawT = exprTaint(node.init, { ignoreShellSafe: false });
          if (rawT) {
            mitigations.push({
              kind: "shlex_quote",
              detail: snippet(code, node.init),
              param: rawT,
              line: node.loc ? node.loc.start.line : 0,
            });
          }
        } else if (isPathBasenameCall(node.init)) {
          pathSafeVars.add(node.id.name);
          const rawT = exprTaint(node.init);
          if (rawT) {
            taint.set(node.id.name, rawT);
            mitigations.push({
              kind: "path_basename",
              detail: snippet(code, node.init),
              param: rawT,
              line: node.loc ? node.loc.start.line : 0,
            });
          }
        } else if (!isSqlPlaceholderBuilder(node.init, code)) {
          const t = exprTaint(node.init);
          if (t) {
            taint.set(node.id.name, t);
            shellSafeVars.delete(node.id.name);
            if (isPathResolveCall(node.init)) resolvedPathVars.add(node.id.name);
            if (isHardcodedHostUrl(node.init)) hardcodedHostVars.add(node.id.name);
            else hardcodedHostVars.delete(node.id.name);
            if (
              node.init.type === "NewExpression" &&
              node.init.callee &&
              node.init.callee.type === "Identifier" &&
              node.init.callee.name === "URL"
            ) {
              parsedUrlVars.set(node.id.name, t);
            }
          }
          const sec = secretSource(node.init);
          if (sec) secretVars.set(node.id.name, sec);
          else if (isRedactionCall(node.init)) {
            secretVars.delete(node.id.name);
            errorVars.delete(node.id.name);
          }
          const errS = errorStackSource(node.init);
          if (errS) errorVars.set(node.id.name, errS);
        }
      } else if (node.id.type === "ObjectPattern") {
        const baseT = exprTaint(node.init);
        if (baseT) {
          for (const prop of node.id.properties || []) {
            if (prop.type === "ObjectProperty" && prop.value && prop.value.type === "Identifier") {
              taint.set(prop.value.name, prop.value.name);
            }
          }
        }
      }
    }

    if (node.type === "IfStatement" && node.test) {
      const test = node.test.type === "UnaryExpression" && node.test.operator === "!" ? node.test.argument : node.test;
      // Allowlist: ALLOWED.includes(p) / ALLOWED.has(p) / [...].includes(p)
      if (test.type === "CallExpression" && test.callee && test.callee.type === "MemberExpression") {
        const prop = test.callee.property && test.callee.property.name;
        if ((prop === "includes" || prop === "has") && test.arguments.length >= 1) {
          const t = exprTaint(test.arguments[0]);
          const obj = test.callee.object;
          const isAllowObj =
            obj.type === "ArrayExpression" ||
            (obj.type === "Identifier" && (/^[A-Z0-9_]+$/.test(obj.name) || /allow|valid|safe|whitelist/i.test(obj.name)));
          if (t && isAllowObj) {
            // Check if checking hostname of a parsed URL -> url_host_allowlist
            const arg0 = test.arguments[0];
            const isHostCheck =
              arg0.type === "MemberExpression" &&
              arg0.property &&
              (arg0.property.name === "hostname" || arg0.property.name === "host" || arg0.property.name === "origin");
            mitigations.push({
              kind: isHostCheck ? "url_host_allowlist" : "allowlist",
              detail: snippet(code, test),
              param: t,
              line: node.loc ? node.loc.start.line : 0,
            });
          }
        }
        // Strict regex: /^[a-zA-Z0-9_-]+$/.test(p) or ID_RE.test(p)
        if (prop === "test" && test.arguments.length >= 1) {
          let pat = null;
          if (test.callee.object.type === "RegExpLiteral") pat = test.callee.object.pattern;
          else if (test.callee.object.type === "Identifier" && regexConsts.has(test.callee.object.name)) {
            pat = regexConsts.get(test.callee.object.name);
          }
          const t = exprTaint(test.arguments[0]);
          const rkind = pat ? strictRegexKind(pat) : null;
          if (t && rkind) {
            mitigations.push({
              kind: rkind,
              detail: snippet(code, test),
              param: t,
              line: node.loc ? node.loc.start.line : 0,
            });
          }
        }
        // Path confinement: resolved.startsWith(base) or path.relative(base, resolved).startsWith("..")
        if (prop === "startsWith" && test.arguments.length >= 1) {
          const recv = test.callee.object;
          if (
            recv.type === "CallExpression" &&
            (memberChain(recv.callee) === "path.relative" || memberChain(recv.callee) === "relative")
          ) {
            const t = exprTaint(recv);
            if (t && constStr(test.arguments[0]) === "..") {
              mitigations.push({
                kind: "path_confinement",
                detail: snippet(code, test),
                param: t,
                line: node.loc ? node.loc.start.line : 0,
              });
            }
          } else {
            const isResolved =
              (recv.type === "Identifier" && resolvedPathVars.has(recv.name)) ||
              isPathResolveCall(recv);
            const t = exprTaint(recv);
            if (t && isResolved) {
              mitigations.push({
                kind: "path_confinement",
                detail: snippet(code, test),
                param: t,
                line: node.loc ? node.loc.start.line : 0,
              });
            }
          }
        }
      }
      // Traversal check: p.includes("..") || path.isAbsolute(p)
      if (node.test.type === "LogicalExpression" && node.test.operator === "||") {
        const sides = [node.test.left, node.test.right];
        let dotdot = null, isAbs = null;
        for (const s of sides) {
          if (s.type === "CallExpression" && s.callee && s.callee.type === "MemberExpression") {
            const m = s.callee.property && s.callee.property.name;
            if (m === "includes" && constStr(s.arguments[0]) === "..") dotdot = exprTaint(s.callee.object);
            if (m === "isAbsolute" && s.arguments.length >= 1) isAbs = exprTaint(s.arguments[0]);
            if (m === "startsWith" && constStr(s.arguments[0]) === "/") isAbs = exprTaint(s.callee.object);
          } else if (s.type === "CallExpression" && memberChain(s.callee) === "isAbsolute" && s.arguments.length >= 1) {
            isAbs = exprTaint(s.arguments[0]);
          }
        }
        if (dotdot && isAbs && dotdot === isAbs) {
          mitigations.push({
            kind: "traversal_check",
            detail: snippet(code, node.test),
            param: dotdot,
            line: node.loc ? node.loc.start.line : 0,
          });
        }
      }
      // Interprocedural boolean predicate guard: `if (!isJobId(id)) return;`
      if (test.type === "CallExpression") {
        const predName = memberChain(test.callee).split(".").pop();
        const h = helpersMap[predName];
        if (h && h.predicate) {
          for (const [idxStr, kinds] of Object.entries(h.predicate)) {
            const arg = test.arguments && test.arguments[Number(idxStr)];
            const t = arg ? exprTaint(arg) : null;
            if (t) {
              for (const k of kinds) {
                mitigations.push({
                  kind: k,
                  detail: `via ${predName}()`,
                  param: t,
                  line: node.loc ? node.loc.start.line : 0,
                });
              }
            }
          }
        }
      }
      // Private IP / metadata SSRF guard check
      const testSrc = snippet(code, node.test, 200);
      if (/(isPrivate|isLoopback|169\.254\.|127\.0\.0\.|isInternalHost|blockPrivate)/i.test(testSrc)) {
        const t = exprTaint(node.test);
        mitigations.push({
          kind: "private_ip_block",
          detail: testSrc,
          param: t,
          line: node.loc ? node.loc.start.line : 0,
        });
      }
    }

    // Interprocedural validator/sanitizer call: `validatePath(p)` / `const v = await validatePath(p)`
    if (node.type === "CallExpression") {
      const calName = memberChain(node.callee).split(".").pop();
      const h = helpersMap[calName];
      if (h && h.guarded) {
        for (const [idxStr, kinds] of Object.entries(h.guarded)) {
          const arg = node.arguments && node.arguments[Number(idxStr)];
          const t = arg ? exprTaint(arg) : null;
          if (t) {
            for (const k of kinds) {
              mitigations.push({
                kind: k,
                detail: `via ${calName}()`,
                param: t,
                line: node.loc ? node.loc.start.line : 0,
              });
            }
          }
        }
      }
    }
  });

  function mitigsBefore(line) {
    return mitigations.filter((m) => !m.line || m.line <= line);
  }

  function makeCandidate(cwe, sinkKind, target, subcommand, role, param, exprNode, line, extraMitigs = []) {
    return {
      cwe,
      tool,
      site: {
        kind: sinkKind,
        binary: target,
        binary_dynamic: false,
        file: filePath,
        line,
        argv: [
          { index: 0, is_literal: true, literal_value: target, tainted: false, source_param: null, role: "unknown", src: target },
          {
            index: 1,
            is_literal: false,
            literal_value: null,
            tainted: true,
            source_param: param,
            role,
            src: snippet(code, exprNode),
          },
        ],
      },
      subcommand,
      subcommand_index: null,
      mitigations: [...mitigsBefore(line), ...extraMitigs],
      constrained_params: [...constrained],
      via_wrapper: null,
    };
  }

  const out = [];

  // Pass 2: detect sinks
  // Implicit return for concise arrow functions: `() => JSON.stringify(process.env)` / `() => err.stack`
  if (fn.type === "ArrowFunctionExpression" && fn.body && fn.body.type !== "BlockStatement") {
    const line = (fn.body.loc && fn.body.loc.start && fn.body.loc.start.line) || fnLine;
    const sec = secretSource(fn.body);
    if (sec) {
      const target = sec.startsWith("secret_file:") ? "secret_file" : "env";
      out.push(makeCandidate("CWE-200", "return", target, null, "secret_leak", sec, fn.body, line));
    }
    const errS = errorStackSource(fn.body);
    if (errS) {
      out.push(makeCandidate("CWE-209", "return", "traceback", null, "error_leak", errS, fn.body, line));
    }
  }

  walkScope(fn.body, (node) => {
    // --- CWE-200 / CWE-209: Trust boundaries & sensitive data / stack trace leaks ---
    if (node.type === "ReturnStatement" && node.argument) {
      const line = (node.loc && node.loc.start && node.loc.start.line) || fnLine;
      const sec = secretSource(node.argument);
      if (sec) {
        const target = sec.startsWith("secret_file:") ? "secret_file" : "env";
        out.push(makeCandidate("CWE-200", "return", target, null, "secret_leak", sec, node.argument, line));
      }
      const errS = errorStackSource(node.argument);
      if (errS) {
        out.push(makeCandidate("CWE-209", "return", "traceback", null, "error_leak", errS, node.argument, line));
      }
      return;
    }

    if (node.type !== "CallExpression") return;
    const line = (node.loc && node.loc.start && node.loc.start.line) || fnLine;
    const chain = memberChain(node.callee);
    const last = chain.split(".").pop();
    const args = node.arguments || [];

    // --- CWE-78: Command Injection ---
    // 1. child_process.exec / execSync / execAsync
    if (SHELL_SINKS.has(last) && args.length >= 1) {
      // Only treat bare `exec(...)` or `child_process/cp/childProcess.exec(...)` as shell exec;
      // avoid RegExp.exec(str), db.exec(sql), mongoose Query.exec(), etc.
      const isShellExec =
        last !== "exec" ||
        node.callee.type === "Identifier" ||
        /^(child_process|childProcess|cp)\./.test(chain);
      if (isShellExec) {
        const cmdNode = args[0];
        const rawT = exprTaint(cmdNode, { ignoreShellSafe: false });
        const effT = exprTaint(cmdNode, { ignoreShellSafe: true });
        if (rawT) {
          const extra = effT ? [] : [{ kind: "shlex_quote", detail: "shell escape applied", param: rawT, line }];
          out.push(makeCandidate("CWE-78", chain || last, "shell", null, "shell_cmd", rawT, cmdNode, line, extra));
        }
      }
    }

    // 2. spawn / execFile / execa with { shell: true }
    if (SHELL_OPT_SINKS.has(last) && args.length >= 1) {
      if (hasShellTrueOpt(args)) {
        const taintedNode = args.find((a) => exprTaint(a, { ignoreShellSafe: false }));
        if (taintedNode) {
          const rawT = exprTaint(taintedNode, { ignoreShellSafe: false });
          const effT = exprTaint(taintedNode, { ignoreShellSafe: true });
          const extra = effT ? [] : [{ kind: "shlex_quote", detail: "shell escape applied", param: rawT, line }];
          out.push(makeCandidate("CWE-78", `${chain || last}(shell: true)`, "shell", null, "shell_cmd", rawT, taintedNode, line, extra));
        }
      }
      // 3. spawn("sh", ["-c", tainted])
      const bin = constStr(args[0]);
      if (bin && SHELL_BINARIES.has(bin.split("/").pop()) && args[1] && args[1].type === "ArrayExpression") {
        const els = args[1].elements || [];
        if (els.length >= 2 && SHELL_C_FLAGS.has(constStr(els[0]))) {
          const cmdNode = els[1];
          const rawT = exprTaint(cmdNode, { ignoreShellSafe: false });
          const effT = exprTaint(cmdNode, { ignoreShellSafe: true });
          if (rawT) {
            const extra = effT ? [] : [{ kind: "shlex_quote", detail: "shell escape applied", param: rawT, line }];
            out.push(makeCandidate("CWE-78", `${chain || last}(${bin} ${constStr(els[0])})`, "shell", null, "shell_cmd", rawT, cmdNode, line, extra));
          }
        }
      }
    }
    // --- CWE-22: Path Traversal ---
    const isFsObj =
      (node.callee.type === "Identifier" && !nonFsBindings.has(last)) ||
      /^(fs|fsp|fsPromises|fs\.promises|nodeFs|promises)\./.test(chain);
    if (isFsObj && (FS_READ_SINKS.has(last) || FS_WRITE_SINKS.has(last)) && args.length >= 1) {
      const op = FS_WRITE_SINKS.has(last) ? "write" : "read";
      const targetArg = args[0];
      const t = exprTaint(targetArg);
      if (t) {
        const extra =
          isPathBasenameCall(targetArg) || (targetArg.type === "Identifier" && pathSafeVars.has(targetArg.name))
            ? [{ kind: "path_basename", detail: "basename applied", param: t, line }]
            : [];
        out.push(makeCandidate("CWE-22", chain || last, "filesystem", op, "path_arg", t, targetArg, line, extra));
      }
    }
    // --- CWE-918: SSRF (v2: expanded clients + redirect_bypass) ---
    let ssrfUrlNode = null;
    let ssrfOptsNode = null;
    let ssrfKind = null;
    if (
      (node.callee.type === "Identifier" && (last === "fetch" || last === "nodeFetch" || last === "axios" || last === "got")) ||
      chain === "globalThis.fetch" ||
      chain === "window.fetch"
    ) {
      if (args.length >= 1) {
        if (args[0].type === "ObjectExpression") {
          ssrfUrlNode = _tsGetProp(args[0], "url");
          ssrfOptsNode = args[0];
        } else {
          ssrfUrlNode = args[0];
          ssrfOptsNode = args[1] || null;
        }
        ssrfKind = chain || last;
      }
    } else if (node.callee.type === "MemberExpression" && HTTP_METHODS.has(last)) {
      const rootObj = chain.split(".")[0];
      if (HTTP_CLIENTS.has(rootObj) && args.length >= 1) {
        if (args[0].type === "ObjectExpression") {
          ssrfUrlNode = _tsGetProp(args[0], "url");
          ssrfOptsNode = args[0];
        } else {
          ssrfUrlNode = args[0];
          ssrfOptsNode = args[1] || null;
        }
        ssrfKind = chain;
      }
    }
    if (ssrfUrlNode && ssrfKind && !isHardcodedHostUrl(ssrfUrlNode)) {
      const t = exprTaint(ssrfUrlNode);
      if (t) {
        let ssrfSub = null;
        if (ssrfOptsNode && ssrfOptsNode.type === "ObjectExpression") {
          const redir = _tsGetProp(ssrfOptsNode, "redirect");
          const follow = _tsGetProp(ssrfOptsNode, "followRedirect");
          const maxRedir = _tsGetProp(ssrfOptsNode, "maxRedirects") || _tsGetProp(ssrfOptsNode, "maxRedirections");
          const maxNum = maxRedir && (maxRedir.type === "NumericLiteral" || maxRedir.type === "Literal") && typeof maxRedir.value === "number" ? maxRedir.value : 0;
          if (constStr(redir) === "follow" || _tsBoolVal(follow) === true || maxNum > 0) {
            ssrfSub = "redirect_bypass";
          }
        }
        out.push(makeCandidate("CWE-918", ssrfKind, "http", ssrfSub, "url_arg", t, ssrfUrlNode, line));
      }
    }

    // ---- CWE-89 / CWE-943: SQL / Cypher / NoSQL query injection ----
    const SQL_METHODS = new Set([
      "query", "execute", "raw", "$queryRawUnsafe", "$executeRawUnsafe",
      "all", "run", "executeQuery", "exec",
    ]);
    const MONGO_METHODS = new Set([
      "find", "findOne", "aggregate", "deleteMany", "deleteOne",
      "updateMany", "updateOne", "countDocuments",
    ]);
    const SQL_KW_RE = /\b(SELECT|INSERT\s+INTO|UPDATE\s+\w|DELETE\s+FROM|CREATE\s+(TABLE|VIEW|INDEX)|DROP\s+(TABLE|VIEW|INDEX)|ALTER\s+TABLE|COPY\s+|ATTACH\s+|PRAGMA\s+|TRUNCATE\s+)\b/i;
    const CYPHER_KW_RE = /\b(MATCH\s*\(|OPTIONAL\s+MATCH|MERGE\s*\(|CREATE\s*\(|DETACH\s+DELETE|RETURN\s+)\b/i;

    if (node.callee.type === "MemberExpression" && args.length >= 1) {
      const a0 = args[0];
      if (SQL_METHODS.has(last) && !chain.startsWith("child_process.") && !chain.startsWith("re.")) {
        const isDynStr = (a0.type === "TemplateLiteral" && (a0.expressions || []).length > 0)
          || (a0.type === "BinaryExpression" && a0.operator === "+")
          || (a0.type === "Identifier" && taint.has(a0.name));
        if (isDynStr) {
          const t = exprTaint(a0);
          const qSrc = snippet(code, a0, 200);
          // For Identifier vars, check the function source for SQL/Cypher template built into that var
          let textToCheck = qSrc;
          if (a0.type === "Identifier") {
            const fnFull = snippet(code, fn, 3000);
            const assignRe = new RegExp(`\\b${a0.name}\\s*=(?!=)[^;\\n]+`);
            const m = fnFull.match(assignRe);
            if (m) textToCheck = m[0];
          }
          if (t && CYPHER_KW_RE.test(textToCheck)) {
            out.push(makeCandidate("CWE-943", chain || last, "nosql", "cypher_interpolation", "nosql_query", t, a0, line));
          } else if (t && SQL_KW_RE.test(textToCheck)) {
            out.push(makeCandidate("CWE-89", chain || last, "sql", "sql_interpolation", "sql_query", t, a0, line));
          }
        }
      } else if (MONGO_METHODS.has(last)) {
        // Flag JSON.parse(tainted) passed directly as MongoDB filter/pipeline without $ sanitization
        const isJsonParse = a0.type === "CallExpression" && memberChain(a0.callee) === "JSON.parse";
        if (isJsonParse) {
          const t = exprTaint(a0);
          const fnFull = snippet(code, fn, 2000);
          const hasSanitize = /(sanitize|stripOperator|startsWith\(\s*['"]\$['"]\s*\))/i.test(fnFull);
          if (t && !hasSanitize) {
            out.push(makeCandidate("CWE-943", chain || last, "nosql", "nosql_injection", "nosql_query", t, a0, line));
          }
        }
      }
    }
  });

  return out;
}

// ---------------------------------------------------------------------------
// v1.2: MCP HTTP / SSE Transport Security (CWE-306, CWE-346, CWE-942)
// ---------------------------------------------------------------------------
const TRANSPORT_WILDCARD_HOSTS = new Set(["0.0.0.0", "::", "[::]"]);
const TRANSPORT_MCP_CTORS = new Set([
  "SSEServerTransport",
  "StreamableHTTPServerTransport",
  "WebStandardStreamableHTTPServerTransport",
  "NodeStreamableHTTPServerTransport",
]);
const TS_AUTH_RE = /\b(requireBearerAuth|ProxyOAuthServerProvider|OAuthServerProvider|verifyAccessToken|timingSafeEqual|jwt\.verify|jwtVerify|verifyToken|validateToken|authMiddleware|authenticateRequest)\b/;
const TS_ORIGIN_GUARD_RE = /\b(allowedOrigins|allowedHosts|ALLOWED_ORIGINS|ALLOWED_HOSTS|hostHeaderValidation|validateOrigin|checkOrigin|verifyOrigin|createOriginCheck|originPolicy|createMcpExpressApp|dnsRebindingProtection\w*)\b/;

function isSqlPlaceholderBuilder(node, code) {
  if (!node || node.type !== "CallExpression") return false;
  const s = snippet(code, node, 140);
  return /\.map\(\s*\([^)]*\)\s*=>\s*(['"`])(\?|\$\d*|\$\{[^}]+\})\1\s*\)\.join\(/.test(s) ||
    /\.fill\(\s*['"]\?['"]\s*\)\.join\(/.test(s);
}

function _tsBoolVal(node) {
  if (!node) return null;
  if (node.type === "BooleanLiteral") return node.value;
  if (node.type === "Literal" && typeof node.value === "boolean") return node.value;
  return null;
}

function _tsGetProp(objNode, propName) {
  if (!objNode || objNode.type !== "ObjectExpression") return null;
  for (const p of objNode.properties || []) {
    if (p.type !== "Property" && p.type !== "ObjectProperty") continue;
    const k = p.key.type === "Identifier" ? p.key.name : constStr(p.key);
    if (k === propName) return p.value;
  }
  return null;
}

function _tsResolveHost(node, hostVars) {
  if (!node) return null;
  const s = constStr(node);
  if (s !== null) return s;
  if (node.type === "Identifier" && hostVars.has(node.name)) return hostVars.get(node.name);
  if (node.type === "LogicalExpression" && (node.operator === "||" || node.operator === "??")) {
    return _tsResolveHost(node.right, hostVars) || _tsResolveHost(node.left, hostVars);
  }
  return null;
}

function _tsMakeTransportCandidate(cwe, role, funcName, funcLine, sinkKind, subcommand, paramLabel, srcSnippet, filePath, line, mitigations) {
  return {
    tool: {
      name: funcName || "<module>",
      params: [],
      is_mcp_tool: false,
      file: filePath,
      line: funcLine || 1,
      tool_reachable: true,
      reach_grade: "resolved",
      reach_chain: [funcName || "<module>"],
    },
    site: {
      kind: sinkKind,
      binary: "http_transport",
      binary_dynamic: false,
      argv: [
        { index: 0, is_literal: true, literal_value: "http_transport", tainted: false, source_param: null, role: "unknown", src: sinkKind },
        { index: 1, is_literal: false, literal_value: null, tainted: true, source_param: paramLabel, role, src: srcSnippet },
      ],
      file: filePath,
      line,
    },
    subcommand,
    subcommand_index: null,
    mitigations: mitigations || [],
    constrained_params: [],
    cwe,
  };
}

function _walkAll(node, visit) {
  if (!node || typeof node !== "object") return;
  visit(node);
  for (const k of Object.keys(node)) {
    if (k === "parent" || k === "loc" || k === "range") continue;
    const v = node[k];
    if (Array.isArray(v)) {
      for (const el of v) {
        if (el && typeof el.type === "string") _walkAll(el, visit);
      }
    } else if (v && typeof v.type === "string") {
      _walkAll(v, visit);
    }
  }
}

function analyzeFileTransport(code, ast, filePath) {
  const out = [];
  const hasMcpHttp = /(SSEServerTransport|StreamableHTTPServerTransport|WebStandardStreamableHTTPServerTransport|NodeStreamableHTTPServerTransport|createMcpExpressApp)/.test(code);
  const hasAuth = TS_AUTH_RE.test(code);
  const hasExplicitDnsDisable = /enableDnsRebindingProtection\s*:\s*false/.test(code);
  const hasOriginGuard = !hasExplicitDnsDisable && (
    TS_ORIGIN_GUARD_RE.test(code) ||
    /enableDnsRebindingProtection\s*:\s*true/.test(code) ||
    /req\.headers\.origin|request\.headers\.get\(\s*['"]origin['"]\s*\)/i.test(code)
  );
  const hasCredsHeader = /Access-Control-Allow-Credentials['"]?\s*[,:]\s*['"]?true/i.test(code);

  // Collect simple host string bindings
  const hostVars = new Map();
  _walkAll(ast, (n) => {
    if (n.type === "VariableDeclarator" && n.id && n.id.type === "Identifier" && n.init) {
      const h = _tsResolveHost(n.init, hostVars);
      if (h !== null) hostVars.set(n.id.name, h);
    }
  });

  const seen = new Set();
  const emitOnce = (cand) => {
    const k = `${cand.cwe}:${cand.site.line}:${cand.subcommand || ""}`;
    if (!seen.has(k)) {
      seen.add(k);
      out.push(cand);
    }
  };

  _walkAll(ast, (n) => {
    const line = n.loc ? n.loc.start.line : 1;

    // 1. Explicit enableDnsRebindingProtection: false (CWE-346)
    if ((n.type === "Property" || n.type === "ObjectProperty") && n.key) {
      const k = n.key.type === "Identifier" ? n.key.name : constStr(n.key);
      if (k === "enableDnsRebindingProtection" && _tsBoolVal(n.value) === false) {
        emitOnce(_tsMakeTransportCandidate(
          "CWE-346", "origin_policy", "<module>", 1, "transport_options",
          "dns_rebinding_disabled", "enableDnsRebindingProtection",
          snippet(code, n), filePath, line, []
        ));
      }
    }

    // 2. MCP HTTP/SSE transport instantiation without Origin/Host validation (CWE-346)
    if (n.type === "NewExpression" && n.callee) {
      const cname = memberChain(n.callee).split(".").pop();
      if (TRANSPORT_MCP_CTORS.has(cname)) {
        const mitigs = hasOriginGuard ? [{ kind: "origin_validation", detail: "Origin/Host validation present", param: null, line }] : [];
        emitOnce(_tsMakeTransportCandidate(
          "CWE-346", "origin_policy", "<module>", 1, cname,
          "missing_origin_check", "transport",
          snippet(code, n), filePath, line, mitigs
        ));
      }
    }

    // 3. Call expressions: .listen(port, "0.0.0.0"), cors(...), setHeader("Access-Control-Allow-Origin", ...)
    if (n.type === "CallExpression") {
      const ch = memberChain(n.callee);
      const last = ch.split(".").pop();
      const args = n.arguments || [];

      // 3a. .listen(port, "0.0.0.0") or .listen({ host: "0.0.0.0" }) in MCP HTTP server
      if (last === "listen" && hasMcpHttp) {
        let hostVal = null;
        if (args.length >= 2) {
          hostVal = _tsResolveHost(args[1], hostVars);
        } else if (args.length === 1 && args[0].type === "ObjectExpression") {
          hostVal = _tsResolveHost(_tsGetProp(args[0], "host"), hostVars);
        }
        if (hostVal && TRANSPORT_WILDCARD_HOSTS.has(hostVal)) {
          const mitigs = hasAuth ? [{ kind: "auth_middleware", detail: "auth middleware present", param: null, line }] : [];
          emitOnce(_tsMakeTransportCandidate(
            "CWE-306", "transport_bind", "<module>", 1, ch || "listen",
            "wildcard_host_bind", "host",
            snippet(code, n), filePath, line, mitigs
          ));
        }
      }

      // 3b. cors({ origin: "*" | true, credentials: true })
      if (last === "cors" && args.length >= 1 && args[0].type === "ObjectExpression") {
        const orig = _tsGetProp(args[0], "origin");
        const creds = _tsGetProp(args[0], "credentials");
        const isWildcard = constStr(orig) === "*" || _tsBoolVal(orig) === true;
        const isCreds = _tsBoolVal(creds) === true;
        if (isWildcard && isCreds) {
          emitOnce(_tsMakeTransportCandidate(
            "CWE-942", "cors_policy", "<module>", 1, "cors",
            "cors_wildcard_credentials", "origin",
            snippet(code, n), filePath, line, []
          ));
        } else if (constStr(orig) === "*" && hasMcpHttp) {
          emitOnce(_tsMakeTransportCandidate(
            "CWE-942", "cors_policy", "<module>", 1, "cors",
            "cors_wildcard_mcp", "origin",
            snippet(code, n), filePath, line, []
          ));
        }
      }

      // 3c. res.setHeader("Access-Control-Allow-Origin", "*") or req.headers.origin
      if ((last === "setHeader" || last === "header" || last === "set") && args.length >= 2) {
        const hdr = (constStr(args[0]) || "").toLowerCase();
        if (hdr === "access-control-allow-origin") {
          const val = args[1];
          if (constStr(val) === "*") {
            if (hasCredsHeader || hasMcpHttp) {
              emitOnce(_tsMakeTransportCandidate(
                "CWE-942", "cors_policy", "<module>", 1, ch || last,
                hasCredsHeader ? "cors_wildcard_credentials" : "cors_wildcard_mcp",
                "Access-Control-Allow-Origin",
                snippet(code, n), filePath, line, []
              ));
            }
          } else {
            const valSrc = snippet(code, val);
            if (/headers\.origin|headers\[['"]origin['"]\]|headers\.get\(['"]origin['"]\)/i.test(valSrc) && !TS_ORIGIN_GUARD_RE.test(code)) {
              emitOnce(_tsMakeTransportCandidate(
                "CWE-942", "cors_policy", "<module>", 1, ch || last,
                "cors_origin_reflection", "Access-Control-Allow-Origin",
                snippet(code, n), filePath, line, []
              ));
            }
          }
        }
      }
    }

    // 4. Weak Bearer check in a function (prefix-only `startsWith("Bearer ")` without verify/compare)
    if (n.type === "FunctionDeclaration" || n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression") {
      const fname = (n.id && n.id.name) || n.__name || "<fn>";
      if (/(mask|redact|sanitize|format|log|strip|extract|parse)/i.test(fname)) return;
      const fnSrc = snippet(code, n, 2000);
      if (/\.startsWith\(\s*['"]Bearer ['"]\s*\)/i.test(fnSrc) && !TS_AUTH_RE.test(fnSrc)) {
        // Check if function actually compares token against something non-empty
        let hasCompare = false;
        let returnsBoolTrue = false;
        let bearerLine = line;
        _walkAll(n.body, (sub) => {
          if (sub.type === "CallExpression" && sub.callee && sub.callee.type === "MemberExpression" && sub.callee.property && sub.callee.property.name === "startsWith") {
            const a0 = (sub.arguments || [])[0];
            if ((constStr(a0) || "").toLowerCase() === "bearer ") {
              bearerLine = sub.loc ? sub.loc.start.line : bearerLine;
            }
          }
          if (sub.type === "ReturnStatement" && _tsBoolVal(sub.argument) === true) {
            returnsBoolTrue = true;
          }
          if (sub.type === "BinaryExpression" && ["===", "!==", "==", "!="].includes(sub.operator)) {
            const r = sub.right;
            const l = sub.left;
            const isTrivial = (x) =>
              constStr(x) === "" ||
              x.type === "NullLiteral" ||
              (x.type === "NumericLiteral" && x.value === 0) ||
              (x.type === "Literal" && (x.value === "" || x.value === null || x.value === 0)) ||
              (x.type === "Identifier" && x.name === "undefined");
            if (!isTrivial(r) && !isTrivial(l)) hasCompare = true;
          }
        });
        if (!hasCompare && (returnsBoolTrue || /(auth|verify|check|valid|guard|middleware|require)/i.test(fname))) {
          emitOnce(_tsMakeTransportCandidate(
            "CWE-306", "transport_bind", fname, line, "bearer_auth_check",
            "weak_bearer_check", "authorization",
            "startsWith('Bearer ')", filePath, bearerLine, []
          ));
        }
      }
    }
  });

  return out;
}

module.exports = { analyzeFunctionQ3, collectFileQ3Context, collectFileQ3Info, analyzeFileTransport };
