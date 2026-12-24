/**
 * QA c60-6ed8a9dd98 (2nd hit after abb16e51cd): a confirmation-kernel module never calls `JSON.parse` on wire text itself.
 * `JSON.parse` folds a repeated object key last-wins, while a first-wins server, gateway or client may act on the shadowed
 * copy: `{"exportRef":"<handle>","exportRef":"revoked"}` hid an issued handle from the handle veto, and
 * `{"sessions":[{..}],"sessions":[]}` read as an empty collection. Kernel code decodes JSON through the canonical codecs
 * (`asJson` / `repeatsJsonKey` in `src/server/kernel/support/json-leaves.ts`, the body codec in
 * `src/server/kernel/wire-body-dispatch.ts`) and fails closed on a repeated key.
 *
 * Flagged under `src/server/kernel/**`: every `JSON.parse` reference (AST, comments and strings ignored) in any spelling:
 * `JSON['parse']`, `globalThis.JSON.parse`, `.call` / `.apply`, an alias (`const p = JSON.parse`, `{ parse } = JSON`).
 * Pre-existing sites live in the inline shrink-only {@link SHRINK_ONLY_DEBT} (file -> exact call count): a file may
 * never exceed its count, and a count above the live one is stale and must be lowered.
 *
 * QA c60-493357b3d5: a re-parse of a step / exchange body field (`JSON.parse(step.body)`, `JSON.parse(e.step.body)`)
 * is banned outright: the host decoder already refused that body (`json_duplicate_key`) when it left `step.json` unset,
 * so the re-parse resurrects a last-wins reading. General file debt never absorbs one; the pre-existing body-field
 * re-parses sit in their own shrink-only {@link BODY_FIELD_DEBT}. QA c60-6de1f3a4fb: the body ban also sees through
 * `String(step.body)`, `step.body ?? ''`, `step.body.trim()`, a destructured `body`, aliases and a one-level helper
 * whose own parameter it parses (`parseBody(e.step.body)`). Decode a response through `readStepJson` instead.
 * QA c60-9115017b76 / c60-f7910c6032: it also sees a body alias (`const raw = step.body`), a template literal
 * (`` `${step.body}` ``), the last-wins codec fold `asJson(step.body)` (outside a `readStepJson(...)` gate, which
 * reads that fold `unread` on a repeated key) and a body-parsing helper imported from another kernel file (directly or
 * through a re-export). `parseJsonOrBody`, the last of those helpers, is deleted.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server/kernel'
const CODECS: ReadonlySet<string> = new Set([
  `${ROOT}/support/json-leaves.ts`,
  `${ROOT}/wire-body-dispatch.ts`,
])
/** Shrink-only debt (file -> exact bare `JSON.parse` call count), each a follow-up stream. */
const SHRINK_ONLY_DEBT: Readonly<Record<string, number>> = {
  'src/server/kernel/causal/anon-read-entitlement.ts': 1,
  'src/server/kernel/fact-graph/builder.ts': 1,
  'src/server/kernel/fact-graph/predicates.ts': 1,
  'src/server/kernel/invariants/credential-provenance.ts': 1,
  'src/server/kernel/invariants/crypto-forgery.ts': 1,
  'src/server/kernel/invariants/impact-step-binding.ts': 1,
  'src/server/kernel/invariants/impact-step-custody.ts': 1,
  'src/server/kernel/invariants/readback-record-binding.ts': 1,
  'src/server/kernel/invariants/state-witness.ts': 6,
  'src/server/kernel/invariants/victim-setup-idor-response.ts': 1,
  'src/server/kernel/oracles/anti-abuse-parity.ts': 1,
  'src/server/kernel/oracles/protocol-state-helpers.ts': 2,
  'src/server/kernel/oracles/protocol-state-reauth.ts': 1,
  'src/server/kernel/oracles/protocol-state.ts': 1,
  'src/server/kernel/oracles/resource-scoped-rbac.ts': 1,
  'src/server/kernel/oracles/tenancy-sanitized-subset.ts': 1,
  'src/server/kernel/oracles/timing-dose.ts': 1,
  'src/server/kernel/receipts/composite-receipt-2.ts': 1,
  'src/server/kernel/receipts/proof-receipt-3.ts': 1,
  'src/server/kernel/receipts/proof-receipt-4.ts': 1,
  'src/server/kernel/support/hydrate-4.ts': 1,
  'src/server/kernel/support/missing-authentication-anon-carriers.ts': 1,
  'src/server/kernel/support/observed-operation.ts': 3,
  'src/server/kernel/support/signed-url-exchange.ts': 1,
  'src/server/kernel/support/tenant-nouns.ts': 1,
  'src/server/kernel/support/text-export-evidence.ts': 1,
  'src/server/kernel/support/v8-family-evidence.ts': 3,
}

/** Shrink-only body-field re-parse debt (file -> exact `JSON.parse(<x>.body)` count), each a follow-up stream. */
const BODY_FIELD_DEBT: Readonly<Record<string, number>> = {}
/** Wire body fields of an impact step / transcript exchange. */
const BODY_FIELDS: ReadonlySet<string> = new Set(['body', 'requestBody', 'responseBody'])

/** The last-wins codec fold (`json-leaves.ts`): a body-field argument is a re-parse of the refused body. */
const LAST_WINS_CODEC = 'asJson'
/** The sealed three-state reading: an `asJson(body)` handed to it reads `unread` on a repeated key (not a re-parse). */
const SEALED_READING = 'readStepJson'

/**
 * Lossless reading primitives: a function that also reads the first-wins copy keeps EVERY parser reading of a repeated
 * key (`observed-operation.ts` `parserReadings`), so its last-wins parse beside it folds nothing away.
 */
const LOSSLESS_READINGS: ReadonlySet<string> = new Set(['parseFirstWins'])

/** The enclosing function of `n` also calls a lossless reading primitive (every parser reading is kept). */
function keepsEveryReading(n: ts.Node): boolean {
  const fn = scopeOf(n)
  if (ts.isSourceFile(fn)) return false
  const visit = (x: ts.Node): boolean => {
    if (ts.isCallExpression(x)) {
      const callee = unwrapExpression(x.expression)
      if (ts.isIdentifier(callee) && LOSSLESS_READINGS.has(callee.text)) return true
    }
    return ts.forEachChild(x, visit) === true
  }
  return visit(fn)
}

/** Roots that hold the global `JSON` object (`globalThis.JSON.parse` is `JSON.parse`). */
const GLOBAL_ROOTS: ReadonlySet<string> = new Set(['globalThis', 'self', 'window', 'global'])

/** `o.name` / `o['name']` (through parens, `as`, `satisfies` and `!`), else `null`. */
function memberOf(n: ts.Expression): { readonly obj: ts.Expression; readonly name: string } | null {
  const e = unwrapExpression(n)
  if (ts.isPropertyAccessExpression(e)) return { obj: e.expression, name: e.name.text }
  return ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression)
    ? { obj: e.expression, name: e.argumentExpression.text }
    : null
}
/** `JSON`, `globalThis.JSON`, `globalThis['JSON']`, ... */
function isJsonObject(n: ts.Expression): boolean {
  const e = unwrapExpression(n)
  if (ts.isIdentifier(e)) return e.text === 'JSON'
  const m = memberOf(e)
  if (m === null || m.name !== 'JSON') return false
  const root = unwrapExpression(m.obj)
  return ts.isIdentifier(root) && GLOBAL_ROOTS.has(root.text)
}
/** A reference to `JSON.parse` in any spelling (`JSON['parse']`, `globalThis.JSON.parse`, wrapped). */
const isJsonParseRef = (n: ts.Expression): boolean => {
  const m = memberOf(n)
  return m !== null && m.name === 'parse' && isJsonObject(m.obj)
}

/**
 * Per-file bindings: `JSON.parse` aliases, body-field names (destructured or aliased), one-level `parse(param)`
 * helpers (declared here or imported from another kernel file: `name -> parameter index`).
 */
interface Bindings {
  readonly aliases: Set<string>
  /** Declarations (a destructured `body` binding element, a `const raw = step.body` alias) that hold a body field. */
  readonly bodyDecls: Set<ts.Node>
  readonly helpers: Map<string, number>
}

/** The nearest function-like (or the source file) scope of `n`. */
function scopeOf(n: ts.Node): ts.Node {
  let p = n.parent
  while (p && !ts.isFunctionLike(p) && !ts.isSourceFile(p)) p = p.parent
  return p ?? n
}
/** Every binding identifier of a declaration name (`a`, `{ a, b: c }`, `[d]`). */
function boundIds(name: ts.BindingName): ts.Identifier[] {
  if (ts.isIdentifier(name)) return [name]
  return name.elements.flatMap(el => (ts.isBindingElement(el) ? boundIds(el.name) : []))
}
/** Lexical scope index: scope -> name -> its (innermost, last) declaration. */
function scopeIndex(sf: ts.SourceFile): ReadonlyMap<ts.Node, ReadonlyMap<string, ts.Node>> {
  const out = new Map<ts.Node, Map<string, ts.Node>>()
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) || ts.isParameter(n)) {
      // A parameter belongs to its own function; a variable to the enclosing one.
      const scope = ts.isParameter(n) ? n.parent : scopeOf(n)
      for (const id of boundIds(n.name)) {
        const m = out.get(scope) ?? new Map<string, ts.Node>()
        m.set(id.text, id.parent)
        out.set(scope, m)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}
const SCOPES = new WeakMap<ts.SourceFile, ReadonlyMap<ts.Node, ReadonlyMap<string, ts.Node>>>()
/** The declaration an identifier reference resolves to by lexical scope (`null`: a global / unresolved name). */
function declOf(id: ts.Identifier): ts.Node | null {
  const sf = id.getSourceFile()
  let idx = SCOPES.get(sf)
  if (!idx) SCOPES.set(sf, (idx = scopeIndex(sf)))
  for (let s: ts.Node | undefined = scopeOf(id); s; s = s.parent ? scopeOf(s) : undefined) {
    const hit = idx.get(s)?.get(id.text)
    if (hit) return hit
    if (ts.isSourceFile(s)) break
  }
  return null
}

/** The `asJson(x)` argument of a last-wins codec call, else `null`. */
function codecArg(call: ts.CallExpression): ts.Expression | null {
  const callee = unwrapExpression(call.expression)
  return ts.isIdentifier(callee) && callee.text === LAST_WINS_CODEC
    ? (call.arguments[0] ?? null)
    : null
}

/** `n` sits inside the arguments of a `readStepJson(...)` call (the sealed gate of an `asJson(body)` fold). */
function insideSealedReading(n: ts.Node): boolean {
  for (let p = n.parent; p && !ts.isStatement(p); p = p.parent) {
    if (!ts.isCallExpression(p)) continue
    const callee = unwrapExpression(p.expression)
    if (ts.isIdentifier(callee) && callee.text === SEALED_READING) return true
  }
  return false
}

/**
 * The text a call decodes last-wins: a `JSON.parse` argument (any spelling) or an `asJson(x)` argument outside a
 * `readStepJson(...)` gate.
 */
function decodedArg(call: ts.CallExpression, b: Bindings): ts.Expression | undefined | null {
  const parsed = parsedArg(call, b)
  if (parsed !== null) return parsed
  const codec = codecArg(call)
  return codec && !insideSealedReading(call) ? codec : null
}

/** The text argument a call hands to `JSON.parse` (direct, alias, `.call(this, x)`, `.apply(this, [x])`), else none. */
function parsedArg(call: ts.CallExpression, b: Bindings): ts.Expression | undefined | null {
  const isParse = (n: ts.Expression): boolean => {
    const e = unwrapExpression(n)
    return isJsonParseRef(e) || (ts.isIdentifier(e) && b.aliases.has(e.text))
  }
  if (isParse(call.expression)) return call.arguments[0]
  const m = memberOf(call.expression)
  if (m === null || !isParse(m.obj)) return null
  if (m.name === 'call') return call.arguments[1]
  if (m.name !== 'apply') return null
  const list = call.arguments[1] && unwrapExpression(call.arguments[1])
  return list && ts.isArrayLiteralExpression(list) ? list.elements[0] : undefined
}

/**
 * Reads a step / exchange body field: `x.body` / `x?.body` / `x['body']`, a destructured `body`, and the same through
 * wrappers, `String(..)`, `?? ''` / `|| ''`, a conditional arm or a method call on it (`x.body.trim()`).
 */
function readsBodyField(arg: ts.Expression | undefined, b: Bindings): boolean {
  if (!arg) return false
  const e = unwrapExpression(arg)
  if (ts.isIdentifier(e)) {
    const d = declOf(e)
    return d !== null && b.bodyDecls.has(d)
  }
  const m = ts.isCallExpression(e) ? null : memberOf(e)
  if (m !== null) return BODY_FIELDS.has(m.name)
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind
    return (
      (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) &&
      readsBodyField(e.left, b)
    )
  }
  if (ts.isConditionalExpression(e))
    return readsBodyField(e.whenTrue, b) || readsBodyField(e.whenFalse, b)
  if (ts.isTemplateExpression(e))
    return e.templateSpans.some(sp => readsBodyField(sp.expression, b))
  if (!ts.isCallExpression(e)) return false
  const callee = unwrapExpression(e.expression)
  if (ts.isIdentifier(callee)) return callee.text === 'String' && readsBodyField(e.arguments[0], b)
  const cm = memberOf(callee)
  return cm !== null && readsBodyField(cm.obj, b)
}

/** The name a function-like node is called by (declaration name, or the `const` it initializes). */
function calledName(fn: ts.SignatureDeclaration): string | null {
  if (ts.isFunctionDeclaration(fn)) return fn.name?.text ?? null
  const parent = fn.parent
  return parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)
    ? parent.name.text
    : null
}
/** A helper whose `JSON.parse` text is its own parameter: `name -> parameter index`. */
function helperParam(call: ts.CallExpression, arg: ts.Expression): [string, number] | null {
  let n: ts.Node | undefined = call.parent
  while (n && !ts.isFunctionLike(n)) n = n.parent
  if (!n) return null
  const fn = n as ts.SignatureDeclaration,
    name = calledName(fn)
  let e = unwrapExpression(arg)
  while (ts.isBinaryExpression(e)) e = unwrapExpression(e.left)
  if (name === null || !ts.isIdentifier(e)) return null
  const text = e.text
  const i = fn.parameters.findIndex(p => ts.isIdentifier(p.name) && p.name.text === text)
  return i < 0 ? null : [name, i]
}

const LOCAL_BINDINGS = new WeakMap<ts.SourceFile, Bindings>()
/** The file's own bindings (memoized: one walk per file) plus the helpers it imports from other kernel files. */
function bindingsOf(sf: ts.SourceFile, imported: ReadonlyMap<string, number>): Bindings {
  let local = LOCAL_BINDINGS.get(sf)
  if (!local) LOCAL_BINDINGS.set(sf, (local = localBindingsOf(sf)))
  return imported.size === 0
    ? local
    : { ...local, helpers: new Map([...imported, ...local.helpers]) }
}
function localBindingsOf(sf: ts.SourceFile): Bindings {
  const b: Bindings = { aliases: new Set(), bodyDecls: new Set(), helpers: new Map() }
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = unwrapExpression(n.initializer)
      // A body alias (`const raw = step.body`, `const t = raw.trim()`): source order, so a chain resolves in one pass.
      if (ts.isIdentifier(n.name) && readsBodyField(init, b)) b.bodyDecls.add(n)
      const bound = ts.isCallExpression(init) ? memberOf(init.expression) : null
      if (
        ts.isIdentifier(n.name) &&
        (isJsonParseRef(init) || (bound?.name === 'bind' && isJsonParseRef(bound.obj)))
      )
        b.aliases.add(n.name.text)
      if (ts.isObjectBindingPattern(n.name))
        for (const el of n.name.elements) {
          const key = el.propertyName ?? el.name
          if (!ts.isIdentifier(el.name) || !ts.isIdentifier(key)) continue
          if (key.text === 'parse' && isJsonObject(init)) b.aliases.add(el.name.text)
          if (BODY_FIELDS.has(key.text)) b.bodyDecls.add(el)
        }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  // Helpers after aliases: `const parse = JSON.parse; const f = (t) => parse(t)` is a helper too.
  const visitHelpers = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const arg = decodedArg(n, b),
        h = arg ? helperParam(n, arg) : null
      if (h) b.helpers.set(h[0], h[1])
    }
    ts.forEachChild(n, visitHelpers)
  }
  visitHelpers(sf)
  return b
}

/** A destructuring `{ parse } = JSON` (one `JSON.parse` reference). */
const destructuresParse = (n: ts.Node): boolean =>
  ts.isVariableDeclaration(n) &&
  ts.isObjectBindingPattern(n.name) &&
  n.initializer !== undefined &&
  isJsonObject(n.initializer) &&
  n.name.elements.some(el => {
    const key = el.propertyName ?? el.name
    return ts.isIdentifier(key) && key.text === 'parse'
  })

interface BareParses {
  readonly lines: number[]
  readonly bodyLines: number[]
}
function bareParses(sf: ts.SourceFile, imported: ReadonlyMap<string, number>): BareParses {
  const lines: number[] = []
  const bodyLines: number[] = []
  const b = bindingsOf(sf, imported)
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    // Every `JSON.parse` reference counts once (a call, an alias, `.call` / `.apply`, a destructuring).
    if (
      ((ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) &&
        isJsonParseRef(n)) ||
      destructuresParse(n)
    )
      lines.push(lineOf(n))
    if (ts.isCallExpression(n)) {
      const callee = unwrapExpression(n.expression),
        helper = ts.isIdentifier(callee) ? b.helpers.get(callee.text) : undefined
      const arg = helper === undefined ? decodedArg(n, b) : n.arguments[helper]
      if (arg && readsBodyField(arg, b) && !keepsEveryReading(n)) bodyLines.push(lineOf(n))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { lines, bodyLines }
}

/** Exported declaration names of a top-level statement (`export function f`, `export const f = ...`). */
function exportedNames(st: ts.Statement): string[] {
  const exported = (ts.getModifiers(st as ts.HasModifiers) ?? []).some(
    m => m.kind === ts.SyntaxKind.ExportKeyword,
  )
  if (!exported) return []
  if (ts.isFunctionDeclaration(st) && st.name) return [st.name.text]
  if (!ts.isVariableStatement(st)) return []
  return st.declarationList.declarations.flatMap(d =>
    ts.isIdentifier(d.name) ? [d.name.text] : [],
  )
}

/** Local name -> (resolved kernel file, exported name) of every named value import / re-export of `rel`. */
function namedImports(
  ctx: RepoInvariantContext,
  rel: string,
  sf: ts.SourceFile,
  reexportsOnly: boolean,
): Array<{ readonly local: string; readonly from: string; readonly name: string }> {
  const resolved = new Map<string, string>()
  for (const edge of ctx.imports(rel))
    if (edge.resolved !== null && edge.kind === 'value') resolved.set(edge.specifier, edge.resolved)
  const resolve = (spec: ts.Expression | undefined): string | null => {
    if (!spec || !ts.isStringLiteral(spec)) return null
    const hit = resolved.get(spec.text)
    if (hit !== undefined) return hit
    return spec.text.startsWith('.')
      ? posix.normalize(posix.join(posix.dirname(rel), spec.text))
      : null
  }
  const out: Array<{ local: string; from: string; name: string }> = []
  for (const st of sf.statements) {
    const decl = ts.isImportDeclaration(st) && !reexportsOnly ? st : null
    const re = ts.isExportDeclaration(st) && !st.isTypeOnly ? st : null
    const from = resolve(decl?.moduleSpecifier ?? re?.moduleSpecifier)
    if (from === null || !from.startsWith(`${ROOT}/`)) continue
    const els =
      decl?.importClause?.namedBindings && ts.isNamedImports(decl.importClause.namedBindings)
        ? decl.importClause.namedBindings.elements
        : re?.exportClause && ts.isNamedExports(re.exportClause)
          ? re.exportClause.elements
          : []
    for (const el of els)
      if (!el.isTypeOnly)
        out.push({ local: el.name.text, from, name: (el.propertyName ?? el.name).text })
  }
  return out
}

/**
 * Cross-file body-parsing helpers: per kernel file, its exported `name -> parameter index` helpers (declared there
 * or re-exported from another kernel file), so `parseBody(e.step.body)` trips in every importer.
 */
function exportedHelperIndex(ctx: RepoInvariantContext, files: readonly string[]) {
  const memo = new Map<string, ReadonlyMap<string, number>>()
  const exportsOf = (rel: string, stack: ReadonlySet<string>): ReadonlyMap<string, number> => {
    const known = memo.get(rel)
    if (known !== undefined) return known
    const out = new Map<string, number>()
    if (!ctx.exists(rel) || CODECS.has(rel) || stack.has(rel)) return out
    const sf = ctx.sourceFile(rel)
    const local = bindingsOf(sf, new Map()).helpers
    for (const st of sf.statements)
      for (const name of exportedNames(st)) {
        const i = local.get(name)
        if (i !== undefined) out.set(name, i)
      }
    const next = new Set([...stack, rel])
    for (const r of namedImports(ctx, rel, sf, true)) {
      const i = exportsOf(r.from, next).get(r.name)
      if (i !== undefined) out.set(r.local, i)
    }
    memo.set(rel, out)
    return out
  }
  const importedOf = (rel: string): ReadonlyMap<string, number> => {
    const out = new Map<string, number>()
    for (const r of namedImports(ctx, rel, ctx.sourceFile(rel), false)) {
      const i = exportsOf(r.from, new Set([rel])).get(r.name)
      if (i !== undefined) out.set(r.local, i)
    }
    return out
  }
  const kernel = new Set(files)
  return (rel: string): ReadonlyMap<string, number> =>
    kernel.has(rel) ? importedOf(rel) : new Map()
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const seen = new Map<string, number>()
  const seenBody = new Map<string, number>()
  const files = ctx.files(ROOT).filter(rel => rel.endsWith('.ts') && !CODECS.has(rel))
  const importedHelpers = exportedHelperIndex(ctx, files)
  for (const rel of files) {
    const imported = importedHelpers(rel)
    const text = ctx.read(rel)
    if (!text.includes('JSON') && !text.includes(LAST_WINS_CODEC) && imported.size === 0) continue
    const { lines, bodyLines } = bareParses(ctx.sourceFile(rel), imported)
    if (lines.length === 0 && bodyLines.length === 0) continue
    if (lines.length > 0) seen.set(rel, lines.length)
    if (bodyLines.length > 0) seenBody.set(rel, bodyLines.length)
    const bodyDebt = BODY_FIELD_DEBT[rel] ?? 0
    if (bodyLines.length > bodyDebt)
      out.push(
        `${rel}:${bodyLines.join(',')} JSON.parse of a step / exchange body field (${bodyLines.length} > debt ` +
          `${bodyDebt}; also \`asJson\`, a body alias or a kernel body-parsing helper): the host decoder left ` +
          '`step.json` unset because it refused that body (repeated key, malformed or cut); read it through ' +
          '`readStepJson` / `readBodyJson` and fail closed on `unread`, never re-parse the body last-wins',
      )
    const debt = SHRINK_ONLY_DEBT[rel] ?? 0
    if (lines.length > debt)
      out.push(
        `${rel}:${lines.join(',')} bare JSON.parse (${lines.length} > debt ${debt}): it folds a repeated JSON key ` +
          'last-wins; decode through `asJson` and fail closed on `repeatsJsonKey` ' +
          '(src/server/kernel/support/json-leaves.ts)',
      )
  }
  for (const [rel, debt] of Object.entries(SHRINK_ONLY_DEBT)) {
    const live = seen.get(rel) ?? 0
    if (live < debt && ctx.exists(rel))
      out.push(
        `stale SHRINK_ONLY_DEBT['${rel}'] = ${debt}: only ${live} bare JSON.parse left, lower it`,
      )
  }
  for (const [rel, debt] of Object.entries(BODY_FIELD_DEBT)) {
    const live = seenBody.get(rel) ?? 0
    if (live < debt && ctx.exists(rel))
      out.push(
        `stale BODY_FIELD_DEBT['${rel}'] = ${debt}: only ${live} body-field JSON.parse left, lower it`,
      )
  }
  return out
}

const CLEAN_ORACLE = [
  "import { asJson, repeatsJsonKey } from '../support/json-leaves.ts'",
  '/** Doc comments may name JSON.parse freely. */',
  'export const wireJson = (raw) => (raw && !repeatsJsonKey(raw) ? asJson(raw) : undefined)',
  "export const label = 'JSON.parse(x)'",
  '',
].join('\n')
/** A general-debt file (1 bare call allowed) whose one call re-parses a body field: the body ban still trips. */
const DEBT_FILE = `${ROOT}/receipts/proof-receipt-3.ts`
const CLEAN_DEBT_FILE = [
  'export function requestParams(req) {',
  '  try {',
  '    return JSON.parse(req)',
  '  } catch {',
  '    return undefined',
  '  }',
  '}',
  '',
].join('\n')
/** A kernel body-parsing helper (the last-wins codec of its own parameter) and a re-export shim of it. */
const HELPER_FILE = `${ROOT}/support/body-codec.ts`
const HELPER = [
  "import { asJson } from './json-leaves.ts'",
  'export const parseBody = (text) => asJson(text)',
  '',
].join('\n')
const SHIM_FILE = `${ROOT}/oracles/body-codec-shim.ts`
const SHIM = "export { parseBody as decodeBody } from '../support/body-codec.ts'\n"
const VIOLATING_DEBT_FILE = [
  "import { asJson } from '../support/json-leaves.ts'",
  "import { parseBody } from '../support/body-codec.ts'",
  "import { decodeBody } from '../oracles/body-codec-shim.ts'",
  'export function parseStepJson(step) {',
  '  if (step.json !== undefined) return step.json',
  '  try {',
  '    return JSON.parse((step.body as string)!)',
  '  } catch {',
  '    return undefined',
  '  }',
  '}',
  // c60-9115017b76 / c60-f7910c6032: a body alias, a template literal, the last-wins codec of a body field, and a
  // body-parsing helper imported from another kernel file (directly and through a re-export shim).
  'export const aliased = (step) => { const raw = step.body; return asJson(raw.trim()) }',
  'export const templated = (step) => asJson(`${step.body}`)',
  'export const codec = (e) => asJson(e.step.body)',
  'export const imported = (e) => parseBody(e.step.body)',
  'export const reexported = (e) => decodeBody(e.step.body)',
  '',
].join('\n')
/** The clean twins: the codec gated by `readStepJson`, an imported helper over non-body text, a scoped `body` param. */
const CLEAN_HELPER_USER = [
  "import { asJson, readStepJson } from '../support/json-leaves.ts'",
  "import { parseBody } from '../support/body-codec.ts'",
  'export const sealed = (step) => readStepJson({ json: asJson(step.body), body: step.body })',
  'export const params = (query) => parseBody(query)',
  'export const lower = (canary) => { const body = canary.body.toLowerCase(); return body }',
  'export const spelled = (body) => asJson(`[${body}]`)',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-kernel-bare-json-parse',
  description:
    'confirmation-kernel modules decode JSON through the canonical codecs, never a last-wins bare JSON.parse',
  check,
  fixtures: {
    clean: {
      [`${ROOT}/oracles/veto.ts`]: CLEAN_ORACLE,
      [DEBT_FILE]: CLEAN_DEBT_FILE,
      [HELPER_FILE]: HELPER,
      [SHIM_FILE]: SHIM,
      [`${ROOT}/oracles/helper-user.ts`]: CLEAN_HELPER_USER,
    },
    // Isolated: only the body-field re-parses trip (`veto.ts` stays clean, so a bare-parse hit never masks the ban).
    violating: {
      [`${ROOT}/oracles/veto.ts`]: CLEAN_ORACLE,
      [DEBT_FILE]: VIOLATING_DEBT_FILE,
      [HELPER_FILE]: HELPER,
      [SHIM_FILE]: SHIM,
    },
  },
}
