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
 */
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
  'src/server/kernel/causal/anon-read-entitlement.ts': 2,
  'src/server/kernel/fact-graph/builder.ts': 1,
  'src/server/kernel/fact-graph/predicates.ts': 1,
  'src/server/kernel/invariants/baseline-disclosure.ts': 1,
  'src/server/kernel/invariants/credential-provenance.ts': 1,
  'src/server/kernel/invariants/crypto-forgery.ts': 1,
  'src/server/kernel/invariants/impact-step-binding.ts': 1,
  'src/server/kernel/invariants/impact-step-custody.ts': 1,
  'src/server/kernel/invariants/readback-record-binding.ts': 1,
  'src/server/kernel/invariants/state-witness.ts': 6,
  'src/server/kernel/invariants/victim-setup-idor-response.ts': 1,
  'src/server/kernel/oracles/anti-abuse-parity.ts': 1,
  'src/server/kernel/oracles/effect-typing.ts': 1,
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
  'src/server/kernel/support/hydrated-entry-primitives.ts': 1,
  'src/server/kernel/support/missing-authentication-anon-carriers.ts': 1,
  'src/server/kernel/support/observed-operation.ts': 3,
  'src/server/kernel/support/signed-url-exchange.ts': 1,
  'src/server/kernel/support/tenant-nouns.ts': 1,
  'src/server/kernel/support/text-export-evidence.ts': 1,
  'src/server/kernel/support/v8-family-evidence.ts': 3,
}

/** Shrink-only body-field re-parse debt (file -> exact `JSON.parse(<x>.body)` count), each a follow-up stream. */
const BODY_FIELD_DEBT: Readonly<Record<string, number>> = {
  // c60-6de1f3a4fb: helper-mediated re-parses the hardened scan surfaced (`decodedPlaneSpellings`, `parseJsonOrBody`).
  'src/server/kernel/causal/anon-read-entitlement.ts': 2,
  'src/server/kernel/invariants/baseline-disclosure.ts': 1,
  'src/server/kernel/oracles/effect-typing.ts': 2,
}
/** Wire body fields of an impact step / transcript exchange. */
const BODY_FIELDS: ReadonlySet<string> = new Set(['body', 'requestBody', 'responseBody'])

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

/** Per-file bindings: `JSON.parse` aliases, destructured body-field names, and one-level `parse(param)` helpers. */
interface Bindings {
  readonly aliases: Set<string>
  readonly bodyNames: Set<string>
  readonly helpers: Map<string, number>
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
  if (ts.isIdentifier(e)) return b.bodyNames.has(e.text)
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

function bindingsOf(sf: ts.SourceFile): Bindings {
  const b: Bindings = { aliases: new Set(), bodyNames: new Set(), helpers: new Map() }
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = unwrapExpression(n.initializer)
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
          if (BODY_FIELDS.has(key.text)) b.bodyNames.add(el.name.text)
        }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  // Helpers after aliases: `const parse = JSON.parse; const f = (t) => parse(t)` is a helper too.
  const visitHelpers = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const arg = parsedArg(n, b),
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
function bareParses(sf: ts.SourceFile): BareParses {
  const lines: number[] = []
  const bodyLines: number[] = []
  const b = bindingsOf(sf)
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
      const arg = helper === undefined ? parsedArg(n, b) : n.arguments[helper]
      if (arg && readsBodyField(arg, b)) bodyLines.push(lineOf(n))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { lines, bodyLines }
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const seen = new Map<string, number>()
  const seenBody = new Map<string, number>()
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts') || CODECS.has(rel) || !ctx.read(rel).includes('JSON')) continue
    const { lines, bodyLines } = bareParses(ctx.sourceFile(rel))
    if (lines.length === 0) continue
    seen.set(rel, lines.length)
    if (bodyLines.length > 0) seenBody.set(rel, bodyLines.length)
    const bodyDebt = BODY_FIELD_DEBT[rel] ?? 0
    if (bodyLines.length > bodyDebt)
      out.push(
        `${rel}:${bodyLines.join(',')} JSON.parse of a step / exchange body field (${bodyLines.length} > debt ` +
          `${bodyDebt}): the host decoder left \`step.json\` unset because it refused that body (repeated key, ` +
          'malformed or cut); read `step.json` and fail closed when it is absent, never re-parse the body last-wins',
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
const VIOLATING_DEBT_FILE = [
  'export function parseStepJson(step) {',
  '  if (step.json !== undefined) return step.json',
  '  try {',
  '    return JSON.parse((step.body as string)!)',
  '  } catch {',
  '    return undefined',
  '  }',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-kernel-bare-json-parse',
  description:
    'confirmation-kernel modules decode JSON through the canonical codecs, never a last-wins bare JSON.parse',
  check,
  fixtures: {
    clean: { [`${ROOT}/oracles/veto.ts`]: CLEAN_ORACLE, [DEBT_FILE]: CLEAN_DEBT_FILE },
    // Isolated: only the body-field re-parse trips (`veto.ts` stays clean, so a bare-parse hit never masks the ban).
    violating: { [`${ROOT}/oracles/veto.ts`]: CLEAN_ORACLE, [DEBT_FILE]: VIOLATING_DEBT_FILE },
  },
}
