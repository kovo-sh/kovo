/**
 * QA c60-6ed8a9dd98 (2nd hit after abb16e51cd): a confirmation-kernel module never calls `JSON.parse` on wire text itself.
 * `JSON.parse` folds a repeated object key last-wins, while a first-wins server, gateway or client may act on the shadowed
 * copy: `{"exportRef":"<handle>","exportRef":"revoked"}` hid an issued handle from the handle veto, and
 * `{"sessions":[{..}],"sessions":[]}` read as an empty collection. Kernel code decodes JSON through the canonical codecs
 * (`asJson` / `repeatsJsonKey` in `src/server/kernel/support/json-leaves.ts`, the body codec in
 * `src/server/kernel/wire-body-dispatch.ts`) and fails closed on a repeated key.
 *
 * Flagged under `src/server/kernel/**`: every call whose callee is `JSON.parse` (AST, comments and strings ignored).
 * Pre-existing sites live in the inline shrink-only {@link SHRINK_ONLY_DEBT} (file -> exact call count): a file may
 * never exceed its count, and a count above the live one is stale and must be lowered.
 *
 * QA c60-493357b3d5: a re-parse of a step / exchange body field (`JSON.parse(step.body)`, `JSON.parse(e.step.body)`)
 * is banned outright: the host decoder already refused that body (`json_duplicate_key`) when it left `step.json` unset,
 * so the re-parse resurrects a last-wins reading. General file debt never absorbs one; the pre-existing body-field
 * re-parses sit in their own shrink-only {@link BODY_FIELD_DEBT}.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOT = 'src/server/kernel'
const CODECS: ReadonlySet<string> = new Set([
  `${ROOT}/support/json-leaves.ts`,
  `${ROOT}/wire-body-dispatch.ts`,
])
/** Shrink-only debt (file -> exact bare `JSON.parse` call count), each a follow-up stream. */
const SHRINK_ONLY_DEBT: Readonly<Record<string, number>> = {
  'src/server/kernel/causal/anon-create-entitlement.ts': 1,
  'src/server/kernel/causal/anon-read-entitlement.ts': 2,
  'src/server/kernel/fact-graph/builder.ts': 1,
  'src/server/kernel/fact-graph/predicates.ts': 1,
  'src/server/kernel/invariants/baseline-disclosure.ts': 1,
  'src/server/kernel/invariants/credential-provenance.ts': 2,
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
  'src/server/kernel/receipts/composite-terminal-2.ts': 1,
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
  'src/server/kernel/causal/anon-create-entitlement.ts': 1,
  'src/server/kernel/invariants/baseline-disclosure.ts': 1,
  'src/server/kernel/invariants/credential-provenance.ts': 1,
}
/** Wire body fields of an impact step / transcript exchange. */
const BODY_FIELDS: ReadonlySet<string> = new Set(['body', 'requestBody', 'responseBody'])

const isBareJsonParse = (n: ts.Node): n is ts.CallExpression => {
  if (!ts.isCallExpression(n)) return false
  const c = n.expression
  return (
    ts.isPropertyAccessExpression(c) &&
    ts.isIdentifier(c.expression) &&
    c.expression.text === 'JSON' &&
    c.name.text === 'parse'
  )
}
/** `x.body` / `x?.body` / `x['body']` (through parens, `as`, `satisfies` and `!`). */
function readsBodyField(arg: ts.Expression | undefined): boolean {
  let e = arg
  while (
    e &&
    (ts.isParenthesizedExpression(e) ||
      ts.isAsExpression(e) ||
      ts.isSatisfiesExpression(e) ||
      ts.isNonNullExpression(e) ||
      ts.isTypeAssertionExpression(e))
  )
    e = e.expression
  if (!e) return false
  if (ts.isPropertyAccessExpression(e)) return BODY_FIELDS.has(e.name.text)
  return (
    ts.isElementAccessExpression(e) &&
    ts.isStringLiteralLike(e.argumentExpression) &&
    BODY_FIELDS.has(e.argumentExpression.text)
  )
}
interface BareParses {
  readonly lines: number[]
  readonly bodyLines: number[]
}
function bareParses(sf: ts.SourceFile): BareParses {
  const lines: number[] = []
  const bodyLines: number[] = []
  const visit = (n: ts.Node): void => {
    if (isBareJsonParse(n)) {
      const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
      lines.push(line)
      if (readsBodyField(n.arguments[0])) bodyLines.push(line)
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
const VIOLATING_ORACLE = [
  'export function wireJson(raw) {',
  '  try {',
  '    return raw ? JSON.parse(raw) : undefined',
  '  } catch {',
  '    return undefined',
  '  }',
  '}',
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
    violating: { [`${ROOT}/oracles/veto.ts`]: VIOLATING_ORACLE, [DEBT_FILE]: VIOLATING_DEBT_FILE },
  },
}
