/**
 * QA c60-9ec9e66aef (duplicate-key fold, 2nd hit after c60-6ed8a9dd98): a confirmation-kernel module never reads a
 * fact exchange's last-wins `responseJson` record to decide a refusal, a commit or a served root. The builder folds the
 * response wire text with `JSON.parse`, so a body that repeats a key (`{"data":{<served root>},"data":null,"errors":[..]}`)
 * reads only its last copy: the canonical refusal reading filed a served GraphQL read as an `auth_denied` control and
 * the C47 commit reading dropped a served mutation from the intervening-mutation window. Kernel code reads response JSON
 * through the ONE sealed reader, `sealedResponseJsonReadings` in `src/server/kernel/support/principal-planes.ts` (both
 * readings of a repeated key; a cut wire text fails closed), or walks the raw wire through the sealed EvidenceView.
 *
 * Flagged under `src/server/kernel/**` (AST, comments and strings ignored): every `.responseJson` / `['responseJson']`
 * read and every `responseJson` destructuring binding, outside the builder that produces the record and the sealed
 * reader. Untouched legacy readers live in the inline shrink-only {@link LEGACY_RESPONSE_JSON_ALLOWLIST}: a listed live file
 * that no longer reads the record is stale and must be dropped from the list.
 *
 * QA-05ED (c60-5548717b25): the same last-wins fold also reaches kernel code through record-helper indirection
 * (`toRecord(e)`, `parseRecJson(rec)`) and the step's `step.json`. Each such read is flagged unless its top-level
 * declaration routes through a host seal primitive ({@link SEAL_PRIMITIVES}: names one, or references a same-file
 * declaration that transitively does). Untouched legacy files live in the shrink-only {@link LEGACY_REC_HELPER_ALLOWLIST}
 * and {@link LEGACY_STEP_JSON_ALLOWLIST} (stale entries fail; a new file is never added — seal it instead).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server/kernel'
const MEMBER = 'responseJson'
/** The record's producer and the ONE sealed reader. */
const SEALED_READERS: ReadonlySet<string> = new Set([
  `${ROOT}/fact-graph/builder.ts`,
  `${ROOT}/support/principal-planes.ts`,
])
/** Shrink-only: untouched legacy last-wins readers, each a follow-up stream (never add a file). */
const LEGACY_RESPONSE_JSON_ALLOWLIST: ReadonlySet<string> = new Set([
  'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts',
  'src/server/kernel/causal/adapters/authz-causal-bridge-cross-tenant.ts',
  'src/server/kernel/causal/adapters/authz-wire-helpers.ts',
  'src/server/kernel/causal/adapters/tenancy-visibility-gates.ts',
  'src/server/kernel/causal/count-dose.ts',
  'src/server/kernel/causal/effects/read-disclosure-effect.ts',
  'src/server/kernel/causal/rbac-dynamic-premise-eval.ts',
  'src/server/kernel/causal/sealed-owner-read.ts',
  'src/server/kernel/causal/visibility-denial.ts',
  'src/server/kernel/evidence-view/seal.ts',
  'src/server/kernel/fact-graph/oracle-fact-adapter.ts',
  'src/server/kernel/fact-graph/predicates.ts',
  'src/server/kernel/oracles/anti-abuse-parity.ts',
  'src/server/kernel/oracles/boundary-witness.ts',
  'src/server/kernel/oracles/conservation.ts',
  'src/server/kernel/oracles/field-scope-rls.ts',
  'src/server/kernel/oracles/identity-binding.ts',
  'src/server/kernel/oracles/intra-tenant-rbac-twin.ts',
  'src/server/kernel/oracles/intra-tenant-rbac-write-marker.ts',
  'src/server/kernel/oracles/missing-authentication-unauth-read.ts',
  'src/server/kernel/oracles/missing-authentication-unauth-tokens.ts',
  'src/server/kernel/oracles/protocol-state-helpers.ts',
  'src/server/kernel/oracles/protocol-state-mixed-race.ts',
  'src/server/kernel/oracles/protocol-state-readback.ts',
  'src/server/kernel/oracles/protocol-state-reauth.ts',
  'src/server/kernel/oracles/protocol-state.ts',
  'src/server/kernel/oracles/resource-scoped-rbac.ts',
  'src/server/kernel/oracles/same-tenant-refused-then-done.ts',
  'src/server/kernel/oracles/self-role-grant.ts',
  'src/server/kernel/oracles/signed-url-upload-policy.ts',
  'src/server/kernel/oracles/tenancy-canary-probe.ts',
  'src/server/kernel/oracles/tenancy-canary-settlement.ts',
  'src/server/kernel/oracles/tenancy-context-swap.ts',
  'src/server/kernel/oracles/tenancy-control-audience.ts',
  'src/server/kernel/oracles/tenancy-derived-copy.ts',
  'src/server/kernel/oracles/tenancy-handle-squat.ts',
  'src/server/kernel/oracles/tenancy-handle-veto.ts',
  'src/server/kernel/oracles/tenancy-location-id.ts',
  'src/server/kernel/oracles/tenancy-peer-isolation.ts',
  'src/server/kernel/oracles/tenancy-peer-midtier.ts',
  'src/server/kernel/oracles/tenancy-prior-grant-scope.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-admission.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-primitives.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-readback.ts',
  'src/server/kernel/oracles/tenancy-secondary-fk-settlement.ts',
  'src/server/kernel/oracles/tenancy-visibility-wire-control.ts',
  'src/server/kernel/oracles/tenancy-visibility.ts',
  'src/server/kernel/support/anti-abuse-envelope.ts',
  'src/server/kernel/support/anti-abuse-readback-control.ts',
  'src/server/kernel/support/bare-object-action-get.ts',
  'src/server/kernel/support/handle-veto-pre-anchor.ts',
  'src/server/kernel/support/html-store-readback.ts',
  'src/server/kernel/support/missing-authentication-lifecycle.ts',
  'src/server/kernel/support/object-binding-id-plane.ts',
  'src/server/kernel/support/prior-round-mint-slot.ts',
  'src/server/kernel/support/rbac-probe-marker.ts',
  'src/server/kernel/support/rbac-wire-premise-kit.ts',
  'src/server/kernel/support/rbac-wire-principal.ts',
  'src/server/kernel/support/rbac-wire-read-premise.ts',
  'src/server/kernel/support/rbac-wire-readback.ts',
  'src/server/kernel/support/rbac-wire-soft-denial.ts',
  'src/server/kernel/support/rbac-wire-visibility-calibration.ts',
  'src/server/kernel/support/refusal-request-echo.ts',
  'src/server/kernel/support/response-body-names.ts',
  'src/server/kernel/support/scoped-capability-lattice.ts',
  'src/server/kernel/support/secondary-fk-own-witness.ts',
  'src/server/kernel/support/signed-url-exchange.ts',
  'src/server/kernel/support/tenancy-anchor-volatile-records.ts',
  'src/server/kernel/support/tenancy-grant-provenance.ts',
  'src/server/kernel/support/tenancy-grant-scope-helpers.ts',
  'src/server/kernel/support/tenancy-grant-seat-bounce.ts',
  'src/server/kernel/support/tenancy-sealed-run.ts',
  'src/server/kernel/support/tenancy-sibling-read-slot.ts',
  'src/server/kernel/support/tenancy-third-party-reach.ts',
  'src/server/kernel/support/tenancy-visibility-defaults.ts',
  'src/server/kernel/support/tenancy-wire-primitives.ts',
  'src/server/kernel/support/typed-outcome.ts',
  'src/server/kernel/support/unauth-denial-parity.ts',
])

/** Last-wins record helpers: each folds a fact / exchange into an unsealed `{ json, body }` record or parsed value. */
const REC_HELPERS: ReadonlySet<string> = new Set(['toRecord', 'parseRecJson'])
/** The host seal primitives (repeated-key / cut detection over the raw wire text). */
const SEAL_PRIMITIVES: ReadonlySet<string> = new Set([
  'repeatsJsonKey',
  'sealedResponseJsonReadings',
  'decodeRawWireJson',
  'parseWireJsonText',
  'frameResponseWireBody',
  // `src/server/proof-kernel/publicness.ts`: a step's response framed (`frameResponseWireBody`) and decoded
  // (`decodeRawWireJson`) as the host seals it, and its cut / repeated-key verdict over that decode.
  'decodeStepBodyJson',
  'stepBodyAmbiguous',
  // `src/server/kernel/support/json-leaves.ts`: the host decoder's three-state reading (`unread` on a repeated key or a
  // cut), the one sealed reader of a step's response JSON (c60-6de1f3a4fb).
  'readStepJson',
  'readBodyJson',
])
/** Shrink-only: untouched legacy `toRecord(...)` / `parseRecJson(...)` callers that route through no seal primitive. */
const LEGACY_REC_HELPER_ALLOWLIST: ReadonlySet<string> = new Set<string>([])
/**
 * Shrink-only: untouched legacy `step.json` readers that route through no seal primitive. c60-9115017b76: the
 * step-bound receiver match (`st.json`, `s.json`, a `(s: ImpactStep)` parameter) surfaced pre-existing reads in
 * `anon-read-entitlement.ts`, `oracle-invariants-3.ts`, `readback-record-binding.ts` and `typed-outcome.ts`; they are
 * listed as debt (each a follow-up stream), never a new reader.
 */
const LEGACY_STEP_JSON_ALLOWLIST: ReadonlySet<string> = new Set([
  'src/server/kernel/causal/anon-read-entitlement.ts',
  'src/server/kernel/invariants/baseline-disclosure.ts',
  'src/server/kernel/invariants/credential-provenance.ts',
  'src/server/kernel/invariants/crypto-forgery.ts',
  'src/server/kernel/invariants/oracle-invariants-2.ts',
  'src/server/kernel/invariants/oracle-invariants-3.ts',
  'src/server/kernel/invariants/oracle-invariants-4.ts',
  'src/server/kernel/invariants/oracle-invariants-5.ts',
  'src/server/kernel/invariants/oracle-invariants-6.ts',
  'src/server/kernel/invariants/oracle-invariants-7.ts',
  'src/server/kernel/invariants/readback-record-binding.ts',
  'src/server/kernel/invariants/victim-setup-idor-response.ts',
  'src/server/kernel/invariants/victim-setup-idor.ts',
  'src/server/kernel/oracles/family-4.ts',
  'src/server/kernel/receipts/composite-receipt-1.ts',
  'src/server/kernel/receipts/composite-receipt-6.ts',
  'src/server/kernel/receipts/composite-terminal-1.ts',
  'src/server/kernel/receipts/composite-terminal-2.ts',
  'src/server/kernel/receipts/composite-terminal-3.ts',
  'src/server/kernel/receipts/proof-receipt-10.ts',
  'src/server/kernel/receipts/proof-receipt-2.ts',
  'src/server/kernel/receipts/proof-receipt-3.ts',
  'src/server/kernel/receipts/proof-receipt-6.ts',
  'src/server/kernel/receipts/proof-receipt-7.ts',
  'src/server/kernel/support/hydrate-1.ts',
  'src/server/kernel/support/hydrate-2.ts',
  'src/server/kernel/support/hydrate-3.ts',
  'src/server/kernel/support/hydrate-5.ts',
  'src/server/kernel/support/stale-privilege-guard.ts',
  'src/server/kernel/support/transcript-host-view.ts',
  'src/server/kernel/support/typed-outcome.ts',
])

const isWriteTarget = (n: ts.Node): boolean =>
  ts.isBinaryExpression(n.parent) &&
  n.parent.left === n &&
  n.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken

/** `name` of a `.name` / `['name']` member access (`null` for any other node). */
function memberName(n: ts.Node): string | null {
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression))
    return n.argumentExpression.text
  return null
}

function isUnsealedRead(n: ts.Node): boolean {
  if (memberName(n) === MEMBER) return !isWriteTarget(n)
  if (ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent)) {
    const key = n.propertyName ?? n.name
    return (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) && key.text === MEMBER
  }
  return false
}

/** A `.step` member read (`e.step`, `e?.step`, `e['step']`), through parens / `as` / `!`. */
const readsStepMember = (n: ts.Expression): boolean => memberName(unwrapExpression(n)) === 'step'

/** A type annotation naming an impact / evidence step type (`ImpactStep`, `HEntry['step']`). */
function isStepType(t: ts.TypeNode | undefined): boolean {
  if (!t) return false
  if (ts.isTypeReferenceNode(t)) {
    const name = ts.isIdentifier(t.typeName) ? t.typeName.text : t.typeName.right.text
    return name === 'step' || name.endsWith('Step')
  }
  if (ts.isIndexedAccessTypeNode(t))
    return ts.isLiteralTypeNode(t.indexType) && ts.isStringLiteral(t.indexType.literal)
      ? t.indexType.literal.text === 'step'
      : false
  if (ts.isUnionTypeNode(t) || ts.isIntersectionTypeNode(t)) return t.types.some(isStepType)
  return ts.isParenthesizedTypeNode(t) || ts.isTypeOperatorNode(t) ? isStepType(t.type) : false
}

/**
 * c60-9115017b76: names bound to a step anywhere in the file, so `st.json` / `s.json` is the same fold as `step.json`:
 * `step` itself, an alias (`const st = e.step`, `const s = step`), a destructured `step` (`{ step: s } = e`, a
 * `({ step: s }) =>` parameter) and a parameter typed as a step (`(s: ImpactStep)`, `(s: HEntry['step'])`).
 */
function stepNames(sf: ts.SourceFile): ReadonlySet<string> {
  const out = new Set<string>(['step'])
  const bindPattern = (p: ts.BindingName): void => {
    if (!ts.isObjectBindingPattern(p)) return
    for (const el of p.elements) {
      const key = el.propertyName ?? el.name
      if (ts.isIdentifier(el.name) && ts.isIdentifier(key) && key.text === 'step')
        out.add(el.name.text)
    }
  }
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) || ts.isParameter(n)) {
      bindPattern(n.name)
      const init = n.initializer && unwrapExpression(n.initializer)
      if (
        ts.isIdentifier(n.name) &&
        ((init && (readsStepMember(init) || (ts.isIdentifier(init) && out.has(init.text)))) ||
          isStepType(n.type))
      )
        out.add(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** `step.json` / `x.step.json` / `st.json` over a step-bound name (and the `['json']` spellings): the folded JSON. */
function isStepJsonRead(n: ts.Node, steps: ReadonlySet<string>): boolean {
  if (memberName(n) !== 'json' || isWriteTarget(n)) return false
  const recv = unwrapExpression(
    (n as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression,
  )
  return (ts.isIdentifier(recv) && steps.has(recv.text)) || readsStepMember(recv)
}

/** A `toRecord(...)` / `x.toRecord(...)` / `parseRecJson(...)` call. */
function isRecHelperCall(n: ts.Node): boolean {
  if (!ts.isCallExpression(n)) return false
  const callee = n.expression
  const name = ts.isIdentifier(callee) ? callee.text : memberName(callee)
  return name !== null && REC_HELPERS.has(name)
}

function readLines(sf: ts.SourceFile): number[] {
  const out: number[] = []
  const visit = (n: ts.Node): void => {
    if (isUnsealedRead(n)) out.push(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Names a top-level statement declares (function, class, `const` bindings). */
function declaredNames(st: ts.Statement): string[] {
  if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name) return [st.name.text]
  if (!ts.isVariableStatement(st)) return []
  return st.declarationList.declarations.flatMap(d =>
    ts.isIdentifier(d.name) ? [d.name.text] : [],
  )
}

function referencedNames(st: ts.Statement): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) out.add(n.text)
    ts.forEachChild(n, visit)
  }
  visit(st)
  return out
}

/**
 * Lines of `step.json` reads and record-helper calls inside a top-level statement that routes through no seal primitive:
 * neither the statement itself nor any same-file declaration it references (transitively) names one.
 */
function unsealedFoldLines(sf: ts.SourceFile): { stepJson: number[]; recHelper: number[] } {
  const units = sf.statements.map(st => ({
    st,
    names: declaredNames(st),
    refs: referencedNames(st),
  }))
  const sealed = new Set<string>()
  const isSealed = (refs: ReadonlySet<string>): boolean =>
    [...refs].some(r => SEAL_PRIMITIVES.has(r) || sealed.has(r))
  for (let grew = true; grew;) {
    grew = false
    for (const u of units)
      if (u.names.some(n => !sealed.has(n)) && isSealed(u.refs)) {
        for (const n of u.names) sealed.add(n)
        grew = true
      }
  }
  const steps = stepNames(sf)
  const stepJson = new Set<number>(),
    recHelper = new Set<number>()
  const line = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  for (const u of units) {
    if (isSealed(u.refs)) continue
    const visit = (n: ts.Node): void => {
      if (isStepJsonRead(n, steps)) stepJson.add(line(n))
      else if (isRecHelperCall(n)) recHelper.add(line(n))
      ts.forEachChild(n, visit)
    }
    visit(u.st)
  }
  return { stepJson: [...stepJson], recHelper: [...recHelper] }
}

function gate(
  out: string[],
  rel: string,
  lines: readonly number[],
  allow: ReadonlySet<string>,
  seen: Set<string>,
  what: string,
): void {
  if (lines.length === 0) return
  seen.add(rel)
  if (!allow.has(rel))
    out.push(
      `${rel}:${lines.join(',')} ${what} (a repeated JSON key or a cut body hides a reading) in a declaration that ` +
        'routes through no seal primitive; gate it on `repeatsJsonKey(body)` / `decodeRawWireJson(...)` or read ' +
        '`sealedResponseJsonReadings(f)` (src/server/kernel/support/principal-planes.ts), a `cut` reading fail closed',
    )
}

function staleEntries(
  out: string[],
  ctx: RepoInvariantContext,
  list: string,
  allow: ReadonlySet<string>,
  seen: ReadonlySet<string>,
  what: string,
): void {
  for (const rel of allow)
    if (!seen.has(rel) && ctx.exists(rel))
      out.push(`stale ${list} entry '${rel}': it no longer ${what}, drop it`)
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const readers = new Set<string>(),
    stepReaders = new Set<string>(),
    helperCallers = new Set<string>()
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts') || SEALED_READERS.has(rel)) continue
    const text = ctx.read(rel)
    if (text.includes(MEMBER)) {
      const lines = readLines(ctx.sourceFile(rel))
      if (lines.length > 0) readers.add(rel)
      if (lines.length > 0 && !LEGACY_RESPONSE_JSON_ALLOWLIST.has(rel))
        out.push(
          `${rel}:${lines.join(',')} reads the last-wins \`responseJson\` record (a repeated JSON key hides a ` +
            'reading); read `sealedResponseJsonReadings(f)` (src/server/kernel/support/principal-planes.ts) and fold ' +
            'every reading, a `cut` one fail closed',
        )
    }
    if (
      !text.includes('.json') &&
      !text.includes("'json'") &&
      !text.includes('"json"') &&
      ![...REC_HELPERS].some(h => text.includes(h))
    )
      continue
    const folds = unsealedFoldLines(ctx.sourceFile(rel))
    gate(
      out,
      rel,
      folds.stepJson,
      LEGACY_STEP_JSON_ALLOWLIST,
      stepReaders,
      'reads the last-wins `step.json` fold',
    )
    gate(
      out,
      rel,
      folds.recHelper,
      LEGACY_REC_HELPER_ALLOWLIST,
      helperCallers,
      'folds a fact through a last-wins record helper',
    )
  }
  staleEntries(
    out,
    ctx,
    'LEGACY_RESPONSE_JSON_ALLOWLIST',
    LEGACY_RESPONSE_JSON_ALLOWLIST,
    readers,
    'reads responseJson',
  )
  staleEntries(
    out,
    ctx,
    'LEGACY_STEP_JSON_ALLOWLIST',
    LEGACY_STEP_JSON_ALLOWLIST,
    stepReaders,
    'reads an unsealed step.json',
  )
  staleEntries(
    out,
    ctx,
    'LEGACY_REC_HELPER_ALLOWLIST',
    LEGACY_REC_HELPER_ALLOWLIST,
    helperCallers,
    'calls an unsealed record helper',
  )
  return out
}

const CLEAN_ORACLE = [
  "import { sealedResponseJsonReadings } from '../support/principal-planes.ts'",
  '/** Doc comments may name f.responseJson freely. */',
  'export function refused(f, p) {',
  '  const sealed = sealedResponseJsonReadings(f)',
  "  return sealed.kind === 'read' && sealed.readings.every(p)",
  '}',
  "export const label = 'f.responseJson'",
  'export const record = (json) => ({ responseJson: json })',
  '',
].join('\n')
const VIOLATING_ORACLE = [
  'export const refused = (f, p) => p(f.responseJson)',
  "export const servedRoot = (f) => f['responseJson']?.data != null",
  'export const pick = ({ responseJson }) => responseJson',
  '',
].join('\n')

const CLEAN_HYDRATE = [
  "import { repeatsJsonKey } from '../wire-body-dispatch.ts'",
  "import { parseRecJson } from './hydrate-2.ts'",
  'const ambiguous = (step) => repeatsJsonKey(step.body)',
  '/** Doc comments may name step.json and toRecord(e) freely. */',
  'export function balance(params, e) {',
  '  const r = params.toRecord(e)',
  '  return repeatsJsonKey(r.body) ? null : parseRecJson(r)',
  '}',
  'export const served = (step) => (ambiguous(step) ? null : step.json)',
  'export const reading = (e) => (ambiguous(e.step) ? null : e.step.json)',
  'export const stamp = (step, json) => { step.json = json }',
  "export const label = 'step.json'",
  // A step-bound alias read through the sealed three-state reading, and a non-step `res.json` value, stay clean.
  "import { readStepJson } from './json-leaves.ts'",
  'export const sealedAlias = (e) => { const st = e.step; return readStepJson(st) }',
  'export const fetched = (res) => res.json',
  '',
].join('\n')
const VIOLATING_HYDRATE = [
  "import { parseRecJson } from './hydrate-2.ts'",
  'export const balance = (params, e) => parseRecJson(params.toRecord(e))',
  'export const served = (step) => step.json',
  "export const reading = (e) => e.step['json']",
  // c60-9115017b76: a step-bound receiver other than `step` (an alias, a destructured or a step-typed parameter).
  'export const aliased = (e) => { const st = e.step; return st.json }',
  'export const destructured = ({ step: s }) => s.json',
  'export const typed = (s: ImpactStep) => s.json',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-unsealed-response-json-read',
  description:
    'confirmation-kernel modules read response JSON through the sealed readings, never the last-wins responseJson, ' +
    'toRecord/parseRecJson or step.json fold',
  check,
  fixtures: {
    clean: {
      [`${ROOT}/oracles/refusal.ts`]: CLEAN_ORACLE,
      [`${ROOT}/support/hydrate-4.ts`]: CLEAN_HYDRATE,
    },
    violating: {
      [`${ROOT}/oracles/refusal.ts`]: VIOLATING_ORACLE,
      [`${ROOT}/support/hydrate-4.ts`]: VIOLATING_HYDRATE,
    },
  },
}
