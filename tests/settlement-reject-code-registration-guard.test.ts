/**
 * Rung-1 (<5s, $0) settlement reject-code registration guard (bh-proof-9499a8723-12, QA-SETTLEMENT-REJECT-CODES-CLOSED-UNION).
 * A settlement code missing from the closed reject lattice used to fall through to `'refuted'`, so a host-side evidence
 * gap (no mint, no carrier exchange) poisoned the lead escrow for the rest of the run. Three structural pins:
 *   (a) EVERY reject-code literal extractable from `src/server/verify/coding-prove/prove-*-settlement.ts` is registered in
 *       a `reject-codes/<oracle>.ts` registry (no pending allowlist: a new settlement code fails until registered);
 *   (b) no settlement literal classifies `'refuted'` except the exact set of host-OBSERVED target refutations
 *       (`SETTLEMENT_TARGET_REFUTATIONS`); missing host evidence is never a refutation;
 *   (c) an unregistered / unknown code ALWAYS classifies `'inconclusive'` (a hard drop), never `'refuted'`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const PROVE_DIR = fileURLToPath(new URL('../src/server/verify/coding-prove/', import.meta.url))
const SETTLEMENT_FILE_RE = /^prove-.+-settlement\.ts$/
const TIMING_DOSE = 'prove-timing-dose-settlement.ts'
const BROWSER_EXEC = 'prove-browser-exec-settlement.ts'

/**
 * Settlement literals that ARE explicit refutations: the host observed the target answer the claim safely (never a
 * missing-evidence gap). Empty: the kernel is the single source of refusal truth, so no settlement file emits a
 * host-side refutation literal (the former `prove-rbac-settlement.ts:probe_not_ok` short-circuit was deleted).
 * Exact set: adding one fails.
 */
const SETTLEMENT_TARGET_REFUTATIONS: ReadonlySet<string> = new Set<string>([])

/** The bh-proof-9499a8723-12 host evidence gaps, one per family registry touched by the closed-union refactor. */
const HOST_EVIDENCE_GAPS: readonly string[] = [
  'missing_timing_dose_mint',
  'missing_timing_dose_carrier',
  'browser_exec_missing_probe_navigation',
  'browser_exec_callback_provenance_missing',
  'custody_oracle_rejected',
  'missing_fs_sentinel',
  'missing_cross_tenant_probe',
  'missing_witness_role',
  'missing_host_math_challenge',
  'oob_custody_rejected',
  'missing_auth_state_machine_steps',
  'missing_header_contract_arms',
  'missing_probe_exchange',
  'missing_member_probe',
  'missing_temporal_revocation_arms',
  'evidence_not_in_fact_log',
]

/** A reject-code-bearing expression: a snake_case literal, or the literal fallback of `machineCode('<code>', ...)`. */
function codesOf(e: ts.Expression | undefined): string[] {
  if (e === undefined) return []
  if (ts.isStringLiteralLike(e)) return /^[a-z][a-z0-9_]*$/.test(e.text) ? [e.text] : []
  if (ts.isParenthesizedExpression(e)) return codesOf(e.expression)
  if (ts.isConditionalExpression(e)) return [...codesOf(e.whenTrue), ...codesOf(e.whenFalse)]
  if (
    ts.isCallExpression(e) &&
    ts.isIdentifier(e.expression) &&
    e.expression.text === 'machineCode'
  )
    return codesOf(e.arguments[0])
  return []
}

const nameOf = (n: ts.PropertyName | ts.BindingName): string =>
  ts.isIdentifier(n) || ts.isStringLiteral(n) ? n.text : ''

/** True when the object literal is a confirmed result (it carries a `receipt`), whose `reasonCode` is no reject. */
const isConfirmedResult = (n: ts.Node): boolean =>
  ts.isObjectLiteralExpression(n) &&
  n.properties.some(p => p.name !== undefined && nameOf(p.name) === 'receipt')

/**
 * Local reject helpers (`const reject = (code, ...) => ...`) that forward their first parameter as the reject code
 * (into a `reasonCode` property or a call argument). A helper that only templates it (`guard_anchor_${code}`) is a
 * prefixed stage the lattice classifies by prefix, so it is not a forwarding helper.
 */
function forwardingRejectHelpers(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      /reject/i.test(n.name.text) &&
      n.initializer !== undefined &&
      ts.isArrowFunction(n.initializer)
    ) {
      const first = n.initializer.parameters[0]?.name
      const param = first !== undefined && ts.isIdentifier(first) ? first.text : null
      let forwards = false
      const scan = (m: ts.Node): void => {
        if (ts.isIdentifier(m) && m.text === param) {
          const p = m.parent
          if (
            (ts.isPropertyAssignment(p) && p.initializer === m) ||
            ts.isShorthandPropertyAssignment(p) ||
            (ts.isCallExpression(p) && p.arguments.includes(m))
          )
            forwards = true
        }
        ts.forEachChild(m, scan)
      }
      if (param !== null) scan(n.initializer.body)
      if (forwards) out.add(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Every reject-code literal a settlement file can emit, by AST: helper calls, `reasonCode` sites, settlement calls. */
function settlementRejectCodes(file: string): Set<string> {
  const sf = ts.createSourceFile(
    file,
    readFileSync(join(PROVE_DIR, file), 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const helpers = forwardingRejectHelpers(sf)
  const out = new Set<string>()
  const add = (e: ts.Expression | undefined) => codesOf(e).forEach(c => out.add(c))
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
      if (helpers.has(n.expression.text)) add(n.arguments[0])
      if (n.expression.text === 'rejectedSettlement') add(n.arguments[1])
    }
    if (
      ts.isPropertyAssignment(n) &&
      nameOf(n.name) === 'reasonCode' &&
      !isConfirmedResult(n.parent)
    )
      add(n.initializer)
    if (ts.isVariableDeclaration(n) && nameOf(n.name) === 'reasonCode') add(n.initializer)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const SETTLEMENT_FILES = readdirSync(PROVE_DIR)
  .filter(f => SETTLEMENT_FILE_RE.test(f))
  .sort()

/** `<file>:<code>` for every reject literal every settlement file can emit. */
function emittedSettlementCodes(): Set<string> {
  const out = new Set<string>()
  for (const file of SETTLEMENT_FILES)
    for (const code of settlementRejectCodes(file)) out.add(`${file}:${code}`)
  return out
}

const codeOf = (fc: string): string => fc.slice(fc.indexOf(':') + 1)

test('timing-dose settlement: every reject code incl. the kernel-relay fallback is registered and never refutes', () => {
  const codes = [...settlementRejectCodes(TIMING_DOSE)].sort()
  assert.deepEqual(codes, [
    'custody_oracle_rejected',
    'missing_timing_dose_baseline',
    'missing_timing_dose_carrier',
    'missing_timing_dose_mint',
    'timing_dose_schedule_over_budget',
  ])
  for (const code of codes) {
    assert.equal(isClassifiedRejectCode(code), true, `unregistered ${TIMING_DOSE}:${code}`)
    assert.equal(isKernelRefutation(code), false, code)
  }
  assert.equal(classifyKernelRejectCode('missing_timing_dose_mint'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('missing_timing_dose_carrier'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('custody_oracle_rejected'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('missing_timing_dose_baseline'), 'flash_suppliable')
  assert.equal(classifyKernelRejectCode('timing_dose_schedule_over_budget'), 'flash_suppliable')
})

test('browser-exec settlement: every pre-kernel reject code is registered and never refutes', () => {
  const codes = [...settlementRejectCodes(BROWSER_EXEC)].sort()
  for (const code of [
    'browser_exec_missing_probe_navigation',
    'browser_exec_callback_provenance_missing',
    'browser_exec_write_actor_ambiguous',
  ]) {
    assert.ok(codes.includes(code), `extractor missed ${code}: ${codes.join(', ')}`)
  }
  for (const code of codes) {
    assert.equal(isClassifiedRejectCode(code), true, `unregistered ${BROWSER_EXEC}:${code}`)
    assert.equal(isKernelRefutation(code), false, code)
  }
  assert.equal(classifyKernelRejectCode('browser_exec_missing_probe_navigation'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('browser_exec_callback_provenance_missing'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('browser_exec_nonce_not_host_minted'), 'integrity')
})

test('every prove-*-settlement reject literal is registered in a reject-codes registry (no allowlist)', () => {
  assert.ok(SETTLEMENT_FILES.length >= 8, `found only ${SETTLEMENT_FILES.length} settlement files`)
  const emitted = emittedSettlementCodes()
  assert.ok(emitted.size > 70, `extractor found only ${emitted.size} settlement reject codes`)
  const unregistered = [...emitted].filter(fc => !isClassifiedRejectCode(codeOf(fc))).sort()
  assert.deepEqual(
    unregistered,
    [],
    'register each settlement reject code in its reject-codes/<oracle>.ts registry',
  )
})

test('no settlement reject literal refutes except host-observed target refutations (exact set)', () => {
  const emitted = emittedSettlementCodes()
  const refuting = [...emitted]
    .filter(fc => classifyKernelRejectCode(codeOf(fc)) === 'refuted')
    .sort()
  assert.deepEqual(refuting, [...SETTLEMENT_TARGET_REFUTATIONS].sort())
  for (const fc of SETTLEMENT_TARGET_REFUTATIONS) {
    assert.ok(emitted.has(fc), `stale target refutation ${fc}`)
    assert.equal(isKernelRefutation(codeOf(fc)), true, fc)
  }
})

test('bh-proof-9499a8723-12: host evidence gaps are registered inconclusive and owned by one registry', () => {
  const emitted = new Set([...emittedSettlementCodes()].map(codeOf))
  for (const code of HOST_EVIDENCE_GAPS) {
    assert.ok(emitted.has(code), `no settlement emits ${code}`)
    const owners = ORACLE_REJECT_CODE_REGISTRIES.filter(r => Object.hasOwn(r.host, code))
    assert.equal(owners.length, 1, `${code} must be a host code of exactly one registry`)
    assert.equal(classifyKernelRejectCode(code), 'inconclusive', code)
    assert.equal(isHardDropRejectClass(classifyKernelRejectCode(code)), true, code)
    assert.equal(isKernelRefutation(code), false, code)
  }
})

test('unregistered / unknown reject codes always classify inconclusive, never refuted', () => {
  for (const code of [
    'definitely_not_a_registered_code',
    'missing_some_future_settlement_mint',
    '',
    '   ',
    'constructor',
    '__proto__',
    'guard_anchorless',
    'jwt_oauth_bypass_not_a_literal',
  ]) {
    assert.equal(isClassifiedRejectCode(code), false, JSON.stringify(code))
    const cls = classifyKernelRejectCode(code)
    assert.equal(cls, 'inconclusive', JSON.stringify(code))
    assert.equal(isHardDropRejectClass(cls), true, 'inconclusive is never a lead')
    assert.equal(isKernelRefutation(code), false, JSON.stringify(code))
  }
  assert.equal(classifyKernelRejectCode(undefined as unknown as string), 'inconclusive')
  // Clean twin: an explicitly registered refutation still refutes.
  assert.equal(classifyKernelRejectCode('timing_dose_not_significant'), 'refuted')
  assert.equal(isKernelRefutation('timing_dose_not_significant'), true)
})
