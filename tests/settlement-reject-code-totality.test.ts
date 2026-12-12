/**
 * Rung-1 (<5s, $0) forward totality for prove-host settlement reject codes (bh-proof-9499a8723-12). A settlement code
 * missing from the closed reject lattice used to fall through to `'refuted'`, so a host-side evidence gap (no mint, no
 * carrier exchange) poisoned the lead escrow for the rest of the run. Two structural pins:
 *   (a) every reject-code literal extractable from `src/server/verify/coding-prove/prove-*-settlement.ts` is registered
 *       in the lattice, except a shrink-only `PENDING_REGISTRATION` allowlist (stale entries fail);
 *   (b) an unregistered / unknown code ALWAYS classifies `'inconclusive'` (a hard drop), never `'refuted'`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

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
 * Shrink-only baseline: `<settlement file>:<code>` literals not yet registered in a `reject-codes/<oracle>.ts` registry.
 * At runtime each already classifies `'inconclusive'` (pin (b)), so none can poison the escrow; registering one in its
 * family registry REQUIRES deleting its entry here (stale entries fail). Never add entries: register new settlement
 * codes in the owning registry instead.
 */
const PENDING_REGISTRATION: ReadonlySet<string> = new Set([
  // Shared kernel-relay fallback (`machineCode('custody_oracle_rejected', ...)`): belongs in `reject-codes/shared.ts`.
  'prove-timing-dose-settlement.ts:custody_oracle_rejected',
  // Per-family settlement stage codes: register in each family's `reject-codes/<oracle>.ts` (follow-up stream).
  'prove-file-boundary-settlement.ts:missing_file_boundary_arms',
  'prove-file-boundary-settlement.ts:missing_fs_sentinel',
  'prove-file-boundary-settlement.ts:missing_fs_snapshots',
  'prove-file-boundary-settlement.ts:unknown_file_boundary_mode',
  'prove-handle-squat-settlement.ts:ambiguous_witness_role',
  'prove-handle-squat-settlement.ts:handle_param_missing',
  'prove-handle-squat-settlement.ts:kernel_class_unresolved',
  'prove-handle-squat-settlement.ts:missing_victim_canary',
  'prove-handle-squat-settlement.ts:missing_witness_role',
  'prove-host-settlement.ts:kernel_class_unresolved',
  'prove-host-settlement.ts:missing_benign_control',
  'prove-host-settlement.ts:missing_cross_tenant_probe',
  'prove-host-settlement.ts:missing_host_math_challenge',
  'prove-host-settlement.ts:missing_stored_baseline',
  'prove-host-settlement.ts:missing_stored_readback',
  'prove-host-settlement.ts:oob_custody_rejected',
  'prove-nonauthz-extra-settlement.ts:auth_state_machine_rejected',
  'prove-nonauthz-extra-settlement.ts:evidence_not_in_fact_log',
  'prove-nonauthz-extra-settlement.ts:file_boundary_rejected',
  'prove-nonauthz-extra-settlement.ts:header_contract_rejected',
  'prove-nonauthz-extra-settlement.ts:missing_auth_state_machine_steps',
  'prove-nonauthz-extra-settlement.ts:missing_authentication_rejected',
  'prove-nonauthz-extra-settlement.ts:missing_cors_canary_origin',
  'prove-nonauthz-extra-settlement.ts:missing_flawed_parameter',
  'prove-nonauthz-extra-settlement.ts:missing_header_contract_arms',
  'prove-nonauthz-extra-settlement.ts:missing_probe_exchange',
  'prove-nonauthz-extra-settlement.ts:missing_redirect_canary',
  'prove-nonauthz-extra-settlement.ts:signed_url_upload_policy_rejected',
  'prove-rbac-settlement.ts:missing_member_probe',
  'prove-secondary-fk-settlement.ts:fk_leaf_path_unresolved',
  'prove-secondary-fk-settlement.ts:fk_leaf_scan_truncated',
  'prove-secondary-fk-settlement.ts:fk_leaf_value_ambiguous',
  'prove-secondary-fk-settlement.ts:fk_leaf_value_unanchored',
  'prove-secondary-fk-settlement.ts:missing_cross_tenant_probe',
  'prove-secondary-fk-settlement.ts:missing_fk_leaf_path',
  'prove-temporal-revocation-settlement.ts:missing_revocation_kind',
  'prove-temporal-revocation-settlement.ts:missing_temporal_revocation_arms',
  'prove-temporal-revocation-settlement.ts:temporal_revocation_credential_plane_scrubbed',
  'prove-temporal-revocation-settlement.ts:temporal_revocation_rejected',
  'prove-temporal-revocation-settlement.ts:temporal_revocation_wire_record_missing',
])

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

test('timing-dose settlement: every pre-kernel reject code is registered and never refutes', () => {
  const codes = [...settlementRejectCodes(TIMING_DOSE)].sort()
  for (const code of [
    'missing_timing_dose_mint',
    'missing_timing_dose_carrier',
    'missing_timing_dose_baseline',
  ]) {
    assert.ok(codes.includes(code), `extractor missed ${code}: ${codes.join(', ')}`)
  }
  // Only the shared kernel-relay fallback stays pending: every timing-dose-owned code is registered.
  const pending = codes.filter(code => PENDING_REGISTRATION.has(`${TIMING_DOSE}:${code}`))
  assert.deepEqual(pending, ['custody_oracle_rejected'])
  for (const code of codes.filter(c => !pending.includes(c))) {
    assert.equal(isClassifiedRejectCode(code), true, `unregistered ${TIMING_DOSE}:${code}`)
  }
  assert.equal(classifyKernelRejectCode('missing_timing_dose_mint'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('missing_timing_dose_carrier'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('missing_timing_dose_baseline'), 'flash_suppliable')
  for (const code of ['missing_timing_dose_mint', 'missing_timing_dose_carrier'])
    assert.equal(isKernelRefutation(code), false, code)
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
  // No pending entry: the kernel verdict relays through the shared `relayCustodyOutcome` primitive.
  assert.deepEqual(
    [...PENDING_REGISTRATION].filter(fc => fc.startsWith(`${BROWSER_EXEC}:`)),
    [],
  )
  for (const code of codes) {
    assert.equal(isClassifiedRejectCode(code), true, `unregistered ${BROWSER_EXEC}:${code}`)
    assert.equal(isKernelRefutation(code), false, code)
  }
  assert.equal(classifyKernelRejectCode('browser_exec_missing_probe_navigation'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('browser_exec_callback_provenance_missing'), 'inconclusive')
  assert.equal(classifyKernelRejectCode('browser_exec_nonce_not_host_minted'), 'integrity')
})

test('every prove-*-settlement reject literal is registered (shrink-only pending allowlist)', () => {
  assert.ok(SETTLEMENT_FILES.length >= 8, `found only ${SETTLEMENT_FILES.length} settlement files`)
  const emitted = new Set<string>()
  for (const file of SETTLEMENT_FILES)
    for (const code of settlementRejectCodes(file)) emitted.add(`${file}:${code}`)
  assert.ok(emitted.size > 40, `extractor found only ${emitted.size} settlement reject codes`)
  const unregistered = [...emitted]
    .filter(fc => !isClassifiedRejectCode(fc.slice(fc.indexOf(':') + 1)))
    .filter(fc => !PENDING_REGISTRATION.has(fc))
    .sort()
  assert.deepEqual(
    unregistered,
    [],
    'register each settlement reject code in its reject-codes/<oracle>.ts registry',
  )
  const stale = [...PENDING_REGISTRATION]
    .filter(fc => !emitted.has(fc) || isClassifiedRejectCode(fc.slice(fc.indexOf(':') + 1)))
    .sort()
  assert.deepEqual(stale, [], 'delete registered / no-longer-emitted PENDING_REGISTRATION entries')
})

test('unregistered / unknown reject codes always classify inconclusive, never refuted', () => {
  const pendingCodes = [...PENDING_REGISTRATION].map(fc => fc.slice(fc.indexOf(':') + 1))
  for (const code of [
    'definitely_not_a_registered_code',
    'missing_some_future_settlement_mint',
    '',
    '   ',
    'constructor',
    '__proto__',
    'guard_anchorless',
    'jwt_oauth_bypass_not_a_literal',
    ...pendingCodes,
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
