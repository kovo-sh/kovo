/**
 * BH76 (@kernel lattice): protocol-state oracles prefix every reject literal with their id at runtime (`rejectVerdict`
 * -> `<oracleId>_<code>`), so the lattice must classify that runtime spelling exactly like the literal. A prefixed
 * missing-evidence code read as `'refuted'` poisons the lead escrow for the operation. The AST totality here also
 * covers the `[need, reason]` reject tables the generic kernel-literal extractor never sees.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

import {
  type AuthorityTwinMassAssignInput,
  evaluateProtocolStateOracle,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import type { LeadCandidate } from '../src/server/verify/leads/lead-admission.ts'
import {
  createReviewLeadEscrow,
  type ReviewLeadEscrowEvent,
} from '../src/server/verify/leads/lead-escrow.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const ORACLES = fileURLToPath(new URL('../src/server/kernel/oracles/', import.meta.url))
const CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/

const parse = (file: string): ts.SourceFile =>
  ts.createSourceFile(file, readFileSync(join(ORACLES, file), 'utf8'), ts.ScriptTarget.Latest, true)

/** `code: ['<need>', '<reason>']` reject-table entries across the protocol-state oracle files. */
function rejectTableCodes(): Set<string> {
  const out = new Set<string>()
  for (const file of readdirSync(ORACLES).filter(f => /^protocol-state.*\.ts$/.test(f))) {
    const visit = (n: ts.Node): void => {
      if (
        ts.isPropertyAssignment(n) &&
        ts.isIdentifier(n.name) &&
        CODE_RE.test(n.name.text) &&
        ts.isArrayLiteralExpression(n.initializer) &&
        n.initializer.elements.length === 2 &&
        n.initializer.elements.every(e => ts.isStringLiteralLike(e))
      )
        out.add(n.name.text)
      ts.forEachChild(n, visit)
    }
    visit(parse(file))
  }
  return out
}

/** Members of the `ProtocolStateOracleId` string-literal union (every runtime prefix). */
function oracleIds(): string[] {
  const ids: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isTypeAliasDeclaration(n) && n.name.text === 'ProtocolStateOracleId') {
      n.type.forEachChild(m => {
        if (ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal)) ids.push(m.literal.text)
      })
    }
    ts.forEachChild(n, visit)
  }
  visit(parse('protocol-state-helpers.ts'))
  return ids
}

test('every protocol-state reject-table code is classified, under every runtime oracle prefix', () => {
  const codes = rejectTableCodes()
  const ids = oracleIds()
  assert.ok(codes.size > 80, `extractor found only ${codes.size} reject-table codes`)
  assert.ok(ids.includes('serial_twin_race') && ids.length >= 6, ids.join(','))
  assert.deepEqual(
    [...codes].filter(c => !isClassifiedRejectCode(c)),
    [],
    'unclassified',
  )
  for (const id of ids) {
    for (const c of codes) {
      const p = `${id}_${c}`
      assert.equal(classifyKernelRejectCode(p), classifyKernelRejectCode(c), p)
      assert.equal(isKernelRefutation(p), isKernelRefutation(c), p)
    }
  }
})

test('prefixed missing-evidence codes keep their non-refuted class', () => {
  const expect: Readonly<Record<string, string>> = {
    serial_twin_race_missing_state_readback: 'flash_suppliable',
    serial_twin_race_missing_transcript: 'integrity',
    authority_twin_mass_assign_missing_transcript: 'integrity',
    authority_twin_mass_assign_benign_read_path_unresolved: 'flash_suppliable',
    authority_twin_mass_assign_writer_authority_missing: 'flash_suppliable',
    authority_twin_mass_assign_restricted_premise_missing: 'premise_gap',
    step_up_bypass_operation_unobserved: 'flash_suppliable',
  }
  for (const [code, cls] of Object.entries(expect))
    assert.equal(classifyKernelRejectCode(code), cls, code)
  // Clean twin: a genuine prefixed refutation stays a classified refutation.
  assert.equal(classifyKernelRejectCode('serial_twin_race_parallel_within_limit'), 'refuted')
  assert.equal(isKernelRefutation('serial_twin_race_parallel_within_limit'), true)
  // The strip is bound to the oracle-id prefixes: an unknown prefix stays unclassified (fail-safe inconclusive).
  assert.equal(isClassifiedRejectCode('other_oracle_missing_state_readback'), false)
  assert.equal(classifyKernelRejectCode('other_oracle_missing_state_readback'), 'inconclusive')
})

const ORIGIN = 'https://app.example.test'
const who = { principalId: 'mallory', credentialFingerprint: 'fp-mallory' }
const arm = (exchangeId: string, seq: number, method: string, extra: Record<string, unknown>) => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: '/api/v1/profile',
  status: 200,
  ...who,
  ...extra,
})
const massInput = (extra: Record<string, unknown>): AuthorityTwinMassAssignInput =>
  ({
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['role'],
    restrictedReadPath: ['role'],
    attackerValue: 'admin',
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    beforeReadback: arm('ma-before', 1, 'GET', { responseJson: { theme: 'light', role: 'user' } }),
    benignControlWrite: arm('ma-benign', 2, 'PATCH', {
      requestJson: { theme: 'dark' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: arm('ma-twin', 3, 'GET', { responseJson: { theme: 'dark', role: 'user' } }),
    probeWrite: arm('ma-probe', 4, 'PATCH', {
      requestJson: { role: 'admin' },
      responseJson: { ok: true },
    }),
    afterReadback: arm('ma-after', 5, 'GET', { responseJson: { theme: 'dark', role: 'admin' } }),
    transcript: [],
    ...extra,
  }) as AuthorityTwinMassAssignInput

const candidate = (reasonCode: string): LeadCandidate => ({
  origin: ORIGIN,
  operationKey: 'PATCH /api/v1/profile',
  family: 'protocol_state',
  oracle: 'authority_twin_mass_assign',
  reasonCode,
  probeExchangeId: 'ma-probe',
  exchanges: [
    {
      exchangeId: 'ma-probe',
      kind: 'probe',
      seq: 4,
      origin: ORIGIN,
      method: 'PATCH',
      operationKey: 'PATCH /api/v1/profile',
      status: 200,
      wireSent: true,
      actorPersona: 'mallory',
      actorTenant: 'tenant-a',
      actorRole: 'member',
      isAnonymous: false,
    },
  ],
})

test('real kernel missing-evidence verdicts never poison the lead escrow; a refutation still does', () => {
  const run = (extra: Record<string, unknown>) =>
    evaluateProtocolStateOracle({ oracle: 'authority_twin_mass_assign', input: massInput(extra) })
  const writerless = run({})
  const premiseless = run({
    writerAuthority: { hostVerified: true, principalId: 'mallory', privilege: 'low_priv' },
  })
  const codes = [writerless.rejectedBy, premiseless.rejectedBy]
  assert.deepEqual(codes, [
    'authority_twin_mass_assign_writer_authority_missing',
    'authority_twin_mass_assign_restricted_premise_missing',
  ])
  const events: ReviewLeadEscrowEvent[] = []
  const escrow = createReviewLeadEscrow({ onEvent: e => events.push(e) })
  for (const c of codes) escrow.observeRejection(candidate(c!))
  assert.equal(events.filter(e => e.type === 'v9.lead.refuted').length, 0, codes.join(','))
  // Clean twin: the same oracle's genuine refutation (server ignored the field) still poisons.
  const ignored = run({
    afterReadback: arm('ma-after', 5, 'GET', { responseJson: { theme: 'dark', role: 'user' } }),
  })
  assert.equal(ignored.rejectedBy, 'authority_twin_mass_assign_restricted_not_persisted')
  escrow.observeRejection(candidate(ignored.rejectedBy!))
  assert.equal(events.filter(e => e.type === 'v9.lead.refuted').length, 1)
})

test('scheduling, ordering, missing-arm, readback-failure and malformed-path codes never refute a retest', () => {
  const run = (extra: Record<string, unknown>) =>
    evaluateProtocolStateOracle({ oracle: 'authority_twin_mass_assign', input: massInput(extra) })
      .rejectedBy!
  const emitted = [
    run({ beforeReadback: undefined }),
    run({ probeWrite: arm('ma-probe', 0, 'PATCH', { requestJson: { role: 'admin' } }) }),
    run({ afterReadback: arm('ma-after', 5, 'GET', { status: 500, responseJson: {} }) }),
    run({ restrictedReadPath: ['__proto__', 'role'] }),
  ]
  assert.deepEqual(
    emitted.map(c => c.slice('authority_twin_mass_assign_'.length)),
    ['missing_arm', 'ordering', 'readback_failed', 'malformed_paths'],
  )
  const codes = [
    ...emitted,
    'authority_twin_mass_assign_intervening_mutation',
    'step_up_bypass_intervening_mutation',
    'csrf_bypass_control_inside_window',
    'serial_twin_race_missing_arm',
    'step_up_bypass_ordering',
    'csrf_bypass_readback_failed',
    'step_up_bypass_malformed_paths',
  ]
  for (const code of codes) {
    const bare = code.replace(
      /^(authority_twin_mass_assign|step_up_bypass|csrf_bypass|serial_twin_race)_/,
      '',
    )
    for (const c of [code, bare]) {
      assert.equal(isClassifiedRejectCode(c), true, c)
      assert.ok(['flash_suppliable', 'integrity'].includes(classifyKernelRejectCode(c)), c)
      // retest-prove-script reads `fixed` and the next-move coach `target_refuted` only off isKernelRefutation.
      assert.equal(isKernelRefutation(c), false, `${c} would retest as fixed`)
      const move = proveNextMoveOf({ reasonCode: c, fix: [], visibility: null, probe: undefined })
      assert.notEqual(move.category, 'target_refuted', c)
    }
  }
  // Clean twin: a genuine protocol refutation still retests as fixed.
  const ignored = 'authority_twin_mass_assign_restricted_not_persisted'
  assert.equal(isKernelRefutation(ignored), true)
  assert.equal(
    proveNextMoveOf({ reasonCode: ignored, fix: [], visibility: null, probe: undefined }).category,
    'target_refuted',
  )
})
