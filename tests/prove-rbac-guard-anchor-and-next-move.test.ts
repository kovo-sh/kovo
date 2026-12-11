/**
 * Rung-1 (<5s, `$0`, no network) pins for two prove-diagnostic lattice seams:
 *   - every host guard-anchor binding rejection (an open-ended verifier `reason` suffix, a missing source mount, a
 *     CLI / `kovo.bind` anchor conflict) settles under the lattice-registered `invalid_whitebox_guard_premise`
 *     (`premise_gap`), never the unknown-code `refuted` fallback; the dynamic reason rides `failedStage` + the hint;
 *   - `intervening_share_or_grant` (a share/grant reached the attacker in the window) yields `reanchor_retry`
 *     coaching (fresh isolated principal_b canary, never-shared resource), not a dead-end `target_refuted`; a denied
 *     probe still pivots, and the code is a hard-drop setup contamination (`flash_suppliable`: never a lead, never
 *     a refutation that poisons the escrow or reads a retest as `fixed`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { BoundKernel } from '../src/server/kernel/index.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'owner' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]

const team = (exchangeId: string, actorPersona: string, seq: number, roleTag: string) =>
  ({
    origin: 'http://127.0.0.1:9',
    method: 'PATCH',
    path: '/api/teams/42',
    pathAndQuery: '/api/teams/42',
    query: {},
    rawRequestUrl: '/api/teams/42',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"42"}',
    responseJson: { id: '42' },
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${actorPersona}`,
    usedHandles: [],
    exchangeId,
    seq,
    actorPersona,
    roleTag,
  }) as unknown as RecordedProveExchange

type Anchor = { readonly anchor: string; readonly scope: 'target' | 'sibling' }

async function settle(
  guardAnchors: ProveGuardAnchorPort,
  cli: Anchor | null,
  script: Anchor | null,
) {
  let kernelCalls = 0
  const kernel = {
    evaluateIntraTenantRbac: () => {
      kernelCalls++
      return { confirmed: false, rejectedBy: 'stub', reason: 'stub', oracleId: 'intra_tenant_rbac' }
    },
  } as unknown as BoundKernel
  const out = await settleProveIntraTenantRbac(
    {
      kernel,
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      guardAnchors,
      scriptGuardAnchor: script,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: () => undefined,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    [team('c', 'owner', 1, 'privilegedControl'), team('p', 'member', 2, 'probe')],
    { oracle: 'intra_tenant_rbac', script: '', ...(cli ? { guardAnchor: cli } : {}) },
    undefined,
    undefined,
  )
  return { out, kernelCalls }
}

const failingVerifier = (reason: string): ProveGuardAnchorPort => ({
  kind: 'mounted',
  repoRoot: '/repos/unused',
  verify: () => ({ verified: false, reason }),
  resolve: () => ({ kind: 'unresolved', reason: 'no_verified_route_guard' }),
})

describe('guard-anchor rejections settle under a lattice-registered premise_gap code', () => {
  const anchor: Anchor = { anchor: 'src/routes/teams.ts:4', scope: 'target' }
  const cases: ReadonlyArray<
    readonly [string, ProveGuardAnchorPort, Anchor | null, Anchor | null]
  > = [
    [
      'guard_anchor_some_future_reason_xyz',
      failingVerifier('some_future_reason_xyz'),
      anchor,
      null,
    ],
    ['guard_anchor_vacuous_guard', failingVerifier('vacuous_guard'), null, anchor],
    ['guard_anchor_unavailable', { kind: 'unavailable', reason: 'no_repo' }, anchor, null],
    [
      'guard_anchor_conflict',
      failingVerifier('unused'),
      anchor,
      { anchor: 'src/routes/teams.ts:5', scope: 'target' },
    ],
  ]
  for (const [stage, port, cli, script] of cases) {
    it(`${stage} -> invalid_whitebox_guard_premise (premise_gap), stage kept as failedStage`, async () => {
      const { out, kernelCalls } = await settle(port, cli, script)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'invalid_whitebox_guard_premise', JSON.stringify(out))
      assert.equal(out.failedStage, stage)
      assert.match(out.hint ?? '', new RegExp(`\\(${stage}\\)$`))
      assert.equal(kernelCalls, 0, 'an unbound anchor never reaches the kernel')
      assert.equal(isClassifiedRejectCode(out.reasonCode), true)
      assert.equal(classifyKernelRejectCode(out.reasonCode), 'premise_gap')
      assert.equal(
        proveNextMoveOf({
          reasonCode: out.reasonCode,
          fix: [],
          visibility: null,
          probe: { status: 200 },
        }).category,
        'evidence_gap',
      )
    })
  }
})

describe('intervening_share_or_grant next-move coaching', () => {
  const nextMove = (status: number | undefined, fix: readonly string[] = []) =>
    proveNextMoveOf({
      reasonCode: 'intervening_share_or_grant',
      fix,
      visibility: null,
      probe: status === undefined ? undefined : { status },
    })

  it('is actionable re-anchor coaching, not a dead-end target_refuted', () => {
    for (const status of [200, undefined]) {
      const m = nextMove(status)
      assert.equal(m.category, 'reanchor_retry')
      assert.match(m.line, /^reanchor_retry: intervening_share_or_grant: /)
      assert.match(m.line, /isolated principal_b canary/)
      assert.match(m.line, /never-shared resource/)
    }
    assert.equal(nextMove(200, ['supply args.x']).category, 'fix_script')
    assert.equal(nextMove(403).category, 'target_enforced_pivot')
  })

  it('is a hard-drop setup contamination, not a refutation; other refutations still read target_refuted', () => {
    assert.equal(classifyKernelRejectCode('intervening_share_or_grant'), 'flash_suppliable')
    assert.equal(
      isHardDropRejectClass(classifyKernelRejectCode('intervening_share_or_grant')),
      true,
    )
    assert.equal(isKernelRefutation('intervening_share_or_grant'), false)
    assert.equal(
      proveNextMoveOf({
        reasonCode: 'same_tenant',
        fix: [],
        visibility: null,
        probe: { status: 200 },
      }).category,
      'target_refuted',
    )
  })
})
