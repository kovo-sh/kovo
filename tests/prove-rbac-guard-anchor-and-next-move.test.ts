/**
 * Rung-1 (<5s, `$0`, no network) pins for two prove-diagnostic lattice seams:
 *   - a named guard anchor never binds (the static source guard verifier is retired) and is advisory: the round
 *     falls through to the kernel and the `guard_anchor_<reason>` stage rides `failedStage` + the
 *     hint; a CLI / `kovo.bind` anchor conflict still aborts under `invalid_whitebox_guard_premise`; every code is a
 *     lattice-registered `premise_gap`, never the unknown-code `refuted` fallback;
 *   - `intervening_share_or_grant` (a share/grant reached the attacker in the window) is a structural setup block
 *     (`structural_block`: a Tier 2 intake class, never a refutation that poisons the escrow or reads a retest as
 *     `fixed`), while a true refutation (`same_tenant`) still refutes.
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
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { NO_SMALL_DOMAIN_K6, NO_WIRE_AUTH_CUSTODY } from './helpers/prove-host-test-ports.ts'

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
  cli: Anchor | null,
  script: Anchor | null,
) {
  let kernelCalls = 0
  const kernel = {
    evaluateIntraTenantRbac: () => {
      kernelCalls++
      const code = 'missing_role_restriction_premise'
      return { confirmed: false, rejectedBy: code, reason: code, oracleId: 'intra_tenant_rbac' }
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
      scriptGuardAnchor: script,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: () => undefined,
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    [team('c', 'owner', 1, 'privilegedControl'), team('p', 'member', 2, 'probe')],
    { oracle: 'intra_tenant_rbac', script: '', ...(cli ? { guardAnchor: cli } : {}) },
    undefined,
    undefined,
  )
  return { out, kernelCalls }
}

describe('guard-anchor rejections settle under lattice-registered premise_gap codes', () => {
  const anchor: Anchor = { anchor: 'src/routes/teams.ts:4', scope: 'target' }
  // C56 M1: a named anchor is advisory — the round falls through to the kernel (no live witness bound here) and the
  // `guard_anchor_unavailable` stage rides `failedStage` as telemetry.
  const advisory: ReadonlyArray<readonly [string, Anchor | null, Anchor | null]> = [
    ['cli', anchor, null],
    ['kovo.bind', null, anchor],
  ]
  for (const [via, cli, script] of advisory) {
    it(`${via} anchor -> falls through to the kernel's missing premise, stage kept as failedStage`, async () => {
      const stage = 'guard_anchor_unavailable'
      const { out, kernelCalls } = await settle(cli, script)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_role_restriction_premise', JSON.stringify(out))
      assert.equal(out.failedStage, stage)
      assert.match(out.hint ?? '', new RegExp(`guard_anchor_fallthrough=${stage} `))
      assert.equal(kernelCalls, 1, 'a rejected advisory anchor never aborts the round')
      for (const code of [out.reasonCode, stage]) {
        assert.equal(isClassifiedRejectCode(code), true)
        assert.equal(classifyKernelRejectCode(code), 'premise_gap')
      }
    })
  }

  it('any guard_anchor_<reason> stage is a lattice-registered premise_gap', () => {
    assert.equal(isClassifiedRejectCode('guard_anchor_some_future_reason_xyz'), true)
    assert.equal(classifyKernelRejectCode('guard_anchor_some_future_reason_xyz'), 'premise_gap')
  })

  it('guard_anchor_conflict (CLI vs kovo.bind name two guards) still aborts under invalid_whitebox_guard_premise', async () => {
    const conflicting: Anchor = { anchor: 'src/routes/teams.ts:5', scope: 'target' }
    const { out, kernelCalls } = await settle(anchor, conflicting)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'invalid_whitebox_guard_premise', JSON.stringify(out))
    assert.equal(out.failedStage, 'guard_anchor_conflict')
    assert.match(out.hint ?? '', /\(guard_anchor_conflict\)$/)
    assert.equal(kernelCalls, 0, 'a contradictory anchor pair never reaches the kernel')
    assert.equal(classifyKernelRejectCode(out.reasonCode), 'premise_gap')
  })
})

describe('intervening_share_or_grant reject lattice', () => {
  it('is a structural setup block, not a refutation; other refutations still refute', () => {
    assert.equal(classifyKernelRejectCode('intervening_share_or_grant'), 'structural_block')
    assert.equal(
      isHardDropRejectClass(classifyKernelRejectCode('intervening_share_or_grant')),
      false,
    )
    assert.equal(isKernelRefutation('intervening_share_or_grant'), false)
    assert.equal(classifyKernelRejectCode('same_tenant'), 'refuted')
    assert.equal(isKernelRefutation('same_tenant'), true)
  })
})
