/**
 * DJ-1 S1 Rung-1 (<1s, `$0`, no network) pins for the broadened Tier 2 lead intake (zero kernel edits):
 *   TP   a live authenticated 2xx probe blocked by a structural host block (`causal_write_unarmed`,
 *        `intervening_share_or_grant`, `missing_protocol_state_custody`, `collection_audience_unscoped`) admits as a
 *        `structural_block` lead;
 *   TRAP `refuted`, `integrity`, and anonymous-public rows stay hard-dropped with an explicit drop reason (0 FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  classifyKernelRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PATH = '/api/orgs/42/settings'
const STRUCTURAL = [
  'causal_write_unarmed',
  'intervening_share_or_grant',
  'missing_protocol_state_custody',
  'collection_audience_unscoped',
] as const

interface FactSpec {
  readonly id: string
  readonly status: number
  readonly persona: string | null
  readonly path?: string
}
const fact = (f: FactSpec, seq: number): KisFact => ({
  exchangeId: f.id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: f.path ?? PATH,
  status: f.status,
  actorPersona: f.persona,
  actorTenant: f.persona ? 'tenant-a' : null,
  actorRole: f.persona ? 'member' : null,
  isAnonymous: f.persona === null,
})

/** A minimal rejected capsule: `facts[0]` is the probe, `anon` ids form the claim's anon arm. */
function row(
  id: string,
  reasonCode: string,
  facts: readonly FactSpec[],
  oracle = 'protocol_state',
): SealedKisRow {
  const snapshot = {
    schemaVersion: 1,
    oracle,
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: facts.map(fact),
    personas: [],
    claims: {
      probe: facts[0]!.id,
      anonControls: facts.filter(f => f.persona === null).map(f => f.id),
      controls: [],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode,
      rejectedBy: reasonCode,
      reason: reasonCode,
      missingFact: null,
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

/** Live authenticated 2xx probe + a same-operation anonymous 401 (never public). */
const ROUTES = ['/api/settings', '/api/invites', '/api/transfers', '/api/reports'] as const
const liveRow = (id: string, code: string, path: string = ROUTES[0]) =>
  row(id, code, [
    { id: `${id}-prb`, status: 200, persona: 'member_a', path },
    { id: `${id}-anon`, status: 401, persona: null, path },
  ])

const select = (rows: readonly SealedKisRow[]) => selectWireLeads({ rows, confirmed: [] })

test('TP: every structural block on a live authenticated 2xx probe admits as a structural_block lead', () => {
  for (const code of STRUCTURAL) {
    const cls = classifyKernelRejectCode(code)
    assert.equal(cls, 'structural_block', code)
    assert.equal(isHardDropRejectClass(cls), false, code)
    assert.equal(isKernelRefutation(code), false, code)
  }
  const { leads, drops } = select(STRUCTURAL.map((code, i) => liveRow(`kis-${i}`, code, ROUTES[i])))
  assert.deepEqual(
    leads.map(l => [l.reasonCode, l.admitClass, l.kisSnapshotId]),
    STRUCTURAL.map((code, i) => [code, 'structural_block', `kis-${i}`]),
  )
  assert.equal(drops.size, 0)
})

test('TP: a protocol_state step-up custody block keeps its sealed snapshot id and the probe as its witness', () => {
  const { leads } = select([
    liveRow('kis-step', 'missing_protocol_state_custody', '/api/step-up/transfer'),
  ])
  assert.equal(leads.length, 1)
  const [lead] = leads
  assert.equal(lead!.oracle, 'protocol_state')
  assert.equal(lead!.probeExchangeId, 'kis-step-prb')
  assert.deepEqual(lead!.witnesses, [
    { kind: 'wire_probe_2xx', exchangeIds: ['kis-step-prb', 'kis-step-anon'] },
  ])
})

test('TRAP: refuted, integrity, and anonymous-public rows stay hard-dropped with an explicit reason', () => {
  const refuted = 'same_tenant'
  const integrity = 'sandbox_api_misuse'
  assert.equal(classifyKernelRejectCode(refuted), 'refuted')
  assert.equal(classifyKernelRejectCode(integrity), 'integrity')
  const rejected = select([liveRow('r1', refuted, ROUTES[0]), liveRow('r2', integrity, ROUTES[1])])
  assert.equal(rejected.leads.length, 0)
  assert.equal(rejected.drops.get('reject_class_not_admissible'), 2)
  // A structural block on an operation an anonymous caller was served 2xx on: public, never a lead.
  const anonPublic = select([
    row('pub', 'causal_write_unarmed', [
      { id: 'pub-prb', status: 200, persona: 'member_a' },
      { id: 'pub-anon', status: 200, persona: null },
    ]),
  ])
  assert.equal(anonPublic.leads.length, 0)
  assert.equal(anonPublic.drops.get('operation_anon_2xx'), 1)
  // A structural block whose probe was refused (no live 2xx) is never a lead either.
  const refusedProbe = select([
    row('den', 'intervening_share_or_grant', [{ id: 'den-prb', status: 403, persona: 'member_a' }]),
  ])
  assert.equal(refusedProbe.drops.get('probe_not_live_2xx'), 1)
})
