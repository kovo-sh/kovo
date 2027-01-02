/**
 * An unarmed `sensitive_disclosure` round reaches Tier 2 intake on its served `exposure`, never on the anonymous control
 * the host replays after it. Live path: loopback app <- real broker <- real prove host -> `captureHostGap` -> the
 * pre-close selector. Every clean twin (a public object, a missing anonymous control, an anonymous viewer) stays refused.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { unarmedRejectCodeOf } from '../src/server/verify/coding-prove/projector/disclosure-settlement.ts'
import type { SensitiveDisclosureUnarmedReason } from '../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { unadjudicated } from '../src/server/verify/coding-prove/prove-round-probe.ts'
import { roundProbeOf } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Reason = SensitiveDisclosureUnarmedReason['kind']
const NOTE = '/fixture-a/notes/n-1'
const CARD = `${NOTE}/card`
const VIEWER = { handle: 'viewer', role: 'member', token: 'sess-viewer-5c1e93b07a' }
const OWNER = { handle: 'owner', role: 'owner', token: 'sess-owner-e2f0a6d418' }
const personas = (ownerTenant: string): readonly LoopbackPersona[] => [
  { ...VIEWER, tenant: 'tenant-a' },
  { ...OWNER, tenant: ownerTenant },
]

/** What the plant writes and who exposes the card: the script half of a case. */
interface Shape {
  readonly plant: string
  readonly exposeAs: 'viewer' | 'anonymous'
  /** How the script marks the exposing read: its own role tag, or the round's `kovo.probe`. */
  readonly mark: 'exposure' | 'probe'
  /** The viewer also reads the card between the plant and the exposing read. */
  readonly readsAfterPlant: boolean
}
/** How the card answers an anonymous caller. */
type AnonymousCard = 'refused' | 'served' | 'dropped'
const MINT = "kovo.mint('mutationCanary', { format: 'slug' })"
const SHAPE: Shape = {
  ...{ plant: `{ memo: ${MINT} }`, exposeAs: 'viewer', mark: 'exposure' },
  readsAfterPlant: false,
}
const scriptOf = ({ plant, exposeAs, mark, readsAfterPlant }: Shape): string => `
await kovo.control('lowBefore', () => kovo.user('viewer').fetch('${CARD}'))
await kovo.control('plant', () => kovo.user('owner').fetch('${NOTE}', { method: 'PATCH', json: ${plant} }))
${readsAfterPlant ? `await kovo.user('viewer').fetch('${CARD}')` : ''}
await ${mark === 'probe' ? 'kovo.probe(' : "kovo.control('exposure', "}() => kovo.user('${exposeAs}').fetch('${CARD}'))`

interface Case {
  readonly reason: Reason
  readonly ownerTenant: string
  readonly shape: Shape
  /** The run's ledger attests the owner outranks the viewer. */
  readonly ranked: boolean
  /**
   * When the app refuses the viewer the card: its first read after the plant, every read before the plant, or never. None
   * makes a cross-tenant read a Tier 1 claim: a share the planting write made, or one that took effect late, reads alike.
   */
  readonly refused: 'once_after_plant' | 'before_plant' | 'never'
}
const caseOf = (reason: Reason, over: Partial<Omit<Case, 'reason'>> = {}): Case => ({
  ...{ reason, ownerTenant: 'tenant-a', shape: SHAPE, ranked: false, refused: 'never' },
  ...over,
})
const TIER1_ONLY: readonly Case[] = [
  caseOf('secret_mint_unbound', { shape: { ...SHAPE, plant: "{ memo: 'plain text' }" } }),
  caseOf('secret_mint_ambiguous', { shape: { ...SHAPE, plant: `{ memo: ${MINT}, b: ${MINT} }` } }),
  caseOf('outranked_peer_denial_missing'),
  caseOf('withheld_pair_untagged', { ranked: true }),
  caseOf('victim_tenancy_unattested', { ownerTenant: '' }),
]

const rankedWitnesses = (origin: string): CodingProveHostOptions['getRoleDenialWitnesses'] =>
  ({
    kind: 'bound',
    witnesses: () => [
      {
        tenant: 'tenant-a',
        origin,
        method: 'GET',
        pathAndQuery: '/api/settings',
        ownerExchange: { persona: 'owner' },
        memberExchange: { persona: 'viewer', status: 403 },
      },
    ],
    dispatchOrderOf: () => null,
  }) as unknown as CodingProveHostOptions['getRoleDenialWitnesses']

/** One rejected live round: its outcome and the one capsule the run's KIS store kept of it. */
async function rejectedRound(t: TestContext, c: Case, anonymousCard: AnonymousCard) {
  const people = personas(c.ownerTenant)
  let memo: unknown = null
  let isRefusalDue = false
  const origin = await startJsonFixture(t, people, ({ actor, method, url, json }) => {
    if (actor === null && anonymousCard === 'dropped') return 'drop_connection'
    if (actor === null && !(anonymousCard === 'served' && url.pathname === CARD))
      return [401, { error: 'login' }]
    if (method === 'PATCH') {
      memo = json['memo']
      isRefusalDue = c.refused === 'once_after_plant'
      return [200, { ok: true }]
    }
    const isRefused = isRefusalDue || (c.refused === 'before_plant' && memo === null)
    if (actor === 'viewer' && isRefused) {
      isRefusalDue = false
      return [403, { error: 'denied' }]
    }
    return [200, { id: 'n-1', title: 'roadmap', memo }]
  })
  const kept: KernelInputSnapshotV1[] = []
  const storage = withKisReadBack({
    insertKernelInputSnapshot: insert => {
      const bodies = new Map(insert.exchanges.map(e => [e.sha256, e.body]))
      const read = readKernelInputSnapshot(insert.snapshotJson, sha => bodies.get(sha) ?? null)
      assert.ok(read.ok)
      kept.push(read.snapshot)
      return { ...insert, id: `kis-${kept.length}`, attemptIndex: kept.length, createdAt: '' }
    },
    event: () => {},
    recordProofAttempt: () => {},
    run: (id: string) => ({ id, approvedPersonaIds: [] }),
  })
  const swarmRuntime = {
    personas: new Map(),
    persistSwarmLead: () => assert.fail('the KIS tap never persists a swarm lead'),
  }
  const seam = createTestExecutionSeam({ storage, swarmRuntime })
  const kis = seamKernelSnapshotPort(seam, 'run', () => {}, 1024 * 1024)
  const { host } = loopbackProveHost(t, origin, people, {
    kernelSnapshots: kis.port,
    ...(c.ranked ? { getRoleDenialWitnesses: rankedWitnesses(origin) } : {}),
  })
  const decisive = await host.runProofScriptDecisive({
    oracle: 'sensitive_disclosure',
    mode: 'secret_mint',
    args: { fieldPath: '/memo' },
    script: scriptOf(c.shape),
  })
  const { outcome, probeExchangeId, hostGap } = decisive
  assert.equal(outcome.confirmed, false, 'Tier 1 never confirms an unarmed round')
  assert.ok(hostGap, `${outcome.reasonCode}: ${outcome.hint}`)
  await kis.captureHostGap(hostGap)
  const [snapshot] = kept
  assert.ok(snapshot && kept.length === 1)
  assert.equal(
    kis.linkage.linkOf(probeExchangeId, false).kind,
    'linked',
    'the verdict links its capsule',
  )
  return { outcome, snapshot }
}

const factOf = (s: KernelInputSnapshotV1, id: string | null | undefined) =>
  s.facts.find(f => f.exchangeId === id)
const intake = (snapshot: KernelInputSnapshotV1) => {
  const { leads, drops } = selectWireLeads({ rows: [{ id: 'k1', snapshot }], confirmed: [] })
  return { leads, drops: Object.fromEntries(drops) }
}
const REFUSED = { leads: [], drops: { reject_class_not_admissible: 1 } }

describe('unarmed sensitive_disclosure: probe attribution and Tier 2 intake', () => {
  const marks = ['exposure', 'probe'] as const
  const cases = marks.flatMap(mark =>
    TIER1_ONLY.map(c => ({ ...c, shape: { ...c.shape, mark }, name: `${c.reason} (${mark})` })),
  )
  for (const { name, ...c } of cases) {
    it(`TP ${name}: sealed on the served exposure and admitted`, async t => {
      const { outcome, snapshot } = await rejectedRound(t, c, 'refused')
      assert.equal(outcome.reasonCode, 'causal_disclosure_custody_blocked', String(outcome.hint))
      assert.equal(outcome.failedStage, `causal_disclosure_custody_blocked.${c.reason}`)
      const probe = factOf(snapshot, snapshot.claims.probe)
      assert.deepEqual([probe?.actorPersona, probe?.status, probe?.path], ['viewer', 200, CARD])
      const last = snapshot.claims.transcript?.at(-1)
      assert.equal(factOf(snapshot, last)?.status, 401, 'the anonymous control trails the round')
      assert.deepEqual(snapshot.claims.anonControls, [last])
      const { leads, drops } = intake(snapshot)
      assert.deepEqual(drops, {})
      assert.deepEqual(
        leads.map(l => l.probeExchangeId),
        [snapshot.claims.probe],
      )
    })

    it(`clean twin ${name}: a card anonymous callers are served is refused`, async t => {
      const { outcome, snapshot } = await rejectedRound(t, c, 'served')
      assert.equal(outcome.failedStage, `causal_disclosure_unarmed.${c.reason}`)
      assert.deepEqual(intake(snapshot), REFUSED)
    })
  }

  const refusals = (['before_plant', 'once_after_plant'] as const).flatMap(refused =>
    marks.map(mark => ({ refused, mark })),
  )
  for (const { refused, mark } of refusals)
    it(`another tenant's viewer refused ${refused} (${mark}): an open policy Tier 2 still admits`, async t => {
      const readsAfterPlant = refused === 'once_after_plant'
      const c = caseOf('third_tenant_control_missing', {
        ...{ ownerTenant: 'tenant-b', refused, shape: { ...SHAPE, mark, readsAfterPlant } },
      })
      const { outcome, snapshot } = await rejectedRound(t, c, 'refused')
      assert.equal(outcome.reasonCode, 'effect_policy_open', String(outcome.hint))
      const probe = factOf(snapshot, snapshot.claims.probe)
      assert.deepEqual([probe?.actorPersona, probe?.status, probe?.path], ['viewer', 200, CARD])
      const { leads, drops } = intake(snapshot)
      assert.deepEqual(drops, {})
      assert.deepEqual(
        leads.map(l => l.probeExchangeId),
        [snapshot.claims.probe],
      )
      const open = await rejectedRound(t, c, 'served')
      assert.equal(open.outcome.reasonCode, 'public_route_or_anon_canary_leak')
      assert.deepEqual(intake(open.snapshot).leads, [])
    })

  it('clean twin: an anonymous viewer is refused', async t => {
    const c = caseOf('viewer_anonymous', { shape: { ...SHAPE, exposeAs: 'anonymous' } })
    const { outcome, snapshot } = await rejectedRound(t, c, 'served')
    assert.equal(outcome.failedStage, 'causal_disclosure_unarmed.viewer_anonymous')
    assert.deepEqual(intake(snapshot).leads, [])
  })

  it('clean twin: an unanswered anonymous control is refused, whatever gap is named first', async t => {
    const missing = await rejectedRound(t, caseOf('anon_control_missing'), 'dropped')
    assert.equal(missing.outcome.failedStage, 'causal_disclosure_unarmed.anon_control_missing')
    assert.deepEqual(intake(missing.snapshot), REFUSED)
    // The producer names an unbound mint before it looks for the control.
    const masked = await rejectedRound(t, TIER1_ONLY[0]!, 'dropped')
    assert.equal(masked.outcome.failedStage, 'causal_disclosure_unarmed.secret_mint_unbound')
    assert.deepEqual(intake(masked.snapshot), REFUSED)
  })

  it('the three arm / anonymous reasons stay refused beside a refused anonymous control', async t => {
    const { snapshot } = await rejectedRound(t, caseOf('outranked_peer_denial_missing'), 'refused')
    assert.equal(intake(snapshot).leads.length, 1)
    const hop = (actorPersona: string, status: number, roleTag?: string) =>
      ({
        ...{ exchangeId: actorPersona, origin: 'http://a.test', method: 'GET', pathAndQuery: CARD },
        ...{ actorPersona, status, ...(roleTag ? { roleTag } : {}) },
      }) as RecordedProveExchange
    const round = { exchanges: [hop('viewer', 200, 'exposure'), hop('anonymous', 401)] }
    const codeOf = (r: SensitiveDisclosureUnarmedReason) => unarmedRejectCodeOf(r, round)
    for (const reason of [
      { kind: 'withheld_pair_untagged' },
      { kind: 'third_tenant_control_missing', reason: 'peer_not_denied' },
    ] as const)
      assert.equal(codeOf(reason), 'causal_disclosure_custody_blocked', 'the round is reviewable')
    for (const reason of [
      { kind: 'anon_control_missing', exposure: 'viewer' },
      { kind: 'viewer_anonymous' },
      { kind: 'arm_unrecorded', exchangeId: 'nope' },
    ] as const) {
      const reasonCode = codeOf(reason)
      assert.equal(reasonCode, 'causal_disclosure_unarmed', reason.kind)
      const verdict = { ...snapshot.verdict, reasonCode, rejectedBy: reasonCode }
      const sealed = { ...snapshot, reasonCode, verdict } as KernelInputSnapshotV1
      assert.deepEqual(intake(sealed), REFUSED, reason.kind)
    }
  })

  it('roundProbeOf: only a served first exposure stands in for an untagged probe', () => {
    const hop = (exchangeId: string, status: number, roleTag?: string) => ({
      ...{ exchangeId, status },
      ...(roleTag ? { roleTag } : {}),
    })
    const probeOf = (...hops: ReturnType<typeof hop>[]) =>
      roundProbeOf(unadjudicated(hops))?.exchangeId
    const anon = hop('anon', 401)
    assert.equal(probeOf(hop('x', 200, 'exposure'), anon), 'x')
    assert.equal(probeOf(hop('x', 403, 'exposure'), hop('x2', 200, 'exposure'), anon), 'anon')
    assert.equal(probeOf(hop('x', 200), anon), 'anon')
    assert.equal(probeOf(hop('p', 200, 'probe'), hop('x', 200, 'exposure'), anon), 'p')
    const twice = [hop('p', 200, 'probe'), hop('q', 200, 'probe')]
    assert.equal(probeOf(...twice, hop('x', 200, 'exposure')), undefined)
    const adjudicated = {
      exchanges: [hop('a', 200), hop('x', 200, 'exposure')],
      probeAdjudication: {
        probe: 'a',
        slots: new Set(['a']),
        scriptPhase: { kind: 'open' } as const,
      },
    }
    assert.equal(roundProbeOf(adjudicated)?.exchangeId, 'a')
  })
})
