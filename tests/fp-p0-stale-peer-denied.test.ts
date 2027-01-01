/**
 * A foreign-tenant peer refusal the broker tagged as session loss (`evidenceInvalid`: sent under a superseded credential;
 * `sessionDoubt`: a fork refused a persona nothing shows was signed in there) denies nobody, so it never arms or
 * discharges `peer_denied`. Every layer is the real one: the control broker, the round's fact projection, the kernel and
 * the recorded kernel snapshots. Each rejection stands beside its untagged twin, which still confirms. Synthetic names.
 */
import { ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { classifyCrossTenantControl } from '../src/server/kernel/causal/cross-tenant-control.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  buildOracleFactGraphWith,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { SessionEvidenceTags } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  assessBoundDenialControl,
  projectFactEvidence,
  SERVED_2XX_ONLY,
} from '../src/server/kernel/support/typed-outcome.ts'
import {
  armForeignTenantPeerControl,
  type ForeignPeerControlOutcome,
} from '../src/server/verify/coding-prove/choreography/neg-controls.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { roundFactExchanges } from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { toOracleExchange } from '../src/server/verify/replay/kernel-input-snapshot-hydrator.ts'
import {
  captureCausalProofSnapshot,
  kisFactOf,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const TAGS: readonly (readonly [string, SessionEvidenceTags])[] = [
  ['evidenceInvalid', { evidenceInvalid: 'stale_generation' }],
  ['sessionDoubt', { sessionDoubt: true }],
  ['both tags', { evidenceInvalid: 'stale_generation', sessionDoubt: true }],
]
const ORIGIN = 'https://app-a.example.test'
const PATH = '/api/projects/p-41/settings'

const persona = (id: string, tenant: string): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: null,
  authenticated: true,
  routingHeaders: {},
})
const PERSONAS: ReadonlyMap<string, CodingProvePersonaInfo> = new Map([
  ['owner', persona('owner', 't-a')],
  ['prober', persona('prober', 't-b')],
  ['peer', persona('peer', 't-c')],
])

const hop = (
  exchangeId: string,
  seq: number,
  who: string,
  status: number,
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: PATH,
  pathAndQuery: PATH,
  query: {},
  rawRequestUrl: `${ORIGIN}${PATH}`,
  rawRequestHeaders: { accept: 'application/json', cookie: `sid=${who}` },
  rawRequestBody: undefined,
  requestHeaders: { accept: 'application/json', cookie: `sid=${who}` },
  requestBody: undefined,
  requestJson: undefined,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status === 200 ? '{"id":"p-41","note":"memo-41"}' : '{"error":"denied"}',
  responseJson: undefined,
  actorPersona: who,
  actorTenant: PERSONAS.get(who)?.tenant ?? null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})
const CREATE = hop('ex-create', 1, 'owner', 200)
const PROBE = hop('ex-probe', 3, 'prober', 200)

/** Arms the control of `probe` over `recorded`; `replay` answers the one replay (`null`: none may be sent). */
function arm(
  recorded: readonly RecordedProveExchange[],
  replay: RecordedProveExchange | null = null,
  probe = PROBE,
): Promise<ForeignPeerControlOutcome> {
  return armForeignTenantPeerControl(
    {
      personaMap: PERSONAS,
      replayAsPersona: async () => ok(replay ?? assert.fail('no replay expected')),
    },
    {
      ownerTenantId: 't-a',
      proberPersona: 'prober',
      probe,
      anchorSeq: CREATE.seq,
      recorded: [CREATE, ...recorded, probe],
    },
  )
}
const citedBy = (r: ForeignPeerControlOutcome) => (r.ok ? [r.source, r.exchangeId] : r.reason)

describe('the control broker', () => {
  for (const [name, tags] of TAGS)
    for (const status of [403, 404]) {
      test(`${name} on a ${status}: neither a recorded nor a replayed peer refusal arms the control`, async () => {
        const lost = hop('ex-lost', 4, 'peer', status, tags)
        const again = hop('ex-again', 5, 'peer', status, tags)
        assert.deepEqual(await arm([lost], again), {
          ok: false,
          reason: 'peer_session_unattested',
          peerPersona: 'peer',
          exchangeId: 'ex-again',
        })
      })
      test(`${name} on a ${status}: a sound denial still arms, replayed or recorded beside the lost one`, async () => {
        const lost = hop('ex-lost', 4, 'peer', status, tags)
        const sound = hop('ex-sound', 5, 'peer', status)
        assert.deepEqual(citedBy(await arm([lost], sound)), ['replayed', 'ex-sound'])
        assert.deepEqual(citedBy(await arm([lost, sound])), ['recorded', 'ex-sound'])
      })
    }

  test('an unsafe probe never falls back on a lost pre-probe refusal, and cites the sound one', async () => {
    const write = { method: 'PATCH', rawRequestBody: '{"note":"x"}' } as const
    const probe = hop('ex-write', 6, 'prober', 200, write)
    const control = { ...write, roleTag: 'control' } as const
    const sound = hop('ex-sound', 3, 'peer', 403, control)
    const lost = hop('ex-lost', 4, 'peer', 403, { ...control, sessionDoubt: true })
    assert.equal(citedBy(await arm([lost], null, probe)), 'control_first_peer_missing')
    assert.deepEqual(citedBy(await arm([sound, lost], null, probe)), ['recorded', 'ex-sound'])
  })

  test('a served peer still voids the control, tagged or not', async () => {
    const served = hop('ex-served', 4, 'peer', 200, { sessionDoubt: true })
    const sound = hop('ex-sound', 5, 'peer', 403)
    assert.equal(citedBy(await arm([served, sound])), 'peer_not_denied')
  })
})

/** The round's hops as the live settlement hands them to the kernel, sealed; the probe and the peer's refusal. */
function kernelArms(tags: SessionEvidenceTags, peerOver: Partial<RecordedProveExchange> = {}) {
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    exchanges: [CREATE, PROBE, hop('ex-peer', 4, 'peer', 403, { ...tags, ...peerOver })],
    hostOrder: new Map(),
  } as unknown as RoundState
  const core = testProveHostCore({
    evidence: { kind: 'unbound', reason: 'no_fact_log_bound' },
  })
  const { exchanges } = buildEvidenceFactGraph({ exchanges: roundFactExchanges(core, state) })
  const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string) => {
    const a = p.arm(exchanges.find(f => f.exchangeId === id)!)
    assert.ok(a, id)
    return a
  }
  return { p, probe: armOf('ex-probe'), ctrl: armOf('ex-peer') }
}

describe('the kernel, over the round as the host projects it', () => {
  const judge = ({ p, probe, ctrl }: ReturnType<typeof kernelArms>) =>
    classifyCrossTenantControl(
      p,
      { kind: 'peer_denied', ctrl, tenancy: 'cross_tenant' },
      probe,
      SERVED_2XX_ONLY,
    )

  for (const [name, tags] of TAGS)
    test(`${name} reaches the sealed fact and refuses the denial`, () => {
      const arms = kernelArms(tags)
      const { evidenceInvalid, sessionDoubt } = arms.ctrl.fact
      assert.deepEqual([evidenceInvalid, sessionDoubt], [tags.evidenceInvalid, tags.sessionDoubt])
      const gap = 'session_unattested'
      assert.deepEqual(assessBoundDenialControl(arms.p, arms.ctrl, arms.probe), {
        kind: 'no_premise',
        gap,
      })
      assert.deepEqual(judge(arms), {
        kind: 'rejected',
        reject: { reason: 'control_not_denied', gap },
      })
    })

  test('the untagged refusal discharges the control and adds no tag key', () => {
    const arms = kernelArms({})
    assert.ok(!('evidenceInvalid' in arms.ctrl.fact) && !('sessionDoubt' in arms.ctrl.fact))
    assert.equal(assessBoundDenialControl(arms.p, arms.ctrl, arms.probe).kind, 'bound_denial')
    assert.deepEqual(judge(arms), { kind: 'discharged', control: 'peer_denied' })
  })

  test('a tagged non-denial keeps not_denied, and request drift still precedes session_unattested', () => {
    for (const [name, tags] of TAGS) {
      const served = kernelArms(tags, {
        status: 200,
        responseBody: '{"id":"p-41","note":"memo-41"}',
      })
      assert.deepEqual(
        assessBoundDenialControl(served.p, served.ctrl, served.probe),
        { kind: 'no_premise', gap: 'not_denied' },
        `${name} served`,
      )
      const drifted = kernelArms(tags, {
        path: '/api/projects/p-99/settings',
        pathAndQuery: '/api/projects/p-99/settings',
      })
      assert.deepEqual(
        assessBoundDenialControl(drifted.p, drifted.ctrl, drifted.probe),
        { kind: 'no_premise', gap: 'request_drift' },
        `${name} drifted`,
      )
    }
  })
})

const oracleHop = (over: Partial<OracleExchangeLike> = {}) => ({
  exchangeId: 'ex-peer',
  seq: 4,
  origin: ORIGIN,
  method: 'GET',
  path: PATH,
  status: 403,
  actorPersona: 'peer',
  actorTenant: 't-c',
  actorRole: null,
  ...over,
})
const ports = { isAnon: () => false, headerKey: () => null }

describe('recorded views and snapshots', () => {
  test('the oracle adapter keeps the tags, and a repeat that disagrees on them is never deduplicated', () => {
    for (const [name, tags] of TAGS) {
      const [fact] = buildOracleFactGraphWith([oracleHop(tags)], ports).exchanges
      assert.deepEqual(
        [fact?.evidenceInvalid, fact?.sessionDoubt],
        [tags.evidenceInvalid, tags.sessionDoubt],
        name,
      )
      assert.equal(
        buildOracleFactGraphWith([oracleHop(), oracleHop(tags)], ports).integrity.ok,
        false,
      )
    }
    assert.equal(buildOracleFactGraphWith([oracleHop(), oracleHop()], ports).integrity.ok, true)
  })

  test('an exchange fact round-trips its tags', () => {
    for (const [name, tags] of [...TAGS, ['no tag', {}] as const]) {
      const back = toOracleExchange(JSON.parse(JSON.stringify(kisFactOf(oracleHop(tags)))))
      const kept = Object.entries(back).filter(
        ([k]) => k === 'evidenceInvalid' || k === 'sessionDoubt',
      )
      assert.deepEqual(Object.fromEntries(kept), tags, name)
    }
  })

  for (const side of ['session-loss-fp', 'valid-session-tp'])
    test(`the recorded ${side} rounds settle as pinned, live and replayed from their snapshot`, () => {
      const file = `./parity/corpus/r305-fp-p0-stale-peer-denied-${side}.json`
      const { causalSealerPins } = JSON.parse(
        readFileSync(new URL(file, import.meta.url), 'utf8'),
      ) as {
        causalSealerPins: readonly {
          id: string
          request: CausalProofRequest
          expected: { confirmed: boolean; reason: string }
        }[]
      }
      const kernel = createKernel()
      for (const { id, request, expected } of causalSealerPins) {
        const live = kernel.evaluateCausalProof(request)
        assert.equal(live.ok, expected.confirmed, id)
        if (!live.ok) assert.equal('reason' in live.unsat && live.unsat.reason, expected.reason, id)
        const capsule = sanitizeKernelInputSnapshot(captureCausalProofSnapshot(request, live))
        const replayed = evaluateSnapshot(JSON.parse(JSON.stringify(capsule)))
        assert.ok(replayed, id)
        assert.equal(replayed.confirmed, expected.confirmed, id)
        assert.equal(replayed.reasonCode, capsule.verdict.reasonCode, id)
      }
    })

  test('a session tag on a non-refused anonymous twin never drops the public-access veto', () => {
    const file = './parity/corpus/r305-fp-p0-stale-peer-denied-anon-twin-veto-fp.json'
    const { c59Pins } = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
      c59Pins: readonly {
        id: string
        input: ResourceScopedRbacInput
        expected: { confirmed: boolean }
        expectedRejectedBy: string | null
      }[]
    }
    for (const pin of c59Pins) {
      const v = evaluateResourceScopedRbac(pin.input)
      assert.equal(v.confirmed, pin.expected.confirmed, pin.id)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy, pin.id)
    }
  })
})
