/**
 * Render-class universal routing and settlement (hermetic, `$0`, < 5s; the kernel is untouched throughout).
 *
 *   1. A round whose mints name a non-AuthZ claim alone (`NON_AUTHZ_PREMISE_MINTS`, derived from the oracle registry)
 *      admits no tenancy / RBAC candidate and demands no AuthZ arm; its reject is attributed to its own oracle.
 *   2. `compute_expr` settles `kovo.control` and `kovo.probe` with `observe`: inline when the challenge's own response serves
 *      the answer, stored when only the readback does, with the bound `beforeRead` as the stored baseline.
 *   3. A live-page `browser_exec` probe without a host pre-write twin is judged on the script's recorded `control` visit,
 *      through every clean-twin gate.
 * Real loopback rounds (`tests/helpers/universal-prove-loopback.ts`) with a vulnerable and a clean twin each.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  hasExclusiveNonAuthzMint,
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
  NO_CROSS_SITE_SURFACE,
  sealedRoundFactsOf,
  type SealedRoundFacts,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { recordedProbeIntentOf } from '../src/server/verify/coding-prove/prove-universal-intent.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import { liveRound } from './helpers/live-witness-round.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type T = Pick<TestContext, 'after'>

// ---------------------------------------------------------------------------------------------------------------
// 1. Exclusive non-AuthZ mints
// ---------------------------------------------------------------------------------------------------------------

const hop = (seq: number, method: string, persona: string, tenant: string, roleTag?: string) =>
  ({
    exchangeId: `x${seq}`,
    seq,
    method,
    origin: 'http://127.0.0.1:1',
    path: '/fixture-a/items',
    query: {},
    rawRequestUrl: 'http://127.0.0.1:1/fixture-a/items',
    requestHeaders: {},
    responseHeaders: {},
    responseBody: '',
    actorPersona: persona,
    actorTenant: tenant,
    actorRole: 'member',
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
    ...(roleTag === undefined ? {} : { roleTag }),
  }) as unknown as RecordedProveExchange

/** SYNTHETIC cross-tenant round: the owner writes, then a foreign-tenant persona sends the marked `method` probe. */
function roundOf(kinds: readonly string[], method: string) {
  const probe = hop(2, method, 'mallory', 'tenant-b', 'probe')
  const state = {
    settlementIntent: { kind: 'universal' } as const,
    canaries: [],
    mints: new Map(kinds.map((kind, i) => [`h${i}`, { handle: `h${i}`, kind, plaintext: kind }])),
    oobMints: [],
    browserExecNonces: [],
    webauthnMints: [],
    settleSeries: [],
    exchanges: [hop(1, 'POST', 'alice', 'tenant-a'), probe],
    proveCalls: [
      {
        probe: 'x2',
        control: null,
        setup: null,
        witness: { kind: 'none' },
        twins: { kind: 'none' },
      },
    ],
  } as const
  const facts = sealedRoundFactsOf(
    state,
    new Map([
      ['alice', { authenticated: true }],
      ['mallory', { authenticated: true }],
    ]),
    [],
    NON_AUTHZ_PREMISE_MINTS,
    NO_CROSS_SITE_SURFACE,
    NO_CLAIM_FACTS,
    SILENT_HOST_SENSORS,
  )
  const intent = recordedProbeIntentOf(
    state as unknown as Parameters<typeof recordedProbeIntentOf>[0],
    probe,
  )
  return { facts, intent }
}

const AUTHZ_CANDIDATES = ['cross_tenant_read', 'cross_tenant_write', 'intra_tenant_rbac']
const authzCandidatesOf = (facts: SealedRoundFacts): string[] =>
  AUTHZ_CANDIDATES.filter(o => GENERATED_ROUTE_CAN_SETTLE[o]!(facts))

describe('1. an exclusive non-AuthZ mint never routes a universal round to AuthZ', () => {
  it('the registry-derived set names every render / injection / egress mint and neither AuthZ canary', () => {
    for (const kind of [
      'mathChallenge',
      'booleanPair',
      'booleanOperands',
      'browserExecNonce',
      'oobCanary',
      'timingDose',
    ])
      assert.ok(NON_AUTHZ_PREMISE_MINTS.has(kind), kind)
    for (const kind of ['victimCanary', 'mutationCanary', 'passwordCanary', 'stepUpFactor'])
      assert.equal(NON_AUTHZ_PREMISE_MINTS.has(kind), false, kind)
  })

  it('each such mint alone suppresses the AuthZ candidates and the pre-probe arm intent, read or write', () => {
    for (const kind of NON_AUTHZ_PREMISE_MINTS)
      for (const method of ['GET', 'POST']) {
        const { facts, intent } = roundOf([kind], method)
        assert.equal(hasExclusiveNonAuthzMint(facts), true, kind)
        assert.deepEqual(authzCandidatesOf(facts), [], `${kind} ${method}`)
        assert.deepEqual(intent, { kind: 'none', reason: 'non_authz_mint' }, `${kind} ${method}`)
      }
  })

  it('an owner canary beside it, or an AuthZ canary alone, keeps the AuthZ route', () => {
    for (const kinds of [['mathChallenge', 'victimCanary'], ['victimCanary'], ['mutationCanary']]) {
      const { facts, intent } = roundOf(kinds, 'GET')
      assert.equal(hasExclusiveNonAuthzMint(facts), false)
      assert.ok(authzCandidatesOf(facts).includes('cross_tenant_read'), kinds.join())
      assert.deepEqual(intent, { kind: 'tenancy', mode: 'read' })
    }
  })

  const reject = (reasonCode: string): RoundExecutionResult => ({
    confirmed: false,
    reasonCode,
    failedStage: reasonCode,
  })
  const rejectedSet = (facts: SealedRoundFacts, authzCode: string) =>
    settleUniversalSet(
      facts,
      [
        { oracle: 'missing_authentication', mode: null, settle: async () => reject(authzCode) },
        {
          oracle: 'compute_expr',
          mode: null,
          settle: async () => reject('causal_effect_unwitnessed'),
        },
      ],
      () => undefined,
    )

  it('an unconfirmed set is attributed to the mint-specific candidate, else to the first kernel verdict', async () => {
    const kernelOpen = 'victim_object_binding_missing'
    const own = await rejectedSet(roundOf(['mathChallenge'], 'GET').facts, kernelOpen)
    assert.equal(own.reasonCode, 'causal_effect_unwitnessed')
    const both = roundOf(['mathChallenge', 'victimCanary'], 'GET').facts
    const mixed = await rejectedSet(both, kernelOpen)
    assert.equal(mixed.reasonCode, kernelOpen)
    // Pre-kernel glue judged nothing: a later kernel verdict outranks it.
    const glue = await rejectedSet(both, 'missing_host_victim_canary')
    assert.equal(glue.reasonCode, 'causal_effect_unwitnessed')
  })
})

// ---------------------------------------------------------------------------------------------------------------
// 2. compute_expr with a bound beforeRead / afterRead
// ---------------------------------------------------------------------------------------------------------------

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-7c1f02ab95' },
  { handle: 'mallory', tenant: 'tenant-b', role: 'member', token: 'sess-mallory-e40b7d1c38' },
]

const evaluated = (text: string): string =>
  text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/** A note board: `inline` previews evaluate in the write's own response, `stored` ones only in a later render. */
function notesApp(renders: 'inline' | 'stored', twin: 'vulnerable' | 'clean') {
  let note = 'empty'
  const render = (s: string) => (twin === 'vulnerable' ? evaluated(s) : s)
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (url.pathname !== '/fixture-a/note') return [404, { error: 'not_found' }]
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'GET') return [200, { note: renders === 'stored' ? render(note) : 'none' }]
    note = String(json['text'] ?? '')
    return [200, { saved: renders === 'inline' ? render(note) : true }]
  }
}

const NOTE_SCRIPT = `
  const m = kovo.mint('mathChallenge')
  const save = text => kovo.user('mallory').fetch('/fixture-a/note', { method: 'POST', json: { text } })
  await kovo.control(() => save(m.benign))
  await kovo.probe(() => save(m.expr), { observe: () => kovo.user('alice').fetch('/fixture-a/note') })
`

async function proveNote(t: T, renders: 'inline' | 'stored', twin: 'vulnerable' | 'clean') {
  const origin = await startJsonFixture(t, PERSONAS, notesApp(renders, twin))
  const { host, counters, factLog } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: NOTE_SCRIPT })
  // Arms on the probed route only (the host's own jar warm-up reads `/`).
  const anonymous = factLog
    .orderedExchanges()
    .filter(e => e.pathAndQuery === '/fixture-a/note')
    .filter(e => e.actor === null || e.actor === 'anonymous')
    .map(e => e.method)
  return { out, counters, anonymous }
}

describe('2. compute_expr settles kovo.control and kovo.probe({ observe })', () => {
  for (const renders of ['inline', 'stored'] as const) {
    it(`${renders}: the vulnerable twin confirms compute_expr, with no AuthZ arm sent`, async t => {
      const { out, counters, anonymous } = await proveNote(t, renders, 'vulnerable')
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(out.oracle, 'compute_expr')
      assert.equal(counters.get('coding_prove.universal.settled.compute_expr'), 2)
      // The finding names the write that carried the expression, never the render that showed its result.
      assert.equal(out.probeMethod, 'POST')
      assert.equal(counters.get('coding_prove.universal.premise_conflict') ?? 0, 0)
      assert.deepEqual(anonymous, [], 'no anonymous tenancy control reached the target')
    })

    it(`${renders}: the clean twin rejects as compute_expr (0 FP)`, async t => {
      const { out, counters, anonymous } = await proveNote(t, renders, 'clean')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(counters.get('coding_prove.confirmed') ?? 0, 0)
      assert.equal(out.reasonCode, 'causal_effect_unwitnessed', JSON.stringify(out))
      assert.match(out.hint ?? '', /universal candidates rejected \(compute_expr: [^;)]*\)/)
      assert.deepEqual(anonymous, [])
    })
  }
})

// ---------------------------------------------------------------------------------------------------------------
// 3. Live-page probe with a script-recorded clean twin
// ---------------------------------------------------------------------------------------------------------------

describe('3. a live-page probe without a host pre-write twin is judged on the recorded control visit', () => {
  const settle = async (manualTwin: NonNullable<Parameters<typeof liveRound>[3]>['manualTwin']) => {
    const { out } = await liveRound('bob', 1, () => undefined, {
      twin: 'missing',
      ...(manualTwin === undefined ? {} : { manualTwin }),
    })
    return out
  }

  it('a silent pre-write control by the same viewer confirms; none still rejects', async () => {
    const out = await settle({ persona: 'bob', when: 'before_write' })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    const none = await settle(undefined)
    assert.equal(none.confirmed, false)
    assert.equal(none.reasonCode, 'browser_exec_clean_twin_missing')
  })

  it('a control that fired before the write rejects (0 FP on an always-executing page)', async () => {
    const { out } = await liveRound('bob', 1, () => undefined, {
      twin: 'missing',
      manualTwin: { persona: 'bob', when: 'before_write', calls: 1 },
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_fired')
  })

  it('a foreign-nonce, other-viewer or post-write control rejects', async () => {
    const foreign = await settle({ persona: 'bob', when: 'before_write', nonce: 'foreign' })
    assert.equal(foreign.reasonCode, 'browser_exec_clean_twin_nonce_mismatch')
    const drifted = await settle({ persona: 'alice', when: 'before_write' })
    assert.equal(drifted.reasonCode, 'browser_exec_twin_parity_drift')
    const late = await settle({ persona: 'bob', when: 'after_write' })
    assert.equal(late.confirmed, false, 'a control rendered after the write proves nothing')
  })
})
