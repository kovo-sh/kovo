/**
 * A finding that holds several claims of one proof is `fixed` only when the retest refuted every one of them: a held claim
 * the kernel left inconclusive keeps the whole finding `inconclusive`, whichever claim words the set's rejection.
 * Real loopback rounds: the Gate-6 order (unpatched control, then the patched app under that positive control).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  buildPersistedProveArtifact,
  foldedProveArtifact,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  retestProveScript,
  type RetestProveScriptDeps,
} from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
  type LoopbackPersona,
  startJsonFixture,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MEMBERS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5e2a81c7d4' },
]

interface AppState {
  /** The search splices its term into a condition. */
  splices: boolean
  /** The search answers `400` to any term that is not a plain number. */
  validates?: boolean
  /**
   * `evaluates`: the open flaw; `deferred`: still evaluates, but answers before the result is ready; `literal`: echoes its
   * text; `unavailable`: the renderer is down.
   */
  preview: 'evaluates' | 'deferred' | 'literal' | 'unavailable'
}

const ROWS = [
  { id: 1, name: 'first row of the catalogue' },
  { id: 2, name: 'second row of the catalogue' },
]

/** Reads `state` on every request, so a test patches the running app by changing it. */
const catalogueApp =
  (state: Readonly<AppState>) =>
  ({ actor, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/preview') {
      if (state.preview === 'unavailable') return [503, { error: 'renderer_unavailable' }]
      if (state.preview === 'deferred') return [200, { state: 'rendering' }]
      const text = String(json['text'])
      const product = (_: string, a: string, b: string) => String(BigInt(a) * BigInt(b))
      const evaluated = text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product)
      return [200, { html: state.preview === 'evaluates' ? evaluated : text }]
    }
    if (url.pathname !== '/api/search') return [404, { error: 'not_found' }]
    const q = url.searchParams.get('q') ?? ''
    if (state.validates && !/^\d+$/.test(q)) return [400, { error: 'invalid_term' }]
    const pairs = [...q.matchAll(/(\d+)=(\d+)/g)]
    return [200, { rows: !state.splices || pairs.every(([, a, b]) => a === b) ? ROWS : [] }]
  }

const SCRIPT = `
  const u = kovo.user('owner')
  const math = kovo.mint('mathChallenge')
  const pair = kovo.mint('booleanPair', { baseValue: '42' })
  const search = (q: string) => u.fetch('/api/search', { query: { q } })
  const preview = (text: string) => u.fetch('/api/preview', { method: 'POST', json: { text } })
  await kovo.control('baseline', () => search(pair.base))
  await kovo.control('trueArm', () => search(pair.trueArm))
  await kovo.control('falseArm', () => search(pair.falseArm))
  await kovo.control(() => preview(math.benign))
  await kovo.probe(() => preview(math.expr))
`

/** One proof of both flaws: each claim's own artifact, and the one a finding holding both stores. */
async function proveBoth(t: TestContext, state: AppState) {
  const origin = await startJsonFixture(t, MEMBERS, catalogueApp(state))
  const { host } = loopbackProveHost(t, origin, MEMBERS)
  const proof = { oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT }
  const out = await host.runProofScript(proof)
  assert.equal(out.confirmed, true, JSON.stringify(out))
  const artifactOf = ({ receipt, settledClaim }: ProofScriptOutcome): PersistedProveArtifact => {
    assert.ok(settledClaim)
    const personas = loopbackPersonaInfos(MEMBERS)
    return buildPersistedProveArtifact({
      ...{ proof, targetOrigin: origin, personas, receipt, settledClaim, createdAt: 1 },
    })
  }
  const [other, ...more] = out.additionalConfirmations ?? []
  assert.ok(other !== undefined && more.length === 0)
  const [query, compute] = [artifactOf(out), artifactOf(other)]
  const folded = foldedProveArtifact(query, compute)
  assert.deepEqual(
    folded.settledClaims.map(c => c.oracle),
    ['query_differential', 'compute_expr'],
  )
  return { query, compute, folded }
}

async function retest(
  t: TestContext,
  artifact: PersistedProveArtifact,
  positiveControl: RetestProveScriptDeps['positiveControl'],
) {
  const factLog = createHostFactLog()
  const recording = bindRecordedEvidence(
    factLog,
    loopbackBrokerSend(t, artifact.targetOrigin, MEMBERS, factLog),
  )
  return retestProveScript(artifact, {
    ...proveHostTestPorts(recording.evidence),
    ...{ runId: 'retest-1', send: recording.send, personas: loopbackPersonaInfos(MEMBERS) },
    positiveControl,
  })
}

/** Gate 6's order: the unpatched control must reproduce, then `patch` lands and the same artifact is retested. */
async function gate6(t: TestContext, artifact: PersistedProveArtifact, patch: () => void) {
  const control = await retest(t, artifact, { kind: 'none', reason: 'unpatched_control_round' })
  assert.equal(control.verdict, 'reproduced', control.reasonCode)
  patch()
  const { reasonCode } = control
  return retest(t, artifact, { kind: 'unpatched_reproduced', reasonCode })
}

/** `query` holding its own claim and another mode of the same oracle, each of which the kernel can refute. */
function twoModesOf(query: PersistedProveArtifact): PersistedProveArtifact {
  const [own] = query.settledClaims
  const named = { kind: 'mode', mode: 'sqli_boolean' } as const
  assert.ok(own)
  assert.notDeepEqual(own.settledAs, named)
  const second = { ...query, settledClaims: [{ oracle: own.oracle, settledAs: named }] }
  return foldedProveArtifact(query, second)
}

const dumpOf = (r: Awaited<ReturnType<typeof retest>>) =>
  JSON.stringify([
    r.verdict,
    r.reasonCode,
    r.settled?.reasonCode,
    r.settled?.candidateRejects?.map(c => [c.oracle, c.reasonCode]),
  ])

describe('a retest of a finding that holds two claims of one proof', () => {
  for (const preview of ['deferred', 'literal', 'unavailable'] as const) {
    it(`is inconclusive while one held claim is (search patched, preview ${preview})`, async t => {
      const state: AppState = { splices: true, preview: 'evaluates' }
      const { compute, folded } = await proveBoth(t, state)
      const patched = await gate6(t, folded, () =>
        Object.assign(state, { splices: false, preview }),
      )
      const alone = await retest(t, compute, {
        kind: 'unpatched_reproduced',
        reasonCode: 'control',
      })
      assert.equal(alone.verdict, 'inconclusive', dumpOf(alone))
      assert.equal(patched.verdict, 'inconclusive', dumpOf(patched))
    })
  }

  it('TP twin: still reproduces while one held claim is open', async t => {
    const state: AppState = { splices: true, preview: 'evaluates' }
    const { folded } = await proveBoth(t, state)
    const patched = await gate6(t, folded, () => Object.assign(state, { splices: false }))
    assert.equal(patched.verdict, 'reproduced', dumpOf(patched))
  })

  it('clean twin: a finding whose one claim is refuted is fixed', async t => {
    const state: AppState = { splices: true, preview: 'evaluates' }
    const { query } = await proveBoth(t, state)
    const patched = await gate6(t, query, () => Object.assign(state, { splices: false }))
    assert.equal(patched.verdict, 'fixed', dumpOf(patched))
  })

  it('clean twin: a finding whose two claims are both refuted is fixed', async t => {
    const state: AppState = { splices: true, preview: 'evaluates' }
    const { query } = await proveBoth(t, state)
    // The kernel never refutes a `compute_expr` claim, so the second held claim is another mode of the search's oracle.
    const patched = await gate6(t, twoModesOf(query), () =>
      Object.assign(state, { splices: false }),
    )
    assert.equal(patched.settled?.candidateRejects?.length, 1, dumpOf(patched))
    assert.equal(patched.verdict, 'fixed', dumpOf(patched))
  })

  it('is inconclusive when the round never judged one held claim', async t => {
    const state: AppState = { splices: true, preview: 'evaluates' }
    const { query } = await proveBoth(t, state)
    // No candidate of this oracle can settle the round, so its claim leaves no reject behind.
    const unjudged = { oracle: 'file_boundary', settledAs: { kind: 'mode', mode: null } } as const
    const held = { ...query, settledClaims: [...query.settledClaims, unjudged] }
    const patched = await gate6(t, held, () => Object.assign(state, { splices: false }))
    assert.equal(patched.verdict, 'inconclusive', dumpOf(patched))
    assert.equal(patched.reasonCode, 'retest_held_claim_unjudged', dumpOf(patched))
  })

  it('never reads a sibling claim on the input refusal the headline claim recorded', async t => {
    const state: AppState = { splices: true, preview: 'evaluates' }
    const { query } = await proveBoth(t, state)
    const validate = () => void Object.assign(state, { splices: false, validates: true })
    const patched = await gate6(t, twoModesOf(query), validate)
    const { settled } = patched
    assert.equal(settled?.reasonCode, 'true_arm_error', dumpOf(patched))
    assert.equal(settled?.mutatedInput, 'refused', dumpOf(patched))
    assert.deepEqual(
      settled?.candidateRejects?.map(c => c.reasonCode),
      ['true_arm_error'],
    )
    assert.equal(patched.verdict, 'inconclusive', dumpOf(patched))
    assert.equal(patched.reasonCode, 'retest_mutated_input_undecided', dumpOf(patched))
    // The headline claim held alone is fixed by that same answer.
    const control = { kind: 'unpatched_reproduced', reasonCode: 'control' } as const
    const alone = await retest(t, query, control)
    assert.equal(alone.verdict, 'fixed', dumpOf(alone))
  })

  it('a chain composite rests on the rejects of its own oracle, never on those of another', async t => {
    const state: AppState = { splices: true, preview: 'evaluates' }
    const { query } = await proveBoth(t, state)
    const modes = twoModesOf(query)
    const withChainOf = (held: PersistedProveArtifact, oracle: string): PersistedProveArtifact => ({
      ...held,
      settledClaims: [...held.settledClaims, { oracle, settledAs: { kind: 'chain_composite' } }],
    })
    // The composite settles over its oracle's single hops, so their two rejects are all the round owes.
    const own = withChainOf(modes, query.settledClaims[0]!.oracle)
    const patched = await gate6(t, own, () => Object.assign(state, { splices: false }))
    assert.equal(patched.settled?.candidateRejects?.length, 1, dumpOf(patched))
    assert.equal(patched.verdict, 'fixed', dumpOf(patched))
    // A composite of an oracle with no single hop here owes a reject of its own, and the round left none.
    const control = { kind: 'unpatched_reproduced', reasonCode: 'control' } as const
    const other = await retest(t, withChainOf(query, 'file_boundary'), control)
    assert.equal(other.verdict, 'inconclusive', dumpOf(other))
    assert.equal(other.reasonCode, 'retest_held_claim_unjudged', dumpOf(other))
  })
})
