import assert from 'node:assert/strict'
import { Session } from 'node:inspector/promises'
import { test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
} from './helpers/universal-prove-loopback.ts'

const PERSONAS = [
  { handle: 'member', tenant: 'tenant-a', role: 'member', token: 'member-session' },
  { handle: 'reader', tenant: 'tenant-b', role: 'member', token: 'reader-session' },
  { handle: 'other', tenant: 'tenant-c', role: 'member', token: 'other-session' },
]

async function openRound(t: TestContext, route: (req: FixtureRequest) => FixtureReply) {
  const origin = await startJsonFixture(t, PERSONAS, route)
  const factLog = new HostFactLog()
  const evidence = bindRecordedEvidence(factLog, loopbackBrokerSend(t, origin, PERSONAS, factLog))
  const counters = new Map<string, number>()
  const core = buildProveHostCore({
    ...proveHostTestPorts(evidence.evidence),
    runId: 'run-settlement-dedup',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(PERSONAS),
    send: evidence.send,
    onCounter: (name, count = 1) => counters.set(name, (counters.get(name) ?? 0) + count),
  })
  const input = { oracle: UNIVERSAL_PROVE_ORACLE, args: {} }
  const used = new Set<string>()
  const { state } = openRoundSandbox(core, 1, 1, input, used, new Map(), [], PROOF_ROUND_IO, null)
  return {
    state,
    counters,
    send: (actor: string, path: string, role: string) =>
      dispatchExchange(core, state, actor, { method: 'GET', url: path, role }),
    settle: () => settleRound(core, state, input, used),
  }
}

/** Measure calls through the running host without intercepting its functions or evidence. */
async function withAdmissionCounts<T>(run: () => Promise<T>) {
  const session = new Session()
  session.connect()
  try {
    await session.post('Profiler.enable')
    await session.post('Profiler.startPreciseCoverage', { callCount: true, detailed: false })
    const outcome = await run()
    const { result } = await session.post('Profiler.takePreciseCoverage')
    const calls = (file: string, name: string) => {
      const script = result.find(entry => entry.url.endsWith(`/${file}`))
      const fn = script?.functions.find(entry => entry.functionName === name)
      return fn?.ranges[0]?.count ?? 0
    }
    return {
      outcome,
      counts: {
        sealed: calls('prove-sealed-round-facts.ts', 'sealedRoundFactsOf'),
        admitted: calls('prove-host-settlement.ts', 'admittedClaimsOf'),
        held: calls('universal-set.ts', 'labelHeldOraclesOf'),
      },
    }
  } finally {
    session.disconnect()
  }
}

test('the first pass settles the witnessed opening claims with one admission and label scan', async t => {
  const { state, counters, send, settle } = await openRound(t, () => [403, { error: 'denied' }])
  const probe = await send('member', '/record', 'probe')
  state.proveCalls.push({
    probe: probe.exchangeId,
    control: null,
    setup: null,
    witness: { kind: 'declared', of: 'field_scope' },
    twins: { kind: 'none' },
  })

  const { outcome, counts } = await withAdmissionCounts(settle)

  assert.equal(outcome.confirmed, false)
  assert.equal(outcome.witness?.kind, 'unconfirmed')
  assert.deepEqual(outcome.witness.candidates, ['field_scope_rls'])
  assert.equal(counters.get('coding_prove.universal.mode_claims_admitted'), 1)
  assert.deepEqual(counts, { sealed: 1, admitted: 1, held: 1 })
})

test('settlement reads newly sealed facts on a later pass', async t => {
  const { state, counters, send, settle } = await openRound(t, ({ actor }) =>
    actor === 'member' || actor === 'reader' ? [200, { record: 'shared' }] : [403, { error: 'denied' }],
  )
  const setup = await send('member', '/record', 'beforeRead')
  const probe = await send('reader', '/record', 'probe')
  state.proveCalls.push({
    probe: probe.exchangeId,
    control: null,
    setup: setup.exchangeId,
    witness: { kind: 'none' },
    twins: { kind: 'none' },
  })

  const { outcome, counts } = await withAdmissionCounts(settle)
  assert.equal(counts.sealed, 2, JSON.stringify({ counters: [...counters], kind: outcome.witness?.kind, reason: outcome.reasonCode }))
})
