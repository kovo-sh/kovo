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
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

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
  const input = { oracle: UNIVERSAL_PROVE_ORACLE, args: {}, script: '' }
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

/** One file its owner may read. `vulnerable`: the item read forgets that a session is required at all. */
const fileApp = (twin: 'vulnerable' | 'clean') => {
  const id = 'f-7c1e09'
  let note = ''
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const isItem = url.pathname === `/api/documents/${id}`
    if (actor === null && !(twin === 'vulnerable' && isItem && method === 'GET'))
      return [401, { error: 'unauthenticated' }]
    if (!isItem) {
      note = String(json['note'])
      return [201, { id, note }]
    }
    return actor === null || actor === 'member'
      ? [200, { id, note }]
      : [403, { error: 'forbidden' }]
  }
}

const ANONYMOUS_READ = `
  const planted = await kovo.setup(() =>
    kovo.user('member').fetch('/api/documents', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } }))
  const { id } = await planted.json()
  await kovo.probe(() => kovo.users.anon.fetch('/api/documents/' + id))`

async function proveAnonymousRead(t: TestContext, twin: 'vulnerable' | 'clean') {
  const origin = await startJsonFixture(t, PERSONAS, fileApp(twin))
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const run = await withAdmissionCounts(() =>
    host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, args: {}, script: ANONYMOUS_READ }),
  )
  return { ...run, counters }
}

test('a later pass admits and confirms the oracle that only the newly sealed facts unlock', async t => {
  const { outcome, counts, counters } = await proveAnonymousRead(t, 'vulnerable')
  const shown = JSON.stringify({ outcome, counts, counters: [...counters] })
  const count = (name: string) => counters.get(`coding_prove.${name}`)
  // Each of the proof's two rounds opens on one claim, which settles in both of its passes.
  assert.equal(count('universal.mode_claims_admitted'), 2, shown)
  assert.equal(count('auto_armer.settlement_dispatched.missing_authentication'), 4, shown)
  // The host's own send unlocks the second claim: it settles in each round's later pass alone, and confirms.
  assert.equal(count('universal.opengoal.NeedUnauthPrivateWitness.sent'), 2, shown)
  assert.equal(count('auto_armer.settlement_dispatched.tenancy'), 2, shown)
  assert.equal(outcome.confirmed, true, shown)
  assert.equal(outcome.oracle, 'cross_tenant_read', shown)
  // Two rounds of two passes: one seal, one admission and one label scan per pass.
  assert.deepEqual(counts, { sealed: 4, admitted: 4, held: 4 })
})

test('the clean twin of the multi-pass round never confirms', async t => {
  const { outcome, counts } = await proveAnonymousRead(t, 'clean')
  assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
  assert.equal(outcome.reasonCode, 'probe_denied')
  assert.deepEqual(counts, { sealed: 1, admitted: 1, held: 1 })
})
