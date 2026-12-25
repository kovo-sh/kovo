/**
 * Seal-time proof-round envelope (Rung-1, <2s, $0): every seal is a fresh reading of the round and the run fact log, a
 * sealed envelope never moves, a sub-round opens unadjudicated, and the real prove host seals one on every settlement.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { postVerdictSubRound } from '../src/server/verify/coding-prove/choreography/spine.ts'
import { withHostSendScope } from '../src/server/verify/coding-prove/choreography/host-send-scope.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  ROUND_ENVELOPE_SEALED,
  sealRoundEnvelope,
  type ProofRoundEnvelope,
} from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { adjudicateRoundProbe } from '../src/server/verify/coding-prove/prove-round-probe.ts'
import {
  newRoundExecLedgers,
  roundProbeOf,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:1'
const GUEST = 'hmac-guest-cookie' as WireBindingHmac

/** One recorded hop as the round and the run fact log hold it: `cookie` rides the wire, `guest` stamps it as a guest's. */
function hop(
  log: HostFactLog,
  exchangeId: string,
  seq: number,
  actor: string | null,
  guest: boolean,
) {
  const [method, status] = ['GET' as const, 200]
  log.recordExchange({
    ...{ exchangeId, method, status, actor, origin: ORIGIN, pathAndQuery: '/' },
    wireAuthCustody: {
      wireCredentialAtoms: [{ carrier: 'cookie', name: 's', valueHmac: GUEST }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'unbound' },
      ...(guest ? { guestAtomHmacs: [GUEST] } : {}),
    },
  })
  return {
    ...{ exchangeId, seq, method, status, origin: ORIGIN, path: '/', pathAndQuery: '/' },
    ...{ requestHeaders: {}, responseHeaders: {}, usedHandles: [] },
    actorPersona: actor ?? 'anonymous',
  } as unknown as RecordedProveExchange
}

function round() {
  const log = new HostFactLog()
  const core = testProveHostCore({
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set() },
  })
  const state = {
    ...newRoundExecLedgers(),
    ...{ canaries: [], seq: 1 },
    exchanges: [hop(log, 'anon', 1, null, true)],
    bindings: newProveRoundBindings({}),
  } as unknown as RoundState
  return { log, core, state }
}

const guestAtoms = (envelope: ProofRoundEnvelope): number => {
  const plane = envelope.factExchanges[0]!.wireAuthCustody
  assert.equal(plane.kind, 'projected')
  return plane.kind === 'projected' ? (plane.custody.guestAtomHmacs ?? []).length : -1
}

describe('sealRoundEnvelope', () => {
  test('a guest cookie a sibling worker promotes while the round waits is no guest credential at the next seal', async () => {
    const { log, core, state } = round()
    assert.equal(guestAtoms(sealRoundEnvelope(core, state)), 1)
    // The sibling's hop reaches the run fact log only: this round's own transcript never changes.
    await Promise.resolve().then(() => hop(log, 'sibling', 9, 'alice', false))
    assert.equal(guestAtoms(sealRoundEnvelope(core, state)), 0)
  })

  test('later sends, mints and adjudications never reach a sealed envelope', () => {
    const { log, core, state } = round()
    const before = sealRoundEnvelope(core, state)
    state.exchanges.push(hop(log, 'late', 2, 'alice', false))
    state.canaries.push({ kind: 'victimCanary', usedHandles: [] } as never)
    adjudicateRoundProbe(state, state.exchanges[0]!, [])
    assert.deepEqual(
      [before.exchanges.length, before.factExchanges.length, before.canaries.length],
      [1, 1, 0],
    )
    assert.equal(before.probeAdjudication, null)
    assert.throws(() => (before.exchanges as RecordedProveExchange[]).push(state.exchanges[0]!))
    const after = sealRoundEnvelope(core, state)
    assert.equal(after.exchanges.length, 2)
    assert.equal(roundProbeOf(after)?.exchangeId, 'anon', 'the adjudicated probe, not the tail')
  })

  test("a sub-round neither inherits its parent's adjudicated probe nor overwrites it", async () => {
    const { log, state } = round()
    state.exchanges.push(hop(log, 'late', 2, 'alice', false))
    adjudicateRoundProbe(state, state.exchanges[0]!, [])
    assert.equal(postVerdictSubRound(state, () => {}).probeAdjudication, null)
    await withHostSendScope(
      state,
      state.exchanges,
      () => {},
      async sub => {
        assert.equal(sub.probeAdjudication, null)
        adjudicateRoundProbe(sub, sub.exchanges[1]!, [])
      },
    )
    assert.equal(roundProbeOf(state)?.exchangeId, 'anon')
  })
})

test('the real prove host seals an envelope on a declared and on a universal settlement', async t => {
  const personas: readonly LoopbackPersona[] = [
    { handle: 'alice', tenant: 't-a', role: 'member', token: 'tok-alice' },
    { handle: 'bob', tenant: 't-b', role: 'member', token: 'tok-bob' },
  ]
  const origin = await startJsonFixture(t, personas, ({ actor }) =>
    actor === 'alice' ? [200, { id: 1 }] : [403, { error: 'forbidden' }],
  )
  const script = `await kovo.prove({
    observe: () => kovo.http('alice', { method: 'GET', url: '/api/items/1' }),
    probe: () => kovo.http('bob', { method: 'GET', url: '/api/items/1' }),
  })`
  for (const oracle of ['auth_state_machine', 'universal']) {
    const { host, counters } = loopbackProveHost(t, origin, personas)
    const out = await host.runProofScript({ oracle, script })
    assert.equal(out.confirmed, false, 'the clean app refuses the peer')
    assert.ok((counters.get(ROUND_ENVELOPE_SEALED) ?? 0) > 0, `${oracle}: ${JSON.stringify(out)}`)
  }
})
