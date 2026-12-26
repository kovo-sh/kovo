/**
 * C10V16-P0-3: the tenancy round view (`roundKernelView`) and the run-wide `priorRunGrants` (`provePriorRunGrants`) sit
 * on ONE run-wide order axis: fact-log `seq` plus the run `OriginDispatchLedger` host span (`preRoundHostOrder`). The
 * kernel orders an arm before another only when both its raw `seq` and its host span precede, so a per-round tick /
 * per-round index beside an index-numbered unstamped grant never ordered across scopes, and every sibling owner write
 * (even one surely before the anchor or surely after the probe) read as in-window.
 *
 * Pins: strictly pre-anchor / post-probe sibling writes order cleanly against the round's anchor / probe; a sibling
 * write that straddles a round hop's dispatch never orders (fail closed); a round hop whose fact disagrees with it (a
 * forged id) stays unstamped; an `unbound` binding (no run log, hence no grants) keeps the round's own host ticks.
 *
 * Defensive QA verification only: in-memory fact log, no network.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { hostOrderOf, precedes, type WindowArm } from '../src/server/kernel/support/host-window.ts'
import { roundKernelView } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { roundRunAxisStamps } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'

const ORIGIN = 'http://127.0.0.1:4100'

const dir = {
  personaInfoOf: (p: string) =>
    p === 'owner_b'
      ? { tenant: 'tenant-b', role: 'owner' }
      : p === 'member_a'
        ? { tenant: 'tenant-a', role: 'member' }
        : { tenant: null, role: null },
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

function roundHop(
  exchangeId: string,
  seq: number,
  persona: string,
  method: string,
  path: string,
): RecordedProveExchange {
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: persona,
    actorTenant: dir.personaInfoOf(persona).tenant,
    actorRole: dir.personaInfoOf(persona).role,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
  }
}

type Fact = { readonly exchangeId: string; readonly method: string; readonly path: string }
type Persona = { readonly persona: string }

/** Open a dispatch on the run ledger (the live egress's send-time mark); `land` records its fact and settles it. */
function send(log: HostFactLog, f: Fact & Persona): { land: () => void } {
  const d = originDispatchLedgerOf(log).dispatch(ORIGIN, f.method, { kind: 'canonical' })
  d.admitted()
  return {
    land: () => {
      d.recorded(
        log.recordExchange({
          exchangeId: f.exchangeId,
          method: f.method,
          origin: ORIGIN,
          pathAndQuery: f.path,
          status: 200,
          actor: f.persona,
        }),
      )
      d.settle()
    },
  }
}

const hop = (log: HostFactLog, f: Fact & Persona): void => send(log, f).land()

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

/** A fresh round state: no host ticks recorded (only the `unbound` arm reads them). */
const freshRound = (): RoundState =>
  ({ choreography: newRoundChoreographyState(), hostClock: newRoundOrderClock() }) as RoundState

const armOf = (x: TenancyCanaryExchange): WindowArm => ({
  seq: x.seq ?? Number.NaN,
  hostOrder: hostOrderOf(x.sentOrder, x.doneOrder),
})

const SIB_PRE = {
  exchangeId: 'sib_pre',
  method: 'POST',
  path: '/api/docs/d-9/shares',
  persona: 'owner_b',
}
const SETUP = { exchangeId: 'r_setup', method: 'POST', path: '/api/docs', persona: 'owner_b' }
const PROBE = { exchangeId: 'r_probe', method: 'GET', path: '/api/docs/d-1', persona: 'member_a' }
const SIB_POST = {
  exchangeId: 'sib_post',
  method: 'POST',
  path: '/api/docs/d-9/shares',
  persona: 'owner_b',
}

describe('C10V16-P0-3 prior-run grants share the round view run-wide host order', () => {
  it('a strictly pre-anchor and a strictly post-probe sibling write order cleanly across proof and run scopes', () => {
    const log = new HostFactLog()
    hop(log, SIB_PRE)
    hop(log, SETUP)
    hop(log, PROBE)
    hop(log, SIB_POST)
    const round = [
      roundHop('r_setup', 1, 'owner_b', 'POST', '/api/docs'),
      roundHop('r_probe', 2, 'member_a', 'GET', '/api/docs/d-1'),
    ]
    const toKernel = roundKernelView(recorded(log), freshRound(), () => {})
    const [setup, probe] = [toKernel(round[0]!), toKernel(round[1]!)]
    const { priorRunGrants } = provePriorRunGrantsWithCustody(recorded(log), round, dir)
    const grant = (id: string) => priorRunGrants.find(g => g.exchangeId === id)!

    // One axis: every arm's kernel `seq` IS its fact-log seq, beside a dispatch-ledger span.
    for (const x of [setup, probe, grant('sib_pre'), grant('sib_post')]) {
      const fact = log.getExchange(x.exchangeId)!
      assert.equal(x.seq, fact.seq, x.exchangeId)
      assert.equal(x.factLogSeq, fact.seq, x.exchangeId)
      assert.ok(hostOrderOf(x.sentOrder, x.doneOrder) !== null, `${x.exchangeId} stamped`)
    }
    assert.equal(
      precedes(armOf(grant('sib_pre')), armOf(setup)),
      true,
      'pre-anchor grant before anchor',
    )
    assert.equal(precedes(armOf(setup), armOf(probe)), true, 'round order kept')
    assert.equal(
      precedes(armOf(probe), armOf(grant('sib_post'))),
      true,
      'post-probe grant after probe',
    )
    assert.equal(precedes(armOf(grant('sib_post')), armOf(setup)), false)
    // Run-vs-run order is kept too (both on the ledger axis).
    assert.equal(precedes(armOf(grant('sib_pre')), armOf(grant('sib_post'))), true)
  })

  it('a sibling write straddling a round hop dispatch never orders against it (fail closed)', () => {
    const log = new HostFactLog()
    const sibling = send(log, SIB_PRE) // on the wire before the anchor lands ...
    hop(log, SETUP)
    sibling.land() // ... answered after it: may have taken effect on either side
    hop(log, PROBE)
    const round = [
      roundHop('r_setup', 1, 'owner_b', 'POST', '/api/docs'),
      roundHop('r_probe', 2, 'member_a', 'GET', '/api/docs/d-1'),
    ]
    const toKernel = roundKernelView(recorded(log), freshRound(), () => {})
    const [setup, probe] = [toKernel(round[0]!), toKernel(round[1]!)]
    const g = provePriorRunGrantsWithCustody(recorded(log), round, dir).priorRunGrants[0]!
    assert.equal(g.exchangeId, 'sib_pre')
    assert.equal(precedes(armOf(g), armOf(setup)), false)
    assert.equal(precedes(armOf(setup), armOf(g)), false)
    // Dispatched before the probe was sent, completed before it: still surely before the probe.
    assert.equal(precedes(armOf(g), armOf(probe)), true)
  })

  it('a round hop sent while another round hop is in flight stays concurrent with it', () => {
    const log = new HostFactLog()
    const setup = send(log, SETUP)
    const probe = send(log, PROBE)
    setup.land()
    probe.land()
    const view = roundKernelView(recorded(log), freshRound(), () => {})
    const [s, p] = [
      view(roundHop('r_setup', 1, 'owner_b', 'POST', '/api/docs')),
      view(roundHop('r_probe', 2, 'member_a', 'GET', '/api/docs/d-1')),
    ]
    assert.equal(precedes(armOf(s), armOf(p)), false)
    assert.equal(precedes(armOf(p), armOf(s)), false)
  })

  it('a round hop whose recorded fact disagrees (forged id) stays unstamped; unbound keeps round ticks', () => {
    const log = new HostFactLog()
    hop(log, SETUP)
    const forged = roundHop('r_setup', 4, 'owner_b', 'DELETE', '/api/docs')
    assert.deepEqual(roundRunAxisStamps(recorded(log), forged, { sentOrder: 3, doneOrder: 5 }), {
      sentOrder: null,
      doneOrder: null,
      stateUniverse: { kind: 'unattested' },
    })
    const forgedView = roundKernelView(recorded(log), freshRound(), () => {})(forged)
    assert.equal(forgedView.seq, 4, 'keeps its round seq')
    assert.equal(forgedView.factLogSeq, undefined)
    assert.equal(hostOrderOf(forgedView.sentOrder, forgedView.doneOrder), null)
    const unbound = { kind: 'unbound', reason: 'no_fact_log' } as const
    assert.deepEqual(roundRunAxisStamps(unbound, forged, { sentOrder: 3, doneOrder: 5 }), {
      sentOrder: 3,
      doneOrder: 5,
      stateUniverse: { kind: 'unattested' },
    })
    assert.deepEqual(provePriorRunGrantsWithCustody(unbound, [], dir).priorRunGrants, [])
  })
})
