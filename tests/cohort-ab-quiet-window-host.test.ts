/**
 * A proof round that settles `foreign_mutations_in_window` names who wrote inside its window, so its author knows whether
 * the same script can work on a second run (Rung 1, < 5s, $0).
 *
 * The first half proves over a loopback app with the real broker, barrier, prove host and kernel. The second half mints
 * windows over a real fact log and dispatch ledger, for the writers that are hard to time over a socket. Every window with
 * a foreign write stays rejected by the untouched kernel rule, whatever the note says.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { quiesceWindowReject } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { roundQuiesceWindowOf } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveScriptNote } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  FOREIGN_WRITERS_NOTE,
  quietLeaseAskOf,
} from '../src/server/verify/coding-prove/prove-window-race.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import {
  proveRacedRound,
  RACED,
  REPLAYED,
  type RacedRoundCase,
} from './helpers/raced-proof-round.ts'
import { createSeamScanSharedHost, type SeamScanSharedHost } from './helpers/seam-scan-runtime.ts'

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => await host.dispose())

describe('a raced proof, end to end', () => {
  const prove = (t: TestContext, c: RacedRoundCase) => proveRacedRound(t, host, c)
  const noteIn = (hint: string | undefined): string =>
    (hint ?? '').split('\n').find(l => l.startsWith(`${FOREIGN_WRITERS_NOTE}: `)) ?? ''

  it('a finished sibling: the replay gets a clean window and confirms, so nothing is noted', async t => {
    const r = await prove(t, { app: 'deletes_anyway', siblings: 1 })
    assert.equal(r.count(REPLAYED), 1, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(noteIn(r.out.hint), '')
  })

  for (const app of ['deletes_anyway', 'correct'] as const)
    it(`a sibling still open when the round settles (${app}): named, not replayed, never confirmed`, async t => {
      const r = await prove(t, { app, siblings: 1, siblingEnd: 'after_the_proof' })
      assert.ok(r.count(RACED) > 0, r.dump)
      assert.equal(r.count(REPLAYED), 0, r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.match(noteIn(r.out.hint), /1 still unanswered.* until it ends \(WS\)$/, r.dump)
    })
})

const ORIGIN = 'http://127.0.0.1:4823'
const SESSION = 'r1:1'
type Fork = string | null

/** One run's real fact log and dispatch ledger: a read, whatever `between` does, and the same read again. */
function windowWith(between: (run: ReturnType<typeof runOf>) => void, fork: Fork = null) {
  const run = runOf()
  const round = [run.lands('GET', fork)]
  between(run)
  round.push(run.lands('GET', fork))
  const notes = new Map<string, ProveScriptNote>()
  const choreography = newRoundChoreographyState()
  const core = testProveHostCore({
    targetOrigin: ORIGIN,
    evidence: { kind: 'recorded', factLog: run.factLog, recordedIds: new Set() },
  })
  const state = { choreography, notes, exchanges: round, session: SESSION }
  const w = roundQuiesceWindowOf(core, state, round, 'read', 'tenancy', [])
  return {
    reject: quiesceWindowReject(w, 'read'),
    foreign:
      w.kind === 'run_window' && w.proof.kind === 'broker_origin_quiesced'
        ? w.proof.foreignMutationsInWindow
        : null,
    note: notes.get(FOREIGN_WRITERS_NOTE)?.detail ?? null,
    ask: quietLeaseAskOf('exclusive_prove', false, choreography.windowRace).kind,
  }
}

function runOf() {
  const factLog = new HostFactLog()
  const ledger = originDispatchLedgerOf(factLog)
  const records = (method: string): RecordedProveExchange => {
    const exchangeId = `x${factLog.orderedExchanges().length + 1}`
    const fact = factLog.recordExchange({
      ...{ exchangeId, origin: ORIGIN, method, pathAndQuery: '/api/notes/secret-id', status: 200 },
      ...{ actor: 'alice', requestHeaders: {}, rawRequestBody: null },
      ...{ responseHeaders: {}, rawResponseBody: '{}' },
    } as unknown as Parameters<HostFactLog['recordExchange']>[0])
    const { seq, pathAndQuery } = fact
    return {
      ...{ exchangeId, seq, origin: ORIGIN, method, path: pathAndQuery, pathAndQuery },
    } as unknown as RecordedProveExchange
  }
  const sends = (method: string, fork: Fork = null) => {
    const sent = ledger.dispatch(
      ORIGIN,
      method,
      egressUniverseOf(fork === null ? null : { forkId: fork }),
    )
    sent.admitted()
    return sent
  }
  const signsIn = (session: string | null) => {
    const owner =
      session === null
        ? ({ kind: 'somebody_else' } as const)
        : ({ kind: 'round', session } as const)
    const mark = ledger.signIn(ORIGIN, egressUniverseOf(null), owner)
    mark.admitted()
    return mark
  }
  const lands = (method: string, fork: Fork = null): RecordedProveExchange => {
    const sent = sends(method, fork)
    const ex = records(method)
    sent.recorded(ex)
    sent.settle()
    return ex
  }
  return { factLog, records, sends, signsIn, lands }
}

describe('the writers of one window', () => {
  const REJECT = 'foreign_mutations_in_window'

  it('nobody: no note, no reject, no replay', () => {
    assert.deepEqual(
      windowWith(() => {}),
      { reject: null, foreign: 0, note: null, ask: 'nothing' },
    )
  })

  it('recorded siblings ask for the replay; methods are named, paths are not', () => {
    const w = windowWith(run => ['POST', 'PATCH', 'POST'].forEach(m => run.lands(m)))
    assert.deepEqual([w.reject, w.foreign, w.ask], [REJECT, 3, 'quiet_lease'])
    assert.match(
      w.note ?? '',
      /^3 recorded from outside this round \(PATCH, POST\); all of them have finished/,
    )
    assert.doesNotMatch(w.note ?? '', /secret-id/)
  })

  for (const [name, between, says] of [
    ['in flight', run => void run.sends('POST'), /^1 still unanswered/],
    ['abandoned', run => run.sends('DELETE').settle(), /^1 ended without an answer.*\(DELETE\)$/],
    ['own sign-in under way', run => void run.signsIn(SESSION), /^1 sign-in of this script/],
    [
      'finished sign-in of another round',
      run => run.signsIn('r1:2').settle('answered'),
      /^1 sign-in from outside this script/,
    ],
    [
      'finished sign-in of the host',
      run => run.signsIn(null).settle('answered'),
      /^1 sign-in from outside this script/,
    ],
    [
      'record without a dispatch',
      run => {
        const [a, b] = [run.sends('GET'), run.sends('GET')]
        run.records('PUT')
        for (const open of [a, b]) open.settle()
      },
      /^1 recorded with no known send time or sender \(PUT\)$/,
    ],
  ] as [string, (run: ReturnType<typeof runOf>) => void, RegExp][])
    it(`${name}: still rejected, no replay, named`, () => {
      const w = windowWith(between)
      assert.deepEqual([w.reject, w.foreign, w.ask], [REJECT, 1, 'nothing'])
      assert.match(w.note ?? '', says)
    })

  it('a sibling WebSocket the app never closed: not called finished, no replay', () => {
    const w = windowWith(run => {
      const ledger = originDispatchLedgerOf(run.factLog)
      ledger.leftUnfinished(run.lands('WS'))
    })
    assert.deepEqual([w.reject, w.foreign, w.ask], [REJECT, 1, 'nothing'])
    assert.match(
      w.note ?? '',
      /^1 recorded from outside this round \(WS\); a WebSocket ended without a close from the app, which may still write$/,
    )
  })

  it('two classes at once: both are named, and the unknown one rules the replay out', () => {
    const w = windowWith(run => {
      run.lands('POST')
      run.sends('POST').settle()
    })
    assert.deepEqual([w.reject, w.foreign, w.ask], [REJECT, 2, 'nothing'])
    assert.match(
      w.note ?? '',
      /^1 recorded from outside this round \(POST\); 1 ended without an answer[^;]*$/,
    )
  })

  it('a round on its own fork: live writes stay outside, a write on that fork does not', () => {
    const live = windowWith(run => {
      run.lands('POST')
      run.sends('POST').settle()
    }, 'fork-a')
    assert.deepEqual([live.reject, live.foreign, live.note], [null, 0, null])
    const same = windowWith(run => void run.lands('POST', 'fork-a'), 'fork-a')
    assert.deepEqual([same.reject, same.foreign, same.ask], [REJECT, 1, 'quiet_lease'])
  })
})
