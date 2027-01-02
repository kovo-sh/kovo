// @kernel @fixes pmr-ac46569f9c0f
/**
 * An anonymous 2xx sent with the probe's own address header is set aside only when a bare denial was sent after that 2xx
 * was answered. The host stamps alone show it: never the place of a hop in the run, of which the earlier hops come first.
 *
 * The app of the clean twins publishes a page on a schedule: the one bare denial is from before the release.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { settleAuthBypassLedger } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { KernelHandleUniverse } from '../src/server/kernel/primitives/obligation-types.ts'
import {
  denialsAfterWitness,
  type ProbeValueCarrier,
} from '../src/server/kernel/support/non-public-wire-stage.ts'
import { transcriptEntryToControlExchange } from '../src/server/proof-kernel/control-legitimacy.ts'

const ORIGIN = 'https://app-a.example.test'
const ROUTE = '/api/plans'
const SEED = 'ledger-7f3a91c2'
const PLANS = JSON.stringify({ plans: [{ id: 'pl-7f3a91', title: SEED }] })
const OWNER = {
  actorPersona: 'owner-a',
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { accept: 'application/json', authorization: 'Bearer owner-a-token-0001' },
}
const from = (address: string) => ({
  requestHeaders: { accept: 'application/json', 'x-forwarded-for': address },
})

type Stamps = Partial<
  Pick<RawFactExchangeInput, 'sentOrder' | 'doneOrder' | 'startedAtMs' | 'endedAtMs'>
>
const order = (sentOrder: number, doneOrder: number) => ({ sentOrder, doneOrder })
const clock = (startedAtMs: number, endedAtMs: number) => ({ startedAtMs, endedAtMs })

/** The owner's write and read, then the bare denial, the witness and the probe, each on its own stamps. */
interface Run {
  readonly seed: Stamps
  readonly own: Stamps
  readonly denial: Stamps
  readonly witness: Stamps
  readonly probe: Stamps
  /** The place of the hops on the completion axis. */
  readonly seq: readonly ['seed', 'own', ...('denial' | 'witness')[], 'probe']
  readonly witnessIn: 'round' | 'prior'
}

function settle(run: Run) {
  const hop = (
    exchangeId: Exclude<keyof Run, 'seq' | 'witnessIn'>,
    over: Partial<RawFactExchangeInput>,
  ): RawFactExchangeInput => ({
    ...{ exchangeId, seq: run.seq.indexOf(exchangeId) + 1, origin: ORIGIN, method: 'GET' },
    ...{ pathAndQuery: ROUTE, status: 200, actorPersona: 'anonymous', requestBody: '' },
    requestHeaders: { accept: 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: PLANS,
    ...over,
    ...run[exchangeId],
  })
  const write = { method: 'POST', pathAndQuery: '/api/notes', responseBody: '{"saved":true}' }
  const witness = hop('witness', from('10.0.0.1'))
  const bySeq = (a: RawFactExchangeInput, b: RawFactExchangeInput) => a.seq - b.seq
  const round = [
    hop('seed', { ...OWNER, ...write, requestBody: `{"title":"${SEED}"}` }),
    hop('own', OWNER),
    hop('denial', { status: 403, responseBody: '{"error":"forbidden"}' }),
    hop('probe', from('127.0.0.1')),
  ]
  const isPrior = run.witnessIn === 'prior'
  return settleAuthBypassLedger({
    ...{ targetOrigin: ORIGIN, canaries: [], mintedReach: [], universes: new Map() },
    ledger: (isPrior ? round : [...round, witness]).sort(bySeq),
    priorRun: isPrior ? [witness] : [],
    keptAnswers: new Map(isPrior ? [['witness', PLANS]] : []),
    keptRequests: new Map(isPrior ? [['witness', '']] : []),
    ...{ controls: ['denial'], probes: ['probe'] },
  })
}

const WITNESS_FIRST = ['seed', 'own', 'witness', 'denial', 'probe'] as const
const DENIAL_FIRST = ['seed', 'own', 'denial', 'witness', 'probe'] as const
const EDGES = { seed: order(1, 2), own: order(3, 4), probe: order(20, 21) }
const PLACES = ['round', 'prior'] as const

function vetoes(label: string, run: Run): void {
  const v = settle(run)
  assert.equal(v.confirmed, false, `${label}: a public page must not confirm`)
  assert.equal(v.stageCode, 'missing_anonymous_ablation', `${label}: ${v.reason}`)
}

test('FP: a page opened after the bare denial is public, wherever the later 2xx is filed', () => {
  for (const witnessIn of PLACES)
    vetoes(witnessIn, {
      ...{ ...EDGES, seq: DENIAL_FIRST, witnessIn },
      ...{ denial: order(5, 6), witness: order(7, 8) },
    })
})

test('FP: a denial that overlaps the witness is not later than it', () => {
  for (const witnessIn of PLACES)
    vetoes(witnessIn, {
      ...{ ...EDGES, seq: WITNESS_FIRST, witnessIn },
      ...{ witness: order(5, 8), denial: order(6, 9) },
    })
})

test('FP: a run without host stamps shows no order', () => {
  const none = { seed: {}, own: {}, probe: {}, witness: {}, denial: {} }
  for (const witnessIn of PLACES) vetoes(witnessIn, { ...none, seq: WITNESS_FIRST, witnessIn })
})

test('TP: a denial sent after the witness was answered confirms the bypass', () => {
  for (const witnessIn of PLACES) {
    const v = settle({
      ...{ ...EDGES, seq: WITNESS_FIRST, witnessIn },
      ...{ witness: order(5, 6), denial: order(7, 8) },
    })
    assert.equal(v.confirmed, true, v.confirmed ? '' : `${witnessIn}: ${v.reason}`)
  }
})

test('TP: the host clock orders a run that has no event-order stamps', () => {
  const run = {
    ...{ seed: clock(1, 2), own: clock(3, 4), probe: clock(20, 21), witness: clock(5, 6) },
    ...{ seq: WITNESS_FIRST, witnessIn: 'prior' as const },
  }
  const v = settle({ ...run, denial: clock(7, 8) })
  assert.equal(v.confirmed, true, v.confirmed ? '' : v.reason)
  vetoes('one millisecond shared', { ...run, denial: clock(6, 8) })
})

const isLater = (witness: ProbeValueCarrier, denial: ProbeValueCarrier): boolean =>
  denialsAfterWitness([witness, denial], witness, [denial]).length === 1

test('order: both hops need whole stamps on one axis', () => {
  const at = (startedAt: number, endedAt: number) => ({ startedAt, endedAt })
  assert.equal(isLater(order(1, 2), order(3, 4)), true)
  assert.equal(isLater(at(1, 2), at(3, 4)), true)
  assert.equal(isLater({}, {}), false, 'no stamp on either')
  assert.equal(isLater(order(1, 2), {}), false, 'no stamp on the denial')
  assert.equal(isLater({}, order(3, 4)), false, 'no stamp on the witness')
  assert.equal(isLater(order(1, 2), at(3, 4)), false, 'two axes')
  assert.equal(isLater({ sentOrder: 1 }, order(3, 4)), false, 'one-sided')
  assert.equal(isLater(order(1, 3), order(3, 4)), false, 'an equal stamp is no order')
  assert.equal(
    isLater({ ...order(1, 9), ...at(1, 2) }, { ...order(5, 10), ...at(3, 4) }),
    false,
    'the event order overlaps, whatever the clock shows',
  )
})

test('order: the clock on a transcript entry reaches the control reader', () => {
  const entry = (exchangeId: string, startedAt: number, endedAt: number) => ({
    ...{ exchangeId, startedAt, endedAt },
    step: { method: 'GET', status: 200, actor: { handle: null } },
  })
  const [first, then, overlapping] = [entry('a', 1, 2), entry('b', 3, 4), entry('c', 2, 4)].map(
    transcriptEntryToControlExchange,
  )
  assert.equal(isLater(first!, then!), true)
  assert.equal(isLater(first!, overlapping!), false)
})

test('FP: a bare denial outside the round (e.g. on another state universe) never discounts an in-round witness', () => {
  const make = (
    exchangeId: string,
    seq: number,
    sentOrder: number,
    doneOrder: number,
    over: Partial<RawFactExchangeInput>,
  ): RawFactExchangeInput => ({
    ...{ exchangeId, seq, sentOrder, doneOrder, origin: ORIGIN, method: 'GET' },
    ...{ pathAndQuery: ROUTE, status: 200, actorPersona: 'anonymous', requestBody: '' },
    requestHeaders: { accept: 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: PLANS,
    ...over,
  })
  const canonical = { kind: 'canonical' as const }
  const fork = { kind: 'fork' as const, forkId: 'fork-1' }
  const v = settleAuthBypassLedger({
    targetOrigin: ORIGIN,
    canaries: [],
    mintedReach: [],
    ledger: [
      make('seed', 1, 1, 2, {
        ...OWNER,
        method: 'POST',
        pathAndQuery: '/api/notes',
        requestBody: `{"title":"${SEED}"}`,
        responseBody: '{"saved":true}',
      }),
      make('own', 2, 3, 4, OWNER),
      make('ctl', 3, 5, 6, { status: 403, responseBody: '{"error":"forbidden"}' }),
      make('wit', 4, 7, 8, from('10.0.0.1')),
      make('prb', 6, 11, 12, from('127.0.0.1')),
    ],
    priorRun: [make('ctl_fork', 5, 9, 10, { status: 403, responseBody: '{"error":"forbidden"}' })],
    keptAnswers: new Map([['ctl_fork', '{"error":"forbidden"}']]),
    keptRequests: new Map([['ctl_fork', '']]),
    universes: new Map<string, KernelHandleUniverse>([
      ['seed', canonical],
      ['own', canonical],
      ['ctl', canonical],
      ['wit', canonical],
      ['prb', canonical],
      ['ctl_fork', fork],
    ]),
    controls: ['ctl'],
    probes: ['wit', 'prb'],
  })
  assert.equal(v.confirmed, false, 'a prior-run fork denial must not lift an in-round witness veto')
  assert.equal(v.stageCode, 'missing_anonymous_ablation', v.reason)
})
