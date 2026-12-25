/**
 * Proof (rung 1, pure, `<1s`): any write on the actor's side that may fall between the credited baseline and the probe
 * vetoes `counterparty_written_value` unless it states the field itself. Field-name overlap never shows that a write
 * left the record alone: a command-style write (a transition sub-route sent only a free-text reason) names no field of
 * the counterparty's `{title,status}` record and is not echoed, yet the server may derive the very status the owner
 * wrote. On the clean twin that is the actor's own row moved on, so it must stay `null`. A baseline read after the
 * intervening write re-credits the actor's view, so the vulnerable twin still confirms (noisy TP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  EXPORT_PATH,
  exportSnapshotOf,
  OWNER_TITLE,
  workbookOf,
  type ExportTwin,
} from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const NO_WITNESS = 'wire_read_lacks_counterparty_data'
const ACTOR_TITLE = 'Lunch menu'

const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

const fact = (
  seq: number,
  actorPersona: 'actor' | 'owner',
  over: Pick<KisFact, 'method' | 'path' | 'status'> & Partial<KisFact>,
): KisFact => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'http://app-a.test',
  requestHeaders: {},
  actorPersona,
  actorTenant: `tenant-${actorPersona}`,
  actorRole: 'member',
  isAnonymous: false,
  ...over,
})

const write = (
  seq: number,
  who: 'actor' | 'owner',
  path: string,
  body: Record<string, string>,
): KisFact =>
  fact(seq, who, {
    method: 'POST',
    path,
    requestBody: body,
    status: 201,
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
  })

const anonLogin = (seq: number): KisFact => ({
  ...write(seq, 'actor', '/api/login', { username: 'guest', password: 'pw-guest' }),
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  isAnonymous: true,
})

const exportRead = (
  seq: number,
  query: Record<string, string>,
  titles: readonly string[],
  second: string,
): KisFact => {
  const bytes = workbookOf(titles, `2026-01-05T10:00:${second}Z`)
  return fact(seq, 'actor', {
    method: 'GET',
    path: EXPORT_PATH,
    query,
    status: 200,
    responseBody: bytes.toString('utf8'),
    responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
  })
}

const ARMS: readonly (readonly [string, KisFact])[] = [
  ['actor-own preferences', write(4, 'actor', '/api/preferences', { theme: 'dark' })],
  ['anonymous login', anonLogin(4)],
]

/** x1 owner row, x2 actor row, x3 actor baseline, x4 the intervening write, [x5 later baseline], probe last. */
function exportRoundOf(
  twin: ExportTwin,
  between: KisFact,
  rebaseline: boolean,
): KernelInputSnapshotV1 {
  const probeSeq = rebaseline ? 6 : 5
  return exportSnapshotOf(
    [
      write(1, 'owner', '/api/records', { title: OWNER_TITLE, status: 'open' }),
      write(2, 'actor', '/api/records', { title: ACTOR_TITLE, status: 'open' }),
      exportRead(3, {}, [ACTOR_TITLE], '01'),
      between,
      ...(rebaseline ? [exportRead(5, {}, [ACTOR_TITLE], '04')] : []),
      exportRead(
        probeSeq,
        { user: 'owner' },
        [twin === 'vulnerable' ? OWNER_TITLE : ACTOR_TITLE],
        '07',
      ),
    ],
    `x${probeSeq}`,
  )
}

const jsonRead = (seq: number, query: Record<string, string>, rows: readonly object[]): KisFact =>
  fact(seq, 'actor', {
    method: 'GET',
    path: '/api/records',
    query,
    status: 200,
    responseBody: JSON.stringify(rows),
    responseJson: rows,
  })

describe('counterparty_written_value vs an actor-side write between baseline and probe', () => {
  test('counterexample: a command-style write whose server-derived status equals the owner value stays null', () => {
    // Clean twin: the route ignores `user` and serves the actor's own row, which the transition moved to `retired`.
    const snapshot = exportSnapshotOf(
      [
        write(1, 'owner', '/api/records', { title: OWNER_TITLE, status: 'retired' }),
        write(2, 'actor', '/api/records', { title: ACTOR_TITLE, status: 'draft' }),
        jsonRead(3, {}, [{ title: ACTOR_TITLE, status: 'draft' }]),
        write(4, 'actor', '/api/records/2/transition', { reason: 'Superseded by the new plan' }),
        jsonRead(5, { user: 'owner' }, [{ title: ACTOR_TITLE, status: 'retired' }]),
      ],
      'x5',
    )
    assert.equal(counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!), null)
    assert.equal(settle(snapshot), NO_WITNESS)
  })

  for (const [arm, between] of ARMS) {
    for (const twin of ['vulnerable', 'clean'] as const) {
      test(`${arm}, ${twin} twin: an uncredited intervening write vetoes`, () => {
        const snapshot = exportRoundOf(twin, between, false)
        assert.equal(counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!), null)
        assert.equal(settle(snapshot), NO_WITNESS)
      })
    }

    test(`${arm}: a baseline after the write re-credits the view, the vulnerable twin confirms`, () => {
      const snapshot = exportRoundOf('vulnerable', between, true)
      assert.equal(
        counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!),
        'counterparty_written_value',
      )
      assert.equal(settle(snapshot), 'live_effect')
    })

    test(`${arm}: a baseline after the write, the clean twin still rejects`, () => {
      const snapshot = exportRoundOf('clean', between, true)
      assert.equal(counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!), null)
      assert.equal(settle(snapshot), NO_WITNESS)
    })
  }
})
