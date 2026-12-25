/**
 * Proof (rung 1, pure, `<1s`): a write on the actor's side between the credited baseline and the probe vetoes
 * `counterparty_written_value` only when it may have touched the probed record. Timestamped-export twins: the owner
 * writes `{title, status:'open'}`, the actor writes its own row and exports it, then an unrelated write lands (the
 * actor's own preferences, or an anonymous login) before the actor asks for the owner's export. The vulnerable twin
 * still serves the owner's title; the clean twin still serves only the actor's row. A write that names another field
 * but whose string the probe shows (it landed a row there) still vetoes.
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

const read = (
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

/** x1 owner row, x2 actor row, x3 actor baseline, x4 the intervening write, x5 probe. */
function roundOf(twin: ExportTwin, between: KisFact): KernelInputSnapshotV1 {
  return exportSnapshotOf(
    [
      write(1, 'owner', '/api/records', { title: OWNER_TITLE, status: 'open' }),
      write(2, 'actor', '/api/records', { title: ACTOR_TITLE, status: 'open' }),
      read(3, {}, [ACTOR_TITLE], '01'),
      between,
      read(5, { user: 'owner' }, [twin === 'vulnerable' ? OWNER_TITLE : ACTOR_TITLE], '07'),
    ],
    'x5',
  )
}

const ARMS: readonly (readonly [string, KisFact])[] = [
  ['actor-own preferences', write(4, 'actor', '/api/preferences', { theme: 'dark' })],
  ['anonymous login', anonLogin(4)],
]

describe('counterparty_written_value vs an unrelated write between baseline and probe', () => {
  for (const [arm, between] of ARMS) {
    test(`${arm}: the vulnerable twin still confirms`, () => {
      const snapshot = roundOf('vulnerable', between)
      assert.equal(
        counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!),
        'counterparty_written_value',
      )
      assert.equal(settle(snapshot), 'live_effect')
    })

    test(`${arm}: the clean twin still rejects`, () => {
      const snapshot = roundOf('clean', between)
      assert.equal(counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!), null)
      assert.equal(settle(snapshot), NO_WITNESS)
    })
  }

  test('negative control: a write under another field name whose string the probe shows still vetoes', () => {
    // x2 empty baseline; x3 the actor lands a row through `label`, the server defaults `status` to `open`.
    const snapshot = exportSnapshotOf(
      [
        write(1, 'owner', '/api/records', { title: OWNER_TITLE, status: 'open' }),
        read(2, {}, [], '01'),
        write(3, 'actor', '/api/notes', { label: ACTOR_TITLE }),
        read(4, { user: 'owner' }, [ACTOR_TITLE], '07'),
      ],
      'x4',
    )
    assert.equal(counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!), null)
    assert.equal(settle(snapshot), NO_WITNESS)
  })
})
