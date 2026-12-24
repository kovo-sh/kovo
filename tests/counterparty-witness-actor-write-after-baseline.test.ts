/**
 * Proof (rung 1, pure, `<1s`): `counterparty_written_value` must not credit a value the actor's own write may have
 * landed between the credited baseline and the probe. Clean timestamped-export twin (selector ignored, caller's own rows
 * served, the server defaults `status` to `open`): the owner writes `{title, status:'open'}`, the actor exports an empty
 * workbook, then writes a record WITHOUT a status, then asks for the owner's export and is served its own new row
 * `[Lunch menu, open]`. `open` is the server default on the actor's own row, not the owner's data.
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
  exportTwinSnapshot,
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

const write = (seq: number, who: 'actor' | 'owner', body: Record<string, string>): KisFact =>
  fact(seq, who, {
    method: 'POST',
    path: '/api/records',
    requestBody: body,
    status: 201,
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
  })

/** A public intake write: no credential, no persona, no tenant. */
const anonWrite = (seq: number, body: Record<string, string>): KisFact => ({
  ...write(seq, 'actor', body),
  path: '/api/intake',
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

/** x1 owner writes (with `status:'open'`), x2 actor's empty baseline, x3 actor writes (no status), x4 probe. */
function actorWritesAfterBaseline(twin: ExportTwin): KernelInputSnapshotV1 {
  return exportSnapshotOf(
    [
      write(1, 'owner', { title: OWNER_TITLE, status: 'open' }),
      read(2, {}, [], '01'),
      write(3, 'actor', { title: ACTOR_TITLE }),
      read(4, { user: 'owner' }, twin === 'vulnerable' ? [OWNER_TITLE] : [ACTOR_TITLE], '07'),
    ],
    'x4',
  )
}

/** The same order, with x3 an anonymous intake that lands a row in the actor's tenant. */
function anonymousWriteAfterBaseline(
  served: string,
  intake: Record<string, string> = { title: ACTOR_TITLE },
): KernelInputSnapshotV1 {
  return exportSnapshotOf(
    [
      write(1, 'owner', { title: OWNER_TITLE, status: 'open' }),
      read(2, {}, [], '01'),
      anonWrite(3, intake),
      read(4, { user: 'owner' }, [served], '07'),
    ],
    'x4',
  )
}

describe('counterparty_written_value vs the actor write between baseline and probe', () => {
  test('clean twin: a server default on the actor own new row is not another principal data', () => {
    const snapshot = actorWritesAfterBaseline('clean')
    assert.equal(
      counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!),
      null,
      'the actor own row served after its own write carries no counterparty witness',
    )
    assert.equal(settle(snapshot), NO_WITNESS)
  })

  test('positive: the vulnerable twin in the same order still carries the owner title', () => {
    const snapshot = actorWritesAfterBaseline('vulnerable')
    assert.equal(
      counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!),
      'counterparty_written_value',
    )
    assert.equal(settle(snapshot), 'live_effect')
  })

  test('existing twins keep their routing', () => {
    assert.equal(settle(exportTwinSnapshot('vulnerable')), 'live_effect')
    assert.equal(settle(exportTwinSnapshot('clean')), NO_WITNESS)
  })
})

describe('counterparty_written_value vs an anonymous write between baseline and probe', () => {
  test('W5 clean twin: a server default on the anonymous intake row is not another principal data', () => {
    const snapshot = anonymousWriteAfterBaseline(ACTOR_TITLE)
    assert.equal(counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!), null)
    assert.equal(settle(snapshot), NO_WITNESS)
  })

  test('W5 clean twin: a value the anonymous intake sent itself is not another principal data', () => {
    const snapshot = anonymousWriteAfterBaseline(ACTOR_TITLE, {
      title: ACTOR_TITLE,
      status: 'open',
    })
    assert.equal(counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!), null)
    assert.equal(settle(snapshot), NO_WITNESS)
  })

  test('W5 vulnerable twin: the owner title served after the anonymous write still confirms', () => {
    const snapshot = anonymousWriteAfterBaseline(OWNER_TITLE)
    assert.equal(
      counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!),
      'counterparty_written_value',
    )
    assert.equal(settle(snapshot), 'live_effect')
  })
})
