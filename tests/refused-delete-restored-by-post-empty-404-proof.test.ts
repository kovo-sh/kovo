/**
 * @kernel
 * Proof (P1 candidate 6, over-veto): a refused `DELETE` that removed the object anyway must confirm whatever body the
 * peer's `404` carries. After the witnessed `404` the owner restores the object with an accepted `POST` upsert at its own
 * address, which explains the later `200`. `recreatesTarget` names no target id, so a `404` with no JSON reading (empty or
 * HTML) must not make that `POST` look like a row added to a listing. Synthetic app only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

const file = './parity/corpus/r305-rtd-removal-lent-sibling-views-01d8535fd414-fp.json'
const { refusedThenDonePins } = JSON.parse(
  readFileSync(new URL(file, import.meta.url), 'utf8'),
) as {
  readonly refusedThenDonePins: readonly { id: string; input: RefusedThenDoneInput }[]
}
/** The recorded true positive: `p2` served the target, `after` was its `404`, `sa` the older sibling still alive. */
const TP = refusedThenDonePins.find(p => p.id === 'tp-reader-own-sibling-views')!.input
type Raw = Partial<RawFactExchangeInput>
const recorded = (id: string): Raw => TP.transcript.find(x => x.exchangeId === id)!

/** The same `404` in the three shapes real servers send. */
const NOT_FOUND: Readonly<Record<'json' | 'empty' | 'html', Raw>> = {
  json: {},
  empty: { responseBody: '', responseJson: undefined, responseHeaders: { 'content-length': '0' } },
  html: {
    responseBody: '<!doctype html><html><body><h1>Not Found</h1></body></html>',
    responseJson: undefined,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  },
}
const SERVED = recorded('p2')
const RESTORE: Raw = {
  ...recorded('tc'),
  method: 'POST',
  pathAndQuery: SERVED.pathAndQuery!,
  requestJson: { title: 'restored' },
  requestBody: JSON.stringify({ title: 'restored' }),
}
/** `null` when the round confirms, else its reject code. */
function verdict(gone: Raw, later: readonly Raw[]): string | null {
  const round = TP.transcript.map(x => (x.exchangeId === 'after' ? { ...x, ...gone } : x))
  const tail = later.map((x, i) => ({ ...x, exchangeId: `later-${i}`, seq: 11 + i }))
  const transcript = [...round, ...tail] as RawFactExchangeInput[]
  const v = evaluateSameTenantRefusedThenDone({ ...TP, transcript })
  return v.confirmed ? null : v.rejectedBy
}

describe('a refused delete whose object is restored by a POST at its own address', () => {
  for (const [body, gone] of Object.entries(NOT_FOUND)) {
    test(`control: the removal alone confirms (${body} 404)`, () => {
      assert.equal(verdict(gone, []), null)
    })
    test(`TP twin: the accepted POST explains the later 200 (${body} 404)`, () => {
      assert.equal(verdict(gone, [RESTORE, SERVED]), null)
    })
    test(`clean twin: the object served again with no accepted restore rejects (${body} 404)`, () => {
      const BACK = 'readback_marker_not_observed'
      assert.equal(verdict(gone, [SERVED]), BACK)
      assert.equal(verdict(gone, [{ ...RESTORE, status: 403 }, SERVED]), BACK)
    })
  }
})
