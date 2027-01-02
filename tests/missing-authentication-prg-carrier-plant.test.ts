/**
 * Missing-authentication PRG witness: a write whose request body is kept only in the host carrier (no `requestBody` /
 * `requestJson` on the step, e.g. a fact whose `rawRequestBody` stayed null because the carrier header block did not
 * match) is an unreadable request plane. It may have planted the probe's canary, so the PRG persistence witness must
 * fail closed (`not_persisted`) rather than read it as an empty body and credit the control's write to the probe.
 * Clean twin: a carrier holding only the request line (provably bodyless) keeps the TP.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import {
  prgPersistenceWitness,
  type PrgTarget,
} from '../src/server/kernel/causal/anon-read-entitlement.ts'

const ORIGIN = 'https://crm.example.invalid'
const LIST = '/contacts/'
const TARGET: PrgTarget = { origin: ORIGIN, pathname: LIST, search: '' }
const CANARY = 'kovo_tc_5b8e1d358474173qzk7wvx'
const HEADERS = { 'content-type': 'application/x-www-form-urlencoded' }

const entry = (
  id: string,
  arm: ImpactStep['arm'],
  handle: string | null,
  patch: Partial<Omit<ImpactStep, 'id' | 'arm' | 'actor'>>,
  carrierText?: string,
): ReceiptTranscriptEntry => ({
  exchangeId: id,
  origin: ORIGIN,
  ...(carrierText === undefined ? {} : { carrierText }),
  step: {
    id,
    arm,
    method: 'POST',
    pathAndQuery: '/contacts/new',
    status: 302,
    responseHeaders: { location: LIST },
    actor: {
      handle,
      role: null,
      tenant: null,
      sameSite: null,
      auth: handle ? 'cookie' : 'unknown',
    },
    ...patch,
  } as ImpactStep,
})
const read = (id: string, body: string) =>
  entry(id, 'setup', 'alice', {
    method: 'GET',
    pathAndQuery: LIST,
    status: 200,
    body,
    responseHeaders: {},
  })

const probe = entry('prb', 'probe', null, {
  requestBody: `name=Ada&note=${CANARY}`,
  requestHeaders: HEADERS,
})
/** Authenticated control: same canary, body only in the carrier (the step lost it on a header-block mismatch). */
const carrierControl = (carrierText: string) =>
  entry('ctl', 'control', 'alice', { requestHeaders: HEADERS }, carrierText)

function witness(control: ReceiptTranscriptEntry) {
  const entries = [
    read('before', '<ul><li>Grace</li></ul>'),
    probe,
    control,
    read('after', `<ul><li>Grace</li><li>Ada ${CANARY}</li></ul>`),
  ]
  return prgPersistenceWitness(entries, probe, TARGET, () => true, [])
}

describe('missing-authentication PRG witness: carrier-only request bodies', () => {
  test('a control whose body is kept only in the carrier may have planted the canary -> not persisted', () => {
    const carrier = `POST /contacts/new\nContent-Type: application/x-www-form-urlencoded\n\nname=Ada&note=${CANARY}`
    assert.equal(witness(carrierControl(carrier)).kind, 'not_persisted')
  })

  test('clean twin: a provably bodyless carrier (request line only) keeps the TP', () => {
    assert.equal(witness(carrierControl('POST /contacts/new')).kind, 'persisted')
  })
})
