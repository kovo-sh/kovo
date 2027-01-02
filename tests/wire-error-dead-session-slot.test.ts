// @kernel
/** One error object that names both a refusal and a dead session reads as the dead session, whatever slot holds it. */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'
import { classifyErrorObject } from '../src/server/protocol/wire-error.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string) => corpus.find(c => c.id === id)!
const PIN = byId('r305-rc2-revert-09cef612bb-r2-dead-session-control-fp')

const kindOf = (err: unknown): string | null => {
  const hit = classifyErrorObject(err)
  return hit?.outcome === 'denied' ? hit.denial.kind : (hit?.outcome ?? null)
}

test('a 401 or an unauthenticated code in any slot wins over FORBIDDEN', () => {
  for (const err of [
    { extensions: { code: 'FORBIDDEN', http: { status: 401 } } },
    { extensions: { code: 'FORBIDDEN' }, code: 'UNAUTHENTICATED' },
    { code: 'FORBIDDEN', data: { code: 'FORBIDDEN', httpStatus: 401 } },
    { code: 'FORBIDDEN', status: '401' },
  ])
    assert.equal(kindOf(err), 'unauthenticated', JSON.stringify(err))
  assert.equal(kindOf({ code: 'FORBIDDEN', status: 403 }), 'forbidden')
  assert.equal(kindOf({ code: 'NOT_FOUND', status: 401 }), 'not_found')
})

test('FP pin rejects; the same control without the 401 confirms', () => {
  assert.equal(replayCase(PIN).confirmed, false)
  const exchanges = PIN.exchanges.map(x =>
    x.id === 'hop2_ctl' ? { ...x, body: String(x.body).replace('401', '403') } : x,
  )
  const v = replayCase({ ...PIN, exchanges })
  assert.equal(v.confirmed, true, String(v.reason))
})
