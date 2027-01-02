/**
 * @kernel
 * pmr-f64125931588: a nested stub scan that hit the kernel walk ceiling is unread, never proven substance, so the job /
 * handle stub veto holds. Substance seen before the ceiling, or a complete nested scan, still lifts the veto.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { isJobOrHandleStub } from '../src/server/kernel/oracles/family-2.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

const PAST = KERNEL_JSON_WALK_MAX_NODES + 1
const ids = (n: number): string[] => Array.from({ length: n }, (_, i) => `k${i.toString(36)}`)
const nest = (v: unknown, n: number): unknown => (n === 0 ? v : { a: nest(v, n - 1) })
const tail = { id: 'job_7f3a', status: 'queued' }
const stub = (json: unknown): boolean =>
  isJobOrHandleStub(json, JSON.stringify(json), 200, 'GET', '/api/v1/ledger/export')

test('a clipped nested scan holds the stub veto at either ceiling and any nesting level', () => {
  assert.equal(stub({ ok: true, job: { accountIds: ids(3), ...tail } }), true, 'complete stub')
  assert.equal(stub({ ok: true, job: { accountIds: ids(PAST), ...tail } }), true, 'node ceiling')
  assert.equal(
    stub({ ok: true, run: { job: { accountIds: ids(PAST), ...tail } } }),
    true,
    'node ceiling two scans deep',
  )
  const deep = nest({ x: 'k1' }, KERNEL_JSON_WALK_MAX_DEPTH)
  assert.equal(stub({ ok: true, job: { ref: 'k0', deep, ...tail } }), true, 'depth ceiling')
})

test('substance seen before the ceiling, or in a complete nested scan, still lifts the veto', () => {
  const note = 'annual service plan'
  assert.equal(stub({ ok: true, job: { note, accountIds: ids(PAST), ...tail } }), false)
  assert.equal(stub({ ok: true, account: { accountIds: ids(3) } }), false)
})

interface PinExchange {
  id: string
  arm: 'control' | 'probe'
  method: string
  pathAndQuery: string
  status: number
  body: string
  requestHeaders?: Record<string, string>
  responseHeaders: Record<string, string>
}
const pin = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-auth-bypass-clipped-nested-job-ack-f64125931588-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { exchanges: PinExchange[]; proofReceipt: { targetPathAndQuery: string } }

function verdict(probeBody: (recorded: string) => string, verify = verifyReceipt) {
  const origin = 'http://127.0.0.1:4410'
  const entries = pin.exchanges.map((x, i): ReceiptTranscriptEntry => {
    const body = x.arm === 'probe' ? probeBody(x.body) : x.body
    return {
      exchangeId: x.id,
      origin,
      step: {
        ...x,
        body,
        json: JSON.parse(body) as unknown,
        requestHeaders: x.requestHeaders ?? {},
        actor: { handle: null, role: null, tenant: null, auth: 'anonymous' },
        startedAt: 1000 * i,
        endedAt: 1000 * i + 10,
      } as unknown as ReceiptTranscriptEntry['step'],
    }
  })
  const receipt = {
    vulnClass: 'auth_bypass',
    target: { origin, method: 'GET', pathAndQuery: pin.proofReceipt.targetPathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'forged identity header passed the gate',
  } as unknown as ProofReceipt
  return verify(receipt, { entries })
}

test('auth_bypass rejects a clipped queued-job ack and confirms the same body with an owner’s value first', () => {
  const fp = verdict(body => body)
  assert.equal(fp.confirmed, false, fp.reason)
  assert.match(fp.reason, /no host canary, owner-seeded value/)
  const tp = verdict(
    body => body.replace('"job":{', '"job":{"accountOwner":"Ada Example","balanceCents":482210,'),
    (receipt, transcript) =>
      verifyWithOwnerEvidence(receipt as ProofReceipt, transcript as ReceiptTranscript),
  )
  assert.equal(tp.confirmed, true, tp.reason)
})
