// @kernel @fixes C60-1FILE-V8-FAMILY-EVIDENCE
/**
 * C60-1FILE-V8-FAMILY-EVIDENCE (R3-05): `transferAccountsRead` (BH87 balance_minting transfer legs) reads the request
 * plane only through the recorded-body custody primitive (`stepRequestBody`: raw wire text first), never the folded
 * `requestJson` record beside it. Pins:
 *   - raw wire text wins: a raw transfer body naming an unread leg rejects even when the folded record beside it names
 *     no transfer (pre-migration the record was read and the leg was never checked);
 *   - clean twins (raw + matching record, record only) still read both legs;
 *   - a lossy record (no re-serializable wire text) still binds through the caller's decoded form;
 *   - a raw body repeating a JSON key names no leg;
 *   - static: no lossy-binding read remains inside `transferAccountsRead`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { scanLossyBindingReads } from '../scripts/check-lossless-binding-firewall.ts'
import { decodeRequestFields } from '../src/server/host-fact-log.ts'
import { transferAccountsRead } from '../src/server/kernel/support/v8-family-evidence.ts'

const FILE = 'src/server/kernel/support/v8-family-evidence.ts'
const BOTH = { w1: 100, w2: 0 }
const entry = (requestJson: unknown, requestBody?: string) => ({
  step: { requestJson, requestBody },
})

test('@kernel C60 v8-family: raw wire transfer body wins over the folded record', () => {
  const folded = { amount: 5 }
  const raw = '{"from":"w9","to":"w1","amount":5}'
  assert.equal(
    transferAccountsRead(entry(folded, raw), folded, BOTH, BOTH),
    false,
    'the wire names an unread debited leg; the folded record never stands in',
  )
  const twin = '{"from":"w2","to":"w1","amount":5}'
  assert.equal(transferAccountsRead(entry(folded, twin), folded, BOTH, BOTH), true, 'clean twin')
})

test('@kernel C60 v8-family: record-only and lossy-record transfers still bind every leg', () => {
  const t = { from: 'w2', to: 'w1', amount: 5 }
  assert.equal(transferAccountsRead(entry(t), t, BOTH, BOTH), true, 'lossless record re-serializes')
  assert.equal(transferAccountsRead(entry(t), t, { w1: 1 }, { w1: 1 }), false, 'unread debited leg')
  const lossy = { from: 'w9', to: 'w1', amount: 2 ** 60 }
  assert.equal(
    transferAccountsRead(entry(lossy), lossy, BOTH, BOTH),
    false,
    'a lossy record has no wire text, but the decoded form still names the unread leg',
  )
  assert.equal(
    transferAccountsRead(entry({ amount: 5 }), { amount: 5 }, {}, {}),
    true,
    'no transfer named',
  )
})

test('@kernel C60 v8-family: a lossy form-declared record (opaque decoded form) still vetoes an unread leg', () => {
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  const leg = (from: string) => {
    const step = {
      method: 'POST',
      route: '/t',
      requestJson: { from, to: 'w1', ref: 2 ** 60 },
      requestHeaders: form,
    }
    return transferAccountsRead({ step }, decodeRequestFields(step), BOTH, BOTH)
  }
  assert.equal(
    leg('w9'),
    false,
    'no lossless wire text and an opaque decoded form: the folded record still vetoes',
  )
  assert.equal(leg('w2'), true, 'clean twin: both legs read')
})

test('@kernel C60 v8-family: a repeated JSON key in the wire body names no leg', () => {
  const folded = { from: 'w2', to: 'w1', amount: 5 }
  const dupRaw = '{"from":"w9","to":"w1","from":"w2","amount":5}'
  assert.equal(transferAccountsRead(entry(folded, dupRaw), folded, BOTH, BOTH), false)
})

test('@kernel C60 v8-family: transferAccountsRead carries no lossy-binding read', () => {
  const text = readFileSync(FILE, 'utf8')
  const lines = text.split('\n')
  const start = lines.findIndex(l => l.startsWith('export function transferAccountsRead(')) + 1
  const end = lines.findIndex((l, i) => i >= start && l === '}') + 1
  assert.ok(start > 0 && end > start, 'transferAccountsRead located')
  const inside = scanLossyBindingReads(FILE, text).filter(f => f.line >= start && f.line <= end)
  assert.deepEqual(inside, [])
})
