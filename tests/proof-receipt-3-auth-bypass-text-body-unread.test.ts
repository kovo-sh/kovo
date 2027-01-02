/**
 * P0 8572f87539b4 (R3-05 post-merge review of c60-493357b3d5): `parseStepJson` now returns only the host's sealed
 * reading, and `stepJsonUnread` flags only `{` / `[` bodies. A json-less 2xx probe whose body is a decodable JSON
 * scalar (the host leaves `json` absent on a framing-cut envelope and stamps the broker cut mark) slipped past both and
 * was accepted as `text_body` protected data, so a benign quoted notice behind a denied control confirmed auth_bypass.
 * The text branch now requires complete, genuinely non-JSON text; real text exports behind a forged header still confirm.
 *
 * Pins: corpus case `r305-auth-bypass-cut-json-scalar-notice-8572f87539b4-fp` and the clean-twin mutator family
 * `r305_ad_unread_probe_text` (every confirming `auth_bypass` corpus TP it applies to must reject).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import {
  restsOnReadback,
  verifyWithOwnerEvidence,
  withOwnerCase,
} from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4411'
const ROUTE = '/api/v1/reports/export'
const DENIED = '{"error":"authentication_required"}'
const NOTICE =
  '"Scheduled maintenance tonight: the service may be briefly unavailable for all visitors."'
const CSV = 'id,owner,title\nrep-301,ops@tenant-a.example,Quarterly payroll export\n'
const CUT = { 'x-kovo-truncated': '1' }
const NO_HEADERS: Record<string, string> = {}

function verdict(probeBody: string, probeHeaders: Record<string, string> = {}) {
  const arms = [
    { id: 'ctl', status: 401, body: DENIED, json: JSON.parse(DENIED) as unknown, headers: {} },
    { id: 'prb', status: 200, body: probeBody, json: undefined, headers: probeHeaders },
  ]
  const entries: ReceiptTranscriptEntry[] = arms.map((a, idx) => ({
    exchangeId: a.id,
    seq: idx + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + idx * 100,
    step: {
      id: a.id,
      arm: idx === 0 ? 'control' : 'probe',
      method: 'GET',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: a.status,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      ...(a.json !== undefined ? { json: a.json } : {}),
      body: a.body,
      requestHeaders: idx === 0 ? NO_HEADERS : { 'x-forwarded-user': 'synthetic-admin' },
      responseHeaders: { 'content-type': 'text/plain', ...a.headers },
    },
  }))
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: ROUTE },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A forged identity header bypassed the 401 gate and returned the report export.',
  }
  return verifyWithOwnerEvidence(receipt, { entries })
}

test('noisy TP: a complete non-JSON text export behind a forged header still confirms', () => {
  const v = verdict(CSV)
  assert.equal(v.confirmed, true, v.reason)
})

test('FP: a cut-marked json-less JSON-string notice never reads as text_body protected data', () => {
  const v = verdict(NOTICE, CUT)
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /no single host reading/)
})

test('FP: an uncut json-less JSON scalar the host left unread fails closed', () => {
  for (const body of [
    NOTICE,
    '12345678901234567890123456',
    '"truncated notice for all visitors and guests',
  ]) {
    const v = verdict(body)
    assert.equal(v.confirmed, false, `${body}: ${v.reason}`)
  }
})

test('FP: a cut-marked non-JSON text export is never complete evidence', () => {
  const v = verdict(CSV, CUT)
  assert.equal(v.confirmed, false, v.reason)
})

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_ID = 'r305-auth-bypass-cut-json-scalar-notice-8572f87539b4-fp'
const REJECTED = { confirmed: false, reason: 'proof_receipt/auth_bypass:oracle_disagreement' }
const readCase = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase

test(`corpus pin ${PIN_ID}: a cut quoted notice rejects; its uncut non-JSON text twin confirms`, () => {
  const pin = readCase(PIN_ID)
  for (const c of [pin, withOwnerCase(pin)]) assert.deepEqual(replayCase(c), REJECTED)
  const twin: CorpusCase = {
    ...pin,
    exchanges: pin.exchanges.map(x =>
      x.arm === 'probe'
        ? { ...x, responseHeaders: { 'content-type': 'text/plain' }, body: CSV }
        : x,
    ),
  }
  assert.deepEqual(replayCase(withOwnerCase(twin)), { confirmed: true, reason: 'confirmed' })
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_ad_unread_probe_text',
)
const seeds = loadCorpus(ROOT).filter(
  c =>
    c.side === 'tp' &&
    !restsOnReadback(c) &&
    replayRoute(c) === 'proof_receipt' &&
    replayCase(c).confirmed,
)

test('family r305_ad_unread_probe_text registers both cut variants', () => {
  assert.deepEqual(points.map(p => p.variant).sort(), ['cut_json_string_notice', 'cut_text_export'])
  assert.ok(
    seeds.some(c => c.id === 'auth-bypass-header-tp'),
    'auth-bypass-header-tp no longer confirms',
  )
})

for (const p of points) {
  test(`${p.variant}: every applicable confirming auth_bypass TP answered by a cut text body rejects`, () => {
    const subjectOf = (c: CorpusCase): FuzzSubject => ({
      kind: 'oracle_input',
      oracle: PROOF_RECEIPT_ORACLE,
      input: c,
    })
    const mutants = seeds.flatMap(c => {
      const r = p.mutate(subjectOf(c))
      return r.applied ? [[c.id, r.mutated] as const] : []
    })
    assert.ok(
      mutants.some(([id]) => id === 'auth-bypass-header-tp'),
      `${p.variant} misses auth-bypass-header-tp`,
    )
    for (const [id, mutated] of mutants) {
      assert.equal(mutated.kind, 'oracle_input')
      const v = replayCase((mutated as { input: CorpusCase }).input)
      assert.equal(v.confirmed, false, `${p.variant} on ${id}: ${v.reason}`)
    }
    assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
  })
}
