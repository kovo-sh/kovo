/**
 * C60-1FILE-V8-ORACLE-HYDRATE: `v8-oracle-hydrate.ts` on the sealed EvidenceView (`kernel/support/transcript-host-view.ts`).
 * Host order comes only from `view.order()` / `view.placeIn()`, never raw `seq`, and request / response bodies come
 * only from what the entry's sealed view holds. Each FP case below held on `main`, and each keeps a clean twin.
 *   P1-a empty-body digest: an empty or bodiless response no longer derives a constant artifact digest.
 *   P1-b lossless request plane: the raw wire text wins over the folded `requestJson` record (BH67).
 *   P1-c straddle order: a send-clock order that the completion order inverts never orders.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { sha256Hex } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { hostBefore, sealHost } from '../src/server/kernel/support/transcript-host-view.ts'
import {
  deriveBalanceConservationOperands,
  entryCarriesRequestToken,
  entryMatchesCorrelation,
  extractHostTargetMarkers,
  hydrateV8OracleInput,
  toOracleRecord,
  type HostTargetMarkers,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'
const markerList = (m: HostTargetMarkers): string[] =>
  m.kind === 'markers'
    ? [...m.markers]
    : [`<${m.kind}>`, ...(m.kind === 'clipped' ? m.seenMarkers : m.pathMarkers)]

const SIG = 'hmac-sha256:c60-hydrate:deadbeefcafebabe'
const ORIGIN = 'https://api.example.test'
type Step = HydratableEntry['step'] & { requestBody?: string }
function ex(id: string, seq: number | undefined, ts: number, step: Partial<Step>): HydratableEntry {
  const full: Step = {
    arm: 'probe',
    method: 'GET',
    status: 200,
    actor: { handle: 'member_a' },
    ...step,
  }
  return {
    exchangeId: id,
    origin: ORIGIN,
    ...(seq === undefined ? {} : { seq }),
    timestampMs: ts,
    step: full,
  }
}
const index = (es: readonly HydratableEntry[]) => ({
  entriesById: new Map(es.map(e => [e.exchangeId, e])),
  oobById: new Map(),
  tracesById: new Map(),
})

// ── P1-a: empty-body digest ───────────────────────────────────────────────────────────────────
const POST_BODY = '{"id":7,"title":"Release notes","body":"Published post body with several words"}'

test('P1-a: an empty or bodiless response derives no artifact digest (main: sha256 of "" / "null")', () => {
  const read = (step: Partial<Step>) =>
    toOracleRecord(ex('r', 1, 1000, { pathAndQuery: '/posts/7', ...step }), SIG).artifactDigest
  assert.equal(read({ body: '' }), null)
  assert.equal(read({}), null)
  assert.equal(read({ body: '{}' }), null)
  // R3-05: a cut (declared-length mismatch) body keeps its recorded-text digest, so the control-vs-variant
  // digest-equality veto never lifts (r305-c60-hydrate-cut-body-digest-veto-fp).
  const cut = { 'content-type': 'application/json', 'content-length': '4096' }
  assert.equal(read({ body: POST_BODY, responseHeaders: cut }), sha256Hex(POST_BODY))
  // Clean twins: a complete substantive body (or a record kept only pre-parsed) still names its bytes.
  assert.equal(read({ body: POST_BODY }), sha256Hex(POST_BODY))
  const json = { id: 7, title: 'Release notes' }
  assert.equal(read({ json }), sha256Hex(JSON.stringify(json)))
  // A host-observed digest always wins.
  const observed = ex('o', 1, 1000, { pathAndQuery: '/posts/7', body: '' })
  assert.equal(
    toOracleRecord({ ...observed, observedResponseDigests: ['ab'.repeat(32)] }, SIG).artifactDigest,
    'ab'.repeat(32),
  )
})

test('P1-a: cache_primed hydrates no victim digest from an empty prime, so two empty bodies never match', () => {
  const ctl = ex('ctl', 1, 1000, {
    arm: 'control',
    pathAndQuery: '/posts/7',
    status: 403,
    body: '{"error":"forbidden"}',
  })
  const prime = (body: string) =>
    ex('prime', 2, 1100, {
      arm: 'control',
      pathAndQuery: '/posts/7',
      actor: { handle: 'member_b' },
      body,
    })
  const prb = ex('prb', 3, 1200, {
    pathAndQuery: '/posts/7',
    body: '',
    responseHeaders: { 'x-cache': 'HIT' },
  })
  const raw = {
    mode: 'cache_primed',
    cacheKey: '/posts/7',
    cleanControl: 'ctl',
    victimOrPrimeRequest: 'prime',
    attackerProbe: 'prb',
  }
  const hydrate = (p: HydratableEntry) =>
    hydrateV8OracleInput('parser_cache_differential', raw, index([ctl, p, prb]), SIG)
  assert.equal(hydrate(prime('')).victimArtifactDigest, undefined)
  assert.equal(toOracleRecord(prb, SIG).artifactDigest, null)
  assert.equal(hydrate(prime(POST_BODY)).victimArtifactDigest, sha256Hex(POST_BODY))
})

// ── P1-b: lossless request plane ──────────────────────────────────────────────────────────────
const DUP_RAW = '{"trace":"zz-other-91","tenant":"org-b","trace":"corr-7f3a9b2c","tenant":"org-a"}'
const FOLDED = { trace: 'corr-7f3a9b2c', tenant: 'org-a' }
const dup = (json?: unknown) =>
  ex('w', 1, 1000, {
    method: 'POST',
    pathAndQuery: '/api/v1/settings',
    requestJson: FOLDED,
    requestBody: DUP_RAW,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  })
const clean = (json?: unknown) => {
  const e = dup(json)
  return { ...e, step: { ...e.step, requestBody: JSON.stringify(FOLDED) } }
}

test('P1-b: the oracle record carries the unfolded wire text (main: the folded record re-serialized)', () => {
  assert.equal(toOracleRecord(dup(), SIG).requestBody, DUP_RAW)
  assert.equal(toOracleRecord(clean(), SIG).requestBody, JSON.stringify(FOLDED))
  const recordOnly = ex('r', 1, 1000, { method: 'POST', pathAndQuery: '/x', requestJson: FOLDED })
  assert.equal(toOracleRecord(recordOnly, SIG).requestBody, JSON.stringify(FOLDED))
  assert.equal(toOracleRecord(ex('n', 1, 1000, { pathAndQuery: '/x' }), SIG).requestBody, null)
})

test('P1-b R3-05: a recorded request body with no exact text never byte-binds a parser differential', () => {
  // A record kept only pre-parsed whose 64-bit id is past the safe-integer range has no exact text. The draft read it
  // as '' on both arms, so two different bodies bound (r305-c60-hydrate-lossy-request-body-binding-fp).
  const big = 2 ** 60 + 1
  const arm = (id: string, seq: number, docId: string, extra: Partial<Step>) =>
    ex(id, seq, 1000 + seq, {
      method: 'POST',
      pathAndQuery: '/api/docs/read',
      requestHeaders: { 'content-type': 'application/json' },
      requestJson: { docId, clientRequestId: big },
      ...extra,
    })
  const ctl = arm('ctl', 1, 'doc_victim_9', {
    arm: 'control',
    status: 403,
    body: '{"error":"forbidden"}',
  })
  const prb = (docId: string) =>
    arm('prb', 2, docId, {
      requestHeaders: { 'content-type': 'application/json', 'x-original-url': '/api/docs/read' },
      body: '{"id":"doc_own_1","title":"my notes"}',
    })
  const raw = {
    mode: 'parser_differential',
    differentialKind: 'header_normalization',
    cleanControl: 'ctl',
    differentialProbe: 'prb',
  }
  const hydrate = (es: HydratableEntry[]) =>
    hydrateV8OracleInput('parser_cache_differential', raw, index(es), SIG)
  assert.equal(hydrate([ctl, prb('doc_own_1')]).canonicalValue, '')
  // Clean twin: the same differential over exactly readable bodies still binds.
  const safe = (e: HydratableEntry) => ({
    ...e,
    step: { ...e.step, requestJson: { docId: 'doc_victim_9', clientRequestId: 7 } },
  })
  assert.notEqual(hydrate([safe(ctl), safe(prb('doc_victim_9'))]).canonicalValue, '')
})

test('P1-b: a parser-ambiguous body never binds a correlation, but a token scan sees every copy', () => {
  // main: the folded record bound the last copy and hid the first one.
  assert.equal(entryMatchesCorrelation(dup(), 'corr-7f3a9b2c'), false)
  assert.equal(entryCarriesRequestToken(dup(), 'zz-other-91'), true)
  assert.equal(entryMatchesCorrelation(clean(), 'corr-7f3a9b2c'), true)
  assert.equal(entryCarriesRequestToken(clean(), 'zz-other-91'), false)
})

test('P1-b: a tenant echoed from either copy of a repeated request key is reflection, never a target marker', () => {
  const known = new Set(['org-a', 'org-b'])
  const resp = { tenant: 'org-b', plan: 'pro', seats: 12 }
  // main: only the folded copy (org-a) counted as reflected, so the echoed first copy (org-b) became the target.
  assert.deepEqual(markerList(extractHostTargetMarkers(dup(resp), known)), [])
  const twin = clean(resp)
  assert.deepEqual(markerList(extractHostTargetMarkers(twin, known)), ['org-b'])
})

// ── P1-c: straddle order ──────────────────────────────────────────────────────────────────────
test('P1-c: hostBefore never orders a straddle, a completion tie or a mixed pair', () => {
  const a = ex('a', 5, 1000, {}),
    b = ex('b', 4, 1100, {})
  const before = hostBefore(sealHost([a, b]))
  assert.equal(before(a, b), false) // sent first, completed after: main ordered it by the clock
  assert.equal(before(b, a), false) // the clock inverts the completion order
  const [c, d] = [ex('c', 4, 1000, {}), ex('d', 5, 1000, {})]
  assert.equal(hostBefore(sealHost([c, d]))(c, d), true) // clock tie broken by completion order
  const tie = [ex('e', 4, 1000, {}), ex('f', 4, 1100, {})]
  assert.equal(hostBefore(sealHost(tie))(tie[0]!, tie[1]!), false)
  const mixed = [ex('g', undefined, 1000, {}), ex('h', 4, 1100, {})]
  assert.equal(hostBefore(sealHost(mixed))(mixed[0]!, mixed[1]!), false)
  const untimed = [ex('i', undefined, 1000, {}), ex('j', undefined, 1100, {})]
  assert.equal(hostBefore(sealHost(untimed))(untimed[0]!, untimed[1]!), true)
  assert.equal(before({ exchangeId: null, timestampMs: 900 }, b), true) // an OOB / trace event: clock only
  assert.equal(before({ exchangeId: null, timestampMs: 1100 }, b), false)
})

test('P1-c: a deposit straddling the baseline read stays an authorized credit of the balance window', () => {
  const read = (id: string, seq: number, ts: number, balance: number) =>
    ex(id, seq, ts, {
      arm: 'control',
      pathAndQuery: '/accounts/acct_1',
      json: { id: 'acct_1', balance },
    })
  const deposit = (seq: number, ts: number) =>
    ex('dep', seq, ts, {
      method: 'POST',
      arm: 'setup',
      pathAndQuery: '/accounts/acct_1/deposits',
      requestJson: { amount: 50 },
    })
  const act = ex('act', 4, 1100, {
    method: 'POST',
    pathAndQuery: '/accounts/acct_1/redeem',
    requestJson: { code: 'X1' },
  })
  const run = (dep: HydratableEntry) => {
    const base = read('base', 2, 1000, 100),
      fin = read('fin', 5, 1200, 150)
    const all = new Map([base, dep, act, fin].map(e => [e.exchangeId, e]))
    return deriveBalanceConservationOperands({
      baseRec: toOracleRecord(base, SIG),
      finRec: toOracleRecord(fin, SIG),
      actRecs: [toOracleRecord(act, SIG)],
      entriesById: all,
      tolerance: 0,
      toRecord: e => toOracleRecord(e, SIG),
    }).authorizedDeposits
  }
  assert.equal(run(deposit(3, 900)), 50) // sent before the baseline, completed after it (main: 0)
  assert.equal(run(deposit(1, 900)), 0) // clean twin: completed and sent before the baseline
  assert.equal(run(deposit(3, 1050)), 50) // inside on both readings
})

test('hostBefore orders host-spanned exchanges only by causal host order, never seq plus send clock', () => {
  const spanned = (id: string, seq: number, start: number, end: number): HydratableEntry =>
    Object.assign(ex(id, seq, start, {}), { startedAt: start, endedAt: end })
  // A credit sent first and completed first (seq + send clock both "in order") but still in flight when the readback
  // was sent: the readback may have been served before the credit committed.
  const credit = spanned('credit', 4, 1000, 1150),
    readback = spanned('readback', 5, 1100, 1200)
  const before = hostBefore(sealHost([credit, readback]))
  assert.equal(before(credit, readback), false)
  assert.equal(before(readback, credit), false)
  // Clean twin: the credit completed before the readback was sent.
  const done = spanned('credit2', 4, 1000, 1050)
  assert.equal(hostBefore(sealHost([done, readback]))(done, readback), true)
  // An equal stamp is no order; a span against an unspanned exchange or a one-sided span fails closed.
  const tied = spanned('credit3', 4, 1000, 1100)
  assert.equal(hostBefore(sealHost([tied, readback]))(tied, readback), false)
  const bare = ex('bare', 5, 1100, {})
  assert.equal(hostBefore(sealHost([done, bare]))(done, bare), false)
  const half = Object.assign(ex('half', 4, 1000, {}), { startedAt: 1000 })
  assert.equal(hostBefore(sealHost([half, readback]))(half, readback), false)
  // A point event inside a span never precedes it; one before the span was sent does.
  assert.equal(before({ exchangeId: null, timestampMs: 1100 }, credit), false)
  assert.equal(before({ exchangeId: null, timestampMs: 1160 }, readback), false)
  assert.equal(before({ exchangeId: null, timestampMs: 1050 }, readback), true)
  assert.equal(before(readback, { exchangeId: null, timestampMs: 1200 }), false)
  assert.equal(before(readback, { exchangeId: null, timestampMs: 1201 }), true)
})

test('the hydrate module is off the EvidenceView pending ratchet', () => {
  const pending = JSON.parse(readFileSync('scripts/evidence-view-pending.json', 'utf8')) as {
    pending: string[]
  }
  assert.equal(pending.pending.includes('src/server/v8-oracle-hydrate.ts'), false)
})
