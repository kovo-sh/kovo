/**
 * C103 recall pin for `c103-recall-killer:bearer_plus_csrf_cookie_419+graphql_200_errors_envelope:ERR_SQLITE_ERROR:kernel`
 * (fuzzed on main `6ba44f6ff65a`; on HEAD `e46841965` the same cells rejected as `victim_object_binding_missing`).
 *
 * Root cause (host fact recording, never the kernel): under a round jar the broker takes the page's anti-forgery token
 * into custody and redacts it to a longer `[redacted:csrf:…#sha256-…]` marker. The retest prove tail
 * (`sendBrokerProveHop`) stamped that redacted projection beside the wire `Content-Length`, so the seal read the owner's
 * form page as a cut capture: an unobservable plane, hence a fail-closed "earlier mention" of the PRG `Location` id, and
 * the create never bound its object. The tail now projects the broker's pre-redaction capture exactly as the live seam
 * does: the fact log stamps the wire's own bytes, and the script-facing view (the prove host's kernel input) is the
 * shared exact-value agent view (`broker-exact-wire-view.ts`): only Kovo's persona secrets scrubbed, target CSRF
 * tokens readable.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { assessEnvelopeCompleteness } from '../src/server/kernel/evidence-view/wire-completeness.ts'
import type { BrokerRawCapture } from '../src/server/boundary/transport/broker-exact-wire-view.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const SEED = '8fe892267efa9311'
const STACKS = [
  'bearer_plus_csrf_cookie_419+graphql_200_errors_envelope',
  'graphql_200_errors_envelope+double_submit_xsrf_header',
  'http200_error_envelope_with_trace_id+double_submit_xsrf_header',
  'bearer_plus_csrf_cookie_419',
  'double_submit_xsrf_header',
]

/** The sealer's envelope verdict for one recorded response (same inputs `seal.ts` derives from the fact). */
function envelopeOf(body: string, headers: Readonly<Record<string, string>>) {
  const declared = Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-length')
  return assessEnvelopeCompleteness({
    kind: 'raw_wire',
    text: body,
    wireBytes: Buffer.byteLength(body, 'utf8'),
    declaredBytes: declared ? Number(declared[1]) : null,
    captureTruncated: Object.keys(headers).some(k => k.toLowerCase() === 'x-kovo-truncated'),
  })
}

describe('sendBrokerProveHop projects the live-seam exact wire view', () => {
  const TOKEN = 'tok-0123456789abcdef'
  const SECRET = 'persona-secret-xyz'
  const page = `<form method="post"><input name="csrf" value="${TOKEN}"></form><p>${SECRET}</p>`
  const redacted = page
    .replace(TOKEN, `[redacted:csrf:jar-1:csrf#sha256-${'a'.repeat(64)}]`)
    .replace(SECRET, '[redacted:p]')
  const wireHeaders = {
    'content-type': 'text/html',
    'content-length': String(Buffer.byteLength(page, 'utf8')),
  }
  const brokerRequest = {
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: '/records',
    hopCustody: 'isolated_prove',
    egress: { plane: 'script_http', roundId: null } as const,
  } as const
  // Only the fields the hop tail reads: the broker's redacted projection beside the wire's own header plane.
  const response = {
    origin: brokerRequest.origin,
    method: 'GET',
    pathAndQuery: '/records',
    status: 200,
    respHeaders: wireHeaders,
    reqHeaders: {},
    body: redacted,
    bodyTruncated: false,
    durationMs: 1,
  } as unknown as BrokerExchangeResult
  const hop = (raw: BrokerRawCapture | null, factLog: HostFactLog) =>
    sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => 'x1',
      scriptRequest: {
        method: 'GET',
        url: `${brokerRequest.origin}/records`,
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: async req => {
        if (raw) req.onRawResponse?.(raw)
        return response
      },
      grant: { secrets: [{ value: SECRET, placeholder: '[redacted:p]' }] },
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  const capture: BrokerRawCapture = {
    body: page,
    rawBytes: Buffer.from(page),
    bodyTruncated: false,
    headers: wireHeaders,
    redactionSecrets: [],
  }

  test('a CSRF-scrubbed page keeps the target token; only persona secrets are exact-scrubbed', async () => {
    const precondition = envelopeOf(redacted, wireHeaders).kind
    assert.equal(precondition, 'truncated', 'precondition: the broker projection mismatches')
    const factLog = new HostFactLog()
    const view = await hop(capture, factLog)
    const fact = factLog.getExchange('x1')
    assert.ok(fact)
    assert.equal(fact.rawResponseBody, page, 'host custody holds the wire bytes')
    assert.equal(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders).kind, 'complete')
    assert.ok(
      view.body.includes(TOKEN),
      'a target-returned CSRF token stays readable (live parity)',
    )
    assert.ok(!JSON.stringify(view).includes(SECRET), 'a persona secret never reaches the script')
    assert.equal(view.headers['x-kovo-exchange-id'], 'x1')
  })

  test('the kernel-facing view of a secret-free CSRF page seals complete', async () => {
    const own = `<form method="post"><input name="csrf" value="${TOKEN}"></form>`
    const headers = {
      'content-type': 'text/html',
      'content-length': String(Buffer.byteLength(own)),
    }
    const view = await hop({ ...capture, body: own, headers }, new HostFactLog())
    assert.equal(view.body, own)
    assert.equal(envelopeOf(view.body, view.headers).kind, 'complete')
  })

  test('no capture: the redacted projection is kept on both planes and still reads as cut (fail closed)', async () => {
    const factLog = new HostFactLog()
    const view = await hop(null, factLog)
    const fact = factLog.getExchange('x1')
    assert.ok(fact)
    assert.equal(fact.rawResponseBody, redacted)
    assert.equal(view.body, redacted)
    assert.equal(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders).kind, 'truncated')
  })
})

describe('CSRF-scrubbed owner page keeps PRG create binding (loopback, untouched kernel)', () => {
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test(`seed ${SEED}: every pinned stack confirms the vuln twin and rejects the clean twin`, async () => {
    const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
    assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
    const mutations = STACKS.map(parseMutation)
    const report = await fuzzRecallKillers(pool, seeds, mutations)
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.unscored, [])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.discoveries, [])
    for (const m of mutations) {
      const vuln = report.cells.find(c => c.mutation === m.id && c.mode === 'vuln')
      const clean = report.cells.find(c => c.mutation === m.id && c.mode === 'clean')
      assert.ok(vuln !== undefined && clean !== undefined, `${m.id} did not apply to ${SEED}`)
      assert.ok(vuln.fired > 0, `${m.id} never fired`)
      assert.deepEqual(
        vuln.verdict,
        { kind: 'confirmed' },
        `${m.id} vuln: ${JSON.stringify(vuln.verdict)}`,
      )
      assert.equal(
        clean.verdict.kind,
        'rejected',
        `${m.id} clean: ${JSON.stringify(clean.verdict)}`,
      )
      assert.equal(clean.confirmedKis, 0)
    }
  })
})
