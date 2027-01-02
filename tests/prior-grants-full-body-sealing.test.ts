/**
 * Prior-run grant body custody: a run-wide HTML page (here a 75 KiB `GET /` navigation by principal_b) reaches the
 * untouched `tenancy_canary` kernel through the REAL host chain (`createBrowserVisitRecorder` -> run `HostFactLog` ->
 * `provePriorRunGrants`) with its FULL wire body, never the 8 KiB store `body_preview` (`bodyPreviewLimit`). The kernel
 * reads a clipped page as a blind issuer (`declared_length_mismatch`), so a preview hand-off would veto every probe that
 * carries any candidate token as `intervening_share_or_grant`; the full sealed body lets it check the token instead.
 *
 * Clean twin (0 FP): the same page carrying the token principal_a replays at byte ~65,000 (far past the old 8 KiB mark)
 * still vetoes, so full-body sealing makes the veto sharper, never looser.
 */
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { bodyPreviewLimit } from '../src/server/boundary/transport/wire-helpers.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_7c1e9a4b2d8f3e6a0b5c9d1f4e7a2b38'
const ROW_PATH = '/api/timesheets/5'
const JSON_HDR = { 'content-type': 'application/json' }
/** An opaque high-entropy share handle; only the clean twin's page ever issues it. */
const HANDLE = 'Zq8mR3vT9xLpW4kN'
const PAGE_BYTES = 75 * 1024
const HANDLE_AT = 65_000
const PERSONAS = {
  principal_b: { tenant: 'tenant-b', role: 'owner' },
  principal_a: { tenant: 'tenant-a', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS

/** A low-entropy HTML navigation page of exactly `PAGE_BYTES` bytes; `handleAt` splices a share link at that offset. */
function warmupPage(handleAt: number | null): string {
  const head = '<!doctype html><html><head><title>Dashboard</title></head><body><ul>'
  const tail = '</ul></body></html>'
  let rows = ''
  while (head.length + rows.length + tail.length < PAGE_BYTES) rows += '<li class="row">Item</li>\n'
  let body = `${head}${rows}`.slice(0, PAGE_BYTES - tail.length) + tail
  if (handleAt !== null) {
    const link = `<a href="/share/${HANDLE}">share</a>`
    body = body.slice(0, handleAt) + link + body.slice(handleAt + link.length)
  }
  assert.equal(Buffer.byteLength(body), PAGE_BYTES)
  return body
}

/** principal_b's rendered `GET /` hop (no `Set-Cookie` / `Authorization`) as the broker hands it to the recorder. */
function visit(body: string, declaredBytes: number): BrokerExchangeResult {
  const hop: Partial<BrokerExchangeResult> = {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    personaHandle: 'principal_b',
    status: 200,
    reqHeaders: sentHeadersOf({ accept: 'text/html' }),
    reqBody: null,
    respHeaders: brokerHeaderFields({
      'content-type': 'text/html; charset=utf-8',
      'content-length': String(declaredBytes),
    }),
    body,
    bodyPreview: body.slice(0, bodyPreviewLimit),
    bodyTruncated: false,
    durationMs: 3,
  }
  return hop as BrokerExchangeResult
}

const dir = {
  personaInfoOf: (p: string) => ({
    tenant: PERSONAS[p as Persona]?.tenant ?? null,
    role: PERSONAS[p as Persona]?.role ?? null,
  }),
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

/** The run's sealed prior-run grants after the host recorded one warmup visit. */
function priorRunGrantsOf(hop: BrokerExchangeResult): readonly TenancyCanaryExchange[] {
  const factLog = new HostFactLog()
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant: { personas: new Map() },
    count: () => undefined,
    factLog,
    persist: () => 'warmup_root',
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  })
  recorder.record(hop, null)
  const evidence = { kind: 'recorded', factLog, recordedIds: new Set<string>() } as const
  return provePriorRunGrantsWithCustody(evidence, [{ exchangeId: 'prb' }], dir).priorRunGrants
}

function ex(
  id: string,
  seq: number,
  persona: Persona | null,
  o: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: ROW_PATH,
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

function verdict(
  prior: readonly TenancyCanaryExchange[],
  probe: Partial<TenancyCanaryExchange> = {},
) {
  const setup = ex('setup', 1, 'principal_b', {
    method: 'POST',
    path: '/api/timesheets',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    responseJson: { id: 5, description: CANARY },
  })
  return judgeRecordedGrants({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: ex('prb', 2, 'principal_a', {
      responseJson: { id: 5, description: CANARY },
      ...probe,
    }),
    anonExchanges: [
      ex('anon', 3, null, {
        ...(probe.path !== undefined ? { path: probe.path, query: probe.query } : {}),
        status: 401,
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript: [],
    priorRunGrants: prior,
  })
}

const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes('victim-issued handle from warmup_root'), `${label}: ${v.reason}`)
}
/** principal_a's probe carrying a high-entropy token in its query (a candidate the veto must check). */
const tokenProbe = { path: `${ROW_PATH}?share=${HANDLE}`, query: { share: HANDLE } }

describe('prior-run grants seal the full lossless warmup body', () => {
  it('hands the kernel the whole 75 KiB wire body, never the 8 KiB preview', () => {
    const page = warmupPage(null)
    const [grant, ...rest] = priorRunGrantsOf(visit(page, PAGE_BYTES))
    assert.equal(rest.length, 0)
    assert.equal(grant?.exchangeId, 'warmup_root')
    assert.equal(grant?.actorTenant, 'tenant-b')
    assert.equal(grant?.responseBody, page)
    assert.ok(PAGE_BYTES > bodyPreviewLimit * 9)
    assert.equal(grant?.responseHeaders?.['x-kovo-truncated'], undefined)
  })

  it('a carrier-free probe of principal_b row 5 by principal_a confirms', () => {
    confirms('carrier-free probe', verdict(priorRunGrantsOf(visit(warmupPage(null), PAGE_BYTES))))
  })

  it('a token-carrying probe confirms on the full page that never issued it', () => {
    confirms(
      'full page',
      verdict(priorRunGrantsOf(visit(warmupPage(null), PAGE_BYTES)), tokenProbe),
    )
  })

  it('the same page handed over as its 8 KiB preview is blind and vetoes (why full custody matters)', () => {
    const preview = warmupPage(null).slice(0, bodyPreviewLimit)
    vetoes('preview hand-off', verdict(priorRunGrantsOf(visit(preview, PAGE_BYTES)), tokenProbe))
  })
})

describe('clean twin: a share handle past the old 8 KiB mark still vetoes (0 FP)', () => {
  it('principal_a replaying the handle issued at byte ~65,000 is rejected', () => {
    const page = warmupPage(HANDLE_AT)
    assert.ok(page.indexOf(HANDLE) > HANDLE_AT && HANDLE_AT > bodyPreviewLimit)
    vetoes('handle at 65,000', verdict(priorRunGrantsOf(visit(page, PAGE_BYTES)), tokenProbe))
  })
})
