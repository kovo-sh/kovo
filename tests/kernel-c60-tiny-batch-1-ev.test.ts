/**
 * @kernel C60-TINY-BATCH-1-TENANCY-SUPPORT: `tenancy-control-audience.ts` and `support/resource-identity.ts` read
 * request / response bodies only through seal custody (never raw `requestJson` / `requestBody` / `responseBody`):
 *   - an outsider listing cut before its declared `Content-Length` is unobservable through the sealed view: it may have
 *     served the victim canary, so a third tenant's denial can no longer scope the collection audience;
 *   - the complete outsider listing that omits the victim row (clean twin) still lets that denial scope it;
 *   - `exactReadKey` decides "no recorded body" with the seal's transcript-body reading (`stepRequestBody`): raw text
 *     first, a past-2^53 record unbound, a `null` record no record.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { exactReadKey } from '../src/server/kernel/support/resource-identity.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
const PIN = 'r305-c60-tiny-batch-1-outsider-cut-listing-fp'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  personas: Persona[]
  exchanges: CorpusEx[]
}

const pin = (): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${PIN}.json`), 'utf8')) as CorpusCase

function verdict(c: CorpusCase) {
  const xs = c.exchanges.map((ex, i): TenancyCanaryExchange => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    let json: unknown
    try {
      json = JSON.parse(ex.body)
    } catch {
      json = undefined // a cut body has no decoded record
    }
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const byId = new Map(xs.map(x => [x.exchangeId, x]))
  const anchor = byId.get('entitled')!
  const canary = CANARY_RE.exec(anchor.responseBody ?? '')![0]
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: byId.get('prb')!,
    anonExchanges: [byId.get('denied')!],
    controlExchanges: [byId.get('third')!, byId.get('outsider')!],
    transcript: xs.filter(x => x.exchangeId !== 'entitled' && x.exchangeId !== 'prb'),
    priorRunGrants: [],
  })
}

/** The outsider's listing replaced by `body` with an exact `Content-Length`. */
function withOutsiderBody(c: CorpusCase, body: string): CorpusCase {
  const headers = {
    'content-type': 'application/json',
    'content-length': String(Buffer.byteLength(body, 'utf8')),
  }
  return {
    ...c,
    exchanges: c.exchanges.map(ex =>
      ex.id === 'outsider' ? { ...ex, body, responseHeaders: headers } : ex,
    ),
  }
}

test('collection audience: an outsider listing cut inside the canary record vetoes the third-tenant scope', () => {
  const c = pin()
  const outsider = c.exchanges.find(ex => ex.id === 'outsider')!
  assert.ok(!CANARY_RE.test(outsider.body), 'the clipped prefix never shows the canary')
  assert.ok(Number(outsider.responseHeaders['content-length']) > Buffer.byteLength(outsider.body))
  const v = verdict(c)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('collection audience clean twin: the complete outsider listing without the victim row lets the 403 scope it (now an open policy, Tier 2)', () => {
  const c = pin()
  const outsider = c.exchanges.find(ex => ex.id === 'outsider')!
  const ownRows = outsider.body.slice(0, outsider.body.indexOf(',{"id":"usr_a1"')) + ']'
  const v = verdict(withOutsiderBody(c, ownRows))
  assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
})

test('collection audience: the complete outsider listing WITH the canary still vetoes (B10a)', () => {
  const c = pin()
  const full = c.exchanges.find(ex => ex.id === 'prb')!.body
  const v = verdict(withOutsiderBody(c, full))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

const parseNone = () => null
const readKey = (exchangeId: string, step: Record<string, unknown>) =>
  exactReadKey(
    {
      exchangeId,
      step: {
        method: 'GET',
        route: '/w',
        pathAndQuery: '/w?id=A',
        actor: { handle: 'a' },
        ...step,
      },
    },
    parseNone,
  )

test('readback key: a step with no recorded body and no carrier keys as bodyless for both twins', () => {
  assert.equal(readKey('a', {}), readKey('b', {}))
  assert.equal(readKey('a', { requestJson: '' }), readKey('b', {}))
  assert.equal(readKey('a', { requestBody: '' }), readKey('b', {}))
})

test('readback key: raw request text wins over the pre-parsed record (seal custody reading)', () => {
  // The wire carried no body; the record beside the empty raw text is not the wire.
  assert.equal(readKey('a', { requestBody: '', requestJson: { id: 'B' } }), readKey('b', {}))
  // A recorded raw body without a recoverable carrier never keys as bodyless or matches its twin.
  assert.notEqual(readKey('a', { requestBody: '{"id":"A"}' }), readKey('b', {}))
  assert.notEqual(
    readKey('a', { requestBody: '{"id":"A"}' }),
    readKey('b', { requestBody: '{"id":"A"}' }),
  )
})

test('readback key: a record past 2^53 or a decoded-only object never binds; a null record is no record', () => {
  const big = { requestJson: { id: 2 ** 53 + 2 } }
  assert.notEqual(readKey('a', big), readKey('b', big))
  assert.notEqual(readKey('a', big), readKey('b', {}))
  assert.notEqual(readKey('a', { requestJson: { id: 'A' } }), readKey('b', {}))
  assert.equal(readKey('a', { requestJson: null }), readKey('b', {}))
})
