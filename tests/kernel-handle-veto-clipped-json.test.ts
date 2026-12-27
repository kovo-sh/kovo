/**
 * COHORT-B-N1-CLIPPED-JSON-KEYS: a principal_b JSON list response the recorder clipped (28,741 B -> 8,192 B, so `JSON.parse`
 * fails) is read as a strict RFC 8259 prefix by `victimIssuedHandle`: its object KEYS are schema (as in a parsed body) and no
 * longer veto a principal_a request that sends the same field names, while its string VALUES — a real share token mid-list or
 * cut at the end — still veto `intervening_share_or_grant`. Any text that is not a strict truncated prefix (grammar error,
 * trailing text, nesting past the walk bound) is tokenized whole, keys included, exactly as before. Rung-1 (<5s, zero LLM)
 * through the real `evaluateTenancyCanary` entry point (principal_b = `owner_b`, principal_a = `member_a`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const CANARY = 'kovo_tc_5e2a9c7b1d3f8e4a6c0b2d9f7a1e3c58'
const DOC_ID = 'doc_7Hn3pQ8w'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const SHARE = 'sh_secret_987654'
const RECORDER_CLIP_BYTES = 8_192
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer handle-clip-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer handle-clip-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

/** A paged account list (> 28 KB) whose rows carry camel-case schema keys that pass the handle-token floor. */
const row = (n: number, extra: Record<string, unknown> = {}) => ({
  id: n,
  accountNumber: String(n).padStart(9, '0'),
  savingsProductId: 1 + (n % 3),
  savingsProductName: 'Passbook Savings',
  clientId: 100 + n,
  status: { id: 300, code: 'savingsAccountStatusType.active', active: true, closed: false },
  summary: { currency: { code: 'USD', decimalPlaces: 2 }, accountBalance: 1250.5 + n },
  ...extra,
})
const list = (rows: readonly unknown[]): string =>
  JSON.stringify({ totalFilteredRecords: rows.length, pageItems: rows })
const bigList = (mid: Record<string, unknown> = {}): string => {
  const rows = Array.from({ length: 101 }, (_, n) => row(n + 1, n === 4 ? mid : {}))
  const text = list(rows)
  assert.ok(text.length > 28_000, `fixture list is ${text.length} B`)
  return text
}
const clip = (text: string): string => {
  const cut = text.slice(0, RECORDER_CLIP_BYTES)
  assert.throws(() => JSON.parse(cut) as unknown, SyntaxError)
  return cut
}

function ex(
  id: string,
  seq: number,
  persona: keyof typeof PERSONAS | null,
  o: Over,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: p.auth } : {}), ...o.requestHeaders },
  }
}
/** principal_b reads a list whose recorded body is `text` (no parsed JSON: it is clipped or not JSON at all). */
const ownerList = (seq: number, text: string): TenancyCanaryExchange =>
  ex('owner_list', seq, 'owner_b', { path: '/api/savingsaccounts', responseBody: text })
/** principal_a posts a JSON body to an opaque route (200 `{ok:true}`): a redeemer hop. */
const jsonHop = (seq: number, body: Record<string, unknown>): TenancyCanaryExchange =>
  ex('hop', seq, 'member_a', {
    method: 'POST',
    path: '/api/savingsaccounts/applications',
    requestHeaders: JSON_HDR,
    requestBody: body,
    responseJson: { ok: true },
  })

function verdict(transcript: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: [],
  })
}
const confirms = (label: string, t: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(t, probe)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, t: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(t, probe)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.match(v.reason, /victim-issued handle/, label)
}

describe('handle veto: clipped JSON list keys are schema, not issued handles', () => {
  it('keys of a clipped 8,192 B list do not veto matching request keys', () => {
    const cut = clip(bigList())
    confirms('JSON body keys', [
      ownerList(2, cut),
      jsonHop(3, { savingsProductId: 2, clientId: 7 }),
    ])
    confirms('probe query key', [ownerList(2, cut)], {
      path: `${DOC_PATH}?savingsProductName=x&accountNumber=1`,
    })
  })

  it('a key cut at the end of the clipped text is still a key (any cut point inside a key)', () => {
    const text = bigList()
    const keyAt = text.indexOf('"savingsProductName"', 6_000)
    for (const end of [keyAt + 4, keyAt + 19, keyAt + 20]) {
      const cut = text.slice(0, end)
      confirms(`cut at ${end - keyAt}`, [
        ownerList(2, cut),
        jsonHop(3, { savingsProductName: 'x' }),
      ])
    }
  })

  it('control: the same key list served unclipped (parsed JSON) also confirms', () => {
    const rows = Array.from({ length: 3 }, (_, n) => row(n + 1))
    confirms('parsed', [ownerList(2, list(rows)), jsonHop(3, { savingsProductId: 2 })])
  })
})

describe('handle veto: clipped JSON values and non-prefix text still veto fail-closed', () => {
  it('a share token VALUE inside a clipped list vetoes as a value and as a key-only redeemer token', () => {
    const cut = clip(bigList({ shareToken: SHARE }))
    assert.ok(cut.includes(SHARE))
    vetoes('redeemed as a value', [ownerList(2, cut), jsonHop(3, { token: SHARE })])
    vetoes('redeemed as a key', [ownerList(2, cut), jsonHop(3, { [SHARE]: true })])
    vetoes('redeemed in the probe query', [ownerList(2, cut)], { path: `${DOC_PATH}?t=${SHARE}` })
  })

  it('a value cut at the end, an escaped value and a value inside a nested array still veto', () => {
    const text = bigList({ shareToken: SHARE })
    const end = text.indexOf(SHARE) + SHARE.length
    vetoes('value cut before its closing quote', [
      ownerList(2, text.slice(0, end)),
      jsonHop(3, { token: SHARE }),
    ])
    vetoes('value cut after a dangling escape', [
      ownerList(2, `${text.slice(0, end)}\\u00`),
      jsonHop(3, { token: SHARE }),
    ])
    const escaped = `{"pageItems":[{"links":["x","\\u0073h_secret_987654"],"n":1},{"id":2,"accountNum`
    vetoes('JSON-escaped value', [ownerList(2, escaped), jsonHop(3, { token: SHARE })])
  })

  it('text that is not a strict clipped JSON prefix tokenizes whole: its keys still veto', () => {
    const k = { savingsProductId: 2 }
    const cases: Record<string, string> = {
      'missing colon': '{"pageItems":[{"savingsProductId" 2},{"id":3,"accountNum',
      'trailing text after a complete document': '{"pageItems":[{"savingsProductId":2}]} trailing',
      'raw control character inside a string':
        '{"pageItems":[{"savingsProductId":2,"n":"a\tb"},{"id',
      'trailing comma': '{"pageItems":[{"savingsProductId":2,},{"id":3',
      'empty member value': '{"pageItems":[{"savingsProductId":},{"id":3',
      'bad literal': '{"pageItems":[{"savingsProductId":tru,"x":1},{"id":3',
      'leading-zero number': '{"pageItems":[{"savingsProductId":02},{"id":3',
      'nesting past the walk bound': `{"a":[[[[[[[[{"savingsProductId":2}]]]]]]]],"b":[{"id`,
      'plain text': 'savingsProductId: 2\naccountNumber: 000000001\n',
    }
    for (const [label, text] of Object.entries(cases))
      vetoes(label, [ownerList(2, text), jsonHop(3, k)])
  })
})
