/**
 * C60-1FILE-HANDLE-VETO: `victimIssuedHandle` reads request / response bodies and timeline order only through a sealed
 * EvidenceView. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point (principal_b = `owner_b`,
 * principal_a = `member_a`). Every rejecting case confirms on the pre-C60 veto and has a clean twin that confirms on both:
 *   - a principal_b response cut before its declared `Content-Length` is unobserved: it may have issued any handle (veto);
 *   - same-timeline order is host order: a redeemer hop that only completed before the issuer (raw seq) but overlapped it
 *     in host stamps may have redeemed its handle (veto);
 *   - an issuer that provably started after the probe completed is never an issuer for it (no veto);
 *   - an exchange the seal cannot admit (no response status) is read through a seal of that record alone (status
 *     unobserved): recorded bodies are read whole (R3-05 review), an undecoded request body is blind (veto).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4462'
const CANARY = 'kovo_tc_3c8e1a7f5b2d9e4c6a0f8b1d3e7a5c92'
const DOC_ID = 'doc_5Rk2mW9q'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const CODE = 'inv7Qx2LpK4m'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer c60-hv-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer c60-hv-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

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
/** principal_b exports its roster as plain text (`body`), declaring `declared` bytes. */
const roster = (seq: number, body: string, declared: number, o: Over = {}) =>
  ex('owner_roster', seq, 'owner_b', {
    path: '/api/workspace/roster/export',
    responseHeaders: { 'content-type': 'text/plain', 'content-length': String(declared) },
    responseBody: body,
    ...o,
  })
/** principal_b reads a workspace summary whose JSON response issues `CODE` (an opaque reference, no grant shape). */
const invite = (seq: number, o: Over = {}) =>
  ex('owner_invite', seq, 'owner_b', {
    path: '/api/workspace/summary',
    responseJson: { ref: CODE },
    ...o,
  })
/** principal_a submits `code` to an opaque join route (200): a redeemer hop. */
const join = (seq: number, code: string, o: Over = {}) =>
  ex('join', seq, 'member_a', {
    method: 'POST',
    path: '/api/session/links',
    requestHeaders: JSON_HDR,
    requestBody: { code },
    responseJson: { ok: true },
    ...o,
  })
const bytes = (s: string): number => Buffer.byteLength(s, 'utf8')

/** `stamps`: host `[sentOrder, doneOrder]` per exchange id (every exchange stamped, or none). */
function verdict(
  transcript: readonly TenancyCanaryExchange[],
  stamps?: Readonly<Record<string, readonly [number, number]>>,
  probeSeq = 2 + transcript.length,
  probe: Over = {},
) {
  const stamp = (e: TenancyCanaryExchange): TenancyCanaryExchange => {
    const s = stamps?.[e.exchangeId]
    return s ? { ...e, sentOrder: s[0], doneOrder: s[1] } : e
  }
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const prb = ex('prb', probeSeq, 'member_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', probeSeq + 1, null, {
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
    victimSetupExchange: stamp(setup),
    probeExchange: stamp(prb),
    anonExchanges: [stamp(anon)],
    transcript: transcript.map(stamp),
    priorRunGrants: [],
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.match(v.reason, /victim-issued handle/, label)
}

describe('C60 handle veto: bodies come only from the sealed view', () => {
  const head = 'workspace roster export\nmember: owner (tenant-b)\n'
  const full = `${head}pending invite: ${CODE}\n`

  it('a principal_b response cut before its declared length may have issued the redeemed handle', () => {
    // The code sits in the cut tail: the pre-C60 veto tokenized the clipped prefix only and confirmed.
    vetoes('cut roster', verdict([roster(2, head, bytes(full)), join(3, CODE)]))
  })

  it('clean twin: the complete roster without the code leaves the redeemed code the prober own', () => {
    confirms('complete roster', verdict([roster(2, head, bytes(head)), join(3, CODE)]))
  })

  it('a complete roster that issued the code still vetoes (the readable plane is unchanged)', () => {
    vetoes('complete roster with code', verdict([roster(2, full, bytes(full)), join(3, CODE)]))
  })

  it('a cut JSON envelope whose captured prefix still parses is blind (R3-05 review)', () => {
    const line = '{"member":"owner"}\n'
    const feed = (declared: number) =>
      roster(2, line, declared, {
        responseHeaders: { 'content-type': 'application/json', 'content-length': String(declared) },
      })
    vetoes(
      'cut json prefix',
      verdict([feed(bytes(`${line}{"invite":"${CODE}"}\n`)), join(3, CODE)]),
    )
    confirms('complete json', verdict([feed(bytes(line)), join(3, CODE)]))
  })

  it('a cut stored-file download is blind: its unseen tail may mint any handle (QA c60-42b6b6753b)', () => {
    const pdf = roster(2, '%PDF-1.7 cut', 4096, {
      responseHeaders: { 'content-type': 'application/pdf', 'content-length': '4096' },
    })
    vetoes('cut pdf', verdict([pdf, join(3, CODE)]))
  })
})

describe('C60 handle veto: same-timeline order is sealed host order', () => {
  it('a redeemer hop that overlapped the issuer in host order may have redeemed its handle', () => {
    // Raw completion order: join (seq 2) before the invite (seq 3), so the pre-C60 rule exempted the hop. Host stamps show
    // the invite was sent first and was still in flight when the hop was sent and completed: not provably before it.
    const v = verdict([join(2, CODE), invite(3)], {
      setup: [10, 11],
      owner_invite: [20, 50],
      join: [30, 40],
      prb: [60, 61],
      anon: [70, 71],
    })
    vetoes('straddling issuer', v)
  })

  it('clean twin: a hop that completed before the issuer was sent cannot have redeemed it', () => {
    const v = verdict([join(2, CODE), invite(3)], {
      setup: [10, 11],
      join: [20, 30],
      owner_invite: [40, 50],
      prb: [60, 61],
      anon: [70, 71],
    })
    confirms('hop before issuer', v)
  })

  it('an issuer sent after the probe completed is no issuer for it, and one before it still is', () => {
    // The probe itself carries the code (a header value): only an issuer that may precede it can have handed it over.
    const carry = { requestHeaders: { 'x-join-code': CODE } }
    const order = {
      setup: [10, 11],
      prb: [20, 30],
      anon: [40, 41],
      owner_invite: [50, 60],
    } as const
    confirms('issuer after probe', verdict([invite(4)], order, 2, carry))
    vetoes('issuer before probe', verdict([invite(2)], undefined, 3, carry))
  })
})

describe('C60 handle veto: an exchange the seal cannot admit (no response status)', () => {
  const opaque = (o: Over) =>
    join(3, '', {
      requestHeaders: { 'content-type': 'text/plain' },
      requestBody: 'ref unrelated9Zk',
      ...o,
    })

  it('as a redeemer hop its decoded args are judged on what they carry', () => {
    vetoes(
      'statusless hop, issued code',
      verdict([invite(2), join(3, CODE, { status: undefined })]),
    )
    confirms(
      'statusless hop, unrelated value',
      verdict([invite(2), join(3, 'unrelated9Zk', { status: undefined })]),
    )
  })

  it('as a redeemer hop a repeated JSON key is never folded to one value (R3-05 review: fails closed)', () => {
    const dup = (first: string, last: string) =>
      join(3, '', { status: undefined, requestBody: `{"code":"${first}","code":"${last}"}` })
    vetoes('statusless hop, shadowed issued code', verdict([invite(2), dup(CODE, 'benign0Zq9x')]))
    // A repeated-key body has no decoded plane (`json_duplicate_key`): the hop is blind
    // and vetoes even when neither repeated value is the issued code.
    vetoes(
      'statusless hop, repeated unrelated values',
      verdict([invite(2), dup('other1Yk8w', 'benign0Zq9x')]),
    )
  })

  it('as a redeemer hop an undecoded body is blind and vetoes', () => {
    vetoes('statusless opaque hop', verdict([invite(2), opaque({ status: undefined })]))
  })

  it('clean twin: the same opaque hop answered (sealed) is read from the wire and does not veto', () => {
    confirms('answered opaque hop', verdict([invite(2), opaque({})]))
  })

  it('as a principal_b hop with decoded args it has an absent response envelope and issues only what it shows', () => {
    const dial = ex('owner_dial', 2, 'owner_b', {
      method: 'POST',
      path: '/api/realtime/dial',
      status: undefined,
      requestHeaders: JSON_HDR,
      requestBody: { channel: 'notes' },
    })
    confirms('statusless owner hop', verdict([dial, join(3, CODE)]))
  })

  it('as a principal_b hop a recorded text body is still read (R3-05 review: never folded to empty)', () => {
    const sheet = (body: string, o: Over = {}) =>
      roster(2, body, bytes(body), { status: undefined, ...o })
    vetoes(
      'statusless owner text issuer',
      verdict([sheet(`invite code: ${CODE}\n`), join(3, CODE)]),
    )
    vetoes(
      'statusless cut owner text',
      verdict([roster(2, 'invite code:', 40, { status: undefined }), join(3, CODE)]),
    )
    confirms('statusless owner text, no code', verdict([sheet('roster: owner\n'), join(3, CODE)]))
  })
})
