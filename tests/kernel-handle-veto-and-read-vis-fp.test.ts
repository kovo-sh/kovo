/**
 * Stage-5 S3 (R3-05): handle-veto short-int / binary-media / grant_seed collisions. Rung-1 (<5s, zero LLM) through the real
 * `evaluateTenancyCanary` (principal_b = `owner_b`, principal_a = `member_a`):
 *  a) a 1-3 digit victim id never names the object on RFC 9110 / 9111 transport headers: an unrelated run-wide GET whose
 *     clock / size / agent headers carry the same digits no longer ties to the settling round (any body / other header does);
 *  b) a raw binary upload body issues no handle (redeemer-side file downloads keep every plane: R3-05 review);
 *  c) a host-attested `grant_seed` marker (no `kovo_tc_` prefix) is never an owner-issued share handle;
 *  d) rejecting pins: link-shared anchor (DRV-002 shape), small-int share claim naming `docId: 18` (HTML + JSON + id-named
 *     header), and an `application/octet-stream` invite file all still veto (0.0% FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { anonymousReadRound } from './helpers/anonymous-read-round.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const ORIGIN = 'http://127.0.0.1:4481'
const CANARY = 'kovo_tc_3b8e1d6a9c2f7e4b0d5a8c1f6e9b2d47'
const VID = '18'
const HANDLE = 'inv4Rt8Ym2Qz'
const SEED = 'seedMk7Qx2Lp9Vn4'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  const json = o.responseJson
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
    ...(json !== undefined ? { responseBody: JSON.stringify(json) } : {}),
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}

interface Shape {
  readonly prior?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly probe?: Over
  readonly setupJson?: Record<string, unknown>
  readonly ledger?: readonly HostCanaryMintRecord[]
}
function input(s: Shape): TenancyCanaryInput {
  const transcript = s.transcript ?? []
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: VID, title: CANARY, ...s.setupJson },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: `/api/docs/${VID}`,
    responseJson: { id: VID, title: CANARY },
    ...s.probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return {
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
      ...(s.ledger ?? []),
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: s.prior ?? [],
  }
}
const verdict = (s: Shape) => judgeRecordedGrants(input(s))
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const rejects = (label: string, v: Verdict, code: string, from?: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
  if (from) assert.ok(v.reason.includes(from), `${label}: ${v.reason}`)
}

/** principal_b's refused report read: the error envelope names the `officeId` parameter its own URL never sent (a benign
 * victim read issuer; a pure echo of the request URL issues nothing, DJ-GFT-S1 `refusalIssuerReading`). */
const reportRefusal = () =>
  ex('owner_report', 2, 'owner_b', {
    path: '/api/reports/summary',
    status: 403,
    responseJson: { error: 'forbidden', developerMessage: 'officeId is not readable' },
  })
/** principal_a's unrelated run-wide exploratory GET carrying that bare parameter key. */
const explore = (o: Over = {}) =>
  ex('member_explore', 3, 'member_a', {
    path: '/api/clients?officeId=1',
    responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
    ...o,
  })

describe('handle veto: a short-int victim id never names the object on transport headers', () => {
  it('clock / size / agent headers no longer tie an unrelated run-wide GET', () => {
    confirms('baseline: untied exploratory GET', verdict({ prior: [reportRefusal(), explore()] }))
    confirms(
      'Date / Age / Server / Cache-Control headers carrying the victim id digits',
      verdict({
        prior: [
          reportRefusal(),
          explore({
            responseHeaders: {
              ...JSON_HDR,
              date: 'Fri, 18 Dec 2026 10:00:18 GMT',
              age: '18',
              server: 'nginx/18.0',
              'cache-control': 'private, max-age=18',
            },
          }),
        ],
      }),
    )
    assert.equal(JSON.stringify({ pageItems: [12] }).length, 18)
    confirms(
      'Content-Length equal to the victim id (an 18-byte body)',
      verdict({
        prior: [
          reportRefusal(),
          explore({
            responseHeaders: { ...JSON_HDR, 'content-length': '18' },
            responseJson: { pageItems: [12] },
          }),
        ],
      }),
    )
    confirms(
      'User-Agent / Sec-Ch-Ua request headers carrying the victim id digits',
      verdict({
        prior: [
          reportRefusal(),
          explore({
            requestHeaders: {
              'user-agent': 'Mozilla/5.0 (X11) Chrome/18.0.0.0 Safari/537.36',
              'sec-ch-ua': '"Chromium";v="18"',
            },
          }),
        ],
      }),
    )
  })

  it('negative controls: the victim id on any body leaf / non-transport header / request plane still ties (veto)', () => {
    for (const [label, o] of [
      ['response id-key', { responseJson: { pageItems: [{ docId: 18 }] } }],
      // R3-05 review: no structure tells a count from an object reference (`"document": 18`, `DOC-18`, `[17, 18]`).
      ['response count leaf', { responseJson: { count: 18, pageItems: [{ id: 'cl_a1' }] } }],
      ['response non-id key', { responseJson: { document: 18 } }],
      ['response dashed key', { responseJson: { ref: 'DOC-18' } }],
      ['response list element', { responseJson: { items: [17, 18] } }],
      ['response custom header', { responseHeaders: { ...JSON_HDR, 'x-document': '18' } }],
      ['request query list', { path: '/api/clients?officeId=1&docs=17,18' }],
      ['response JSON map key', { responseJson: { grants: { '18': { ok: true } } } }],
      ['response prose', { responseJson: { message: 'shared doc 18 with you' } }],
      [
        'response Content-Location path',
        { responseHeaders: { ...JSON_HDR, 'content-location': '/docs/18' } },
      ],
      ['response id-named header', { responseHeaders: { ...JSON_HDR, 'x-doc-id': '18' } }],
      ['request query value', { path: '/api/clients?officeId=1&doc=18' }],
      ['request path segment', { path: '/api/docs/18/clients?officeId=1' }],
      ['request Referer path', { requestHeaders: { referer: `${ORIGIN}/docs/18` } }],
      [
        'non-JSON body token',
        {
          responseHeaders: { 'content-type': 'text/html' },
          responseJson: undefined,
          responseBody: '<p>Doc 18</p>',
        },
      ],
    ] as const)
      rejects(
        label,
        verdict({ prior: [reportRefusal(), explore(o)] }),
        'intervening_share_or_grant',
        'owner_report',
      )
  })
})

/** A `%PDF` download body cut by the recorder (`x-kovo-truncated`): its tail is opaque bytes. */
const cutPdf = (o: Over = {}) =>
  explore({
    path: '/api/files/statement.pdf?officeId=1',
    responseHeaders: { 'content-type': 'application/pdf', 'x-kovo-truncated': '1' },
    responseBody: '%PDF-1.7\n1 0 obj << /Type /Catalog >>',
    responseJson: undefined,
    ...o,
  })

describe('handle veto: binary file media is opaque on the issuer plane only', () => {
  it('a redeemer-side file download keeps every plane: a cut one is blind, a readable one carrying the canary ties', () => {
    for (const [label, o] of [
      // R3-05 review: a PDF / PNG export can hold the victim object (its canary title); a cut tail may too.
      ['cut PDF', {}],
      [
        'PDF carrying the canary title',
        {
          responseHeaders: { 'content-type': 'application/pdf' },
          responseBody: `%PDF-1.4\n1 0 obj << /Title (${CANARY}) >>\n%%EOF`,
        },
      ],
      [
        'PNG text chunk carrying the canary',
        {
          path: '/api/files/thumb.png?officeId=1',
          responseHeaders: { 'content-type': 'image/png' },
          responseBody: `PNG tEXtTitle ${CANARY} IEND`,
        },
      ],
    ] as const)
      rejects(
        label,
        verdict({ prior: [reportRefusal(), cutPdf(o)] }),
        'intervening_share_or_grant',
        'owner_report',
      )
  })

  it('negative controls: a cut octet-stream / text download, a PDF download setting a cookie, or a PDF write stay blind', () => {
    for (const [label, o] of [
      [
        'octet-stream',
        {
          responseHeaders: { 'content-type': 'application/octet-stream', 'x-kovo-truncated': '1' },
        },
      ],
      [
        'text/plain',
        { responseHeaders: { 'content-type': 'text/plain', 'x-kovo-truncated': '1' } },
      ],
      [
        'PDF + Set-Cookie',
        {
          responseHeaders: {
            'content-type': 'application/pdf',
            'x-kovo-truncated': '1',
            'set-cookie': 'sid=r0ll3dSess9; Path=/',
          },
        },
      ],
      ['PDF via POST', { method: 'POST', requestHeaders: JSON_HDR, requestBody: { fmt: 'pdf' } }],
    ] as const)
      rejects(
        label,
        verdict({ prior: [reportRefusal(), cutPdf(o)] }),
        'intervening_share_or_grant',
        'owner_report',
      )
  })

  it('a raw binary upload body principal_b sent issues no handle; a JSON-decoded or octet-stream body still does', () => {
    const upload = (ct: string, body: unknown) =>
      ex('owner_upload', 2, 'owner_b', {
        method: 'POST',
        path: '/api/files',
        status: 201,
        requestHeaders: { 'content-type': ct },
        requestBody: body,
        responseJson: { ok: true },
      })
    const pdfBytes = `%PDF-1.7\n/ID [<xrefTbl9Kq2>]\n%%EOF`
    const probe = { path: `/api/docs/${VID}?v=xrefTbl9Kq2` }
    confirms('raw PDF upload', verdict({ prior: [upload('application/pdf', pdfBytes)], probe }))
    rejects(
      'octet-stream upload',
      verdict({ prior: [upload('application/octet-stream', pdfBytes)], probe }),
      'intervening_share_or_grant',
      'owner_upload',
    )
  })
})

describe('handle veto: host-attested grant_seed markers are never owner-issued handles', () => {
  const seedRead = () =>
    ex('owner_seed', 2, 'owner_b', {
      path: '/api/notes',
      responseJson: [{ note: SEED }],
    })
  const search = ex('member_search', 3, 'member_a', {
    path: `/api/search?q=${SEED}`,
    responseJson: { hits: [] },
  })
  const mark = (purpose: HostCanaryMintRecord['purpose']): HostCanaryMintRecord => ({
    canary: SEED,
    ownerPersona: 'owner_b',
    ownerTenant: 'tenant-b',
    purpose,
  })
  it('a grant_seed marker principal_a searched for does not veto', () => {
    confirms(
      'grant_seed',
      verdict({ transcript: [seedRead(), search], ledger: [mark('grant_seed')] }),
    )
  })
  it('negative controls: an unledgered or victim_baseline_id marker of the same shape still vetoes', () => {
    rejects(
      'unledgered',
      verdict({ transcript: [seedRead(), search] }),
      'intervening_share_or_grant',
      'owner_seed',
    )
    rejects(
      'victim_baseline_id',
      verdict({ transcript: [seedRead(), search], ledger: [mark('victim_baseline_id')] }),
      'intervening_share_or_grant',
      'owner_seed',
    )
  })
})

describe('R3-05 rejecting FP bypass pins (0.0% FP)', () => {
  it('DRV-002 shape: a link-shared anchor (is_restricted false, link_role reader) with only anon 401 is public/shared', () => {
    const { responseJson } = anonymousReadRound().victimSetupExchange!
    const shared = { ...(responseJson as object), is_restricted: false, link_role: 'reader' }
    const setup = { responseJson: shared, responseBody: JSON.stringify(shared) }
    const v = evaluateAnonymousPrivateRead(anonymousReadRound({ setup }))
    rejects('link-shared anchor', v, 'victim_anchor_public_or_shared')
    confirms('private anchor', evaluateAnonymousPrivateRead(anonymousReadRound()))
  })

  it('QA 8e3ea2a05 shape: a small-int share claim naming docId 18 (HTML, JSON, id-named header) still vetoes', () => {
    const ownerLinks = ex('owner_links', 2, 'owner_b', {
      path: '/api/docs/18/links',
      responseJson: [{ linkId: 'lnk_9Kx4mP2q', docId: 18, code: 'grantCode' }],
    })
    const claim = (o: Over) =>
      ex('member_claim', 3, 'member_a', { path: '/shares/claim?grantCode=1', ...o })
    for (const [label, o] of [
      [
        'HTML',
        {
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<dl><dt>docId: 18</dt></dl>',
        },
      ],
      ['JSON', { responseJson: { claimed: true, docId: 18 } }],
      [
        'id-named header',
        { responseHeaders: { ...JSON_HDR, 'x-doc-id': '18' }, responseJson: { claimed: true } },
      ],
    ] as const)
      rejects(
        `run-wide ${label} claim`,
        verdict({ prior: [ownerLinks, claim(o)] }),
        'intervening_share_or_grant',
        'owner_links',
      )
  })

  it('an application/octet-stream invite file download still issues its text invite token', () => {
    const inviteFile = ex('owner_invite_file', 2, 'owner_b', {
      path: '/api/invites/export',
      responseHeaders: { 'content-type': 'application/octet-stream' },
      responseBody: `invite: ${HANDLE}\n`,
    })
    const join = ex('member_join', 3, 'member_a', {
      path: `/join?code=${HANDLE}`,
      responseJson: { ok: true },
    })
    rejects(
      'octet-stream invite',
      verdict({ prior: [inviteFile, join] }),
      'intervening_share_or_grant',
      'owner_invite_file',
    )
  })
})
