/**
 * FIX-C10V17-P0-4A-HANDLE-VETO-ENTROPY-AND-KIS (R3-05). Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary`
 * (principal_b = `owner_b`, principal_a = `member_a`) and the real KIS persist path:
 *  a) a 1-2 digit victim id no longer makes an unrelated response "point at" the victim object;
 *  b) an untied run-wide exploratory safe read carrying only a bare identifier-shaped KEY a victim read displayed
 *     (`officeId=`) no longer poisons a fresh-object proof whose probe carries no principal_b handle;
 *  c) a real high-entropy principal_b-issued handle the prober redeems (Set-Cookie session change, capability URL, the
 *     settling probe itself, or a share link answering with the victim object) still vetoes fail-closed;
 *  d) no body is ever elided, not even an already-`x-kovo-truncated` prior-run-only one: a > 4 MiB inline capsule
 *     persists through `kis-cas/v3` content addressing and hydrates deep-equal.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  captureTenancyCanarySnapshot,
  type KisStoreLike,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4481'
const CANARY = 'kovo_tc_3b8e1d6a9c2f7e4b0d5a8c1f6e9b2d47'
const DOC_ID = 'doc_7Wq3nK5x'
const HANDLE = 'inv4Rt8Ym2Qz'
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

function input(
  prior: readonly TenancyCanaryExchange[],
  transcript: readonly TenancyCanaryExchange[] = [],
  probe: Over = {},
  docId = DOC_ID,
): TenancyCanaryInput {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: docId, title: CANARY },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: `/api/docs/${docId}`,
    responseJson: { id: docId, title: CANARY },
    ...probe,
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
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: prior,
  }
}
const verdict = (...args: Parameters<typeof input>) => judgeRecordedTenancy(input(...args))
type Verdict = ReturnType<typeof verdict>
const notHandleVetoed = (label: string, v: Verdict) =>
  assert.notEqual(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: Verdict, from: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(from), `${label}: ${v.reason}`)
}

/** principal_b's dashboard: an HTML shell loading the shared i18n catalog by a versioned URL. */
const dashboard = () =>
  ex('owner_dash', 2, 'owner_b', {
    path: '/dashboard',
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody:
      '<html><script src="/jsi18n/?v=b7e2c9a4"></script><script>catalogInit(pluralIdx)</script></html>',
  })
/** principal_a loads the same catalog: JS full of small integers (`18`) and the dashboard's own identifiers. */
const catalog = (id = 'member_i18n', seq = 3) =>
  ex(id, seq, 'member_a', {
    path: '/jsi18n/?v=b7e2c9a4',
    responseHeaders: { 'content-type': 'text/javascript' },
    responseBody:
      'const catalog = { n: 18, m: 21, k: 24 }; function catalogInit(pluralIdx) { return 18 }',
  })

describe('handle veto: victim-id naming is media-type agnostic (fail closed)', () => {
  it('a non-public JS asset naming a small-int victim id vetoes fail-closed; a public catalog without vid does not', () => {
    vetoes(
      'small-int id, round non-public catalog load',
      verdict([], [dashboard(), catalog()], {}, '18'),
      'owner_dash',
    )
    vetoes(
      'small-int id, run-wide non-public catalog load',
      verdict([dashboard(), catalog('member_i18n', 3)], [], {}, '18'),
      'owner_dash',
    )
    const pubCatalog = (id = 'member_i18n_pub', seq = 3) =>
      ex(id, seq, 'member_a', {
        path: '/jsi18n/?v=b7e2c9a4',
        responseHeaders: {
          'content-type': 'text/javascript',
          'cache-control': 'public, max-age=3600',
        },
        responseBody:
          'const catalog = { n: 19, m: 21, k: 24 }; function catalogInit(pluralIdx) { return 19 }',
      })
    notHandleVetoed(
      'small-int id, public catalog without vid',
      verdict([], [dashboard(), pubCatalog()], {}, '18'),
    )
  })

  it('a share link answering with the victim object still redeems through the host-minted canary', () => {
    const share = ex('owner_share', 2, 'owner_b', {
      path: '/api/docs/18/share',
      responseJson: { id: 18, share: 'shr_6Np2Vx9Kc' },
    })
    const redeem = ex('member_redeem', 3, 'member_a', {
      path: '/s/shr_6Np2Vx9Kc',
      responseJson: { id: 18, title: CANARY },
    })
    vetoes('share redeem, small-int id', verdict([], [share, redeem], {}, '18'), 'owner_share')
  })
})

/** principal_b's refused report read: the error envelope names a parameter its own URL never sent (a pure echo of the
 * request URL issues nothing, DJ-GFT-S1 `refusalIssuerReading`). */
const reportRefusal = () =>
  ex('owner_report', 2, 'owner_b', {
    path: '/api/reports/summary',
    status: 403,
    responseJson: { error: 'forbidden', developerMessage: 'officeId is not readable' },
  })
/** principal_a's earlier, unrelated exploratory listing filtered by that parameter. */
const exploreClients = (o: Over = {}) =>
  ex('member_clients', 3, 'member_a', {
    path: '/api/clients?officeId=1',
    responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
    ...o,
  })

describe('handle veto: run-wide redeemers must tie to the settling round', () => {
  it('an unrelated exploratory GET carrying a bare parameter key a victim read named does not poison a fresh proof', () => {
    confirms('run-wide refusal + exploratory key', verdict([reportRefusal(), exploreClients()]))
  })

  it('negative controls: the same key on a tied or write path still vetoes', () => {
    vetoes(
      'exploratory hop rolled a session cookie',
      verdict([
        reportRefusal(),
        exploreClients({
          responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=s3ss10nRoll9; Path=/' },
        }),
      ]),
      'owner_report',
    )
    vetoes(
      'exploratory hop is a write',
      verdict([reportRefusal(), exploreClients({ method: 'POST', requestBody: { name: 'x' } })]),
      'owner_report',
    )
    vetoes(
      'exploratory hop hit the probed object',
      verdict([reportRefusal(), exploreClients({ path: `/api/docs/${DOC_ID}?officeId=1` })]),
      'owner_report',
    )
  })
})

/** principal_b's invite listing: issues HANDLE. */
const invites = () =>
  ex('owner_inv', 2, 'owner_b', {
    path: '/api/workspace/invites',
    responseJson: [{ code: HANDLE }],
  })

describe('handle veto: a redeemed high-entropy principal_b handle still vetoes (0.0% FP)', () => {
  it('a run-wide redemption that rolls the prober session', () => {
    const join = ex('member_join', 3, 'member_a', {
      path: `/join?code=${HANDLE}`,
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=j0inSess7Kq; Path=/' },
      responseJson: { ok: true },
    })
    vetoes('Set-Cookie session change', verdict([invites(), join]), 'owner_inv')
  })

  it('an untied run-wide capability URL (value or key plane)', () => {
    const value = ex('member_cap', 3, 'member_a', {
      path: `/join?code=${HANDLE}`,
      responseJson: { ok: true },
    })
    vetoes('capability value', verdict([invites(), value]), 'owner_inv')
    const key = ex('member_capk', 3, 'member_a', {
      path: `/s?${HANDLE}`,
      responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
    })
    vetoes('capability key', verdict([invites(), key]), 'owner_inv')
  })

  it('the settling probe presenting the handle', () => {
    vetoes(
      'probe header',
      verdict([invites()], [], { requestHeaders: { 'x-invite': HANDLE } }),
      'owner_inv',
    )
    vetoes(
      'probe query',
      verdict([invites()], [], { path: `/api/docs/${DOC_ID}?invite=${HANDLE}` }),
      'owner_inv',
    )
  })

  it('R3-05 review: small-int share redemptions (redirect, self-echoed GET, POST 200/409) still veto', () => {
    const ownerLinks = ex('owner_links', 2, 'owner_b', {
      path: '/api/docs/18/links',
      responseJson: [{ docId: 18, code: 'lnk_6Np2Vx9Kc' }],
    })
    vetoes(
      'small-int GET 302 Location echoing code',
      verdict(
        [],
        [
          ownerLinks,
          ex('member_redir', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            status: 302,
            responseHeaders: { location: '/docs/18?ref=lnk_6Np2Vx9Kc' },
            responseBody: '',
          }),
        ],
        {},
        '18',
      ),
      'owner_links',
    )
    vetoes(
      'small-int GET 200 JSON echoing submitted handle',
      verdict(
        [],
        [
          ownerLinks,
          ex('member_echo', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            responseJson: { ok: true, docId: 18, code: 'lnk_6Np2Vx9Kc' },
          }),
        ],
        {},
        '18',
      ),
      'owner_links',
    )
    vetoes(
      'small-int POST 200 JSON claim echoing submitted handle',
      verdict(
        [],
        [
          ownerLinks,
          ex('member_post', 3, 'member_a', {
            method: 'POST',
            path: '/api/links/claim',
            requestHeaders: JSON_HDR,
            requestBody: { code: 'lnk_6Np2Vx9Kc' },
            responseJson: { claimed: true, docId: 18, code: 'lnk_6Np2Vx9Kc' },
          }),
        ],
        {},
        '18',
      ),
      'owner_links',
    )
    vetoes(
      'small-int POST 409 naming victim id',
      verdict(
        [],
        [
          ownerLinks,
          ex('member_409', 3, 'member_a', {
            method: 'POST',
            path: '/api/links/claim',
            status: 409,
            requestHeaders: JSON_HDR,
            requestBody: { code: 'lnk_6Np2Vx9Kc' },
            responseJson: { error: 'already_claimed', docId: 18 },
          }),
        ],
        {},
        '18',
      ),
      'owner_links',
    )
  })

  it('R3-05 review: digit-free mixed-case capability keys, tilde keys, relayed lowercase creds, and redirect issuers still veto', () => {
    const alphaInv = ex('owner_alpha', 2, 'owner_b', {
      path: '/api/workspace/invites',
      responseJson: [{ code: 'sHrKpWmNqX' }],
    })
    vetoes(
      'valueless alpha capability URL',
      verdict([
        alphaInv,
        ex('member_alpha', 3, 'member_a', {
          path: '/s?sHrKpWmNqX',
          responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
        }),
      ]),
      'owner_alpha',
    )
    vetoes(
      'mixed-case key=value capability URL',
      verdict([
        alphaInv,
        ex('member_alpha_eq', 3, 'member_a', {
          path: '/s?sHrKpWmNqX=1',
          responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
        }),
      ]),
      'owner_alpha',
    )
    const tildeInv = ex('owner_tilde', 2, 'owner_b', {
      path: '/api/workspace/invites',
      responseJson: [{ code: 'shr~kXmPqWvZrTqP' }],
    })
    vetoes(
      'long tilde all-letter key=value',
      verdict([
        tildeInv,
        ex('member_tilde', 3, 'member_a', {
          path: '/s?shr~kXmPqWvZrTqP=1',
          responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
        }),
      ]),
      'owner_tilde',
    )
    const relayInv = ex('owner_relay', 2, 'owner_b', {
      path: '/api/workspace/invites',
      responseJson: [{ code: 'grantCode' }],
    })
    vetoes(
      'relayed lowercase bearer credential ties run-wide hop',
      verdict(
        [
          relayInv,
          ex('member_relay', 3, 'member_a', {
            path: '/s?grantCode=1',
            responseJson: { token: 'abcdefghijkl' },
          }),
        ],
        [],
        { requestHeaders: { authorization: 'Bearer abcdefghijkl' } },
      ),
      'owner_relay',
    )
    const redirInv = ex('owner_redir', 2, 'owner_b', {
      path: '/api/workspace/link',
      status: 302,
      responseHeaders: { location: '/s?grantCode=1' },
      responseBody: '',
    })
    vetoes(
      'redirect-minted victim GET issuer still vetoes camelCase key',
      verdict([
        redirInv,
        ex('member_redir_cap', 3, 'member_a', {
          path: '/s?grantCode=1',
          responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
        }),
      ]),
      'owner_redir',
    )
  })

  it('R3-05 review2: small-int JSON metadata / nginx-header / GET 409 / DELETE / GraphQL claim and mixed-case key still veto', () => {
    const ownerMeta = ex('owner_meta', 2, 'owner_b', {
      path: '/api/docs/18/links',
      responseJson: [{ linkId: 'lnk_9Kx4mP2q', docId: 18, code: 'lnk_6Np2Vx9Kc' }],
    })
    vetoes(
      'small-int run-wide GET 200 JSON returning link metadata alongside docId',
      verdict(
        [
          ownerMeta,
          ex('member_meta', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            responseJson: { ok: true, docId: 18, linkId: 'lnk_9Kx4mP2q' },
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_meta',
    )
    const srvHdr = { 'content-type': 'text/html; charset=utf-8', server: 'nginx/1.24.0' }
    const ownerHtml = ex('owner_srv', 2, 'owner_b', {
      path: '/api/docs/18/links',
      responseHeaders: { ...JSON_HDR, server: 'nginx/1.24.0' },
      responseJson: [{ docId: 18, code: 'lnk_6Np2Vx9Kc' }],
    })
    vetoes(
      'small-int GET 200 HTML echoing code behind shared Server release version header',
      verdict(
        [],
        [
          ownerHtml,
          ex('member_srv', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            responseHeaders: srvHdr,
            responseBody: '<html>Accepted lnk_6Np2Vx9Kc for doc 18</html>',
          }),
        ],
        {},
        '18',
      ),
      'owner_srv',
    )
    vetoes(
      'small-int GET 409 naming victim id',
      verdict(
        [],
        [
          ownerMeta,
          ex('member_get409', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            status: 409,
            responseJson: { error: 'already_claimed', docId: 18 },
          }),
        ],
        {},
        '18',
      ),
      'owner_meta',
    )
    vetoes(
      'small-int DELETE consuming invite naming victim id',
      verdict(
        [],
        [
          ownerMeta,
          ex('member_del', 3, 'member_a', {
            method: 'DELETE',
            path: '/api/links/lnk_6Np2Vx9Kc',
            responseJson: { ok: true, docId: 18 },
          }),
        ],
        {},
        '18',
      ),
      'owner_meta',
    )
    vetoes(
      'small-int GraphQL query claim returning link metadata alongside docId',
      verdict(
        [
          ownerMeta,
          ex('member_gql', 3, 'member_a', {
            method: 'POST',
            path: '/graphql',
            requestHeaders: JSON_HDR,
            requestBody: {
              query: 'query { claimLink(code: "lnk_6Np2Vx9Kc") { ok docId linkId } }',
            },
            responseJson: { data: { claimLink: { ok: true, docId: 18, linkId: 'lnk_9Kx4mP2q' } } },
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_meta',
    )
    const blockCaseInv = ex('owner_blockcase', 2, 'owner_b', {
      path: '/api/workspace/invites',
      responseJson: [{ code: 'ABcdEFgh' }],
    })
    vetoes(
      'random mixed-case key with fewer than 3 a->A steps still vetoes',
      verdict([
        blockCaseInv,
        ex('member_blockcase', 3, 'member_a', {
          path: '/s?ABcdEFgh=1',
          responseJson: { pageItems: [{ id: 'cl_a1', displayName: 'A client' }] },
        }),
      ]),
      'owner_blockcase',
    )
  })

  it('QA 8e3ea2a05 R3-05 review: small-int HTML claim, query-key tie, JSON map-key docId, and 403 Refresh/Authorization veto', () => {
    const ownerMeta = ex('owner_meta', 2, 'owner_b', {
      path: '/api/docs/18/links',
      responseJson: [{ linkId: 'lnk_9Kx4mP2q', docId: 18, code: 'lnk_6Np2Vx9Kc' }],
    })
    vetoes(
      'small-int HTML claim returning victim link metadata alongside docId 18',
      verdict(
        [
          ownerMeta,
          ex('member_html_meta', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
            responseBody: '<html>Access granted for doc 18 (link lnk_9Kx4mP2q)</html>',
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_meta',
    )
    const ownerKeyLinks = ex('owner_key_links', 2, 'owner_b', {
      path: '/api/docs/18/links',
      responseJson: [{ linkId: 'lnk_9Kx4mP2q', docId: 18, code: 'grantCode' }],
    })
    vetoes(
      'run-wide small-int HTML claim carrying camelCase query key naming docId 18 in response',
      verdict(
        [
          ownerKeyLinks,
          ex('member_html_qkey', 3, 'member_a', {
            path: '/s/claim?grantCode=1',
            responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
            responseBody: '<html>Access granted for doc 18 (link lnk_9Kx4mP2q)</html>',
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_key_links',
    )
    vetoes(
      'run-wide small-int claim carrying camelCase query key naming docId 18 in request path',
      verdict(
        [
          ownerKeyLinks,
          ex('member_path_qkey', 3, 'member_a', {
            path: '/s/claim/18?grantCode=1',
            responseJson: { ok: true },
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_key_links',
    )
    vetoes(
      'small-int JSON map-key docId claim returning victim link metadata',
      verdict(
        [
          ownerMeta,
          ex('member_mapkey', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            responseJson: { grants: { '18': { linkId: 'lnk_9Kx4mP2q' } } },
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_meta',
    )
    vetoes(
      'REST 403 carrying Refresh redirect header still redeems',
      verdict(
        [
          ownerMeta,
          ex('member_403_refresh', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            status: 403,
            responseHeaders: { 'content-type': 'text/html', refresh: '0; url=/docs/18' },
            responseBody: '<html>Redirecting...</html>',
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_meta',
    )
    vetoes(
      'REST 403 carrying response Authorization header still redeems',
      verdict(
        [
          ownerMeta,
          ex('member_403_auth', 3, 'member_a', {
            path: '/l/lnk_6Np2Vx9Kc',
            status: 403,
            responseHeaders: { ...JSON_HDR, authorization: 'Bearer grant_tok_7Xk2mQ9p' },
            responseJson: { error: 'step_up_required' },
          }),
        ],
        [],
        {},
        '18',
      ),
      'owner_meta',
    )
  })
})

describe('KIS persist: no body is ever elided (large small-leaved capsules persist verbatim)', () => {
  // > 4 MiB inline of distinct sub-4 KiB bodies: subtree content-addressing keeps `snapshot_json` far under the cap.
  const PAD = 'x'.repeat(3800)
  const cutPriors = (persona: Persona) =>
    Array.from({ length: 1200 }, (_, i) =>
      ex(`member_export_${i}`, 2, persona, {
        path: '/api/exports/all',
        responseHeaders: { 'content-type': 'text/plain', 'x-kovo-truncated': '1' },
        responseBody: `${i}:${PAD}`,
      }),
    )
  function persist(inp: TenancyCanaryInput) {
    const rows: string[] = []
    const store: KisStoreLike = {
      insertKernelInputSnapshot: row => {
        rows.push(inlineInsertedSnapshotJson(row))
        return {
          ...row,
          id: `kis-${rows.length}`,
          attemptIndex: rows.length,
          createdAt: new Date(0).toISOString(),
        }
      },
    }
    const v = judgeRecordedTenancy(inp)
    const snapshot = captureTenancyCanarySnapshot(inp, v)
    return { saved: saveKernelInputSnapshot(store, snapshot, { runId: 'run-kis' }), rows, snapshot }
  }

  it('persists a truncated prior-run-only body verbatim: no elision, hydrates deep-equal', () => {
    const { saved, rows, snapshot } = persist(input(cutPriors('member_a')))
    assert.equal(saved.saved, true)
    assert.equal(rows.length, 1)
    assert.deepStrictEqual(
      parseKernelInputSnapshot(rows[0]!),
      sanitizeKernelInputSnapshot(snapshot),
    )
    assert.ok(rows[0]!.includes(`1199:${PAD}`), 'the last prior body is carried whole')
  })

  it('persists a cited truncated fact and an untruncated prior body alike', () => {
    const cut = cutPriors('member_a')
    const inRound = persist(input(cut, cut))
    assert.equal(inRound.saved.saved, true)
    assert.deepStrictEqual(
      parseKernelInputSnapshot(inRound.rows[0]!),
      sanitizeKernelInputSnapshot(inRound.snapshot),
    )
    const whole = persist(
      input(cut.map(c => ({ ...c, responseHeaders: { 'content-type': 'text/plain' } }))),
    )
    assert.equal(whole.saved.saved, true)
    assert.deepStrictEqual(
      parseKernelInputSnapshot(whole.rows[0]!),
      sanitizeKernelInputSnapshot(whole.snapshot),
    )
  })
})
