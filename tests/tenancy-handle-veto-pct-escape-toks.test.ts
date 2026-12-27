/**
 * FIX-C10V16-P0-4-PCT-ESCAPE-TOKS-VETO (R3-05): the handle-veto tokenizer treats a raw `%XX` percent-escape as a separator.
 * Before, `toks` split the raw text ON `%` only, so a URL-encoded bracket parameter name (`filters%5Bdate_range%5D`) left a
 * hex-glued fragment (`5bdate_range`) that cleared the handle floor (>= 6 chars + a digit), missed the decoded key-only plane
 * (`filters[date_range]`) and "redeemed" the same navbar link principal_b's HTML page served. Real percent-encoded handles
 * (`ab%2D9f3c2d1e`, `k9x8m2%2Bp4q7`, `%2F`-joined path handles) are still matched whole through the decoded half and keep
 * vetoing `intervening_share_or_grant`, on either side's encoding. Rung-1 (<5s, zero LLM) through the real
 * `evaluateTenancyCanary` (principal_b = `owner_b`, principal_a = `member_a`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_5d2a8c1e7b3f9a6d4c0e8b2f1a7d3c95'
const DOC_ID = 'doc_4Kp8sW2n'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer pct-escape-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer pct-escape-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>
const FILTER_Q = 'filters%5Bdate_range%5D=this_month&filters%5Bby_partner%5D='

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
/** principal_b reads its dashboard: an HTML navbar whose links carry the given hrefs. */
const navbar = (...hrefs: string[]): TenancyCanaryExchange =>
  ex('owner_nav', 2, 'owner_b', {
    path: '/dashboard',
    responseHeaders: HTML_HDR,
    responseBody: `<nav>${hrefs.map((h, i) => `<a href="${h}">Link ${i}</a>`).join('')}</nav>`,
  })
/** principal_b reads a JSON record that issues `handle` as a value. */
const issued = (handle: string): TenancyCanaryExchange => {
  const json = { id: DOC_ID, share: handle }
  return ex('owner_share', 2, 'owner_b', {
    path: `/api/docs/${DOC_ID}/share`,
    responseJson: json,
    responseBody: JSON.stringify(json),
  })
}

function verdict(transcript: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 4 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: `/api/docs/${DOC_ID}`,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  // The anonymous control replays the probe's own request (same path, query and body), refused.
  const anon = ex('anon', seq + 1, null, {
    path: prb.path,
    method: prb.method,
    requestBody: prb.requestBody,
    requestHeaders: Object.fromEntries(
      Object.entries(prb.requestHeaders ?? {}).filter(([k]) => k !== 'authorization'),
    ),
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
const confirms = (label: string, ...args: Parameters<typeof verdict>) => {
  const v = verdict(...args)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, ...args: Parameters<typeof verdict>) => {
  const v = verdict(...args)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('handle veto: percent-escape tokenization', () => {
  it('a URL-encoded bracket parameter name shared with a principal_b navbar link is not a handle', () => {
    const nav = navbar(`/distributions?${FILTER_Q}`, '/donations?filters%5Bfrom_date%5D=2026-12-01')
    confirms('probe query', [nav], { path: `/api/docs/${DOC_ID}?${FILTER_Q}` })
    confirms('probe query, case-variant escapes', [nav], {
      path: `/api/docs/${DOC_ID}?filters%5bdate_range%5d=this_month`,
    })
    confirms('probe urlencoded form key', [nav], {
      method: 'POST',
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: 'filters%5Bdate_range%5D=this_month',
    })
    confirms('both sides decoded', [navbar('/distributions?filters[date_range]=this_month')], {
      path: `/api/docs/${DOC_ID}?${FILTER_Q}`,
    })
  })

  it('the clean twin: no shared link, no navbar', () => {
    confirms('no transcript', [])
    confirms('unrelated navbar', [navbar('/reports')], { path: `/api/docs/${DOC_ID}?${FILTER_Q}` })
  })

  it('a real percent-encoded opaque handle still vetoes on either encoding', () => {
    vetoes('%2D-encoded query handle vs raw issue', [issued('ab-9f3c2d1e')], {
      path: `/api/docs/${DOC_ID}?token=ab%2D9f3c2d1e`,
    })
    vetoes('%2B-encoded share key vs raw issue', [issued('k9x8m2+p4q7')], {
      path: `/api/docs/${DOC_ID}?share_key=k9x8m2%2Bp4q7`,
    })
    vetoes('%3D-padded key vs raw issue', [issued('abc=123456')], {
      path: `/api/docs/${DOC_ID}?k=abc%3D123456`,
    })
    vetoes('%2F-joined handle vs raw issue', [issued('tok/abc123')], {
      path: `/api/docs/${DOC_ID}?next=%2Fs%2Ftok%2Fabc123`,
    })
    vetoes('encoded issue, raw redeem', [navbar('/s?token=ab%2D9f3c2d1e')], {
      path: `/api/docs/${DOC_ID}?token=ab-9f3c2d1e`,
    })
    vetoes('encoded issue, identical encoded redeem', [navbar('/s?share_key=k9x8m2%2Bp4q7')], {
      path: `/api/docs/${DOC_ID}?share_key=k9x8m2%2Bp4q7`,
    })
    vetoes('escape-glued handle', [issued('x7k2m9q4w')], {
      path: `/api/docs/${DOC_ID}?f=%5Bx7k2m9q4w%5D`,
    })
  })

  it('a handle carried as an encoded query key still vetoes', () => {
    vetoes('decoded key-only plane', [issued('ab-9f3c2d1e')], {
      path: `/api/docs/${DOC_ID}?ab%2D9f3c2d1e=1`,
    })
    vetoes('raw `+` key-only plane', [issued('k9x8m2+p4q7')], {
      path: `/api/docs/${DOC_ID}?k9x8m2+p4q7=1`,
    })
    vetoes('handle in a bracket key', [issued('x7k2m9q4w')], {
      path: `/api/docs/${DOC_ID}?filters%5Bx7k2m9q4w%5D=1`,
    })
  })

  it('a handle-shaped value next to a bracket key still vetoes', () => {
    vetoes(
      'navbar issues the filter value',
      [navbar('/distributions?filters%5Bpartner%5D=pt_9Wq4z7Xk')],
      {
        path: `/api/docs/${DOC_ID}?filters%5Bpartner%5D=pt_9Wq4z7Xk`,
      },
    )
  })

  it('R3-05 review: redirect-wrapped double-encoded handles and second-? query values still veto', () => {
    vetoes(
      'double-encoded %252D redirect link redeemed single-encoded',
      [navbar('/login?next=%2Fshare%3Ftoken%3Dab%252D9f3c2d1e')],
      { path: `/api/docs/${DOC_ID}?token=ab%2D9f3c2d1e` },
    )
    vetoes(
      'double-encoded %252D redirect link redeemed raw',
      [navbar('/login?next=%2Fshare%3Ftoken%3Dab%252D9f3c2d1e')],
      { path: `/api/docs/${DOC_ID}?token=ab-9f3c2d1e` },
    )
    vetoes(
      'double-encoded %253D redirect link redeemed single-encoded',
      [navbar('/auth?return_to=%2Flogin%3Fnext%3D%252Fshare%253Ftoken%253Dpt_9Wq4z7Xk')],
      { path: `/api/docs/${DOC_ID}?next=%2Fshare%3Ftoken%3Dpt_9Wq4z7Xk` },
    )
    vetoes(
      'single-encoded issue redeemed double-encoded in JSON body',
      [navbar('/share?token=ab%2D9f3c2d1e')],
      {
        method: 'POST',
        requestHeaders: JSON_HDR,
        requestBody: { next: '/share?token=ab%252D9f3c2d1e' },
      },
    )
    const form = ex('owner_form', 2, 'owner_b', {
      path: '/form',
      responseHeaders: HTML_HDR,
      responseBody: '<form><input name="k9x8m2+p4q7" value="1"></form>',
    })
    vetoes('repeated-key query carrying token after second `?` stays on value plane', [form], {
      path: `/api/docs/${DOC_ID}?k9x8m2+p4q7=https://app.test/cb?tok=k9x8m2+p4q7&a=1&a=2`,
    })
  })
})
