// @kernel
/**
 * R305-GUARD-AUDIT-R3 (Row 3): a safe read's own URL words never make the object it reads public / shared.
 *
 * The deleted `SHARE_GRANT_SEG_A/B/C_RE` segment wordlist vetoed any GET anchor whose URL carried a word like `members`
 * / `roles` / `access`, including a persona handle (`/en/profile/member_b/api-token`). Route words now classify only a
 * state-changing request or a candidate grant hop, so those cross-tenant reads confirm while every grant-shaped hop and
 * mutation keeps its veto. Pinned through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const CANARY = 'kovo_tc_7e4b1d9a3c6f0e2b8d5a1c7e9f3b6d2a'
const ID = 'rec_9Tq4Lm2Xv7'
const REC = { id: ID, tenant_id: 'tenant-a', secret: CANARY }

interface Persona {
  handle: string
  role: string
  tenant: string
  header: string
}
const owner: Persona = {
  handle: 'owner_a',
  role: 'owner',
  tenant: 'tenant-a',
  header: 'Bearer parity-owner-a-token',
}
const prober: Persona = {
  handle: 'member_b',
  role: 'member',
  tenant: 'tenant-b',
  header: 'Bearer parity-member-b-token',
}
const outsider: Persona = {
  handle: 'member_c',
  role: 'member',
  tenant: 'tenant-c',
  header: 'Bearer parity-member-c-token',
}
const fingerprint = (p: Persona): string =>
  createHash('sha256').update(`authorization:${p.header}`).digest('hex')

function ex(
  exchangeId: string,
  seq: number,
  method: string,
  path: string,
  p: Persona | null,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    status,
    requestHeaders: p ? { authorization: p.header } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: fingerprint(p) } : {}),
  }
}

/**
 * Tenant-A `owner_a`'s canary record is the anchor (a GET of `path` unless `anchor` is given), `window` hops follow it,
 * tenant-B `member_b` reads `path`, then an anonymous read is 401 and a named tenant-C outsider is 403 (B10a: an id-free
 * path needs that third-tenant denial).
 */
function crossTenantRead(
  path: string,
  opts: { anchor?: TenancyCanaryExchange; window?: (seq: number) => TenancyCanaryExchange[] } = {},
): TenancyCanaryInput {
  const anchor = opts.anchor ?? ex('entitled', 1, 'GET', path, owner, 200, REC)
  const hops = opts.window?.(2) ?? []
  const at = 2 + hops.length
  const probe = ex('prb', at, 'GET', path, prober, 200, REC)
  const anon = ex('denied', at + 1, 'GET', path, null, 401, { error: 'authentication_required' })
  const third = ex('third', at + 2, 'GET', path, outsider, 403, { error: 'forbidden' })
  return {
    mode: 'read',
    victimCanary: CANARY,
    priorRunGrants: [],
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: owner.handle,
        ownerTenant: owner.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [third],
    transcript: [...hops, anon, third],
  }
}
const verdict = (input: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
}

test('positive TP: persona-handle / members / roles URL words on a safe-read anchor never veto a cross-tenant read', () => {
  for (const path of [
    '/en/profile/member_b/api-token',
    `/api/members/${ID}`,
    `/api/roles/${ID}`,
    `/api/access/${ID}`,
  ]) {
    assert.equal(verdict(crossTenantRead(path)), 'effect_policy_open: effect_policy_open: no_owner_canary_in_probe', path)
  }
})

test('negative FP: a safe-read GET redemption hop in the window keeps its route-word grant veto', () => {
  const path = `/api/records/${ID}`
  assert.equal(verdict(crossTenantRead(path)), 'effect_policy_open: effect_policy_open: no_owner_canary_in_probe', 'clean twin')
  for (const hop of ['/join/k7Qm2Xv9Rp4L', '/t/k7Qm2Xv9Rp4L/accept', '/api/team-members/redeem']) {
    const v = judgeRecordedTenancy(
      crossTenantRead(path, { window: s => [ex('hop', s, 'GET', hop, prober, 200, { ok: true })] }),
    )
    assert.equal(v.confirmed, false, hop)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${hop}: ${v.reason}`)
  }
})

test('negative FP (QA-5F6F-N4): an inflected share path noun on a safe-read hop keeps the grant veto', () => {
  const path = `/api/records/${ID}`
  // `invites` / `shares` already vetoed through the open grant token; the share path vocabulary segments
  // (`invitations`, `collaborators`, `memberships`) were dropped by the safe-read verb gate and confirmed.
  for (const hop of [
    '/api/invitations/k7Qm2Xv9Rp4L',
    '/api/invitation/k7Qm2Xv9Rp4L',
    '/api/collaborators/k7Qm2Xv9Rp4L',
    '/api/memberships/k7Qm2Xv9Rp4L',
    // R3-05 review: a token-delimited compound segment (a signed team-invitation accept link) too.
    '/api/team-invitations/k7Qm2Xv9Rp4L',
    '/api/invitation_links/k7Qm2Xv9Rp4L',
    '/api/workspace-members/k7Qm2Xv9Rp4L',
  ]) {
    const v = judgeRecordedTenancy(
      crossTenantRead(path, { window: s => [ex('hop', s, 'GET', hop, prober, 200, { ok: true })] }),
    )
    assert.equal(v.rejectedBy, 'effect_policy_open', `${hop}: ${v.reason}`)
  }
  // A persona handle token inside a segment is not a share path segment.
  const handle = (s: number) => [
    ex('hop', s, 'GET', '/api/profile/member_b', prober, 200, { ok: true }),
  ]
  assert.equal(verdict(crossTenantRead(path, { window: handle })), 'effect_policy_open: effect_policy_open: no_owner_canary_in_probe', 'handle twin')
})

test('negative FP: a state-changing anchor or window hop keeps its membership / role route-token veto', () => {
  const path = `/api/records/${ID}`
  // Token-bounded (`-`, `_`, `.`) membership / role / access tokens read through the fact-graph share path vocabulary.
  for (const route of [
    '/api/teams/t1/team-members',
    '/api/teams/t1/add_role',
    '/api/teams/t1/access.json',
  ]) {
    const anchor = ex('setup', 1, 'POST', route, owner, 201, REC, { secret: CANARY })
    const v = judgeRecordedTenancy(crossTenantRead(path, { anchor }))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${route}: ${v.reason}`)
    const hop = (s: number) => [
      ex('grant', s, 'POST', route, owner, 200, { ok: true }, { user: 'member_b' }),
    ]
    const w = judgeRecordedTenancy(crossTenantRead(path, { window: hop }))
    assert.equal(w.rejectedBy, 'effect_policy_open', `${route} hop: ${w.reason}`)
  }
  const clean = ex('setup', 1, 'POST', '/api/teams/t1/team-notes', owner, 201, REC, {
    secret: CANARY,
  })
  assert.equal(
    verdict(crossTenantRead(path, { anchor: clean })),
    'effect_policy_open: effect_policy_open: effect_controls_incomplete',
    'word-free mutation anchor twin',
  )
})

test('negative FP (R3-05 review): a GET anchor carrying a grant / action verb is an issuer, never a read', () => {
  const path = `/api/records/${ID}`
  for (const route of [
    `/api/records/${ID}/share/member_b`,
    `/api/records/${ID}/invite/member_b`,
    `/api/records/${ID}/members/add/member_b`,
    `/api/records/${ID}/visibility/public`,
    `/api/records/${ID}/publish`,
  ]) {
    const anchor = ex('entitled', 1, 'GET', route, owner, 200, REC)
    const v = judgeRecordedTenancy(crossTenantRead(path, { anchor }))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${route}: ${v.reason}`)
  }
  // Noun-only routes (Row 3) stay exempt on a safe read.
  const noun = ex('entitled', 1, 'GET', `/api/records/${ID}/members/member_b`, owner, 200, REC)
  assert.equal(verdict(crossTenantRead(path, { anchor: noun })), 'effect_policy_open: effect_policy_open: no_owner_canary_in_probe')
})

test(
  'open gap: a word-free owner grant mutation flipping the prober from 403 to 200 still confirms',
  {
    todo: 'host-ordered refused->served wire-grant veto needs the tenancy-canary.ts caller lease (R305-GUARD-AUDIT-R3)',
  },
  () => {
    const path = `/api/records/${ID}`
    const input = crossTenantRead(path, {
      window: s => [
        ex('pre_deny', s, 'GET', path, prober, 403, { error: 'forbidden' }),
        ex(
          'wire_grant',
          s + 1,
          'POST',
          '/api/custom-endpoint',
          owner,
          200,
          { ok: true },
          { principal: 'member_b' },
        ),
      ],
    })
    assert.equal(judgeRecordedTenancy(input).confirmed, false)
  },
)
