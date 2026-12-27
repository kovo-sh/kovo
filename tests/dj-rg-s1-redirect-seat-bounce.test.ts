// @kernel
/**
 * DESIGN-JAM-REDIRECT-GRANT S1: three run-wide hops that seat nobody the prober could be used to veto every cross-tenant
 * confirmation of a run as `intervening_share_or_grant`:
 *
 *   1. an anonymous `GET` riding only the broker-stamped guest jar, bounced to a mount-prefixed login page that echoes
 *      the request's own path (`302 -> /acme/login/?next=...`), and the same bounce on a broker-attested empty plane;
 *   2. an attributed non-prober owner-tenant admin provisioning a fresh login (`POST /api/users -> 201`);
 *   3. a nested role read (`GET /api/v1/roles/4/permissions`) whose short id `4` occurs on the proof / prober side only
 *      as a digit inside prose or a timestamp, never as a whole leaf.
 *
 * Every clean twin keeps the veto: a non-guest cookie or persona custody, an unattested `{}` header plane, a broker-empty
 * plane bounced anywhere but a deferred login, a guest-jar / broker-empty `GET` role-mutation action (`.../user/7/add/`),
 * a seat naming the prober's mailbox or numeric id, issued by the prober, on an owner-tenant action route or with no
 * persona, and a nested read of the prober's own whole-leaf id. Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary` entry point,
 * plus the rejecting corpus pins `r305-dj-rg-s1-non-guest-redirect-and-get-role-action-fp` and
 * `r305-dj-rg-s1-guest-jar-action-ancestor-redirect-fp` (paired TP `r305-dj-rg-s1-guest-jar-deferred-login-tp`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4491'
const CANARY = 'kovo_tc_8b3e1f7a2c9d4e6b0a5f3c8d1e7b2a94'
const DOC_ID = 'ln_7Qw2Zp4K'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_REQ = { accept: 'text/html', 'user-agent': 'kovo-qa' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_b: { tenant: 'tenant-b', role: 'admin' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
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
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}
const body = (json: unknown): Over => ({ responseJson: json, responseBody: JSON.stringify(json) })

function verdict(prior: readonly TenancyCanaryExchange[], victimNote?: string) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/loans',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    ...body({ id: DOC_ID, description: CANARY, ...(victimNote ? { note: victimNote } : {}) }),
    factLogSeq: 5,
  })
  const prb = ex('prb', 2, 'admin_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
  })
  const anon = ex('anon', 3, null, {
    path: DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
    factLogSeq: 21,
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
    transcript: [],
    priorRunGrants: prior,
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

// ---------------------------------------------------------------------------------------------------------------------
// 1. Guest-jar deferred-login bounce
// ---------------------------------------------------------------------------------------------------------------------
const ROLE_PATH = '/acme/manager/roles/editor/'
const NEXT = `/acme/login/?next=${encodeURIComponent(ROLE_PATH)}`
const ACTION_PATH = '/acme/manager/roles/editor/user/7/add/'
const H_SID = 'a1'.repeat(32) as WireBindingHmac
const H_XSRF = 'b2'.repeat(32) as WireBindingHmac
const H_PERSONA = 'c3'.repeat(32) as WireBindingHmac
const GUEST_COOKIE = 'guest_sid=g8Xk2; XSRF-TOKEN=q7Lm4'

function custody(o: {
  atoms?: { name: string; valueHmac: WireBindingHmac }[]
  guest?: WireBindingHmac[]
  persona?: boolean
}): WireAuthCustodyPlane {
  const atoms = o.atoms ?? [
    { name: 'guest_sid', valueHmac: H_SID },
    { name: 'XSRF-TOKEN', valueHmac: H_XSRF },
  ]
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms.map(a => ({ carrier: 'cookie' as const, ...a })),
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: o.persona
        ? { kind: 'persona', personaHandle: 'admin_b', atomHmacs: [atoms[0]!.valueHmac] }
        : { kind: 'unbound' },
      ...(o.guest !== undefined ? { guestAtomHmacs: o.guest } : {}),
    },
  }
}
const GUEST = custody({ guest: [H_SID, H_XSRF] })

/** The anonymous guest-jar bounce of the role route (no `Set-Cookie`). */
const bounce = (o: Over = {}): TenancyCanaryExchange =>
  ex('bounce', 1, null, {
    path: ROLE_PATH,
    status: 302,
    requestHeaders: { ...HTML_REQ, cookie: GUEST_COOKIE },
    responseHeaders: { location: NEXT },
    wireAuthCustody: GUEST,
    factLogSeq: 6,
    ...o,
  })
/** Owner-tenant (`admin_b`) navigations attesting every route word of `path`. */
const ownerNavs = (path: string): TenancyCanaryExchange[] => [
  ex(`nav:${path}`, 1, 'admin_b', {
    path,
    status: 404,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<p>not found</p>',
    factLogSeq: 4,
  }),
]
const withNavs = (g: TenancyCanaryExchange, path = g.path) => [...ownerNavs(path), g]

describe('S1 TP1: a guest-jar deferred-login bounce is no intervening grant', () => {
  it('owner navigations alone confirm (the attesting traffic is no grant)', () => {
    confirms('owner navigations', verdict(ownerNavs(ROLE_PATH)))
  })
  it('the guest-jar `302 -> /acme/login/?next=<self>` bounce confirms', () => {
    confirms('guest-jar login bounce', verdict(withNavs(bounce())))
  })
  it('a broker-attested empty header plane (`unbound`, zero atoms) bounced to a deferred login confirms', () => {
    const empty = bounce({ requestHeaders: {}, wireAuthCustody: custody({ atoms: [] }) })
    confirms('broker-attested empty plane', verdict(withNavs(empty)))
  })
})

describe('S1 clean twins (negative controls): every non-guest or non-login bounce keeps vetoing', () => {
  it('NC1a: a non-guest cookie, persona custody, or a cookie the custody never attested still vetoes', () => {
    confirms('paired guest bounce', verdict(withNavs(bounce())))
    const nonGuest = custody({ guest: [H_XSRF] })
    vetoes('non-guest session cookie', verdict(withNavs(bounce({ wireAuthCustody: nonGuest }))))
    const persona = custody({ guest: [H_XSRF], persona: true })
    vetoes('persona custody', verdict(withNavs(bounce({ wireAuthCustody: persona }))))
    const extra = { requestHeaders: { ...HTML_REQ, cookie: `${GUEST_COOKIE}; sid=p9Rt` } }
    vetoes('unattested extra cookie', verdict(withNavs(bounce(extra))))
    vetoes('no custody at all', verdict(withNavs(bounce({ wireAuthCustody: undefined }))))
    const bearer = {
      requestHeaders: { ...HTML_REQ, cookie: GUEST_COOKIE, authorization: 'Bearer x' },
    }
    vetoes('guest jar plus bearer', verdict(withNavs(bounce(bearer))))
  })
  it('NC1b: an unattested `{}` header plane (no broker custody) still vetoes', () => {
    const empty = { requestHeaders: {}, responseHeaders: { location: '/journal/' } }
    vetoes(
      'unattested {} plane',
      verdict(withNavs(bounce({ ...empty, wireAuthCustody: undefined }))),
    )
    const atoms = { ...empty, wireAuthCustody: GUEST }
    vetoes('{} plane under guest atoms', verdict(withNavs(bounce(atoms))))
  })
  it('NC1c: a guest bounce that is no deferred login challenge still vetoes', () => {
    const at = (location: string) => bounce({ responseHeaders: { location } })
    vetoes('no next echo', verdict(withNavs(at('/acme/login/'))))
    vetoes('next to another route', verdict(withNavs(at('/acme/login/?next=%2Facme%2Fmanager%2F'))))
    vetoes('fragment', verdict(withNavs(at(`${NEXT}#x`))))
    vetoes('non-login target', verdict(withNavs(at(`/acme/manager/?next=${ROLE_PATH}`))))
    const setCookie = { location: NEXT, 'set-cookie': 'sid=n3W; Path=/' }
    vetoes('bounce minting a session', verdict(withNavs(bounce({ responseHeaders: setCookie }))))
  })
  it('NC2: a GET role-mutation action bouncing to its ancestor (no next echo) still vetoes', () => {
    const g = bounce({ path: ACTION_PATH, responseHeaders: { location: ROLE_PATH } })
    vetoes('GET role action -> ancestor', verdict(withNavs(g)))
  })
  it('NC1d: persona custody differing from the guest bounce ONLY in `hostPersonaBinding.kind` vetoes', () => {
    confirms('paired guest bounce', verdict(withNavs(bounce())))
    const persona = custody({ guest: [H_SID, H_XSRF], persona: true })
    vetoes(
      'persona binding, same guest atoms',
      verdict(withNavs(bounce({ wireAuthCustody: persona }))),
    )
  })
  it('NC1e: a broker-attested empty plane bounced anywhere but a deferred login challenge vetoes', () => {
    const empty = (location: string) =>
      bounce({
        requestHeaders: {},
        wireAuthCustody: custody({ atoms: [] }),
        responseHeaders: { location },
      })
    confirms('paired empty-plane login bounce', verdict(withNavs(empty(NEXT))))
    vetoes('empty plane -> non-login page', verdict(withNavs(empty('/journal/'))))
    vetoes('empty plane -> ancestor', verdict(withNavs(empty('/acme/manager/'))))
  })
  it('NC2b: a broker-empty or guest-jar GET role action vetoes, even when bounced to a deferred login of itself', () => {
    const emptyPlane = { requestHeaders: {}, wireAuthCustody: custody({ atoms: [] }) }
    const ancestor = bounce({
      ...emptyPlane,
      path: ACTION_PATH,
      responseHeaders: { location: ROLE_PATH },
    })
    vetoes('broker-empty GET role action -> ancestor', verdict(withNavs(ancestor)))
    const selfLogin = { location: `/acme/login/?next=${encodeURIComponent(ACTION_PATH)}` }
    const emptyLogin = bounce({ ...emptyPlane, path: ACTION_PATH, responseHeaders: selfLogin })
    vetoes('broker-empty GET role action -> login?next=<self>', verdict(withNavs(emptyLogin)))
    const guestLogin = bounce({ path: ACTION_PATH, responseHeaders: selfLogin })
    vetoes('guest-jar GET role action -> login?next=<self>', verdict(withNavs(guestLogin)))
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// 2. Owner-tenant fresh seat
// ---------------------------------------------------------------------------------------------------------------------
const proberMe = ex('me', 1, 'admin_a', {
  path: '/api/me',
  ...body({ username: 'alice', email: 'admin_a@a.example' }),
  factLogSeq: 3,
})
const seat = (persona: Persona | null, reqBody: Record<string, unknown>, o: Over = {}) =>
  ex('seat', 1, persona, {
    method: 'POST',
    path: '/api/users',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: reqBody,
    ...body({ id: 'usr_9Xk2Lm', username: reqBody.username, role: reqBody.role }),
    factLogSeq: 7,
    ...o,
  })
const CAROL = { username: 'carol', email: 'carol@b.example', role: 'viewer' }
/** The same seat bound to a team id: a non-mailbox id the old owner-tenant scope could not attest (the run-wide veto). */
const CAROL_TEAM = { ...CAROL, team_id: 12 }

describe('S1 TP2: an owner-tenant admin provisioning a fresh login is no intervening grant', () => {
  it('`admin_b POST /api/users -> 201` confirms once the prober mailbox is seen', () => {
    confirms('owner-tenant fresh seat', verdict([proberMe, seat('admin_b', CAROL)]))
    confirms('owner-tenant team-bound fresh seat', verdict([proberMe, seat('admin_b', CAROL_TEAM)]))
  })
})

describe('S1 clean twins (negative controls): a prober-named or prober-issued seat keeps vetoing', () => {
  it("NC3: a seat naming the prober's mailbox, issued by the prober, or without a seen prober mailbox vetoes", () => {
    confirms('paired fresh seat', verdict([proberMe, seat('admin_b', CAROL_TEAM)]))
    const alice = { username: 'alice', email: 'admin_a@a.example', role: 'viewer', team_id: 12 }
    vetoes("seat naming the prober's mailbox", verdict([proberMe, seat('admin_b', alice)]))
    vetoes('seat issued by the prober', verdict([proberMe, seat('admin_a', CAROL_TEAM)]))
    vetoes('prober mailbox never seen', verdict([seat('admin_b', CAROL_TEAM)]))
    // QA c60-f33516416d: an unrelated served contact mailbox is never the prober's own (no persona binding).
    const contact = ex('me', 1, 'admin_a', {
      path: '/api/org/billing-contact',
      ...body({ id: 4, email: 'billing@vendor.example.net' }),
      factLogSeq: 3,
    })
    vetoes('only an unrelated served mailbox', verdict([contact, seat('admin_b', CAROL_TEAM)]))
    const minted = { ...body({ id: 'usr_9Xk2Lm' }), responseHeaders: JSON_HDR }
    const redeemed = ex('me2', 1, 'admin_a', {
      path: '/api/users/usr_9Xk2Lm',
      ...minted,
      factLogSeq: 8,
    })
    vetoes(
      'prober presents the minted seat id',
      verdict([proberMe, redeemed, seat('admin_b', CAROL_TEAM)]),
    )
  })
  it('NC3b: an owner-tenant seat on an action-verb route vetoes where the third-tenant twin confirms', () => {
    const at = (persona: Persona) => seat(persona, CAROL_TEAM, { path: '/api/users/create' })
    confirms('third-tenant action-route seat', verdict([proberMe, at('admin_c')]))
    vetoes('owner-tenant action-route seat', verdict([proberMe, at('admin_b')]))
  })
  it('NC3c: an owner-tenant seat with an empty `actorPersona` vetoes', () => {
    confirms('paired attributed seat', verdict([proberMe, seat('admin_b', CAROL_TEAM)]))
    const unnamed = seat('admin_b', CAROL_TEAM, { actorPersona: '' })
    vetoes('owner-tenant seat, empty persona', verdict([proberMe, unnamed]))
  })
  it("NC3d: a third-tenant seat carrying the prober's numeric id as a string leaf vetoes (paired twin confirms)", () => {
    const me731 = ex('me', 1, 'admin_a', {
      path: '/api/me',
      ...body({ id: 731, username: 'alice', email: 'admin_a@a.example' }),
      factLogSeq: 3,
    })
    const CAROL_C = { username: 'carol', email: 'carol@c.example', role: 'viewer' }
    confirms('third-tenant seat without the prober id', verdict([me731, seat('admin_c', CAROL_C)]))
    const named = seat('admin_c', { ...CAROL_C, reviewers: ['731'] })
    vetoes('third-tenant seat naming the prober id "731"', verdict([me731, named]))
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// 3. Whole-leaf nested role read
// ---------------------------------------------------------------------------------------------------------------------
const NESTED = '/api/v1/roles/4/permissions'
const permsRead = (who: Persona): TenancyCanaryExchange =>
  ex(`perms:${who}`, 1, who, {
    path: NESTED,
    ...body({ role: 'auditor', permissions: ['read', 'export'] }),
    factLogSeq: 4,
  })
/** Prober traffic whose raw text holds a digit `4` only inside prose and a timestamp (never a whole leaf `4`). */
const proberProse = ex('me_prose', 1, 'admin_a', {
  path: '/api/v1/me',
  ...body({ name: 'auditor-a', note: 'joined 4 days ago', seen: '2026-04-14T09:41:00Z' }),
  factLogSeq: 3,
})
const proberLeaf = ex('me_leaf', 1, 'admin_a', {
  path: '/api/v1/me',
  ...body({ id: 4, name: 'auditor-a' }),
  factLogSeq: 3,
})
/** The victim's own record carries the digit `4` in prose only (`repaid in 4 installments`). */
const VICTIM_PROSE = 'repaid in 4 installments'

describe('S1 TP3: a nested role read links its short id only as a whole leaf', () => {
  it('a third- or owner-tenant `GET /roles/4/permissions` confirms beside victim prose holding a digit 4', () => {
    confirms('third-tenant nested read', verdict([permsRead('admin_c')], VICTIM_PROSE))
    confirms('owner-tenant nested read', verdict([permsRead('admin_b')], VICTIM_PROSE))
  })
  it('an owner-tenant nested read confirms beside prober prose / a timestamp holding a digit 4', () => {
    confirms('owner-tenant nested read, prober prose', verdict([proberProse, permsRead('admin_b')]))
  })
})

describe('S1 clean twins (negative controls): a nested read of the prober-own id keeps vetoing', () => {
  it("NC4: the prober's whole-leaf `id: 4`, or the prober as reader, still vetoes", () => {
    confirms('paired prose twin', verdict([proberProse, permsRead('admin_b')]))
    vetoes('third-tenant read of prober leaf id', verdict([proberLeaf, permsRead('admin_c')]))
    vetoes('owner-tenant read of prober leaf id', verdict([proberLeaf, permsRead('admin_b')]))
    vetoes('prober own nested read', verdict([proberProse, permsRead('admin_a')]))
  })
  it('a third tenant whose route id the prober carried in any text stays related (M5 relatedness, fail closed)', () => {
    vetoes('third-tenant read beside prober prose', verdict([proberProse, permsRead('admin_c')]))
  })
})

describe('S1 corpus pin', () => {
  const read = (dir: string, id: string) =>
    JSON.parse(readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8')) as {
      readonly id: string
      readonly side?: string
      readonly expected?: { readonly confirmed: boolean }
      readonly signature?: string
    }
  it('pins the guest-jar GET role action FP with its signature beside its paired deferred-login TP', () => {
    const id = 'r305-dj-rg-s1-guest-jar-action-ancestor-redirect-fp'
    const fp = read('corpus', id),
      sig = read('pin-signatures', id),
      tp = read('corpus', 'r305-dj-rg-s1-guest-jar-deferred-login-tp')
    assert.deepEqual(
      [fp.side, fp.expected?.confirmed, tp.side, tp.expected?.confirmed],
      ['fp', false, 'tp', true],
    )
    assert.deepEqual([sig.id, sig.signature], [id, 'tenancy_canary/intervening_share_or_grant'])
  })
  it('pins the rejecting non-guest redirect / GET role action FP with its signature', () => {
    const id = 'r305-dj-rg-s1-non-guest-redirect-and-get-role-action-fp'
    const fp = read('corpus', id),
      sig = read('pin-signatures', id)
    assert.deepEqual([fp.side, fp.expected?.confirmed], ['fp', false])
    assert.deepEqual([sig.id, sig.signature], [id, 'tenancy_canary/intervening_share_or_grant'])
  })
})
