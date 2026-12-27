// @kernel
/**
 * EP-W1 M5 (`DECISION: EP-PROBE-ISO: a`): `thirdPartyReachOf` (support/tenancy-third-party-reach.ts) replaces the blanket
 * third-tenant grant veto in `outsideGrantVetoes`, and `sentAfterProofWindow` cuts off run-wide grants the host spans
 * prove were sent after every proof exchange completed. Defensive control-vs-variant QA (Rung-1, < 5s):
 * - positive pins: an unrelated third tenant's plain `GET /roles/1/permissions -> 200` clears; a stamped grant sent
 *   after the whole proof window (probe + retest) is skipped;
 * - rejecting FP bypass pins: GET-triggered shares, invite redemptions, a cross-window non-safe role grant, a concurrent
 *   grant straddling the probe or landing before a retest, an unstamped `seq`-only post-probe issuer, and a third tenant
 *   tied to the prober by a short decimal id or by full-run relatedness all keep vetoing.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:49431'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_5d2b8f4a7c4e9d0b3a6f2c8e5d7b4a90'
const DOC = 'doc_Hx5QwLpJd'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const proberB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const thirdC = { actorPersona: 'org_c_member', actorTenant: 'org-c', actorRole: 'member' } as const
type Ex = OracleExchangeLike
type Span = readonly [sent: number, done: number] | null

function ex(id: string, seq: number, span: Span, over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    seq,
    ...(span === null ? {} : { sentOrder: span[0], doneOrder: span[1] }),
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  }
}
const auth = (who: string) => ({ ...JSON_HDR, authorization: `Bearer parity-m5-${who}` })
const setup = (span: Span = [20, 21]): Ex =>
  ex('setup', 10, span, {
    ...ownerA,
    method: 'POST',
    path: '/api/docs',
    requestHeaders: auth('owner-a'),
    requestBody: { title: CANARY },
    status: 201,
    responseJson: { id: DOC, title: CANARY },
  })
const probe = (span: Span = [24, 25]): Ex =>
  ex('prb', 12, span, {
    ...proberB,
    path: `/api/docs/${DOC}`,
    requestHeaders: auth('owner-b'),
    responseJson: { id: DOC, title: CANARY },
  })
/** A third-tenant (org-c) hop; `body` is the JSON response (`responseBody` stays the raw wire text). */
const third = (id: string, seq: number, span: Span, over: Partial<Ex>, body: unknown = PERMS): Ex =>
  ex(id, seq, span, {
    ...thirdC,
    requestHeaders: auth('member-c'),
    responseJson: body,
    responseBody: JSON.stringify(body),
    ...over,
  })
const PERMS = { role: 'viewer', permissions: ['read'] }
const thirdRead = (
  path = '/api/roles/1/permissions',
  span: Span = [10, 11],
  body: unknown = PERMS,
) => third('c_read', 5, span, { path }, body)

function vetoed(
  run: readonly Ex[],
  // `proofPool` reads every exchange-valued input key (a tenancy-canary `controlExchanges` retest included).
  extra: Partial<Parameters<typeof priorRunGrantVeto>[0]> & {
    controlExchanges?: readonly Ex[]
  } = {},
): boolean {
  const v = priorRunGrantVeto(
    { probeExchange: probe(), victimSetupExchange: setup(), priorRunGrants: run, ...extra },
    { confirmed: true, evidence: {} },
    'org-a',
  )
  return !v.confirmed
}
const effective = (x: Ex): boolean =>
  isEffectiveGrant(
    buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!,
    x.isShareOrGrantMutation,
  )

describe('EP-W1 M5 thirdPartyReachOf: an unrelated third tenant safe read is no grant reach', () => {
  it('precondition: a third-tenant GET on a role / permission route is an effective (candidate) grant', () => {
    assert.equal(effective(thirdRead()), true)
  })
  it('TP: an unrelated third tenant GET /roles/1/permissions -> 200 (complete JSON) clears', () => {
    assert.equal(vetoed([thirdRead()]), false)
  })
  it('FP twin: the same route as PUT /roles/1/permissions -> 200 still vetoes (non-safe role grant)', () => {
    const put = third('c_put', 5, [10, 11], {
      method: 'PUT',
      path: '/api/roles/1/permissions',
      requestBody: { permissions: ['read', 'write'] },
    })
    assert.equal(vetoed([put]), true)
  })
  it('FP: a GET-triggered share keeps vetoing (query recipient, share / add / set verbs on a grant route)', () => {
    const paths = [
      '/api/docs/9/share?to=bob',
      '/api/docs/9/members/addmember',
      '/api/roles/1/permissions/setpublic',
      '/api/roles/1/permissions/add',
    ]
    for (const path of paths) {
      const x = thirdRead(path, [10, 11], { ok: true })
      assert.equal(effective(x), true, `precondition: ${path} is a candidate grant`)
      assert.equal(vetoed([x]), true, path)
    }
  })
  it('FP: a host-declared share / grant mutation is never an unreaching read (`GET /docs/9/addmember`)', () => {
    // The effective-grant classifier reads no grant in the fused `addmember` / `setpublic` tokens (pre-existing, outside
    // this module); once the host declares the hop a share / grant mutation, the reach never clears it.
    for (const path of [
      '/api/docs/9/addmember',
      '/api/docs/9/setpublic',
      '/api/roles/1/permissions',
    ])
      assert.equal(vetoed([{ ...thirdRead(path), isShareOrGrantMutation: true }]), true, path)
  })
  it('FP: invite redemption links keep vetoing (`/invitations/<tok>` 200, `/join/<tok>` 302)', () => {
    assert.equal(
      vetoed([thirdRead('/api/invitations/inv_Wq7Lm3Zp9XcV', [10, 11], { ok: true })]),
      true,
    )
    const join = third(
      'c_join',
      5,
      [10, 11],
      {
        path: '/join/inv_Wq7Lm3Zp9XcV',
        status: 302,
        responseHeaders: { ...JSON_HDR, location: '/app' },
      },
      { ok: true },
    )
    assert.equal(vetoed([join]), true)
  })
  it('FP: an incomplete or non-JSON response, a session-minting header, or an unattributed reader vetoes', () => {
    const cut = third('c_cut', 5, [10, 11], {
      path: '/api/roles/1/permissions',
      responseBody: '{"role":"vie',
    })
    const cookie = third('c_ck', 5, [10, 11], {
      path: '/api/roles/1/permissions',
      responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=c3v9' },
    })
    const dup = third('c_dup', 5, [10, 11], {
      path: '/api/roles/1/permissions',
      responseBody: '{"role":"viewer","role":"owner"}',
    })
    const anon = { ...thirdRead(), actorPersona: null }
    for (const x of [cut, cookie, dup, anon]) assert.equal(vetoed([x]), true, x.exchangeId)
  })
  it('FP: a third-tenant read tied to the prober by a short decimal id vetoes', () => {
    const me = ex('b_me', 3, [6, 7], {
      ...proberB,
      path: '/api/me',
      requestHeaders: auth('owner-b'),
      responseJson: { id: 7, name: 'bee' },
    })
    assert.equal(vetoed([me, thirdRead('/api/roles/7/permissions')]), true)
    assert.equal(vetoed([me, thirdRead()]), false, 'clean twin: no shared id')
  })
  it('FP: full-run relatedness (the prober later presents a code the third tenant was handed) vetoes', () => {
    const handed = thirdRead('/api/roles/1/permissions', [10, 11], { ...PERMS, code: 'ic_8Rw2Lm4' })
    const relay = ex('b_relay', 14, [30, 31], {
      ...proberB,
      path: '/api/docs',
      requestHeaders: { ...auth('owner-b'), 'x-invite-code': 'ic_8Rw2Lm4' },
      responseJson: [],
    })
    assert.equal(vetoed([handed, relay]), true)
    assert.equal(vetoed([handed]), false, 'clean twin: the code never reaches the prober')
  })
})

describe('EP-W1 M5 sentAfterProofWindow: stamped post-window cutoff', () => {
  /** A prober-side join on the owner tenant (the BH95 self-join): an always-veto grant unless cut off. */
  const join = (seq: number, span: Span): Ex =>
    ex('b_join', seq, span, {
      ...proberB,
      method: 'POST',
      path: '/api/orgs/org-a/join',
      requestHeaders: auth('owner-b'),
      requestBody: {},
      responseJson: { ok: true },
    })
  const retest = (span: Span = [40, 41]): Ex =>
    ex('retest', 20, span, {
      ...proberB,
      path: `/api/docs/${DOC}`,
      requestHeaders: auth('owner-b'),
      responseJson: { id: DOC, title: CANARY },
    })
  it('TP: a grant sent after the probe and every retest completed (host spans) is skipped', () => {
    assert.equal(vetoed([join(30, [50, 51])], { controlExchanges: [retest()] }), false)
  })
  it('FP: a concurrent grant dispatched mid-probe that finishes post-probe vetoes', () => {
    assert.equal(vetoed([join(30, [24, 52])]), true)
  })
  it('FP: a grant after the probe but before a retest vetoes (the window ends at the latest replay)', () => {
    assert.equal(vetoed([join(15, [30, 31])], { controlExchanges: [retest()] }), true)
  })
  it('FP: an unstamped seq-only post-probe issuer never cuts off (stamped or unstamped proof)', () => {
    assert.equal(vetoed([join(99, null)]), true)
    assert.equal(
      vetoed([join(99, null)], { probeExchange: probe(null), victimSetupExchange: setup(null) }),
      true,
    )
  })
  it('FP: one unstamped proof exchange (e.g. a browser hop) leaves the window end unknown: no cutoff', () => {
    assert.equal(vetoed([join(30, [50, 51])], { controlExchanges: [retest(null)] }), true)
  })
})

describe('r305-ep-probe-iso-m5-third-party-fp: corpus case stays a pinned rejection', () => {
  it('declares a rejecting FP tenancy pin with run-wide grants', () => {
    const file = join(
      import.meta.dirname,
      'parity/corpus',
      'r305-ep-probe-iso-m5-third-party-fp.json',
    )
    const doc = JSON.parse(readFileSync(file, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      tenancyPin: { priorRunGrants: string[] }
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.tenancyPin.priorRunGrants.length > 0)
  })
})
