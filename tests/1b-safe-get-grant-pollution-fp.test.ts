/**
 * An actor's own ordinary `GET` under a permission / access / member path is no grant to it (rung 1, SYNTHETIC app): it
 * used to pollute every round it sat in (`sealed_grant_before_probe`), so the lead was never reviewed on its wire facts.
 *   TP     a view clears whatever its path spells, a grant verb included, and whatever format it answers, in the window,
 *          run-wide and on any fork;
 *   CLEAN  a real grant write, a cookie, a redeemed link, a value handed on and a read that may have unlocked the probed
 *          request are all shown to the reviewer.
 * A claim that is no access-control question is polluted by no grant at all, only by a change of the round's own state.
 * The kernel is unchanged: its `isEffectiveGrant` still reads each of these hops as a candidate grant.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { wirePeerDenialsOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { factScopeOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const DOC = '/api/docs/7'
const TOKEN = 'k7Qm2Xv9Rp4L'
const JSON_HDR = { 'content-type': 'application/json' }
const answering = (body: unknown): Partial<KisFact> => ({ responseBody: JSON.stringify(body) })

const fact = (id: string, seq: number, path: string, over: Partial<KisFact> = {}): KisFact => ({
  ...{ exchangeId: id, seq, origin: ORIGIN, method: 'GET', path, status: 200 },
  ...{ actorPersona: 'member', actorTenant: 'org-a', isAnonymous: false },
  ...{ stateUniverse: { kind: 'canonical' }, requestHeaders: {}, responseHeaders: JSON_HDR },
  ...over,
})
const hop = (path: string, over: Partial<KisFact> = {}): KisFact =>
  fact('g', 2, path, { ...answering({ name: 'Harbour', total: 3 }), ...over })

const roundOf = (
  g: KisFact,
  {
    probed = {},
    before = [],
    prior = [],
    runWide = false,
  }: {
    probed?: Partial<KisFact>
    before?: readonly KisFact[]
    /** Facts of earlier rounds: their `seq` counts on the run's own log, never on this round's. */
    prior?: readonly KisFact[]
    runWide?: boolean
  } = {},
): KernelInputSnapshotV1 => {
  const probe = fact('p', 3, DOC, { ...answering({ id: 7, title: 'Plan' }), ...probed })
  const s = exportSnapshotOf([...prior, ...before, g, probe], 'p')
  return sanitizeKernelInputSnapshot({
    ...s,
    claims: {
      ...s.claims,
      transcript: [...before.map(f => f.exchangeId), ...(runWide ? [] : ['g']), 'p'],
      priorRunGrants: [...prior.map(f => f.exchangeId), ...(runWide ? ['g'] : [])],
    },
  })
}
const codeOf = (s: KernelInputSnapshotV1): string | null =>
  grantFactOf(s, NO_RUN_AUTHORITY)?.code ?? null
const shows = (name: string, s: KernelInputSnapshotV1): void =>
  assert.equal(codeOf(s), SEALED_GRANT_BEFORE_PROBE, name)

const VIEWS = [
  '/api/permissions/summary',
  '/projects/12/members/42',
  '/org/access/overview',
  '/api/members/42',
  '/api/v1/roles/3/permissions',
]
/** Joined, dotted and nested spellings of the same views. */
const PAGES = [
  '/access-control/user-roles',
  '/admin/user-roles/list.php',
  '/project_members/list_all.php',
  '/admin/roles/3/edit_form.php',
  '/access-control/role_permissions/overview.html',
  '/org/members/team-directory',
]
const HTML: Partial<KisFact> = {
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<html><body><h1>Roles</h1><table><tr><td>Editor</td></tr></table></body></html>',
}
const refusedBefore = fact('r', 1, DOC, { status: 403, responseBody: '{}' })

describe("the actor's own ordinary read under an authority path", () => {
  for (const path of VIEWS)
    test(`TP: GET ${path} pollutes nothing`, () => {
      const g = hop(path)
      const s = roundOf(g)
      assert.ok(isGrantOnWire(g), 'the kernel still reads the hop as a candidate grant')
      assert.equal(codeOf(s), null)
      assert.equal(codeOf(roundOf(g, { runWide: true })), null, 'run-wide')
    })

  for (const path of PAGES)
    test(`TP: GET ${path} answering a page pollutes nothing`, () => {
      const g = hop(path, HTML)
      assert.ok(isGrantOnWire(g), 'the kernel still reads the hop as a candidate grant')
      assert.equal(codeOf(roundOf(g)), null)
      assert.equal(codeOf(roundOf(g, { runWide: true })), null, 'run-wide')
      assert.equal(codeOf(roundOf(hop(path))), null, 'as JSON')
      const paged = hop(path, { ...HTML, query: { page: '2', sort: 'name' } })
      assert.equal(codeOf(roundOf(paged)), null, 'a paged list')
      // CLEAN: the same page on wire evidence that it conferred something.
      const session = { ...HTML.responseHeaders, 'set-cookie': 'role_ctx=Rk7mQ2xLp9Wz; Path=/' }
      shows('a cookie', roundOf(hop(path, { ...HTML, responseHeaders: session })))
      shows('an invite', roundOf(hop(path, { ...HTML, query: { invite: TOKEN } })))
      const valued = hop(path, { ...HTML, query: { t: TOKEN } })
      assert.equal(codeOf(roundOf(valued)), null, 'an unnamed value alone')
      shows('an unnamed value after a refusal', roundOf(valued, { before: [refusedBefore] }))
      shows('a refusal before it', roundOf(g, { before: [refusedBefore] }))
      shows('a write', roundOf(hop(path, { ...HTML, method: 'POST' })))
    })

  const REQUEST_ID = { requestHeaders: { 'X-Request-Id': 'req-1' } }
  for (const [name, g] of [
    ['a UUID', hop('/roles/550e8400-e29b-41d4-a716-446655440000/members')],
    ['a 6-digit id', hop('/members/123456')],
    ['a file name with a digit', hop('/members/doc_1.php?page=2', HTML)],
    ['a slug with a digit', hop('/roles/team-2')],
    ['a cursor', hop('/api/members/42?cursor=a1')],
    ['a request id the probe never sent', hop('/api/permissions/summary', REQUEST_ID)],
  ] as const)
    test(`TP: ${name} is no redeemed token`, () => {
      assert.equal(codeOf(roundOf(g)), null)
      assert.equal(codeOf(roundOf(g, { runWide: true })), null, 'run-wide')
      shows('CLEAN: after a refusal', roundOf(g, { before: [refusedBefore] }))
    })

  test('TP: a route that ends in its one authority word never was a candidate', () => {
    const g = hop('/projects/12/access')
    assert.equal(isGrantOnWire(g), false)
    assert.equal(codeOf(roundOf(g)), null)
  })

  test('TP: with the session both requests carry', () => {
    const auth = { requestHeaders: { authorization: 'Bearer Sess9f8e7d6c5b4a' } }
    assert.equal(codeOf(roundOf(hop(VIEWS[0]!, auth), { probed: auth })), null)
  })
})

describe('CLEAN: a hop that may have changed what the actor may do', () => {
  test('an invitation or share link redeems its token', () => {
    for (const path of [
      `/invitations/${TOKEN}`,
      `/team-invitations/${TOKEN}`,
      `/invitation_links/${TOKEN}`,
      `/share/${TOKEN}`,
    ])
      shows(path, roundOf(hop(path)))
    // A verb in the route of a safe read, with nothing redeemed and an inert answer, shows no change of state.
    for (const path of [
      '/api/members/42/accept',
      '/api/team-members/redeem',
      '/api/members/join',
      '/access/create',
    ]) {
      assert.equal(codeOf(roundOf(hop(path))), null, `TP: ${path}`)
      shows(`${path} after a refusal`, roundOf(hop(path), { before: [refusedBefore] }))
    }
  })

  test('a real write', () => {
    const sent = { requestHeaders: JSON_HDR, requestBody: '{"role":"editor"}' }
    for (const method of ['POST', 'PUT', 'PATCH'])
      for (const path of VIEWS) shows(`${method} ${path}`, roundOf(hop(path, { method, ...sent })))
  })

  test('an answer that set a cookie, issued a credential or moved the client', () => {
    const moved: readonly Record<string, string>[] = [
      { 'set-cookie': 'role_ctx=Rk7mQ2xLp9Wz; Path=/' },
      { 'x-auth-token': TOKEN },
      { location: '/home' },
      { refresh: '0; url=/home' },
    ]
    for (const extra of moved)
      for (const path of VIEWS)
        shows(
          `${path} ${Object.keys(extra)[0]}`,
          roundOf(hop(path, { responseHeaders: { ...JSON_HDR, ...extra } })),
        )
  })

  test('a request that carries something of its own', () => {
    const path = VIEWS[0]!
    assert.equal(codeOf(roundOf(hop(`${path}?redeem=now`))), null, 'TP: a plain word')
    shows('a query', roundOf(hop(`${path}?redeem=${TOKEN}`)))
    shows('a query record', roundOf(hop(path, { query: { redeem: TOKEN } })))
    shows('a header', roundOf(hop(path, { requestHeaders: { 'x-invite': TOKEN } })))
    shows('a body', roundOf(hop(path, { requestBody: '{"grant":"admin"}' })))
    const override = { requestHeaders: { 'x-http-method-override': 'PUT' } }
    shows('an override', roundOf(hop(path, override), { probed: override }))
    shows('a host flag', roundOf(hop(path, { isShareOrGrantMutation: true })))
  })

  test('a value the read showed and the probe presents', () => {
    const g = hop('/api/v1/roles/3/permissions', answering({ roleId: 3, invite: 'xkqvbnmwzrtp' }))
    shows('presented', roundOf(g, { probed: { query: { t: 'xkqvbnmwzrtp' } } }))
    assert.equal(codeOf(roundOf(g)), null, 'its twin that presents none')
  })

  test('an unlisted action word or an odd answer counts once the probed request was refused before it', () => {
    for (const g of [
      hop('/api/memberships/42/approve'),
      hop('/api/memberships/approve/42'),
      hop('/api/members/42/43'),
      hop('/api/memberships/approve-42'),
      hop(`/api/memberships/${TOKEN}`),
      hop(`/api/collaborators/${TOKEN}`),
      hop('/api/access/48291375'),
      hop('/api/memberships/approve', answering({ ok: true })),
      hop(VIEWS[0]!, { responseBody: 'access granted' }),
      hop(VIEWS[0]!, { responseBody: '{"name":"Harb' }),
    ]) {
      const name = `${g.path} ${g.responseBody}`
      shows(name, roundOf(g, { before: [refusedBefore] }))
      assert.equal(codeOf(roundOf(g)), null, `TP: ${name} unlocked nothing on the wire`)
    }
    const cut = { ...JSON_HDR, [BROKER_CUT_MARK_HEADER]: '1' }
    shows('cut by the broker', roundOf(hop(VIEWS[0]!, { responseHeaders: cut })))
  })

  test('the probed request was refused before the read, or at no provable time', () => {
    const refused = (seq: number | null): KisFact =>
      fact('r', 1, DOC, { seq, status: 403, responseBody: '{}' })
    shows('refused before', roundOf(hop(VIEWS[0]!), { before: [refused(1)] }))
    shows('unordered', roundOf(hop(VIEWS[0]!), { before: [refused(null)] }))
    const other = { ...refused(1), actorPersona: 'guest' }
    assert.equal(codeOf(roundOf(hop(VIEWS[0]!), { before: [other] })), null, "another's refusal")
  })

  test('an earlier round refused the probed request: its run-log seq never places it after the read', () => {
    const g = hop('/api/members/overview')
    const refused = (over: Partial<KisFact> = {}): KisFact =>
      fact('r', 90, DOC, { status: 403, responseBody: '{}', ...over })
    shows('a later-looking seq', roundOf(g, { prior: [refused()] }))
    shows('an earlier-looking seq', roundOf(g, { prior: [refused({ seq: 1 })] }))
    // A run-wide read counts only when it names the probed object or the actor.
    const touching = hop(`${DOC}/members/overview`)
    assert.equal(codeOf(roundOf(touching, { runWide: true })), null, 'TP: nothing was refused')
    shows('a run-wide read', roundOf(touching, { runWide: true, before: [refused()] }))

    const guest = refused({ actorPersona: 'guest' })
    assert.equal(codeOf(roundOf(g, { prior: [guest] })), null, "TP: another's refusal")
    const elsewhere = refused({ path: '/api/docs/8' })
    assert.equal(codeOf(roundOf(g, { prior: [elsewhere] })), null, 'TP: another request refused')
    const inRound = roundOf(g, { before: [refused({ seq: 2.5 })] })
    assert.equal(codeOf(inRound), null, 'TP: the round itself refused it after the read')
    const stamped = roundOf(
      { ...g, sentOrder: 10, doneOrder: 11 },
      {
        prior: [refused({ seq: 1, sentOrder: 12, doneOrder: 13 })],
      },
    )
    assert.equal(codeOf(stamped), null, 'TP: host stamps place it after the read')
  })
})

describe('a grant beside a claim that is no access-control question', () => {
  const GRANTS: readonly KisFact[] = [
    hop(`/invitations/${TOKEN}`),
    hop(`${DOC}/shares`, { method: 'POST', status: 201, requestBody: '{"to":"member"}' }),
    hop(VIEWS[0]!, { isShareOrGrantMutation: true }),
  ]
  const under = (oracle: string, s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
    ...s,
    oracle,
  })
  const wireOf = (s: KernelInputSnapshotV1): string => {
    const wire = thinWireEffectOf(s, WIRE_ONLY)
    return wire.kind === 'refused' ? wire.reason : wire.kind
  }

  for (const oracle of ['oob_custody', 'ssrf'])
    test(`TP: an ${oracle} lead keeps its review`, () => {
      assert.equal(factScopeOf(oracle), 'not_access_control')
      for (const g of GRANTS) {
        const s = under(oracle, roundOf(g))
        assert.equal(codeOf(s), null, `${g.method} ${g.path}`)
        assert.equal(wireOf(s), 'source_only', 'reviewed, and never as a live effect')
      }
      // A grant of an earlier round that names the probed object.
      const prior = roundOf(GRANTS[1]!, { runWide: true })
      shows('its access-control twin', prior)
      assert.equal(codeOf(under(oracle, prior)), null, 'a prior grant')
    })

  test('TP: nor does a grant frontier the kernel saw move', () => {
    const reasonCode = 'db_row_diff_grant_frontier_moved'
    const s = { ...roundOf(hop('/api/notes')), reasonCode }
    assert.equal(codeOf(under('ssrf', s)), null)
    assert.equal(codeOf(s), reasonCode, 'its access-control twin')
  })

  test('CLEAN: the reviewer is shown the same grant beside an access-control claim, or one no registry knows', () => {
    for (const g of GRANTS)
      for (const oracle of ['tenancy_canary', 'intra_tenant_rbac', 'egress_exfil', 'no_such_class'])
        shows(`${oracle} ${g.path}`, under(oracle, roundOf(g)))
  })

  test("CLEAN: a change of the round's own state still pollutes it", () => {
    const s = { ...roundOf(GRANTS[0]!), reasonCode: 'intervening_mutation' }
    assert.equal(codeOf(under('ssrf', s)), 'intervening_mutation')
  })
})

describe('a grant verb in the path of a safe read on a fork the probe never ran on', () => {
  const [A, B] = [
    { kind: 'fork', forkId: 'fork-a' },
    { kind: 'fork', forkId: 'fork-b' },
  ] as const satisfies readonly StateUniverse[]
  const LIVE: StateUniverse = { kind: 'canonical' }
  const UNATTESTED: StateUniverse = { kind: 'unattested' }
  const ROUTES = ['/access/create', '/members/add', '/invitations/info', `${DOC}/members/add`]

  /** The probe ran on `at`; the one peer denial its witness rests on ran on fork A, where the read ran too. */
  const besideDenial = (
    g: KisFact,
    {
      at = B,
      probed = {},
      denied = {},
      before = [],
    }: {
      at?: StateUniverse
      probed?: Partial<KisFact>
      denied?: Partial<KisFact>
      before?: readonly KisFact[]
    } = {},
  ): KernelInputSnapshotV1 => {
    const peer = { actorPersona: 'admin', stateUniverse: A }
    const s = roundOf(g, {
      probed: { stateUniverse: at, ...probed },
      before: [
        fact('peer', 0, DOC, { ...peer, status: 403, ...denied }),
        fact('rank-served', 0, '/api/admin/keys', { ...peer, ...answering({ keys: 3 }) }),
        fact('rank-refused', 0, '/api/admin/keys', { stateUniverse: A, status: 403 }),
        ...before,
      ],
    })
    const probe = s.facts.find(f => f.exchangeId === 'p')!
    assert.deepEqual(
      wirePeerDenialsOf(s, probe).map(f => f.exchangeId),
      ['peer'],
      'the witness rests on the denial',
    )
    return s
  }
  const onA = (path: string, over: Partial<KisFact> = {}): KisFact =>
    hop(path, { stateUniverse: A, ...over })

  for (const path of ROUTES)
    test(`TP: GET ${path} on a foreign fork is no candidate at all`, () => {
      const g = onA(path)
      assert.ok(isGrantOnWire(g), 'the kernel still reads the hop as a candidate grant')
      for (const at of [B, LIVE]) {
        assert.equal(codeOf(besideDenial(g, { at })), null, at.kind)
        assert.equal(codeOf(roundOf(g, { probed: { stateUniverse: at } })), null, 'no denial')
      }
    })

  test('only what it did, never its route, shows it on the same fork, the live target or no attested universe', () => {
    const universes: readonly StateUniverse[] = [B, LIVE, UNATTESTED]
    for (const path of ROUTES)
      for (const at of universes) {
        const bare = hop(path, { stateUniverse: at })
        assert.equal(codeOf(besideDenial(bare)), null, `TP: ${path} on ${at.kind}`)
        const redeeming = { ...bare, query: { invite: TOKEN } }
        shows(`${path} on ${at.kind}`, besideDenial(redeeming))
      }
  })

  test('CLEAN: wire evidence that it conferred something is still shown', () => {
    const conferring: readonly Record<string, string>[] = [
      { 'set-cookie': 'role_ctx=Rk7mQ2xLp9Wz; Path=/' },
      { location: '/home' },
      { refresh: '0; url=/home' },
      { 'x-auth-token': TOKEN },
    ]
    for (const path of ROUTES) {
      for (const extra of conferring)
        shows(
          `${path} ${Object.keys(extra)[0]}`,
          besideDenial(onA(path, { responseHeaders: { ...JSON_HDR, ...extra } })),
        )
      shows(`${path} ?redeem`, besideDenial(onA(`${path}?redeem=${TOKEN}`)))
      shows(`${path} query record`, besideDenial(onA(path, { query: { redeem: TOKEN } })))
      shows(`${path} header`, besideDenial(onA(path, { requestHeaders: { 'x-invite': TOKEN } })))
      shows(`${path} body`, besideDenial(onA(path, { requestBody: '{"grant":"admin"}' })))
      shows(`${path} write`, besideDenial(onA(path, { method: 'POST' })))
      shows(`${path} host flag`, besideDenial(onA(path, { isShareOrGrantMutation: true })))
      const override = { requestHeaders: { 'x-http-method-override': 'PUT' } }
      shows(`${path} override`, besideDenial(onA(path, override)))
    }
  })

  test('CLEAN: a refusal of the probed request before it, or at no provable time, is still shown', () => {
    for (const seq of [1, null]) {
      const refused = { ...refusedBefore, seq, stateUniverse: B }
      shows(`seq ${seq}`, besideDenial(onA('/access/create'), { before: [refused] }))
    }
  })

  test('CLEAN: a value it showed that the probe presents is still shown', () => {
    const g = onA('/invitations/info', answering({ code: TOKEN }))
    assert.equal(codeOf(besideDenial(g)), null, 'TP: its twin nobody presents')
    const presents = { requestHeaders: { 'x-ref': TOKEN } }
    shows('the probe', besideDenial(g, { probed: presents }))
    // A read changes nothing for the request that was refused, whatever that request presents.
    assert.equal(codeOf(besideDenial(g, { denied: presents })), null, 'the denial')
  })
})
