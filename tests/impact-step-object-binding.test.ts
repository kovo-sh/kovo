/**
 * Object binding of controls, readbacks and cited provenance (kernel lane): a citation counts only when it is bound to
 * the claim's exact object and operation. Each rejecting pin has a clean twin that still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { collectCitedReceiptExchanges } from '../src/server/composite-terminal.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { deriveHostObservedRequiredRole } from '../src/server/evidence-provenance.ts'
import { probeOwnsServedRecord } from '../src/server/proof-kernel/publicness.ts'
import {
  boundReadbackPair,
  sameImpactTarget,
} from '../src/server/kernel/invariants/impact-step-binding.ts'
import { selectVerifiedPostMutationReadback } from '../src/server/kernel/invariants/state-witness.ts'
import { bindEvidence } from '../src/server/kernel/support/evidence-binding.ts'
import {
  verifyRepeatedTransitionControl,
  type ImpactStep,
  type RepeatedTransitionCandidate,
  type RoleName,
} from '../src/server/oracle-invariants.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const JSON_CT = { 'content-type': 'application/json' }
const SECRET = `sk_live_${'0123456789abcdef'.repeat(2)}`

function step(id: string, over: Partial<ImpactStep> & { pathAndQuery: string }): ImpactStep {
  return {
    id,
    arm: 'probe',
    method: 'GET',
    status: 200,
    actor: {
      handle: 'alice',
      role: 'member',
      tenant: 't1',
      auth: 'bearer',
      sameSite: null,
    },
    requestHeaders: { authorization: `Bearer ${id}-token` },
    ...over,
  }
}
const as = (handle: string, role: RoleName) => ({
  handle,
  role,
  tenant: 't1',
  auth: 'bearer' as const,
  sameSite: null,
})
const routeOf = (s: ImpactStep): string => (s.pathAndQuery ?? s.route ?? '').split('?')[0]!

describe('required role is derived only from a control bound to the disclosing read', () => {
  const probe = step('p1', {
    pathAndQuery: '/api/tokens?user_id=42',
    actor: as('viewer-1', 'viewer'),
    json: { token: SECRET },
  })
  const control = (pathAndQuery: string, over: Partial<ImpactStep> = {}) =>
    step('c1', {
      arm: 'control',
      pathAndQuery,
      actor: as('admin-1', 'admin'),
      json: { token: 'redacted' },
      ...over,
    })

  it('rejects an admin read of another object on the same query-string route', () => {
    const steps = [probe, control('/api/tokens?user_id=7')]
    assert.equal(
      deriveHostObservedRequiredRole(
        steps,
        'disclosure',
        undefined,
        routeOf,
        probeOwnsServedRecord,
      ),
      null,
    )
  })

  it('rejects an admin control that is another GraphQL operation on the shared endpoint', () => {
    const gql = (query: string) => ({ requestJson: { query }, requestHeaders: JSON_CT })
    const p = {
      ...probe,
      method: 'POST',
      pathAndQuery: '/graphql',
      ...gql('{ myTokens { token } }'),
    }
    const c = control('/graphql', { method: 'POST', ...gql('{ tokenPolicy { masked } }') })
    assert.equal(
      deriveHostObservedRequiredRole(
        [p, c],
        'disclosure',
        undefined,
        routeOf,
        probeOwnsServedRecord,
      ),
      null,
    )
  })

  it('clean twin: an admin read of the same object still yields the required role', () => {
    const steps = [probe, control('/api/tokens?user_id=42')]
    assert.equal(
      deriveHostObservedRequiredRole(
        steps,
        'disclosure',
        undefined,
        routeOf,
        probeOwnsServedRecord,
      ),
      'admin',
    )
  })
})

describe('repeated-transition refusal control binds the body-addressed object', () => {
  const redeem = (id: string, couponId: string, over: Partial<ImpactStep> = {}) =>
    step(id, {
      method: 'POST',
      pathAndQuery: '/api/coupons/redeem',
      requestJson: { couponId },
      requestHeaders: JSON_CT,
      ...over,
    })
  const first = redeem('t1', 'cpn_multi')
  const second = redeem('t2', 'cpn_multi')
  const repeated: RepeatedTransitionCandidate = {
    verified: true,
    changedFields: ['balance'],
    invariantFields: [],
    firstStep: first,
    secondStep: second,
    beforeFirst: null,
    midRead: null,
    afterSecond: null,
    numericTransitions: [],
    arrayTransitions: [],
    citedWindowIncomplete: false,
    uncitedMutatingIds: [],
  }
  const verdict = (control: ImpactStep) =>
    verifyRepeatedTransitionControl({
      steps: [first, second, control],
      repeated,
      boundary: false,
      oracleDeclared: false,
      allTranscriptSteps: null,
    })

  it('rejects a refusal of a different coupon as the single-use control', () => {
    const r = verdict(redeem('c1', 'cpn_spent', { arm: 'control', status: 409 }))
    assert.equal(r.kind === 'refusal_control', false)
    assert.equal(r.satisfied, false)
  })

  it('clean twin: a refusal of the same coupon is still the single-use control', () => {
    const r = verdict(redeem('c1', 'cpn_multi', { arm: 'control', status: 409 }))
    assert.equal(r.kind, 'refusal_control')
    assert.equal(r.satisfied, true)
  })

  it('pairs a before/after readback only on the same body-addressed object', () => {
    const read = (id: string, recordId: string) =>
      step(id, {
        method: 'POST',
        pathAndQuery: '/api/records/get',
        requestJson: { id: recordId },
        requestHeaders: JSON_CT,
      })
    const probe = step('m1', { method: 'PATCH', pathAndQuery: '/api/records/rec_x' })
    const opts = { probeIsDelete: false, anyBaseline: () => false }
    const unbound = [read('r1', 'rec_y'), probe, read('r2', 'rec_x')]
    assert.equal(boundReadbackPair(unbound, [unbound[0]!, unbound[2]!], probe, opts).after, null)
    const bound = [read('r1', 'rec_x'), probe, read('r2', 'rec_x')]
    const pair = boundReadbackPair(bound, [bound[0]!, bound[2]!], probe, opts)
    assert.equal(pair.before?.id, 'r1')
    assert.equal(pair.after?.id, 'r2')
  })

  it('binds through the shared primitive: other REST args or method never bind', () => {
    const a = redeem('a', 'cpn_multi')
    const bind = (citation: ImpactStep) =>
      bindEvidence([{ dimension: 'object', via: 'impact_step', claim: a, citation }])
    assert.equal(bind(redeem('b', 'cpn_multi')).bound, true)
    assert.equal(bind(redeem('b', 'cpn_spent')).bound, false)
    const arr = (id: string, body: unknown) => redeem(id, 'x', { requestJson: body })
    assert.equal(
      sameImpactTarget(arr('a', ['cpn_multi']), arr('b', ['cpn_spent'])),
      false,
      'array body',
    )
    assert.equal(sameImpactTarget(arr('a', ['cpn_multi']), arr('b', ['cpn_multi'])), true)
    assert.equal(sameImpactTarget(a, redeem('b', 'cpn_multi', { method: 'PUT' })), false)
    assert.equal(
      sameImpactTarget(
        step('g1', { pathAndQuery: '/api/items/1', route: '/api/items/:id' }),
        step('g2', { pathAndQuery: '/api/items/2', route: '/api/items/:id' }),
      ),
      false,
    )
  })
})

describe('post-mutation readback must be bound to the terminal object', () => {
  const entry = (
    exchangeId: string,
    timestampMs: number,
    s: Partial<HydratableEntry['step']> & { method: string; pathAndQuery: string },
  ): HydratableEntry => ({
    exchangeId,
    timestampMs,
    origin: 'http://app.test',
    step: {
      arm: 'control',
      status: 200,
      actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
      // systemic-26b15aeae5: the host records an observed (possibly empty) request header plane on every step.
      requestHeaders: {},
      ...s,
    },
  })
  const term = entry('term', 100, {
    arm: 'probe',
    method: 'PATCH',
    pathAndQuery: '/api/v1/orgs/org_b/projects/prj_58213/settings',
    body: '{"ok":true}',
  })
  const select = (
    rb: HydratableEntry,
    t: HydratableEntry = term,
    extra: HydratableEntry[] = [],
    cross = true,
  ) =>
    selectVerifiedPostMutationReadback(
      [rb.exchangeId],
      t,
      new Map([t, rb, ...extra].map(e => [e.exchangeId, e] as const)),
      cross,
      () => false,
      () => true,
      () => false,
    ).postMutRb?.exchangeId ?? null
  const activity = (ts = 200) =>
    entry('rb', ts, {
      method: 'GET',
      pathAndQuery: '/api/v1/activity',
      body: '{"events":[{"kind":"login"}]}',
    })

  it('rejects an unrelated later read as the witness that the target changed', () => {
    assert.equal(select(activity()), null)
  })

  it('rejects a readback sharing only one entry with the record the terminal returned', () => {
    const t = { ...term, step: { ...term.step, body: '{"ok":true,"orgId":"org_b"}' } }
    const rb = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/activity',
      body: '{"orgId":"org_b","kind":"login"}',
    })
    assert.equal(select(rb, t), null)
  })

  it('rejects an envelope-only record and an unauthenticated (401) earlier denial as bindings', () => {
    const env = { ...term, step: { ...term.step, body: '{"success":true,"status":"ok"}' } }
    const rb = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/activity',
      body: '{"success":true,"status":"ok","data":{"total":2}}',
    })
    assert.equal(select(rb, env), null, 'envelope scalars shared with a stub ack')
    const stale = { ...activity(50), exchangeId: 'pre', step: { ...activity().step, status: 401 } }
    assert.equal(
      select(activity(), term, [stale]),
      null,
      '401 session expiry is no denied -> granted flip',
    )
  })

  it('rejects shared response metadata and a differently shaped earlier denial as bindings', () => {
    const meta = '"meta":{"apiVersion":"2024-06-01","node":"api-3"}'
    const t = {
      ...term,
      step: { ...term.step, requestJson: { visibility: 'public' }, body: `{"ok":true,${meta}}` },
    }
    const rb = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/activity',
      body: `{"total":2,${meta}}`,
    })
    assert.equal(select(rb, t), null, 'a metadata record the terminal request never wrote')
    const hdr = (org: string, ts: number, status: number, id: string) => ({
      ...activity(ts),
      exchangeId: id,
      step: { ...activity().step, status, requestHeaders: { 'x-org-id': org } },
    })
    assert.equal(
      select(hdr('org_a', 200, 200, 'rb'), term, [hdr('org_b', 50, 403, 'pre')]),
      null,
      'a tenant selector header explains the 403 -> 200 flip',
    )
    const post = (id: string, ts: number, status: number, obj: string) =>
      entry(id, ts, {
        method: 'POST',
        pathAndQuery: '/api/v1/lookup',
        requestJson: { id: obj },
        status,
        body: '{}',
      })
    assert.equal(
      select(post('rb', 200, 200, 'obj_2'), term, [post('pre', 50, 403, 'obj_1')]),
      null,
      'another body explains the 403 -> 200 flip',
    )
  })

  it('rejects an ancestor-route read above every object slot of the terminal path', () => {
    const root = entry('rb', 200, { method: 'GET', pathAndQuery: '/api/v1', body: '{"total":2}' })
    assert.equal(select(root), null)
    const nested = {
      ...term,
      step: {
        ...term.step,
        pathAndQuery: '/api/v1/orgs/org_b/teams/team_4410/projects/prj_58213/settings',
      },
    }
    const team = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b/teams/team_4410',
      body: '{"total":2}',
    })
    assert.equal(select(team, nested), null, 'an ancestor sharing only an enclosing id')
    const short = {
      ...term,
      step: {
        ...term.step,
        pathAndQuery: '/api/v1/orgs/org_b/teams/team_4410/projects/7/settings',
      },
    }
    assert.equal(select(team, short), null, 'an enclosing-team read for a short numeric project id')
    const slugged = {
      ...term,
      step: {
        ...term.step,
        pathAndQuery: '/api/v1/orgs/org_b/teams/team_4410/projects/apollo/settings',
      },
    }
    assert.equal(select(team, slugged), null, 'an enclosing-team read for a slug-addressed project')
    const slugTerm = {
      ...term,
      step: {
        ...term.step,
        pathAndQuery: '/api/v1/orgs/org_b/projects/apollo/settings',
        requestJson: { visibility: 'public' },
      },
    }
    const slugListing = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b/projects',
      body: '{"projects":[{"slug":"hermes","visibility":"public"}]}',
    })
    assert.equal(
      select(slugListing, slugTerm),
      null,
      'a parent listing of a slug-addressed project via the written value',
    )
    const counted = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b/teams/team_4410',
      body: '{"projects":7}',
      json: { projects: 7 },
    })
    assert.equal(select(counted, short), null, 'a count equal to a short id is no object reference')
    const paged = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b/teams/team_4410/projects?page=7',
      body: '{"page":7}',
    })
    assert.equal(
      select(paged, short),
      null,
      'a page number equal to a short id is no object reference',
    )
    const project7 = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b/teams/team_4410/projects/7/settings',
      body: '{"visibility":"public"}',
    })
    assert.equal(select(project7, short), 'rb', 'clean twin: a read of project 7 settings')
    const listing = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs',
      body: '{"items":[{"id":"prj_58213","visibility":"public"}]}',
      json: { items: [{ id: 'prj_58213', visibility: 'public' }] },
    })
    assert.equal(
      select(listing),
      null,
      'a segment below the path id may be the object slug: ancestor reads of such a terminal fail closed',
    )
    const objTerm = {
      ...term,
      step: { ...term.step, pathAndQuery: '/api/v1/orgs/org_b/projects/prj_58213' },
    }
    assert.equal(
      select(listing, objTerm),
      'rb',
      'clean twin: a listing naming the object of an id-final terminal',
    )
    const repoTerm = {
      ...term,
      step: {
        ...term.step,
        pathAndQuery: '/api/v1/repos/acme42/apollo',
        requestJson: { visibility: 'public' },
      },
    }
    const owner = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/repos/acme42',
      body: '{"repos":[{"slug":"hermes","visibility":"public"}]}',
    })
    assert.equal(
      select(owner, repoTerm),
      null,
      'an owner listing for a slug below an id-shaped owner',
    )
  })

  it('rejects a same-family read of another query- or body-addressed object', () => {
    const q = (id: string) => `/api/v1/orgs/org_b/project-settings?project_id=${id}`
    const qTerm = { ...term, step: { ...term.step, pathAndQuery: q('prj_58213') } }
    const other = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: q('prj_11111'),
      body: '{"visibility":"public"}',
    })
    assert.equal(select(other, qTerm), null, 'another query-addressed project')
    assert.equal(
      select(
        entry('rb', 200, {
          method: 'GET',
          pathAndQuery: q('prj_58213'),
          body: '{"visibility":"public"}',
        }),
        qTerm,
      ),
      'rb',
      'clean twin: the same query-addressed project',
    )
    const bTerm = {
      ...term,
      step: {
        ...term.step,
        method: 'POST',
        pathAndQuery: '/api/v1/records',
        requestJson: { id: 'rec_41', state: 'done' },
      },
    }
    const bRb = (id: string) =>
      entry('rb', 200, {
        method: 'POST',
        pathAndQuery: '/api/v1/records',
        requestJson: { op: 'get', id },
        body: `{"id":"${id}","state":"done"}`,
        json: { id, state: 'done' },
      })
    assert.equal(select(bRb('rec_77'), bTerm), null, 'another body-addressed record')
    assert.equal(
      select(
        entry('rb', 200, {
          method: 'GET',
          pathAndQuery: '/api/v1/records/rec_41',
          body: '{"id":"rec_41","state":"done"}',
        }),
        bTerm,
      ),
      'rb',
      'clean twin: a read of the same body-addressed record',
    )
    const slug = (id: string, extra = '') =>
      `/api/v1/orgs/org_b/project-settings?project_id=${id}${extra}`
    const sTerm = { ...term, step: { ...term.step, pathAndQuery: slug('apollo', '&view=full') } }
    const sRb = (id: string, extra = '') =>
      entry('rb', 200, {
        method: 'GET',
        pathAndQuery: slug(id, extra),
        body: '{"visibility":"public"}',
      })
    assert.equal(select(sRb('hermes'), sTerm), null, 'another digit-free query-addressed project')
    assert.equal(
      select(sRb('hermes', '&view=full'), sTerm),
      null,
      'a shared extra argument with another project',
    )
    assert.equal(
      select(sRb('apollo', '&view=full'), sTerm),
      'rb',
      'clean twin: the same digit-free query-addressed project',
    )
    const wTerm = {
      ...term,
      step: {
        ...term.step,
        pathAndQuery: '/api/v1/orgs/org_b/project-settings',
        requestJson: { project_id: 'apollo', visibility: 'public' },
      },
    }
    const wRb = (id: string, q = '?visibility=public') =>
      entry('rb', 200, {
        method: 'GET',
        pathAndQuery: `/api/v1/orgs/org_b/project-settings${q}`,
        body: JSON.stringify({ project_id: id, visibility: 'public' }),
      })
    assert.equal(select(wRb('hermes'), wTerm), null, 'a read naming only the written value')
    const scoped = (id: string) => `/api/v1/orgs/org_b7/project-settings?project_id=${id}`
    const scTerm = { ...term, step: { ...term.step, pathAndQuery: scoped('prj_58213') } }
    const scRb = (id: string) =>
      entry('rb', 200, { method: 'GET', pathAndQuery: scoped(id), body: '{"visibility":"public"}' })
    assert.equal(select(scRb('prj_11111'), scTerm), null, 'another project under an id-shaped org')
    assert.equal(
      select(scRb('prj_58213'), scTerm),
      'rb',
      'clean twin: the same project under an id-shaped org',
    )
    const orgRead = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b7',
      body: '{"total":2}',
    })
    assert.equal(
      select(orgRead, scTerm),
      null,
      'an id-shaped org read for a query-addressed project',
    )
    const byId = (id: string) =>
      entry('rb', 200, {
        method: 'GET',
        pathAndQuery: `/api/v1/orgs/org_b7/project-settings/${id}`,
        body: '{"visibility":"public"}',
      })
    assert.equal(select(byId('prj_11111'), scTerm), null, 'a by-id child read of another project')
    assert.equal(
      select(byId('prj_58213'), scTerm),
      'rb',
      'clean twin: a by-id child read of the project',
    )
    const bare = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b7/project-settings',
      body: '{"visibility":"public"}',
    })
    assert.equal(select(bare, scTerm), null, 'the scope route without the project argument')
    const orgFeed = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b7/activity',
      body: '{"total":2}',
    })
    assert.equal(select(orgFeed, scTerm), null, 'a sibling feed of the id-shaped scope')
    assert.equal(
      select(
        entry('rb', 200, {
          method: 'GET',
          pathAndQuery: '/api/v1/orgs/org_b/project-settings?visibility=public',
          body: '{"name":"Public demo"}',
        }),
        wTerm,
      ),
      null,
      'a read naming only the written value, without the address in its response',
    )
    assert.equal(
      select(wRb('apollo', ''), wTerm),
      'rb',
      'clean twin: a read returning the written object',
    )
  })

  it('fails closed when a request or response exhausts the bounded JSON walk', () => {
    // The walk stops at its node budget before the later keys: the unseen remainder is never proven absent.
    const pad = Array.from({ length: 5000 }, (_, n) => ({ n }))
    const recTerm = (requestJson: unknown) => ({
      ...term,
      step: { ...term.step, method: 'POST', pathAndQuery: '/api/v1/records', requestJson },
    })
    const rb = (id: string, json: unknown = { id, state: 'done' }) =>
      entry('rb', 200, {
        method: 'POST',
        pathAndQuery: '/api/v1/records',
        requestJson: { op: 'get', id },
        body: JSON.stringify(json),
        json,
      })
    assert.equal(
      select(rb('rec_99'), recTerm({ pad, id: 'rec_41', state: 'done' })),
      null,
      'terminal request arguments past the budget',
    )
    assert.equal(
      select(rb('rec_41', { pad, id: 'rec_99' }), recTerm({ id: 'rec_41', state: 'done' })),
      null,
      'readback response records past the budget',
    )
    assert.equal(
      select(rb('rec_41'), recTerm({ id: 'rec_41', state: 'done' })),
      'rb',
      'clean twin: fully walked arguments of the same record',
    )
  })
  it('clean twins: a host-observed relation to the terminal still binds the readback', () => {
    const baseline = entry('pre', 50, {
      method: 'GET',
      pathAndQuery: '/api/v1/activity',
      body: '{"events":[]}',
    })
    // BH70: an unrelated route's baseline delta (a feed that moved) binds no terminal; the terminal family's delta does.
    assert.equal(select(activity(), term, [baseline]), null, 'unrelated-route baseline delta')
    const anc = '/api/v1/orgs/org_b/projects'
    const ancRb = entry('rb', 200, { method: 'GET', pathAndQuery: anc, body: '{"n":"b"}' })
    const ancPre = entry('pre', 50, { method: 'GET', pathAndQuery: anc, body: '{"n":"a"}' })
    assert.equal(select(ancRb, term, [ancPre]), null, 'ancestor-route baseline delta')
    const bal = (id: string, ts: number, n: number) =>
      entry(id, ts, { method: 'GET', pathAndQuery: '/api/v1/balance', body: `{"cents":${n}}` })
    // H3-B: only a number the terminal addressed on the wire (its ack returned it) binds; a no-op ack never does.
    const credit = { ...term, step: { ...term.step, body: '{"ok":true,"cents":9}' } }
    assert.equal(
      select(bal('rb', 200, 9), credit, [bal('pre', 50, 7)], false),
      'rb',
      'aggregate quantity delta',
    )
    assert.equal(select(bal('rb', 200, 9), term, [bal('pre', 50, 7)], false), null, 'no-op ack')
    // R3-05: a token the ack returned (sealed, then presented on an unrelated public feed) is no relation on its own.
    const t = { ...term, emittedCapabilities: ['cap:csrf'] }
    assert.equal(
      select({ ...activity(), consumedCapabilities: ['cap:csrf'] }, t),
      null,
      'capability lineage alone never binds an unrelated feed',
    )
    const denied = { ...activity(50), exchangeId: 'pre', step: { ...activity().step, status: 403 } }
    const grant = {
      ...entry('grant', 70, {
        arm: 'probe',
        method: 'PATCH',
        pathAndQuery: '/api/v1/members/usr_7',
        body: '{}',
      }),
      emittedCapabilities: ['cap:elevated'],
    }
    const use = {
      ...entry('use', 80, { method: 'POST', pathAndQuery: '/api/v1/keys' }),
      consumedCapabilities: ['cap:elevated'],
    }
    const lift = {
      ...grant,
      exchangeId: 'lift',
      timestampMs: 60,
      step: { ...grant.step, arm: 'control', status: 403 },
    }
    assert.equal(
      select(activity(), term, [denied, lift, grant, use], false),
      'rb',
      'denied -> granted flip explained by an upstream same-principal boundary lift the chain consumed',
    )
    assert.equal(
      select(activity(), term, [denied, grant, use], false),
      null,
      'an upstream write that lifted no boundary (a token refresh) never explains the flip',
    )
    assert.equal(
      select(activity(), term, [denied], false),
      null,
      'a flip only the terminal could explain',
    )
    assert.equal(
      select(activity(), term, [denied, lift, grant, use], true),
      null,
      'a flip never witnesses a foreign object',
    )
    const other = {
      ...entry('other', 90, { method: 'POST', pathAndQuery: '/api/v1/grants' }),
      actorPersona: 'owner_b',
      step: {
        ...entry('other', 90, { method: 'POST', pathAndQuery: '/api/v1/grants' }).step,
        actor: { handle: 'owner_b' },
      },
    }
    assert.equal(
      select(activity(), term, [denied, lift, grant, use, other], false),
      null,
      "another principal's write inside the flip window",
    )
    const returned = {
      ...term,
      step: { ...term.step, body: '{"ok":true,"data":{"orgId":"org_b","plan":"pro","seats":4}}' },
    }
    const rb = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/subscription',
      body: '{"subscriptionId":"sub_88","plan":"pro"}',
    })
    const returnedSub = {
      ...returned,
      step: {
        ...returned.step,
        requestJson: { plan: 'pro' },
        body: '{"ok":true,"data":{"subscriptionId":"sub_88","plan":"pro","seats":4}}',
      },
    }
    assert.equal(
      select(rb, returnedSub),
      'rb',
      'the terminal response returned the readback record',
    )
  })

  it('rejects a sibling object whose response mentions the mutated project', () => {
    const fork = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b/projects/prj_11111',
      body: '{"id":"prj_11111","forked_from":"prj_58213"}',
      json: { id: 'prj_11111', forked_from: 'prj_58213' },
    })
    const objTerm = {
      ...term,
      step: { ...term.step, pathAndQuery: '/api/v1/orgs/org_b/projects/prj_58213' },
    }
    assert.equal(select(fork, objTerm), null)
    const member = (prj: string) => `/api/v1/orgs/org_b/projects/${prj}/members/usr_4821`
    const mTerm = {
      ...term,
      step: {
        ...term.step,
        pathAndQuery: member('prj_58213'),
        requestJson: { role: 'admin' },
        body: '{"ok":true,"id":"usr_4821"}',
      },
    }
    const mRb = (prj: string) =>
      entry('rb', 200, {
        method: 'GET',
        pathAndQuery: member(prj),
        body: '{"id":"usr_4821","role":"admin"}',
      })
    assert.equal(select(mRb('prj_11111'), mTerm), null, 'the same member in another project')
    assert.equal(
      select(mRb('prj_58213'), mTerm),
      'rb',
      'clean twin: the same member in the same project',
    )
  })

  it('rejects reads that only mention the object: a feed event, a record citing a created id, a GraphQL sibling', () => {
    const feed = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/activity',
      body: '{"events":[{"target":"prj_58213","action":"project.viewed"}]}',
      json: { events: [{ target: 'prj_58213', action: 'project.viewed' }] },
    })
    assert.equal(select(feed), null, 'a feed event about the project')
    const create = {
      ...term,
      step: {
        ...term.step,
        method: 'POST',
        pathAndQuery: '/api/v1/projects',
        status: 201,
        requestJson: { name: 'Docs' },
        body: '{"id":"prj_9001","name":"Docs"}',
        json: { id: 'prj_9001', name: 'Docs' },
      },
    }
    const citing = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/projects/prj_1',
      body: '{"id":"prj_1","latest_fork":"prj_9001"}',
      json: { id: 'prj_1', latest_fork: 'prj_9001' },
    })
    assert.equal(select(citing, create), null, 'another record citing the created id')
    const created = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/projects/prj_9001',
      body: '{"id":"prj_9001","name":"Docs"}',
      json: { id: 'prj_9001', name: 'Docs' },
    })
    assert.equal(select(created, create), 'rb', 'clean twin: a read of the created project')
    const gql = (id: string, query: string, json: unknown) => ({
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestJson: { query, variables: { id } },
      body: JSON.stringify(json),
      json,
    })
    const gTerm = {
      ...term,
      entityId: 'prj_58213',
      step: {
        ...term.step,
        ...gql('prj_58213', 'mutation Pub($id: ID!) { publishProject(id: $id) { id } }', {
          data: { publishProject: { id: 'prj_58213' } },
        }),
      },
    }
    const sibling = entry(
      'rb',
      200,
      gql('prj_11111', 'query P($id: ID!) { project(id: $id) { id forkedFrom } }', {
        data: { project: { id: 'prj_11111', forkedFrom: 'prj_58213' } },
      }),
    )
    assert.equal(select(sibling, gTerm), null, 'a GraphQL sibling mentioning the project')
    const same = entry(
      'rb',
      200,
      gql('prj_58213', 'query P($id: ID!) { project(id: $id) { id visibility } }', {
        data: { project: { id: 'prj_58213', visibility: 'PUBLIC' } },
      }),
    )
    assert.equal(select(same, gTerm), 'rb', 'clean twin: a GraphQL read of the project')
  })

  it('clean twin: a read of the mutated settings resource is still the readback', () => {
    const rb = entry('rb', 200, {
      method: 'GET',
      pathAndQuery: '/api/v1/orgs/org_b/projects/prj_58213/settings',
      body: '{"projectId":"prj_58213","visibility":"public"}',
    })
    assert.equal(select(rb), 'rb')
  })
})

describe('cited provenance walk covers every array element', () => {
  const entry = (exchangeId: string, handle: string): HostTranscriptEntry =>
    ({
      exchangeId,
      step: {
        arm: 'probe',
        method: 'POST',
        pathAndQuery: '/api/credits',
        status: 200,
        actor: { handle, role: null, tenant: null, auth: 'bearer', sameSite: null },
      },
    }) as unknown as HostTranscriptEntry
  const entries = new Map([
    ['legit', entry('legit', 'mallory')],
    ['priv', entry('priv', 'admin-seed')],
  ])
  const receipt = (actions: string[]) =>
    ({
      hops: [],
      causalEdges: [],
      terminalImpact: {
        terminalExchangeId: 'legit',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
        oracleInput: { actions },
      },
    }) as unknown as CompositeProofReceipt
  const targets = (actions: string[]) =>
    collectCitedReceiptExchanges(receipt(actions), undefined, entries).extraProvenanceTargets.map(
      t => t.exchangeId,
    )

  it('a cited action after duplicate padding is still a provenance target', () => {
    assert.ok(targets([...Array<string>(64).fill('legit'), 'priv']).includes('priv'))
  })

  it('clean twin: an unpadded citation is a provenance target', () => {
    assert.ok(targets(['legit', 'priv']).includes('priv'))
  })
})
