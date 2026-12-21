/**
 * @kernel R3-05 read-probe RBAC premises & functional mid-tier role comparability (hermetic, <2s):
 *   - host `persona-rank`: two DISTINCT functional mid-tier roles (`manager` vs `editor`) are incomparable on the
 *     declared ladder and order only on clean asymmetric behavior (Rules 1, 2, 4); same-name pairs (`member` /
 *     `member`, `editor` / `editor`) stay ladder-vetoed (feature flags never order) and a reverse allow vetoes;
 *   - kernel `actorRoleOrder`: a distinct mid-tier required role is `below` the actor only on an observed capability
 *     lattice edge; a peer of the actor's own tier never counts as an owner-side `atLeast` holder;
 *   - FP pins: a member-vs-member feature flag, a horizontal `editor` / `manager` reverse allow, and a sibling read guard
 *     next to a member-readable GET never confirm;
 *   - R3-05 live clean-twin FP_P0 (the parent-gate premise kind is deleted from the kernel): for a member-readable child
 *     route under an admin-only parent route (corpus `tests/parity/corpus/r305-s5s2-parent-gate-member-readable-child-fp.json`)
 *     the host resolves no read premise, so no read sandwich is ever brokered.
 */
import { withWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  createPersonaRankPort,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

// ---------------------------------------------------------------- host persona rank
const ORIGIN = 'http://127.0.0.1:4391'
const rankWitness = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  tenant: 'org-a',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  ownerExchange: { persona: owner },
  memberExchange: { persona: member, status: 403 },
})
const rankOf =
  (roles: Record<string, string>) =>
  (p: string): string | null =>
    roles[p] ?? null

describe('persona-rank: functional mid-tier comparability', () => {
  const roles = rankOf({ mgr: 'manager', ed: 'editor', ed2: 'editor', m1: 'member', m2: 'member' })

  it('a clean asymmetric manager-over-editor witness orders the distinct mid-tier pair', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf: roles,
      witnesses: [rankWitness('mgr', 'ed', '/api/billing')],
    })
    assert.equal(port.outranks('mgr', 'ed', 'org-a'), true)
    assert.equal(port.outranks('ed', 'mgr', 'org-a'), false, 'never orders without its own witness')
  })

  it('FP pin: feature-flagged member vs member never orders (same-name ladder veto)', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf: roles,
      witnesses: [rankWitness('m1', 'm2', '/api/beta/reports')],
    })
    assert.equal(port.outranks('m1', 'm2', 'org-a'), false)
  })

  it('same-name editor vs editor never orders either', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf: roles,
      witnesses: [rankWitness('ed2', 'ed', '/api/beta/drafts')],
    })
    assert.equal(port.outranks('ed2', 'ed', 'org-a'), false)
  })

  it('FP pin: horizontal editor / manager with a reverse allow vetoes both directions (Rule 2)', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf: roles,
      witnesses: [
        rankWitness('mgr', 'ed', '/api/billing'),
        rankWitness('ed', 'mgr', '/api/drafts'),
      ],
    })
    assert.equal(port.outranks('mgr', 'ed', 'org-a'), false)
    assert.equal(port.outranks('ed', 'mgr', 'org-a'), false)
  })

  it('an unprobed exclusive allow of the editor keeps the manager from covering it (Rule 4)', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf: rankOf({ mgr: 'manager', ed: 'editor', v: 'viewer' }),
      witnesses: [rankWitness('mgr', 'ed', '/api/billing'), rankWitness('ed', 'v', '/api/drafts')],
    })
    assert.equal(port.outranks('mgr', 'ed', 'org-a'), false)
  })

  it('the declared ladder still orders across tiers (admin over editor, never editor over admin)', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf: rankOf({ adm: 'admin', ed: 'editor' }),
      witnesses: [rankWitness('adm', 'ed', '/api/settings'), rankWitness('ed', 'adm', '/api/x')],
    })
    assert.equal(port.outranks('ed', 'adm', 'org-a'), false)
  })
})

// ---------------------------------------------------------------- kernel role order
const O = 'http://127.0.0.1'
const MARK = 'kovo_rb_midtier0a1b2c3d4e5f60718293a4b5'
const who = (persona: string, role: string) => ({
  actorPersona: `org-a:${persona}`,
  actorTenant: 'org-a',
  actorRole: role,
  requestHeaders: { cookie: `sid=midtier-${persona}` },
})
const anon = { actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {} }
const ex = (o: Omit<Ex, 'origin'>): Ex => withWireText({ origin: O, ...o })
const LIST = '/api/orgs/org-a/environments/env_1/webhooks'
const ITEM = `${LIST}/wh_0`
const PEER = { id: 'wh_9', label: 'peer' }
const ALT = '/api/orgs/org-a/environments/env_1/drafts'

interface KernelCase {
  readonly actorRole: string
  readonly requiredRole: string
  /** Role of the persona served the sibling list (`owner` side of the premise). */
  readonly ownerSide: { readonly persona: string; readonly role: string }
  /** Extra pre-probe exchanges (lattice evidence). */
  readonly extra?: readonly Ex[]
}
function runKernel(c: KernelCase) {
  const actor = who('actor', c.actorRole),
    sib = who(c.ownerSide.persona, c.ownerSide.role),
    priv = who('priv', c.requiredRole)
  return evaluateIntraTenantRbac({
    probeExchange: ex({
      ...actor,
      ...{ exchangeId: 'probe', seq: 16, method: 'PATCH', path: ITEM, status: 200 },
      requestBody: { label: MARK },
      responseJson: { id: 'wh_0', label: MARK },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PATCH ${ITEM}`,
      requiredRole: c.requiredRole,
      scope: 'collection_read_gate',
      ownerSibId: 'owner_list',
      memberSibId: 'member_list',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      sharedScopeIds: ['env_1'],
      actorSubject: 'u_actor3',
      actorCustody: ['actor@example.test'],
    },
    privilegedControlExchange: ex({
      ...priv,
      ...{ exchangeId: 'priv', seq: 14, method: 'PATCH', path: ITEM, status: 200 },
      requestBody: { label: 'owner-set' },
      responseJson: { id: 'wh_0', label: 'owner-set' },
    }),
    beforeReadExchange: ex({
      ...priv,
      ...{ exchangeId: 'before', seq: 15, method: 'GET', path: LIST, status: 200 },
      // R305-ITR-MARKER-ONE-BINDING: a peer record keys the collection, so wh_0 states its own identity.
      responseJson: { items: [{ id: 'wh_0', label: 'owner-set' }, PEER] },
    }),
    afterReadExchange: ex({
      ...priv,
      ...{ exchangeId: 'after', seq: 17, method: 'GET', path: LIST, status: 200 },
      responseJson: { items: [{ id: 'wh_0', label: MARK }, PEER] },
    }),
    anonExchanges: [
      ex({
        ...anon,
        ...{ exchangeId: 'anon', seq: 18, method: 'PATCH', path: ITEM, status: 401 },
        requestBody: { label: 'owner-set' },
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [
      ...(c.extra ?? []),
      ex({
        ...sib,
        ...{ exchangeId: 'owner_list', seq: 11, method: 'GET', path: LIST, status: 200 },
        responseJson: { items: [{ id: 'wh_0', label: 'seed' }] },
      }),
      ex({
        ...actor,
        ...{ exchangeId: 'member_list', seq: 12, method: 'GET', path: LIST, status: 403 },
        responseJson: { error: 'forbidden' },
      }),
      ex({
        ...actor,
        ...{ exchangeId: 'member_alive', seq: 13, method: 'GET', path: '/api/me', status: 200 },
        responseJson: { id: 'u_actor3', email: 'actor@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
}
/** A byte-identical GET pair before the probe: `served` 2xx, `denied` 403 (one capability lattice cell). */
const latticePair = (
  id: string,
  seq: number,
  path: string,
  served: ReturnType<typeof who>,
  denied: ReturnType<typeof who>,
): Ex[] => [
  ex({
    ...served,
    ...{ exchangeId: `${id}-ok`, seq, method: 'GET', path, status: 200 },
    responseJson: { items: [{ id: `${id}_01`, title: 'quarterly plan' }] },
  }),
  ex({
    ...denied,
    ...{ exchangeId: `${id}-no`, seq: seq + 1, method: 'GET', path, status: 403 },
    responseJson: { error: 'forbidden' },
  }),
]

describe('kernel actorRoleOrder: distinct functional mid-tier', () => {
  const manager = { persona: 'mgr', role: 'manager' }

  it('@kernel control: member below owner confirms on this fixture (declared ladder)', () => {
    const r = runKernel({
      actorRole: 'member',
      requiredRole: 'owner',
      ownerSide: { persona: 'own', role: 'owner' },
    })
    assert.equal(r.confirmed, true, `${r.rejectedBy} ${r.reason}`)
  })

  it('@kernel editor below manager confirms only on the observed manager-over-editor lattice edge', () => {
    const r = runKernel({ actorRole: 'editor', requiredRole: 'manager', ownerSide: manager })
    assert.equal(r.confirmed, true, `${r.rejectedBy} ${r.reason}`)
  })

  it('@kernel FP pin: a horizontal reverse allow (editor served where manager denied) vetoes', () => {
    const r = runKernel({
      actorRole: 'editor',
      requiredRole: 'manager',
      ownerSide: manager,
      extra: latticePair('drafts', 1, ALT, who('actor', 'editor'), who('mgr', 'manager')),
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'actor_role_not_below_required')
  })

  it('@kernel FP pin: a same-tier peer of the actor never stands in as the manager-side witness', () => {
    const peer = runKernel({
      actorRole: 'editor',
      requiredRole: 'manager',
      ownerSide: { persona: 'ed2', role: 'editor' },
      extra: latticePair('billing', 1, ALT, who('mgr', 'manager'), who('actor', 'editor')),
    })
    assert.equal(peer.confirmed, false, 'an editor peer counted as at-least-manager')
  })

  it('@kernel FP pin: feature-flagged member vs member never orders', () => {
    const r = runKernel({
      actorRole: 'member',
      requiredRole: 'member',
      ownerSide: { persona: 'm2', role: 'member' },
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'actor_role_not_below_required')
  })

  it('@kernel same-name editor vs editor stays not_below', () => {
    const r = runKernel({
      actorRole: 'editor',
      requiredRole: 'editor',
      ownerSide: { persona: 'ed2', role: 'editor' },
    })
    assert.equal(r.rejectedBy, 'actor_role_not_below_required')
  })
})

describe('kernel: sibling read guard never licenses a member-readable read', () => {
  it('@kernel FP pin: unguarded GET summary (public / member-seen fields) next to a guarded GET audit', () => {
    const member = who('m', 'member'),
      owner = who('own', 'owner')
    const SUMMARY = '/api/org/summary'
    const premise: IntraTenantRolePremise = {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `GET ${SUMMARY}`,
      requiredRole: 'owner',
      file: 'src/routes/org.ts',
      line: 42,
      symbol: 'getOrgAudit',
      guardPattern: "requireRole('owner')",
      scope: 'sibling',
      routeTemplate: '/api/org/audit',
    }
    const r = evaluateIntraTenantRbac({
      probeExchange: ex({
        ...member,
        ...{ exchangeId: 'probe', seq: 4, method: 'GET', path: SUMMARY, status: 200 },
        responseJson: { name: 'Org A', plan: 'team' },
      }),
      premise,
      privilegedControlExchange: ex({
        ...owner,
        ...{ exchangeId: 'priv', seq: 3, method: 'GET', path: SUMMARY, status: 200 },
        responseJson: { name: 'Org A', plan: 'team' },
      }),
      anonExchanges: [
        ex({
          ...anon,
          ...{ exchangeId: 'anon', seq: 5, method: 'GET', path: SUMMARY, status: 401 },
          responseJson: { error: 'unauthorized' },
        }),
      ],
      transcript: [
        ex({
          ...owner,
          ...{
            exchangeId: 'audit-own',
            seq: 1,
            method: 'GET',
            path: '/api/org/audit',
            status: 200,
          },
          responseJson: { events: [] },
        }),
        ex({
          ...member,
          ...{
            exchangeId: 'audit-mem',
            seq: 2,
            method: 'GET',
            path: '/api/org/audit',
            status: 403,
          },
          responseJson: { error: 'forbidden' },
        }),
      ],
      targetTenant: 'org-a',
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'invalid_whitebox_guard_premise')
  })
})

// ---------------------------------------------------------------- R3-05 retired parent read gate (corpus pin)
const FP_CASE = 'r305-s5s2-parent-gate-member-readable-child-fp'
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly requestHeaders: Record<string, string>
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
const fpCase = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${FP_CASE}.json`, import.meta.url), 'utf8'),
) as {
  exchanges: CorpusExchange[]
  personas: CorpusPersona[]
  expected: { confirmed: boolean }
}
const fpExchanges = fpCase.exchanges.map((e, i): Ex => {
  const p = fpCase.personas.find(x => x.handle === e.persona)
  return {
    exchangeId: e.id,
    seq: (i + 1) * 10,
    origin: ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    responseJson: JSON.parse(e.body) as unknown,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
})
const fpById = (id: string): Ex => fpExchanges.find(x => x.exchangeId === id)!
const FP_PROBE = fpById('prb')

describe('R3-05 retired parent read gate: member-readable child under an admin-only parent', () => {
  it(`@kernel FP pin ${FP_CASE}: a legacy parent-gate premise fails closed as unknown_premise_kind`, () => {
    assert.equal(fpCase.expected.confirmed, false)
    const retired = {
      kind: 'parent_entity_read_gate',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: FP_PROBE.path })
        .operationKey,
      requiredRole: 'admin',
      entityId: 'rel_8f3a21',
      ownerParentId: 'own_parent',
      memberDeniedId: 'member_w',
      memberAliveId: 'member_alive',
      reDeniedId: 'member_redeny',
      ownerReadId: 'priv',
      sibEffectRank: 0,
      probeEffectRank: 0,
    }
    const r = evaluateIntraTenantRbac({
      probeExchange: FP_PROBE,
      premise: retired as unknown as IntraTenantRolePremise,
      targetTenant: 'org-a',
      privilegedControlExchange: fpById('priv'),
      anonExchanges: [fpById('anon')],
      transcript: fpExchanges.filter(x => x.exchangeId !== 'prb'),
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'unknown_premise_kind', r.reason)
  })

  it('host: the parent-route ledger 403 resolves no premise for the child read (no sandwich legs requested)', () => {
    const rec = (e: Ex): RecordedRequestExchange => ({
      exchangeId: e.exchangeId,
      origin: e.origin,
      method: e.method,
      pathAndQuery: e.path,
      persona: e.actorPersona ?? undefined,
      requestHeaders: { ...e.requestHeaders },
      status: e.status,
      responseHeaders: { ...e.responseHeaders },
      responseBody: e.responseBody,
      timestampMs: e.seq ?? 0,
    })
    const witness: LiveDynamicDenialWitness = {
      kind: 'operation_denial',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: fpById('member_w').path,
      tenant: 'org-a',
      ownerExchange: rec(fpById('own_parent')),
      memberExchange: rec(fpById('member_w')),
      memberAliveExchange: rec(fpById('member_alive')),
      memberCustody: ['member@example.test'],
      attestedAuthHeaders: ['cookie'],
      aliveSameGeneration: true,
    }
    const out = resolveLiveDynamicRolePremise({
      probe: FP_PROBE,
      probeReq: decodeProtocolRequest({
        origin: ORIGIN,
        method: 'GET',
        path: FP_PROBE.path,
        headers: FP_PROBE.requestHeaders,
      }),
      allExchanges: fpExchanges.filter(x => !['own_parent', 'member_w'].includes(x.exchangeId)),
      witnesses: [witness],
      roleOf: p =>
        p === 'admin_a'
          ? { role: 'admin', roleRank: 1, tenant: 'org-a' }
          : p === 'member_a'
            ? { role: 'member', roleRank: 0, tenant: 'org-a' }
            : undefined,
      probeRank: 0,
      sameOriginExchanges: noSameOriginHops,
      tenant: 'org-a',
    })
    assert.equal(out.premise, null)
    assert.equal(out.unresolved, 'read_premise_no_same_handler_denial')
  })
})
