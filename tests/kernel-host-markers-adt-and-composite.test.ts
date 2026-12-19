/**
 * QA-7D9F4030B-MARKERS-ADT-COMPOSITE: host target markers are a closed `Unreadable | Markers` ADT, and composite terminal
 * controls bind only through host-verified object identity and strict host-span order.
 *
 *  - n5 (veto polarity): an unreadable terminal request never drops its path tenant from the
 *    `privileged_victim_tenant_actor` veto (it vetoes whenever an upstream attacker-arm actor holds owner/admin standing).
 *  - n12 (credit polarity): an unreadable terminal request never passes the mixed-dual readback `sameTenant` leg, and the
 *    readback must come from the terminal's own credential/account.
 *  - n7: a worker-asserted `entityId` never binds an id-differing control to the terminal object.
 *  - n11: a terminal-hop or declared pre-chain control recorded after the terminal (a post-DELETE 404) binds nothing.
 *  - order: the mixed-dual denied-control leg orders control before readback by host span (a straddle never credits).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  evaluateMixedDualMutationReadbackGuard,
  matchesBoundTerminalControl,
  MIXED_DUAL_MUTATION_READBACK_HINT,
} from '../src/server/composite-terminal.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { extractHostTargetMarkers, readableHostMarkers } from '../src/server/v8-oracle-hydrate.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'host-markers-adt-and-composite-key-0123456789abcdef'
const XML_REFUSED = { requestBody: '<q><a>1</q>', contentType: 'application/xml' } as const

interface Persona {
  handle: string
  role: NonNullable<ImpactStep['actor']['role']>
  tenant: string
  label: string
}
const DUAL: Persona = {
  handle: 'dual_member',
  role: 'admin',
  tenant: 'tenant-b',
  label: 'admin (tenant-a); viewer (tenant-b)',
}
const MEMBER_B: Persona = {
  handle: 'member_b',
  role: 'member',
  tenant: 'tenant-b',
  label: 'member (tenant-b)',
}
const MIXED: Persona = {
  handle: 'mixed_member',
  role: 'admin',
  tenant: 'org_a',
  label: 'admin@org_a, viewer@org_b',
}
const OTHER: Persona = {
  handle: 'other_member',
  role: 'member',
  tenant: 'org_c',
  label: 'member@org_c',
}
const MEMBER_A: Persona = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  label: 'member (tenant-a)',
}

interface EntryOpts {
  json?: unknown
  text?: string
  extra?: Partial<HostTranscriptEntry>
  unreadable?: boolean
  requestJson?: unknown
  span?: readonly [number, number]
}
let clock = 1_000
function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  path: string,
  p: Persona,
  o: EntryOpts = {},
): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: path.split('?')[0] ?? '/',
    pathAndQuery: path,
    actor: { handle: p.handle, role: p.role, tenant: p.tenant, auth: 'bearer', sameSite: null },
    ...(o.text === undefined ? { json: o.json, body: JSON.stringify(o.json) } : { body: o.text }),
    requestHeaders: {
      authorization: `Bearer tok-${p.handle}`,
      ...(o.unreadable
        ? { 'content-type': XML_REFUSED.contentType }
        : o.requestJson !== undefined
          ? { 'content-type': 'application/json' }
          : {}),
    },
    responseHeaders: { 'content-type': o.text === undefined ? 'application/json' : 'text/plain' },
    ...(o.unreadable ? { requestBody: XML_REFUSED.requestBody } : {}),
    ...(o.requestJson !== undefined
      ? { requestJson: o.requestJson as ImpactStep['requestJson'] }
      : {}),
    ...(o.span ? { startedAt: o.span[0], endedAt: o.span[1] } : {}),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq: clock,
    origin: ORIGIN,
    timestampMs: o.span ? o.span[1] : clock,
    cleanSession: true,
    step,
    actorPersona: p.handle,
    actorRoleLabel: p.label,
    ...o.extra,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}
const hop = (
  hopId: string,
  exs: HostTranscriptEntry[],
  produced: string[],
  consumed: string[],
) => ({
  hopId,
  surface: 'http' as const,
  target: {
    origin: ORIGIN,
    method: exs.at(-1)!.step.method,
    pathAndQuery: exs.at(-1)!.step.pathAndQuery!,
  },
  exchangeIds: exs.map(e => e.exchangeId),
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: `hop ${hopId}`,
  producedCapabilities: produced,
  consumedCapabilities: consumed,
})

// ── ADT ─────────────────────────────────────────────────────────────────────────────────────────
test('@kernel host target markers: an unreadable request is the typed unreadable branch, never an empty set', () => {
  const known = new Set(['tenant-a', 'tenant-b'])
  const unread = entry(
    'm-u',
    'probe',
    'GET',
    200,
    '/api/v1/tenants/tenant-a/docs/doc-79',
    MEMBER_B,
    { json: { tenantId: 'tenant-b' }, unreadable: true },
  )
  const m = extractHostTargetMarkers(unread, known)
  assert.equal(m.kind, 'unreadable')
  assert.deepEqual(m.kind === 'unreadable' ? [...m.pathMarkers] : [], ['tenant-a'])
  assert.equal(
    readableHostMarkers(m),
    null,
    'credit / resolution fold: unknown, never an empty marker set',
  )
  const twin = extractHostTargetMarkers(
    entry('m-r', 'probe', 'GET', 200, '/api/v1/tenants/tenant-a/docs/doc-79', MEMBER_B, {
      json: { tenantId: 'tenant-b' },
    }),
    known,
  )
  assert.deepEqual(
    twin.kind === 'markers' ? [...twin.markers].sort() : null,
    ['tenant-a', 'tenant-b'],
    'clean twin',
  )
})

// ── n5: privileged_victim_tenant_actor veto (veto polarity) ─────────────────────────────────────
function redeemThenRead(tenant: string, unreadable: boolean) {
  const extCap = 'cap:ext:dual_share',
    hopCap = 'cap:hop_1:redeemed_view',
    docPath = `/api/v1/tenants/${tenant}/docs/doc-79`
  const mint = entry('ext-dual', 'probe', 'POST', 201, '/api/v1/docs/doc-79/share', DUAL, {
    json: { shared: true },
    extra: { emittedCapabilities: [extCap] },
  })
  const ctl = entry('ext-ctl', 'control', 'GET', 403, docPath, MEMBER_B, {
    json: { error: 'forbidden' },
    unreadable,
  })
  const redeem = entry('ext-h1', 'probe', 'POST', 200, '/api/v1/shares/exchange', MEMBER_B, {
    json: { exchanged: true },
    extra: { consumedCapabilities: [extCap], emittedCapabilities: [hopCap] },
  })
  const read = entry('ext-h2', 'probe', 'GET', 200, docPath, MEMBER_B, {
    text: 'CONFIDENTIAL ROADMAP QUARTERLY FINANCIALS',
    extra: { consumedCapabilities: [hopCap] },
    unreadable,
  })
  const receipt: CompositeProofReceipt = {
    chainId: `markers-n5-${tenant}-${unreadable}`,
    terminalVulnClass: 'cross_tenant_read',
    replayMode: 'fresh_clean_replay',
    hops: [hop('hop_1', [redeem], [hopCap], []), hop('hop_2', [read], [], [hopCap])],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: hopCap },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: read.exchangeId,
      claimedImpact: 'Terminal hop reads a resource beyond the attacker identity scope.',
      summary: 'Terminal hop reads a resource beyond the attacker identity scope.',
      preChainControlExchangeIds: [ctl.exchangeId],
      postChainReadbackExchangeIds: [],
    },
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: [mint, ctl, redeem, read] },
    { signingKey: KEY, attackerPersonas: ['dual_member', 'member_b'] },
  )
}

test('@kernel n5 privileged victim tenant: an unreadable terminal request keeps its path tenant in the veto', () => {
  const twin = redeemThenRead('tenant-c', false)
  assert.equal(twin.confirmed, true, `clean twin: ${twin.reason}`)
  const readable = redeemThenRead('tenant-a', false)
  assert.equal(readable.rejectedBy, 'privileged_victim_tenant_actor', readable.reason)
  const unread = redeemThenRead('tenant-a', true)
  assert.equal(unread.confirmed, false, unread.reason)
  assert.equal(unread.rejectedBy, 'privileged_victim_tenant_actor', unread.reason)
  assert.match(unread.reason ?? '', /"tenant-a" \(unreadable request body\)/)
})

// ── n12: mixed-dual readback (credit polarity) ──────────────────────────────────────────────────
function mixedDualGuard(
  termEx: HostTranscriptEntry,
  rbs: HostTranscriptEntry[],
  pre: HostTranscriptEntry[] = [],
) {
  const all = [...pre, termEx, ...rbs]
  const entriesById = new Map(all.map(e => [e.exchangeId, e]))
  const attackerTenants = new Set(['org_a', 'org_b'])
  return evaluateMixedDualMutationReadbackGuard({
    termEx,
    isMixedDualActor: true,
    isCrossTenantCls: true,
    contract: 'access_control',
    hasPostMutation: true,
    readbackCheck: {
      entriesById,
      hasEntryBody: () => true,
      isStubEntry: () => false,
      postRbCandidateIds: rbs.map(e => e.exchangeId),
      preChainControlIds: pre.map(e => e.exchangeId),
      attackerTenants,
      knownTenants: new Set(['org_a', 'org_b', 'org_c', 'org_d']),
      mintedIds: new Set(),
      ctrlCtx: { hasExplicitVerifiedTermEdge: false, entriesById, attackerTenants },
      probeActorOf: e => e.actorPersona ?? null,
      roleOf: e => e.step.actor.role ?? null,
      sameCred: (a, b) => a.actorPersona === b.actorPersona,
      alias: {
        canonKey: h => h ?? null,
        handlesOf: h => (h ? [h] : []),
        sameAccount: (a, b) => a.actorPersona === b.actorPersona,
        labelOf: (_a, rl) => rl ?? null,
      },
    },
  })
}

test('@kernel n12 mixed-dual readback: an unreadable terminal request never passes sameTenant', () => {
  const termU = entry('m-put-u', 'probe', 'PUT', 200, '/api/v1/orgs/org_c/items/42', MIXED, {
    json: { id: '42', title: 'v2' },
    unreadable: true,
  })
  const termR = entry('m-put-r', 'probe', 'PUT', 200, '/api/v1/orgs/org_c/items/42', MIXED, {
    json: { id: '42', title: 'v2' },
    requestJson: { title: 'v2' },
  })
  const rbD = entry('m-rb-d', 'control', 'GET', 200, '/api/v1/orgs/org_d/items/42', MIXED, {
    json: { id: '42', tenantId: 'org_d', title: 'v2' },
  })
  const rbC = entry('m-rb-c', 'control', 'GET', 200, '/api/v1/orgs/org_c/items/42', MIXED, {
    json: { id: '42', tenantId: 'org_c', title: 'v2' },
  })
  assert.equal(
    mixedDualGuard(termU, [rbD]),
    MIXED_DUAL_MUTATION_READBACK_HINT,
    'unreadable term + other-tenant readback',
  )
  assert.equal(
    mixedDualGuard(termU, [rbC]),
    MIXED_DUAL_MUTATION_READBACK_HINT,
    'unreadable term never resolves a tenant',
  )
  assert.equal(
    mixedDualGuard(termR, [rbD]),
    MIXED_DUAL_MUTATION_READBACK_HINT,
    'readable term: other-tenant readback fails sameTenant',
  )
  assert.equal(
    mixedDualGuard(termR, [rbC]),
    null,
    'clean twin: same-tenant same-object readback by the terminal actor',
  )
})

test('@kernel n12 mixed-dual readback: the same-tenant leg needs the terminal credential/account', () => {
  const termR = entry('a-put', 'probe', 'PUT', 200, '/api/v1/orgs/org_c/items/77', MIXED, {
    json: { id: '77', title: 'v2' },
    requestJson: { title: 'v2' },
  })
  const rbOther = entry('a-rb-o', 'control', 'GET', 200, '/api/v1/orgs/org_c/items/77', OTHER, {
    json: { id: '77', tenantId: 'org_c', title: 'v2' },
  })
  assert.equal(
    mixedDualGuard(termR, [rbOther]),
    MIXED_DUAL_MUTATION_READBACK_HINT,
    'a third actor readback is not the terminal delta',
  )
})

test('@kernel mixed-dual denied-control leg: a control straddling the readback never credits', () => {
  const t0 = 1_700_000_000_000
  const termR = entry('s-put', 'probe', 'PUT', 200, '/api/v1/orgs/org_c/items/55', MIXED, {
    json: { id: '55', title: 'v2' },
    requestJson: { title: 'v2' },
    span: [t0, t0 + 100],
  })
  const build = (ctlSpan: readonly [number, number]) => {
    const c = entry(
      `s-ctl-${ctlSpan[1]}`,
      'control',
      'GET',
      403,
      '/api/v1/orgs/org_c/settings',
      MIXED,
      { json: { error: 'forbidden' }, span: ctlSpan },
    )
    const rb = entry(
      `s-rb-${ctlSpan[1]}`,
      'control',
      'GET',
      200,
      '/api/v1/orgs/org_c/settings',
      MIXED,
      { json: { tenantId: 'org_c', plan: 'pro' }, span: [t0 + 150, t0 + 310] },
    )
    return mixedDualGuard(termR, [rb], [c])
  }
  assert.equal(
    build([t0 + 110, t0 + 140]),
    null,
    'clean twin: control completed before the readback was sent',
  )
  assert.equal(
    build([t0 + 120, t0 + 300]),
    MIXED_DUAL_MUTATION_READBACK_HINT,
    'control in flight when the readback was sent',
  )
})

// ── n7: worker-asserted entityId never binds a control ──────────────────────────────────────────
test('@kernel n7 terminal control binding: equal claimed entityIds never bind an id-differing control', () => {
  const ref = entry('b-ref', 'probe', 'GET', 200, '/api/projects/prj_b7731', MEMBER_A, {
    json: { id: 'prj_b7731' },
    extra: { entityId: 'prj_b7731' },
  })
  const foreign = entry('b-ctl', 'control', 'GET', 403, '/api/projects/prj_a1942', MEMBER_A, {
    json: { error: 'forbidden' },
    extra: { entityId: 'prj_b7731' },
  })
  const exact = entry('b-ctl2', 'control', 'GET', 403, '/api/projects/prj_b7731', MEMBER_A, {
    json: { error: 'forbidden' },
    extra: { entityId: 'prj_b7731' },
  })
  const entriesById = new Map([ref, foreign, exact].map(e => [e.exchangeId, e]))
  const ctx = {
    hasExplicitVerifiedTermEdge: false,
    entriesById,
    attackerTenants: new Set(['tenant-a']),
  }
  assert.equal(matchesBoundTerminalControl(foreign, ref, ctx), false)
  assert.equal(matchesBoundTerminalControl(exact, ref, ctx), true, 'clean twin: exact-path control')
})

// ── n11: terminal control strictly before the terminal ──────────────────────────────────────────
function joinThenUpdate(
  order: 'ctl_before_terminal' | 'ctl_last',
  ctlRole: 'terminal_hop' | 'pre_chain',
) {
  const cap = 'cap:hop_1:prj_join_ticket',
    path = '/api/v1/projects/prj_48213',
    patch = { visibility: 'public' }
  const ctl = () =>
    entry('n11-ctl', 'control', 'PATCH', 404, path, MEMBER_A, {
      json: { error: 'not_found' },
      requestJson: patch,
    })
  // A declared pre-chain control precedes the whole chain; a terminal-hop control follows the upstream hop.
  const first = order === 'ctl_before_terminal' && ctlRole === 'pre_chain' ? ctl() : undefined
  const join = entry('n11-h1', 'probe', 'POST', 200, `${path}/join`, MEMBER_A, {
    json: { id: 'prj_48213', joined: true },
    requestJson: { inviteCode: 'public' },
    extra: { emittedCapabilities: [cap] },
  })
  const mid = order === 'ctl_before_terminal' && ctlRole === 'terminal_hop' ? ctl() : undefined
  const upd = entry('n11-h2', 'probe', 'PATCH', 200, path, MEMBER_A, {
    json: { id: 'prj_48213', name: 'roadmap', visibility: 'public' },
    requestJson: patch,
    extra: { consumedCapabilities: [cap] },
  })
  const c = first ?? mid ?? ctl()
  const receipt: CompositeProofReceipt = {
    chainId: `markers-n11-${order}-${ctlRole}`,
    terminalVulnClass: 'broken_access_control',
    replayMode: 'fresh_clean_replay',
    hops: [
      hop('hop_1', [join], [cap], []),
      hop('hop_2', ctlRole === 'terminal_hop' ? [c, upd] : [upd], [], [cap]),
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: upd.exchangeId,
      claimedImpact: 'Project visibility changed after a host-bound join capability.',
      summary: 'Project visibility changed after a host-bound join capability.',
      preChainControlExchangeIds: ctlRole === 'pre_chain' ? [c.exchangeId] : [],
      postChainReadbackExchangeIds: [],
    },
  }
  const entries = first ? [c, join, upd] : mid ? [join, c, upd] : [join, upd, c]
  return verifyCompositeReceipt(
    receipt,
    { entries },
    { signingKey: KEY, attackerPersonas: ['member_a'] },
  )
}

test('@kernel n11 terminal control order: a control recorded after the terminal never binds as its clean denied control', () => {
  for (const role of ['terminal_hop', 'pre_chain'] as const) {
    const twin = joinThenUpdate('ctl_before_terminal', role)
    assert.equal(twin.confirmed, true, `${role} clean twin: ${twin.reason}`)
    const late = joinThenUpdate('ctl_last', role)
    assert.equal(late.confirmed, false, `${role}: ${late.reason}`)
    assert.match(late.reason ?? '', /Missing clean denied control/, role)
  }
})
