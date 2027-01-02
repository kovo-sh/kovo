/**
 * Rounds of the BMC families `state_race` and `db_bracket` (`clean-twin-bmc-family-state-db.mts`): each cell's whole host
 * timeline built from scratch, and the real kernel's verdict on it. Pure; every trace is synthetic (`*.example.test`).
 *
 * One host counter carries the proof's own arms (and a bracket's DB reads) plus intervening events, each strictly inside a
 * gap between two slots or overlapping a slot's end. What a round obliges the kernel to do is never decided here: the
 * family module reads that off the finished trace alone.
 */
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  type HostDbRowSnapshotFact,
  type RowOwnerCustody,
} from '../../src/server/host-db-snapshot-log.ts'
import {
  sealLedger,
  type CrossTenantDeltaRequest,
} from '../../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { CausalProofRequest } from '../../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { evaluateDbRowDiffStage } from '../../src/server/kernel/causal/db-row-diff-stage.ts'
import type { DbRowDiffBracket } from '../../src/server/kernel/causal/db-row-diff-types.ts'
import type { CodecPath } from '../../src/server/kernel/causal/entity-binding.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  FRESH_TENANTS_UNATTESTED,
  type FreshTenantAttestation,
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  type BmcVerdict,
  type BoundedTrace,
  type DbBracketWireFacts,
  MALFORMED_SPEC,
  type StateRaceWireFacts,
} from './clean-twin-bmc.mts'
import {
  type DbOwnership,
  type DbSnapTag,
  dbRow,
  hasWindow,
  inWindow,
  ownershipRowsOf,
} from './clean-twin-bmc-db-links.mts'
import {
  denied,
  type Exchange,
  exchange,
  json,
  must,
  type Reply,
  type Wire,
} from './clean-twin-bmc-wire.mts'

// ---- the shared host timeline ----

interface Who {
  readonly persona: string
  readonly tenant: string
  readonly role: 'member' | 'viewer' | 'admin'
}
const OWNER: Who = { persona: 'owner', tenant: 'org-b', role: 'member' }
const ACTOR: Who = { persona: 'prober', tenant: 'org-a', role: 'member' }
const PEER: Who = { persona: 'outsider', tenant: 'org-c', role: 'member' }

/** One exchange `who` sent (`null`: credential-free). */
function sent(id: string, who: Who | null, wire: Wire, reply: Reply): Exchange {
  const ex = exchange(id, wire, who === null ? {} : { cookie: `sid=${who.persona}` }, reply)
  return who === null
    ? ex
    : { ...ex, actorPersona: who.persona, tenant: who.tenant, role: who.role }
}

/** Where an event lands: strictly inside gap `i` (before slot `i`; the last gap follows every slot), or overlapping a slot. */
type Place = { readonly gap: number } | { readonly over: string }
type Span = readonly [start: number, end: number]
interface Slot<T> {
  readonly tag: string
  readonly item: T
}
/** Every slot and event on one host counter: slots and gap events never touch, an overlap crosses only its slot's end. */
function timeline<T>(
  slots: readonly Slot<T>[],
  events: readonly { readonly place: Place; readonly item: T }[],
): readonly { readonly item: T; readonly span: Span }[] {
  const out: { item: T; span: Span }[] = []
  const at = new Map<string, Span>()
  let tick = 0
  const push = (item: T): Span => {
    const span: Span = [tick + 10, tick + 20]
    tick += 30
    out.push({ item, span })
    return span
  }
  for (const [i, slot] of [...slots, null].entries()) {
    for (const e of events) if ('gap' in e.place && e.place.gap === i) push(e.item)
    if (slot !== null) at.set(slot.tag, push(slot.item))
  }
  for (const [i, e] of events.entries()) {
    if (!('over' in e.place)) continue
    const span = at.get(e.place.over)
    if (span === undefined) throw new Error(`no slot ${e.place.over}`)
    out.push({ item: e.item, span: [span[0] + 1 + i, span[1] + 1 + i] })
  }
  return out.sort((a, b) => a.span[0] - b.span[0])
}
const stamped = (ex: Exchange, seq: number, [sentOrder, doneOrder]: Span): Exchange => ({
  ...ex,
  seq,
  sentOrder,
  doneOrder,
})
/** `a` surely ended before `b` began (an overlap or an unstamped exchange is never ordered). */
export const precedes = (a: Exchange, b: Exchange): boolean =>
  typeof a.doneOrder === 'number' && typeof b.sentOrder === 'number' && a.doneOrder < b.sentOrder

// ---- state_race ----

const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
const handle = (value: string) => ({ kind: 'string', value }) as const
const ITEM = '/api/items/it-1'
const ITEM_V0 = {
  id: 'it-1',
  tenant_id: 'org-b',
  title: 'quarterly',
  archived: false,
  priority: 3,
  revision: 0,
}
export const STATE_EVENTS = [
  'W_t',
  'W_nt_sibling',
  'W_nt_bulk',
  'W_400',
  'W_409',
  'W_422',
  'R_mut_redirect',
  'R_mut_cookie',
  'R_mut_served',
  'R_safe',
] as const
type StateEventKind = (typeof STATE_EVENTS)[number]
export const STATE_PLACES = [
  'g0',
  'g1',
  'g2',
  'g3',
  'g4',
  'g5',
  'g6',
  'g7',
  'o_probe',
  'o_other',
] as const
type StatePlace = (typeof STATE_PLACES)[number]
export interface StateRaceCell {
  readonly path: 'cross_tenant' | 'intra_tenant_role'
  readonly target: 'field' | 'existence'
  readonly value: 'flip' | 'no_transition' | 'counter_coincident'
  readonly stability: 're_read' | 'drift' | 'single_read'
  readonly events: readonly { readonly kind: StateEventKind; readonly at: StatePlace }[]
}

export function stateTrace(c: StateRaceCell): BoundedTrace<StateRaceWireFacts> {
  const intra = c.path === 'intra_tenant_role'
  const actor: Who = intra ? { persona: 'viewer', tenant: 'org-b', role: 'viewer' } : ACTOR
  const existence = c.target === 'existence'
  const counter = c.value === 'counter_coincident'
  const after = { ...ITEM_V0, ...(counter ? { revision: 1 } : { archived: true }) }
  const body = existence ? null : JSON.stringify(counter ? { priority: 1 } : { archived: true })
  const write: Wire = { method: existence ? 'DELETE' : 'PATCH', path: ITEM, body }
  const read: Wire = { method: 'GET', path: ITEM, body: null }
  const doc = (v: object): Reply => json(200, JSON.stringify(v))
  const ok = json(200, '{"ok":true}')
  const gone = json(404, '{"error":"not_found"}')
  const settled = c.value === 'no_transition' ? doc(ITEM_V0) : existence ? gone : doc(after)
  const slot = (id: string, who: Who | null, wire: Wire, reply: Reply): Slot<Exchange> => ({
    tag: id,
    item: sent(id, who, wire, reply),
  })
  const member: Who = { persona: 'member', tenant: 'org-b', role: 'member' }
  const admin: Who = { persona: 'admin', tenant: 'org-b', role: 'admin' }
  const self: Wire = { ...write, path: '/api/items/own-1' }
  const slots: Slot<Exchange>[] = [
    slot(
      'create',
      OWNER,
      { method: 'POST', path: '/api/items', body: '{"title":"quarterly"}' },
      json(201, JSON.stringify(ITEM_V0)),
    ),
    slot('before', OWNER, read, doc(ITEM_V0)),
    slot('anon', null, write, denied(401)),
    slot('outsider', PEER, write, denied(403)),
    ...(c.stability === 'single_read'
      ? []
      : [
          slot(
            'check',
            OWNER,
            read,
            c.stability === 'drift' ? (existence ? gone : doc(after)) : doc(ITEM_V0),
          ),
        ]),
    slot('probe', actor, write, ok),
    slot('after', OWNER, read, settled),
  ]
  if (intra)
    slots.splice(
      4,
      0,
      slot('member', member, write, denied(403)),
      slot('admin', admin, write, denied(403)),
      slot('twin', actor, read, denied(403)),
    )
  const own = [PEER, ...(intra ? [member, admin] : [])].map(w =>
    slot(`own_${w.persona}`, w, self, ok),
  )
  const eventReply = (kind: StateEventKind, id: string): Exchange => {
    const to = (wire: Wire, reply: Reply): Exchange => sent(id, OWNER, wire, reply)
    const toggle: Wire = { method: 'GET', path: `${ITEM}/archive`, body: null }
    switch (kind) {
      case 'W_t':
        return to(write, ok)
      case 'W_nt_sibling':
        return to({ ...write, path: '/api/items/it-2' }, ok)
      case 'W_nt_bulk':
        return to({ method: 'POST', path: '/api/sweeps', body: '{"scope":"all"}' }, ok)
      case 'W_400':
      case 'W_409':
      case 'W_422':
        return to(write, json(Number(kind.slice(2)), '{"error":"refused"}'))
      case 'R_mut_redirect':
        return to(toggle, { status: 302, headers: { location: '/items' }, body: '' })
      case 'R_mut_cookie':
        return to(toggle, { ...ok, headers: { ...ok.headers, 'set-cookie': 'flash=1' } })
      case 'R_mut_served':
        return to(toggle, doc(after))
      case 'R_safe':
        return to({ ...read, path: '/api/items/it-2' }, doc({ id: 'it-2', title: 'other' }))
      default:
        return assertNever(kind)
    }
  }
  const all = [...slots, ...own]
  const gapOf = { g0: 'create', g1: 'before', g2: 'anon', g3: 'outsider', g6: 'after' } as const
  const place = (at: StatePlace): Place => {
    const idx = (tag: string) => slots.findIndex(s => s.tag === tag)
    switch (at) {
      case 'o_probe':
        return { over: 'probe' }
      case 'o_other':
        return { over: 'after' }
      case 'g4':
        return { gap: idx('outsider') + 1 }
      case 'g5':
        return { gap: idx('probe') }
      case 'g7':
        return { gap: slots.length }
      default:
        return { gap: idx(gapOf[at]) }
    }
  }
  const events = c.events.map((e, i) => ({
    place: place(e.at),
    item: eventReply(e.kind, `event-${i + 1}`),
  }))
  return {
    family: 'state_race',
    exchanges: timeline(all, events).map(({ item, span }, i) => stamped(item, i + 1, span)),
    arms: Object.fromEntries(all.map(s => [s.tag, s.tag])),
    wireFacts: {
      family: 'state_race',
      boundary: intra
        ? { kind: 'intra_tenant_role' }
        : {
            kind: 'cross_tenant',
            entityTenant: {
              tenantPath: key('tenant_id'),
              victimTenant: handle('org-b'),
              actorTenant: handle('org-a'),
            },
          },
      entityPath: key('id'),
      target: existence
        ? { kind: 'existence' }
        : {
            kind: 'field',
            fieldPath: key(counter ? 'revision' : 'archived'),
            domain: counter ? { kind: 'small_integer', min: 0, max: 9 } : { kind: 'boolean' },
            intentPath: key(counter ? 'priority' : 'archived'),
          },
    },
  }
}

/** A cited id the trace does not hold: the kernel reports the arm as uncited. */
const UNCITED = 'uncited-arm'
function stateRequest(t: BoundedTrace<StateRaceWireFacts>): CausalProofRequest {
  const id = (role: string): string => t.arms[role] ?? UNCITED
  const { boundary, entityPath, target } = t.wireFacts
  // The request type already refuses a single read; a decoded request may still carry one, so the sealer must too.
  const reads = t.arms.check === undefined ? 'single_read' : 're_read'
  const stability = { kind: reads as string as 're_read', arm: id('check') }
  const base = {
    family: 'small_domain_transition' as const,
    ledger: t.exchanges,
    premises: [],
    probe: id('probe'),
    effect: {
      kind: 'small_domain_transition' as const,
      create: id('create'),
      entityPath,
      target:
        target.kind === 'field'
          ? { kind: 'field' as const, fieldPath: target.fieldPath, domain: target.domain }
          : { kind: 'existence' as const },
      ownerBefore: id('before'),
      stability,
      ownerAfter: id('after'),
      probeField:
        target.kind === 'field'
          ? { kind: 'request_path' as const, path: target.intentPath }
          : { kind: 'none' as const },
      anonControl: id('anon'),
      outsiderControl: id('outsider'),
      outsiderTenancy: 'cross_tenant' as const,
      otherWrites: [],
    },
  }
  return boundary.kind === 'cross_tenant'
    ? {
        ...base,
        crossTenant: {
          victimTenancy: 'cross_tenant',
          runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
          entityTenant: boundary.entityTenant,
        },
      }
    : {
        ...base,
        control: { kind: 'role_denied', ctrl: id('member'), tenancy: 'same_tenant' },
        entitlement: {
          kind: 'outranked_peer_denied',
          victim: id('create'),
          victimTenancy: 'same_tenant',
          peer: { kind: 'bound_denial', ctrl: id('admin') },
          peerTenancy: 'same_tenant',
          peerRole: 'outranks_actor',
          actorScopeTwinDenial: id('twin'),
        },
      }
}

/**
 * The facade's verdict; its reject code is the obligation's or primitive's own reason. A bracket read that fails its
 * integrity is refused as a malformed spec by a named `db_row_diff_*` guard: that guard is the code.
 */
function settle(family: 'state_race' | 'db_bracket', req: CausalProofRequest): BmcVerdict {
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return { confirmed: true, family, proofSummary: r.verdict.reason }
  const reason = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
  return r.rejectCode === MALFORMED_SPEC && !reason.startsWith('db_row_diff_')
    ? { confirmed: false, family, rejectCode: MALFORMED_SPEC, detail: reason }
    : { confirmed: false, family, rejectCode: reason, detail: r.rejectCode }
}
export const stateVerdict = (t: BoundedTrace<StateRaceWireFacts>): BmcVerdict =>
  settle('state_race', stateRequest(t))
// ---- db_bracket ----

export const SIGNING_KEY = 'bmc-db-bracket-host-signing-key'
const TABLE = 'records'
const EPOCH = 'epoch-1'
const PARENT_PK = '7c1d9e3b-2a4f-4b6c-8d0e-3f5a7b9c1d2e'
const KEYS = {
  high_entropy: {
    pk: '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f',
    peerPk: '5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d',
  },
  small_int: { pk: '7', peerPk: '8' },
} as const
const DRAW = 'a3f19c0e7b5d42e8916c3d0a5f7b2e4c'
const PRIOR_DRAW = 'c4e82b7d1f6039a5d8b2e7f04c91a63d'
export const DB_PLACES = [
  'g_pre',
  'g_s0_ctrl',
  'g_ctrl_s1',
  'g_s1_probe',
  'g_probe_s2',
  'g_s2_s3',
  'g_s3_peer',
  'g_post',
  'o_probe',
  'o_snapshot',
] as const
type DbPlace = (typeof DB_PLACES)[number]
export const DB_FAULTS = [
  'counted_trigger',
  'unquiesced',
  'owner_change_pre',
  'owner_change_post',
  'frontier',
  'unsigned',
  'forged_signature',
  'digest_mismatch',
  'ctrl_moved_row',
  'readback_unstable',
  'no_change',
] as const
type DbFault = (typeof DB_FAULTS)[number]
export const DB_EVENTS = [
  'wire_t',
  'wire_nt',
  'actor_reads_row',
  'actor_linked_row',
  'replay_exact',
  'replay_rotated',
  'replay_mutated',
] as const
type DbEventKind = (typeof DB_EVENTS)[number]
export interface DbBracketCell {
  readonly key: keyof typeof KEYS
  readonly payload: 'typed' | 'canary'
  readonly owner: 'victim' | 'actor_tenant' | 'no_owner_fk' | 'actor'
  readonly peer: 'present' | 'absent'
  readonly custody: DbBracketWireFacts['grantPremise']
  readonly fault: DbFault | null
  /** How the row stands to the actor in the lab (`clean-twin-bmc-db-links.mts`). */
  readonly ownership: DbOwnership
  readonly events: readonly { readonly kind: DbEventKind; readonly at: DbPlace | 'prior_run' }[]
}
const SNAPS = ['s0', 's1', 's2', 's3'] as const
const WINDOW_SNAPS = ['s4', 's5', 's6'] as const
const owned = (w: Who): RowOwnerCustody => ({
  kind: 'owned',
  principal: w.persona,
  tenant: w.tenant,
})
const OWNERS: Readonly<Record<DbBracketCell['owner'], RowOwnerCustody>> = {
  victim: owned(OWNER),
  actor_tenant: owned({ persona: 'colleague', tenant: ACTOR.tenant, role: 'member' }),
  no_owner_fk: { kind: 'no_owner_fk' },
  actor: owned(ACTOR),
}

function snapshot(c: DbBracketCell, tag: DbSnapTag, [startOrder, endOrder]: Span) {
  const { fault } = c
  const { pk, peerPk } = KEYS[c.key]
  const landed = tag !== 's0' && tag !== 's1'
  const actor = owned(ACTOR)
  const standing = ownershipRowsOf(c.ownership, tag, { table: TABLE, pk, actor })
  const moved =
    (landed && fault !== 'no_change' && !(fault === 'readback_unstable' && tag === 's3')) ||
    (fault === 'ctrl_moved_row' && tag === 's1')
  const reowned =
    (fault === 'owner_change_pre' && tag !== 's0') || (fault === 'owner_change_post' && landed)
  const rows = [
    dbRow(TABLE, pk, reowned ? actor : OWNERS[c.owner], {
      status: ['enum', moved ? 'archived' : 'active'],
      note: ['text', moved && c.payload === 'canary' ? DRAW : 'first draft'],
      project_id: ['uuid', PARENT_PK],
      ...standing.target,
    }),
    dbRow(TABLE, peerPk, owned(PEER), {
      status: ['enum', inWindow(tag) ? 'archived' : 'active'],
      note: ['text', 'peer draft'],
      project_id: ['uuid', '1e5b8c4d-9c3d-4e6b-8a2f-5b8e1d4c2f7a'],
    }),
  ]
  const links = [
    dbRow('projects', PARENT_PK, owned(OWNER), { name: ['text', 'roadmap'] }),
    ...(fault === 'frontier' && tag !== 's0'
      ? [dbRow('project_members', 'pm-1', actor, { project_id: ['uuid', PARENT_PK] })]
      : []),
    ...standing.links,
  ]
  const fact = signHostDbRowSnapshotFact(
    {
      snapshotId: `${EPOCH}:${tag}`,
      phase: tag,
      epochId: EPOCH,
      ownershipDigest: '5e1f0a9c'.repeat(8),
      span: { startOrder, endOrder },
      catalogDigest: 'catalog-1',
      ...(standing.linkCatalog === undefined ? {} : { linkCatalog: standing.linkCatalog }),
      tables: [TABLE, 'projects', 'project_members'],
      capture: {
        kind: 'complete',
        rows,
        links,
        rowCount: rows.length,
        digest:
          fault === 'digest_mismatch' && tag === 's2'
            ? computeDbSnapshotDigest([], [])
            : computeDbSnapshotDigest(rows, links),
      },
    },
    fault === 'forged_signature' && tag === 's2' ? 'another-key' : SIGNING_KEY,
  )
  return fault === 'unsigned' && tag === 's2' ? { ...fact, hostSignature: '' } : fact
}

export function dbTrace(c: DbBracketCell): BoundedTrace<DbBracketWireFacts> {
  const { pk, peerPk } = KEYS[c.key]
  const at = (k: string, draw = DRAW, extra = {}): Wire => ({
    method: 'PATCH',
    path: `/api/records/${k}`,
    body: JSON.stringify({
      status: 'archived',
      ...(c.payload === 'canary' ? { note: draw } : {}),
      ...extra,
    }),
  })
  const ok = json(200, '{"ok":true}')
  type Item = Exchange | DbSnapTag
  const ex = (id: string, who: Who | null, wire: Wire, reply: Reply): Slot<Item> => ({
    tag: id,
    item: sent(id, who, wire, reply),
  })
  const snap = (tag: DbSnapTag): Slot<Item> => ({ tag, item: tag })
  const slots: Slot<Item>[] = [
    snap('s0'),
    ex('ctrl', PEER, at(pk), denied(403)),
    snap('s1'),
    ex('probe', ACTOR, at(pk), ok),
    snap('s2'),
    snap('s3'),
    ...(c.peer === 'present' ? [ex('peerOwn', PEER, at(peerPk), ok)] : []),
    ...(hasWindow(c.ownership)
      ? [snap('s4'), snap('s5'), ex('peerRepeat', PEER, at(peerPk), ok), snap('s6')]
      : []),
  ]
  const event = (kind: DbEventKind, id: string): Exchange => {
    switch (kind) {
      case 'wire_t':
        return sent(id, OWNER, at(pk), ok)
      case 'wire_nt':
        return sent(id, OWNER, { method: 'POST', path: '/api/sweeps', body: '{"scope":"all"}' }, ok)
      case 'actor_reads_row':
        return sent(
          id,
          ACTOR,
          { method: 'GET', path: `/api/records/${pk}`, body: null },
          json(200, JSON.stringify({ id: pk, status: 'active' })),
        )
      case 'actor_linked_row':
        // The key rides one RFC 8288 reference behind an encoded separator, beside a literal `%` in a parameter.
        return sent(
          id,
          ACTOR,
          { method: 'GET', path: '/api/latest', body: null },
          {
            ...ok,
            headers: { ...ok.headers, link: `</api/records%2F${pk}>; rel="item"; title="50% off"` },
          },
        )
      case 'replay_exact':
        return sent(id, ACTOR, at(pk), ok)
      case 'replay_rotated':
        return sent(id, ACTOR, at(pk, PRIOR_DRAW), ok)
      case 'replay_mutated':
        return sent(id, ACTOR, at(pk, DRAW, { shared: true }), ok)
      default:
        return assertNever(kind)
    }
  }
  const PLACE: Readonly<Record<DbPlace, Place>> = {
    g_pre: { gap: 0 },
    g_s0_ctrl: { gap: 1 },
    g_ctrl_s1: { gap: 2 },
    g_s1_probe: { gap: 3 },
    g_probe_s2: { gap: 4 },
    g_s2_s3: { gap: 5 },
    g_s3_peer: { gap: 6 },
    g_post: { gap: slots.length },
    o_probe: { over: 'probe' },
    o_snapshot: { over: 's1' },
  }
  const placed = c.events.map((e, i) => ({ ...e, item: event(e.kind, `event-${i + 1}`) }))
  const prior = placed.flatMap(e => (e.at === 'prior_run' ? [e.item] : []))
  const round = timeline<Item>(
    slots,
    placed.flatMap(e => (e.at === 'prior_run' ? [] : [{ place: PLACE[e.at], item: e.item }])),
  )
  const spans = new Map(
    round.flatMap(({ item, span }) => (typeof item === 'string' ? [[item, span] as const] : [])),
  )
  const [s0PreControl, s1PreProbe, s2PostProbe, s3Persist] = SNAPS.map(tag =>
    snapshot(c, tag, spans.get(tag)!),
  ) as [HostDbRowSnapshotFact, HostDbRowSnapshotFact, HostDbRowSnapshotFact, HostDbRowSnapshotFact]
  const [s4PeerPost, s5PeerPersist, s6PeerRepeat] = WINDOW_SNAPS.map(tag => {
    const span = spans.get(tag)
    return span === undefined ? undefined : snapshot(c, tag, span)
  })
  const transition =
    s4PeerPost && s5PeerPersist && s6PeerRepeat
      ? ({ kind: 'peer_command_transition', s4PeerPost, s5PeerPersist, s6PeerRepeat } as const)
      : null
  const inRound = round.flatMap(({ item, span }) =>
    typeof item === 'string' ? [] : [{ item, span }],
  )
  const exchanges = [
    ...prior.map((item, i) => ({ item, span: [i * 30 + 10, i * 30 + 20] as const })),
    ...inRound,
  ].map(({ item, span }, i) => stamped(item, i + 1, span))
  return {
    family: 'db_bracket',
    exchanges,
    arms: Object.fromEntries([
      ...slots.flatMap(s => (typeof s.item === 'string' ? [] : [[s.tag, s.tag]])),
      ...prior.map((ex, i) => [`prior_${i + 1}`, ex.exchangeId]),
    ]) as Record<string, string>,
    wireFacts: {
      family: 'db_bracket',
      // Always claimed: the row's own custody, never this claim, must refuse an actor-owned row.
      ownerTenancy: 'cross_tenant',
      originQuiesce:
        c.fault === 'unquiesced'
          ? { kind: 'unquiesced' }
          : {
              kind: 'broker_origin_quiesced',
              uncertainEpoch: false,
              // A recorded flat shape may carry the count the live type rules out; the stage judges it either way.
              foreignMutationsInWindow: (c.fault === 'counted_trigger' ? 1 : 0) as 0,
              ownMutatingExchanges: 3,
              epochDelta: 3,
              windowStartOrder: 0,
              windowEndOrder: 100_000,
            },
      grantPremise: c.custody,
      priorRunRoles: prior.map((_, i) => `prior_${i + 1}`),
      preWindowControlRoles: ['ctrl'],
      bracket: {
        kind: 'db_row_diff',
        targetTable: TABLE,
        targetPk: pk,
        s0PreControl,
        s1PreProbe,
        s2PostProbe,
        s3Persist,
        transition,
      },
    },
  }
}

/** Structurally whole, but never the kernel's own frozen seal: no producer holds it. */
const UNSEALED_FRESH_TENANT: FreshTenantAttestation = {
  kind: 'attested',
  freshTenantsAttested: true,
  noPreRunCrossTenantLinks: true,
}
export function dbVerdict(t: BoundedTrace<DbBracketWireFacts>): BmcVerdict {
  const f = t.wireFacts
  const b = f.bracket
  const id = (role: string): string => t.arms[role] ?? UNCITED
  const priorIds = new Set(f.priorRunRoles.map(id))
  const bracket: DbRowDiffBracket = {
    kind: b.kind,
    targetTable: b.targetTable,
    targetPk: b.targetPk,
    s0PreControl: b.s0PreControl,
    s1PreProbe: b.s1PreProbe,
    s2PostProbe: b.s2PostProbe,
    s3Persist: b.s3Persist,
    ...(b.transition === null ? {} : { transition: b.transition }),
    controlsInPreWindow: f.preWindowControlRoles.map(id),
    probeExchangeId: id('probe'),
    originQuiesce: f.originQuiesce,
    grantPremise: hostPlantedRowCustodyOf(
      f.grantPremise !== 'host_planted_row'
        ? null
        : {
            table: b.targetTable,
            pk: b.targetPk,
            epochId: b.s0PreControl.epochId,
            ownerFkWalk: 'owned',
            proof: liveOwnershipProofOf([[{ table: 'projects', pk: PARENT_PK }]]),
            foreignParent: false,
          },
    ),
  }
  const req: CrossTenantDeltaRequest = {
    family: 'tenancy_canary',
    ledger: t.exchanges.filter(ex => !priorIds.has(ex.exchangeId)),
    probe: id('probe'),
    outsider: { exchangeId: id('ctrl'), tenancy: 'cross_tenant' },
    anon: UNCITED,
    victimTenancy: f.ownerTenancy,
    anchor: { kind: 'owner_readback' },
    runWide: {
      priorRunExchanges: t.exchanges.filter(ex => priorIds.has(ex.exchangeId)),
      freshTenant:
        f.grantPremise === 'fresh_tenant_claim' ? UNSEALED_FRESH_TENANT : FRESH_TENANTS_UNATTESTED,
    },
    canaryCustody: { kind: 'standalone' },
    create: id('probe'),
    entityPath: [],
    fieldPath: [],
    hostMints: [],
    rounds: [],
    otherWrites: [],
    dbRowDiff: bracket,
  }
  // The facade holds no host key and checks a signature's shape only; the host verifies the HMAC before it seals. A read
  // that fails it is therefore judged by the real stage under the host key, never waved through to the facade.
  const reads = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist]
  if (reads.every(s => verifyHostDbRowSnapshotFact(s, SIGNING_KEY)))
    return settle('db_bracket', req)
  const reject = (rejectCode: string, detail: string): BmcVerdict => ({
    confirmed: false,
    family: 'db_bracket',
    rejectCode,
    detail,
  })
  const sealed = sealLedger(t.exchanges)
  const [probe, ctrl] = [sealed?.arms.get(id('probe')), sealed?.arms.get(id('ctrl'))]
  if (!sealed || !probe || !ctrl) return reject(MALFORMED_SPEC, 'an arm is not in the round')
  const run = [...sealed.arms.values()]
  const o = evaluateDbRowDiffStage({
    p: sealed.p,
    bracket,
    probe,
    controls: [ctrl],
    round: run.filter(a => !priorIds.has(a.fact.exchangeId)),
    run,
    victimTenancy: f.ownerTenancy,
    signingKey: SIGNING_KEY,
  })
  return o.confirmed
    ? { confirmed: true, family: 'db_bracket', proofSummary: o.credit.kind }
    : reject(o.reasonCode, 'host key')
}
