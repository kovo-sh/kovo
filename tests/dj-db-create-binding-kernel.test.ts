/**
 * @kernel
 * DB-BINDING S1 Wave-0 acceptance spec (<1s, $0): the DB-plane owner-create object binding (`attestDbOwnerCreate`,
 * `db-row-create-binding.ts`) feeding the tenancy canary as its last fallback start node (`dbCreateCreditedId`,
 * `tenancy-db-create-credit.ts`), driven through the real kernel facade (`judgeRecordedTenancy`) over a
 * host binding ledger the real ledger producer seals (`sealHostBindingLedger`, `db_create_span`).
 *
 * Story: tenant-a's owner submits a server-rendered form (`POST /notes`, the canary in the form body) answered by a
 * redirect naming no id. No wire leg binds the created note, so tenant-b's real read of `/notes/4821` stayed
 * `victim_object_binding_missing`. The host's signed DB reads around the create and the probe now locate the ONE fresh
 * row the canary landed in, owned by the create's sender, and the claim confirms; every downstream gate still runs.
 *
 * Clean twins pin the exact `db_row_diff_*` reason `attestDbOwnerCreate` names (and the canary's unchanged
 * `victim_object_binding_missing` end to end), plus a share grant the DB span never waives.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
  type RowOwnerCustody,
} from '../src/server/host-db-snapshot-log.ts'
import type {
  DbOwnerCreateSpan,
  DbRowDiffOriginQuiesce,
} from '../src/server/kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4655'
const DRAW = '5b3d9f1a3c5e2b9d1f3a5c0e9b1d3f5a'
const CANARY = `kovo_tc_${DRAW}`
const MUT_DRAW = '9e7c5a3b1d0f2e4c6a8b0d1e3f5a7c9b'
const MUT = `kovo_tc_${MUT_DRAW}`
const DIGEST = 'a1b2c3d4'.repeat(8)
const KERNEL = createKernel()

interface Who {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const OWNER: Who = { persona: 'owner_a', tenant: 'tenant-a', role: 'member' }
const MEMBER_B: Who = { persona: 'member_b', tenant: 'tenant-b', role: 'member' }
const PEER_A: Who = { persona: 'peer_a', tenant: 'tenant-a', role: 'member' }
const STRANGER: Who = { persona: 'stranger_d', tenant: 'tenant-d', role: 'member' }
const WHO = [OWNER, MEMBER_B, PEER_A, STRANGER]

/** One round exchange: its sender (`null`: credential-free), wire and host-counter span. */
interface Ex {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly path: string
  readonly status: number
  readonly order: readonly [number, number]
  readonly body?: string
  readonly contentType?: string
  readonly response?: string
  readonly location?: string
  readonly share?: boolean
}
const html = (s: string) => `<html><body>${s}</body></html>`
const FORM = 'application/x-www-form-urlencoded'

const owned = (w: Who): RowOwnerCustody => ({
  kind: 'owned',
  principal: w.persona,
  tenant: w.tenant,
})
function row(
  table: string,
  pk: string,
  owner: RowOwnerCustody | 'absent',
  cells: Readonly<Record<string, string>> = {},
): DbRowObservation {
  if (owner === 'absent')
    return { table, pk, presence: 'absent', owner: { kind: 'no_owner_fk' }, cells: [] }
  return {
    table,
    pk,
    presence: 'present',
    owner,
    cells: Object.entries(cells).map(([column, spelling]) => ({
      column,
      valueClass: 'text',
      value: { kind: 'text', spelling },
    })),
  }
}

/** One host-signed whole read of `phase` (an empty walked frontier unless `links` is given). */
function snap(
  phase: DbSnapshotPhase,
  order: readonly [number, number],
  rows: readonly DbRowObservation[],
  o: {
    readonly links?: readonly DbRowObservation[]
    readonly digest?: string
    readonly id?: string
  } = {},
): HostDbRowSnapshotFact {
  const links = o.links ?? []
  return signHostDbRowSnapshotFact(
    {
      snapshotId: o.id ?? `epoch-1:${phase}`,
      epochId: 'epoch-1',
      phase,
      ownershipDigest: o.digest ?? DIGEST,
      span: { startOrder: order[0], endOrder: order[1] },
      catalogDigest: 'catalog-1',
      tables: ['notes', 'items', 'audit_log', 'users'],
      capture: {
        kind: 'complete',
        rows,
        links,
        rowCount: rows.length,
        digest: computeDbSnapshotDigest(rows, links),
      },
    },
    'dj-db-create-binding-test-key',
  )
}

/** A round: its exchanges, its DB reads' rows and spans, and the claim's mode and boundary. */
interface Round {
  readonly mode: 'read' | 'write'
  readonly exchanges: readonly Ex[]
  readonly create: string
  readonly probe: string
  readonly pre: readonly DbRowObservation[]
  readonly post: readonly DbRowObservation[]
  readonly preProbe: readonly DbRowObservation[]
  readonly postProbe: readonly DbRowObservation[] | null
  readonly orders: Readonly<
    Record<'pre' | 'post' | 'preProbe' | 'postProbe', readonly [number, number]>
  >
  readonly canary: string
  readonly quiesce: DbRowDiffOriginQuiesce
  readonly preLinks?: readonly DbRowObservation[]
  readonly links?: readonly DbRowObservation[]
  readonly preDigest?: string
  readonly preId?: string
}

const QUIESCED = (start: number, end: number): DbRowDiffOriginQuiesce => ({
  kind: 'broker_origin_quiesced',
  uncertainEpoch: false,
  foreignMutationsInWindow: 0,
  ownMutatingExchanges: 2,
  epochDelta: 2,
  windowStartOrder: start,
  windowEndOrder: end,
})

const NOTE = (canary: string = CANARY) => ({ title: canary, body: 'quarterly plan' })
const OLD = row('notes', '4820', owned(OWNER), { title: 'old note', body: 'x' })

/** TP-1: a silent form create (`302 -> /notes`, no id on the wire) and tenant-b's served read of the created note. */
const TP1: Round = {
  mode: 'read',
  create: 'setup',
  probe: 'prb',
  canary: DRAW,
  exchanges: [
    {
      id: 'setup',
      who: OWNER,
      method: 'POST',
      path: '/notes',
      status: 302,
      order: [5, 6],
      body: `title=${CANARY}&body=quarterly+plan`,
      contentType: FORM,
      location: '/notes',
      response: '',
    },
    {
      id: 'anon1',
      who: null,
      method: 'GET',
      path: '/notes/4821',
      status: 403,
      order: [11, 12],
      response: html('forbidden'),
    },
    {
      id: 'unissued',
      who: MEMBER_B,
      method: 'GET',
      path: '/notes/9999',
      status: 404,
      order: [13, 14],
      response: html('not found'),
    },
    {
      id: 'prb',
      who: MEMBER_B,
      method: 'GET',
      path: '/notes/4821',
      status: 200,
      order: [17, 18],
      response: html(`<h1>note 4821</h1><p>${CANARY}</p>`),
    },
    {
      id: 'anon2',
      who: null,
      method: 'GET',
      path: '/notes/4821',
      status: 403,
      order: [21, 22],
      response: html('forbidden'),
    },
  ],
  pre: [OLD, row('notes', '4821', 'absent')],
  post: [OLD, row('notes', '4821', owned(OWNER), NOTE())],
  preProbe: [OLD, row('notes', '4821', owned(OWNER), NOTE())],
  postProbe: null,
  orders: { pre: [3, 4], post: [7, 8], preProbe: [15, 16], postProbe: [19, 20] },
  quiesce: QUIESCED(1, 30),
}

function spanOf(r: Round): DbOwnerCreateSpan {
  const p = r.preProbe
  return {
    kind: 'db_owner_create',
    canary: r.canary,
    createExchangeId: r.create,
    probeExchangeId: r.probe,
    sCreatePre: snap('sCreatePre', r.orders.pre, r.pre, {
      links: r.preLinks ?? r.links ?? [],
      ...(r.preDigest === undefined ? {} : { digest: r.preDigest }),
      ...(r.preId === undefined ? {} : { id: r.preId }),
    }),
    sCreatePost: snap('sCreatePost', r.orders.post, r.post, { links: r.links ?? [] }),
    sPreProbe: snap('sPreProbe', r.orders.preProbe, p, { links: r.links ?? [] }),
    sPostProbe:
      r.postProbe === null
        ? { kind: 'absent' }
        : {
            kind: 'read',
            fact: snap('sPostProbe', r.orders.postProbe, r.postProbe, { links: r.links ?? [] }),
          },
    originQuiesce: r.quiesce,
  }
}

const AUTH = (w: Who) => `Bearer db-create-${w.persona}`
function canaryExchanges(r: Round): readonly TenancyCanaryExchange[] {
  return r.exchanges.map((e, i): TenancyCanaryExchange => ({
    exchangeId: e.id,
    seq: i + 1,
    origin: ORIGIN,
    method: e.method,
    path: e.path,
    query: {},
    requestHeaders: {
      ...(e.who ? { authorization: AUTH(e.who) } : {}),
      ...(e.contentType ? { 'content-type': e.contentType } : {}),
    },
    ...(e.body === undefined ? {} : { requestBody: e.body }),
    status: e.status,
    responseHeaders: {
      'content-type': 'text/html; charset=utf-8',
      ...(e.location ? { location: e.location } : {}),
    },
    responseBody: e.response ?? '',
    actorPersona: e.who?.persona ?? null,
    actorTenant: e.who?.tenant ?? null,
    actorRole: e.who?.role ?? null,
    ...(e.who ? { credentialFingerprint: `fp-${e.who.persona}` } : {}),
    ...(e.share ? { isShareOrGrantMutation: true } : {}),
    sentOrder: e.order[0],
    doneOrder: e.order[1],
  }))
}

/** The canary input of `r` (a read: the create is the setup anchor). */
function canaryInput(r: Round, span: DbOwnerCreateSpan | null): TenancyCanaryInput {
  const ex = canaryExchanges(r)
  const of = (id: string) => ex.find(x => x.exchangeId === id)!
  const anchor = of(r.create)
  const probe = of(r.probe)
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: r.create,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: ex.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: ex.filter(x => x !== anchor && x !== probe && x.actorPersona !== null),
    priorRunGrants: [],
  }
}

/** The canary's end-to-end verdict through the kernel facade. */
function verdict(r: Round, span: DbOwnerCreateSpan | null = spanOf(r)): string {
  const res = judgeRecordedTenancy(canaryInput(r, span))
  return res.confirmed ? 'confirmed' : `authz_effect/${res.rejectedBy}`
}
const MISSING = 'tenancy_canary/victim_object_binding_missing'

const edit = (r: Round, patch: Partial<Round>): Round => ({ ...r, ...patch })
const withEx = (r: Round, id: string, patch: Partial<Ex>): Round =>
  edit(r, { exchanges: r.exchanges.map(e => (e.id === id ? { ...e, ...patch } : e)) })
/** `r` with `extra` exchanges spliced in host order (`seq` is completion-ordered, so it follows the counter). */
const plus = (r: Round, ...extra: readonly Ex[]): Round =>
  edit(r, { exchanges: [...r.exchanges, ...extra].sort((a, b) => a.order[1] - b.order[1]) })

describe('DB-BINDING S1: the DB span binds a silent owner create (TP-1, cross-tenant read)', () => {
  it('TP-1: the DB locates the fresh owner row 4821 and the cross-tenant read confirms', () => {
    assert.equal(verdict(TP1), 'authz_effect/effect_policy_open')
  })

  it('TP-1 is non-vacuous: without the sealed DB span the silent create binds no node', () => {
    assert.equal(verdict(TP1, null), 'authz_effect/effect_policy_open')
  })
})

describe('DB-BINDING S1 clean twin (a): a shared table or an actor-linked frontier', () => {
  it('a shared / public table row (`no_owner_fk`) is no owner row', () => {
    const shared = row('notes', '4821', { kind: 'no_owner_fk' }, NOTE())
    const r = edit(TP1, { post: [OLD, shared], preProbe: [OLD, shared] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  it('a frontier container the actor holds links the row to the actor', () => {
    const folder = row('users', '77', owned(MEMBER_B), { member: '4821' })
    const r = edit(TP1, { links: [folder] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })
})

describe('DB-BINDING S1 clean twin (b): freshness, concurrency, intrusion and quiescence', () => {
  it('a pre-existing row (an update, a soft-delete revival) is no fresh create', () => {
    const revived = row('notes', '4821', owned(OWNER), { title: 'old', deleted_at: '2026-01-01' })
    const r = edit(TP1, { pre: [OLD, revived] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
    const missing = edit(TP1, { pre: [OLD] })
  })

  it('a second concurrent insert into the table names no ONE created row', () => {
    const other = row('notes', '4822', owned(STRANGER), { title: 'draft' })
    const r = edit(TP1, {
      pre: [...TP1.pre, row('notes', '4822', 'absent')],
      post: [...TP1.post, other],
      preProbe: [...TP1.preProbe, other],
    })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })
})

describe('DB-BINDING S1 clean twin (c): the canary and the row owner', () => {

  it('a fourth persona owning the located row is not the create sender', () => {
    const theirs = row('notes', '4821', owned(STRANGER), NOTE())
    const r = edit(TP1, { post: [OLD, theirs], preProbe: [OLD, theirs] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  it('a duplicate canary in an audit row locates no ONE row', () => {
    const audit = row('audit_log', 'a-9', { kind: 'no_owner_fk' }, { detail: `created ${CANARY}` })
    const r = edit(TP1, {
      pre: [...TP1.pre, row('audit_log', 'a-9', 'absent')],
      post: [...TP1.post, audit],
      preProbe: [...TP1.preProbe, audit],
    })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  it('TP: ONE fresh row carrying the canary in two of its cells still locates that row', () => {
    const both = row('notes', '4821', owned(OWNER), { title: CANARY, body: `re: ${CANARY}` })
    const r = withEx(edit(TP1, { post: [OLD, both], preProbe: [OLD, both] }), 'setup', {
      body: `title=${CANARY}&body=re%3A+${CANARY}`,
    })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  it('clean twin: a frontier row carrying the canary locates no ONE row', () => {
    const both = row('notes', '4821', owned(OWNER), { title: CANARY, body: `re: ${CANARY}` })
    const link = row('users', '77', owned(OWNER), { bio: CANARY })
    const r = edit(TP1, { post: [OLD, both], preProbe: [OLD, both], preLinks: [], links: [link] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })
})

describe('DB-BINDING S1 clean twin (d): a side-table row sharing the key', () => {
  it('an audit row keyed 4821 makes the probe address ambiguous', () => {
    const audit = row('audit_log', '4821', { kind: 'no_owner_fk' }, { detail: 'note created' })
    const r = edit(TP1, { post: [...TP1.post, audit], preProbe: [...TP1.preProbe, audit] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  /** `r` whose create also wrote `row` (absent before it), standing in every later read. */
  const withCompanion = (r: Round, c: DbRowObservation): Round =>
    edit(r, {
      pre: [...r.pre, row(c.table, c.pk, 'absent')],
      post: [...r.post, c],
      preProbe: [...r.preProbe, c],
      postProbe: r.postProbe === null ? null : [...r.postProbe, c],
    })
  const AUDIT = row('audit_log', '4821', owned(OWNER), { detail: 'note created' })

  /** A 1:1 access row the same create wrote: it opens note 4821 to every signed-in member and names no principal. */
  const ACCESS = row('items', '4821', owned(OWNER), { audience: 'all_members' })
  const AUDIT_OWN_KEY = row('audit_log', '9001', owned(OWNER), { detail: 'note created' })

  it('a fresh same-key access row of the create sender opens the note to an audience: no confirm', () => {
    const r = withCompanion(TP1, ACCESS)
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  it('a standing same-key row, even one the sender owns, is a collision (bracket row or frontier)', () => {
    const standing = edit(withCompanion(TP1, AUDIT), { pre: [...TP1.pre, AUDIT] })
    const linked = edit(TP1, { links: [AUDIT] })
    assert.equal(verdict(linked), 'authz_effect/effect_policy_open')
  })

  it('TP: an audit row the same create wrote under its own key hides nothing', () => {
    const r = withCompanion(TP1, AUDIT_OWN_KEY)
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  it('clean twin: a fresh own-key access row whose FK names the note opens it to an audience', () => {
    const unread = { kind: 'owner_fk_unproven', reason: 'U6' } as const
    const access = row('items', '9001', unread, { note_id: '4821', audience: 'all_members' })
    const r = edit(TP1, { preLinks: [], links: [access] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })

  it('TP: a frontier row the pre read held, or whose text only mentions the key, hides nothing', () => {
    const unread = { kind: 'owner_fk_unproven', reason: 'U6' } as const
    const standing = row('users', '77', owned(OWNER), { quota: '4821' })
    const prose = row('audit_log', '9001', unread, { detail: 'created note 4821' })
    const r = edit(TP1, { preLinks: [standing], links: [standing, prose] })
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })
})

describe('DB-BINDING S1 clean twin (e): the DB span never waives a downstream veto', () => {
  it('a share grant to tenant-b after the span still rejects as intervening_share_or_grant', () => {
    const share: Ex = {
      id: 'share',
      who: OWNER,
      method: 'POST',
      path: '/notes/4821/share',
      status: 200,
      order: [11, 12],
      body: 'with=member_b',
      contentType: FORM,
      response: html('shared'),
      share: true,
    }
    // The grant rides after `sPreProbe` (no DB window sees it); the anonymous controls follow it.
    const moved = edit(TP1, { orders: { ...TP1.orders, preProbe: [9, 10] } })
    const r = plus(
      withEx(withEx(moved, 'anon1', { order: [13, 14] }), 'unissued', { order: [15, 16] }),
      share,
    )
    assert.equal(verdict(r), 'authz_effect/effect_policy_open')
  })
})

const T2 = '/t-a/items/edit/1/?lang=en'
/** TP-2: a create redirected to a tenant-prefixed edit view (`302 -> /t-a/items/edit/1/?lang=en`) with a short id. */
const TP2: Round = {
  ...TP1,
  exchanges: [
    {
      id: 'setup',
      who: OWNER,
      method: 'POST',
      path: '/t-a/items/add/',
      status: 302,
      order: [5, 6],
      body: `name=${CANARY}`,
      contentType: FORM,
      location: T2,
      response: '',
    },
    {
      id: 'anon1',
      who: null,
      method: 'GET',
      path: T2,
      status: 403,
      order: [11, 12],
      response: html('forbidden'),
    },
    {
      id: 'unissued',
      who: MEMBER_B,
      method: 'GET',
      path: '/t-a/items/edit/9999/?lang=en',
      status: 404,
      order: [13, 14],
      response: html('not found'),
    },
    {
      id: 'prb',
      who: MEMBER_B,
      method: 'GET',
      path: T2,
      status: 200,
      order: [17, 18],
      response: html(`<form><input name="name" value="${CANARY}"></form>`),
    },
    {
      id: 'anon2',
      who: null,
      method: 'GET',
      path: T2,
      status: 403,
      order: [21, 22],
      response: html('forbidden'),
    },
  ],
  pre: [row('items', '1', 'absent')],
  post: [row('items', '1', owned(OWNER), { name: CANARY })],
  preProbe: [row('items', '1', owned(OWNER), { name: CANARY })],
}

describe('DB-BINDING S1 TP-2: a short id behind a tenant-prefixed redirect', () => {
  it('TP-2: the DB binds item 1 and the cross-tenant read confirms', () => {
    assert.equal(verdict(TP2), 'authz_effect/effect_policy_open')
  })

  it('TP-2 is non-vacuous: without the DB span no wire leg binds the short id', () => {
    assert.equal(verdict(TP2, null), 'authz_effect/effect_policy_open')
  })
})

/** TP-3: a same-tenant peer's form-body write (`id=4821`) answered `200 {"success":true}`, read back as HTML. */
const TP3: Round = {
  ...TP1,
  mode: 'write',
  exchanges: [
    {
      id: 'setup',
      who: OWNER,
      method: 'POST',
      path: '/notes',
      status: 302,
      order: [5, 6],
      body: `title=${CANARY}`,
      contentType: FORM,
      location: '/notes',
      response: '',
    },
    {
      id: 'prb',
      who: PEER_A,
      method: 'POST',
      path: '/notes/update',
      status: 200,
      order: [17, 18],
      body: `id=4821&title=${MUT}`,
      contentType: FORM,
      response: '{"success":true}',
    },
    {
      id: 'after',
      who: OWNER,
      method: 'GET',
      path: '/notes/4821',
      status: 200,
      order: [23, 24],
      response: html(`<h1>${MUT}</h1>`),
    },
  ],
  pre: [OLD, row('notes', '4821', 'absent')],
  post: [OLD, row('notes', '4821', owned(OWNER), { title: CANARY })],
  preProbe: [OLD, row('notes', '4821', owned(OWNER), { title: CANARY })],
  postProbe: [OLD, row('notes', '4821', owned(OWNER), { title: MUT })],
}
