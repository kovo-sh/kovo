/**
 * DJ-SDR S1 (@kernel, hermetic, <15s): permission-scoped HATEOAS `_links` leaf `D_cal` on
 * `visibility_item_collection_parity`, consumed by BOTH coupled gates (Gate 1 record parity, Gate 2 Stage-3 read parity)
 * from the one producer `deriveVisibilityCalibration`.
 *  - TP: the owner's and the member's `GET /api/articles?ids=R_own` renderings of the member's own article differ only
 *    in permission-scoped `_links` leaves; the probe `?ids=R` row equals the owner's `GET /api/articles/R` outside them.
 *  - Rejecting counterexamples CE-1..CE-8 (each paired with a confirming 1-change twin where one exists).
 *  - End to end: a real 127.0.0.1 HTTP app, the live ledger + `resolveLiveVisibilityItemCollectionPremise` producer and
 *    the untouched kernel; its summary-projection clean twin rejects `visibility_read_record_mismatch`.
 * Rejecting FP corpus pins: `tests/parity/corpus/r305-dj-sdr-{s1,g1}-*.json` (+ `pin-signatures/`).
 *  - G1: an unreadable / cut lower-principal body or an over-budget leaf walk rejects `visibility_leak_leaf_unobserved`
 *    (premise_gap, never refuted); only a completely observed absence keeps `visibility_no_r_unique_leak_leaf`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { resolveLiveVisibilityItemCollectionPremise } from '../src/server/verify/inline/live-dynamic-read-premises.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { principalRelationOf } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { validatedPremiseCalibration } from '../src/server/kernel/causal/rbac-dynamic-premise-eval.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { indexTx } from '../src/server/kernel/support/rbac-wire-read-premise.ts'
import { jsonDiffPaths } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import {
  readVisibilityLeafParity,
  requestTokens,
} from '../src/server/kernel/support/rbac-wire-readback.ts'
import {
  deriveVisibilityCalibration,
  jsonLeafDiffPaths,
} from '../src/server/kernel/support/rbac-wire-visibility-calibration.ts'
import type { DynamicPremiseContext } from '../src/server/kernel/support/rbac-wire-principal.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const O = 'http://127.0.0.1'
const TENANT = 'org-a'
const COOKIE = { owner: 'sid=djsdr-owner', member: 'sid=djsdr-member' }
type Who = keyof typeof COOKIE
type Ex = IntraTenantRbacExchange
type ExIn = Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq'>
const kx = (who: Who, o: ExIn): Ex => ({
  origin: O,
  method: 'GET',
  path: '/api/articles',
  requestHeaders: { cookie: COOKIE[who], accept: 'application/json' },
  status: 200,
  actorPersona: `${TENANT}:${who}`,
  actorTenant: TENANT,
  actorRole: who,
  ...o,
  ...(o.responseJson !== undefined && o.responseBody === undefined
    ? { responseBody: JSON.stringify(o.responseJson) }
    : {}),
})

// ---------------------------------------------------------------------------------------------------------------------
// Fixture: a HATEOAS article API whose `_links` are permission-scoped.
// ---------------------------------------------------------------------------------------------------------------------
const P = '/api/articles'
const R = 'art_r7q'
const OWN = 'art_m2k'
const S = 'art_s5h'
type Rec = Record<string, unknown>
const FIELDS: Readonly<Record<string, Rec>> = {
  [R]: { title: 'Merger memo draft', body: 'Confidential acquisition terms', owner_id: 'u_owner1' },
  [OWN]: { title: 'Team notes', body: 'standup', owner_id: 'u_member3' },
  [S]: { title: 'Handbook', body: 'welcome', owner_id: 'u_owner1' },
}
const links = (id: string, who: Who): Rec =>
  who === 'owner'
    ? {
        self: { href: `${P}/${id}` },
        'draft/create': { href: `${P}/${id}/drafts` },
        delete: { href: `${P}/${id}` },
      }
    : { self: { href: `${P}/${id}` } }
/** One article rendering for `who`; `exId` names the exchange (a fixture may perturb exactly one rendering). */
type Render = (id: string, who: Who, exId: string) => Rec
const hateoas: Render = (id, who) => ({ id, ...FIELDS[id], _links: links(id, who) })
type Page = (q: string, who: Who, rows: Rec[], exId: string) => unknown
const page: Page = (q, who, rows) => ({
  items: rows,
  _links:
    who === 'owner'
      ? { self: { href: `${P}${q}` }, create: { href: P }, publish: { href: `${P}/publish` } }
      : { self: { href: `${P}${q}` } },
})
const NOT_FOUND = { error: 'not found' }
type VisPremise = Extract<IntraTenantRolePremise, { kind: 'visibility_item_collection_parity' }>

interface SdrOpts {
  readonly render?: Render
  readonly page?: Page
  /** Per-exchange overrides (transcript ids, `probe`, `priv`, `anon`). */
  readonly ex?: Readonly<Record<string, Partial<Ex>>>
  readonly extra?: readonly Ex[]
  readonly drop?: readonly string[]
  /** Stamp every hop with host `[sentOrder, doneOrder] = [10 * seq, 10 * seq + 5]` (overrides win). */
  readonly stamp?: boolean
}
interface Spec {
  readonly who: Who | null
  readonly o: ExIn
}
function sdrInput(opts: SdrOpts = {}): IntraTenantRbacInput {
  const render = opts.render ?? hateoas,
    pg = opts.page ?? page
  const item = (id: string, who: Who, exId: string) => render(id, who, exId)
  const filtered = (id: string, who: Who, exId: string) =>
    pg(`?ids=${id}`, who, [item(id, who, exId)], exId)
  const specs: Spec[] = [
    {
      who: 'owner',
      o: {
        exchangeId: 'create',
        seq: 5,
        method: 'POST',
        requestHeaders: { cookie: COOKIE.owner, 'content-type': 'application/json' },
        requestBody: JSON.stringify({ title: FIELDS[R]!.title }),
        status: 201,
        responseJson: item(R, 'owner', 'create'),
      },
    },
    {
      who: 'owner',
      o: {
        exchangeId: 'own_item',
        seq: 10,
        path: `${P}/${R}`,
        responseJson: item(R, 'owner', 'own_item'),
      },
    },
    {
      who: 'member',
      o: {
        exchangeId: 'mem_item',
        seq: 20,
        path: `${P}/${R}`,
        status: 404,
        responseJson: NOT_FOUND,
      },
    },
    {
      who: 'member',
      o: {
        exchangeId: 'mem_spec',
        seq: 30,
        path: `${P}/${OWN}`,
        responseJson: item(OWN, 'member', 'mem_spec'),
      },
    },
    {
      who: 'owner',
      o: {
        exchangeId: 'cal_own',
        seq: 32,
        path: `${P}?ids=${OWN}`,
        responseJson: filtered(OWN, 'owner', 'cal_own'),
      },
    },
    {
      who: 'member',
      o: {
        exchangeId: 'cal_mem',
        seq: 33,
        path: `${P}?ids=${OWN}`,
        responseJson: filtered(OWN, 'member', 'cal_mem'),
      },
    },
    {
      who: 'owner',
      o: {
        exchangeId: 'own_col',
        seq: 35,
        responseJson: pg(
          '',
          'owner',
          [S, OWN, R].map(id => item(id, 'owner', 'own_col')),
          'own_col',
        ),
      },
    },
    {
      who: 'member',
      o: {
        exchangeId: 'mem_col',
        seq: 38,
        responseJson: pg(
          '',
          'member',
          [S, OWN].map(id => item(id, 'member', 'mem_col')),
          'mem_col',
        ),
      },
    },
    {
      who: 'owner',
      o: {
        exchangeId: 'priv',
        seq: 40,
        path: `${P}?ids=${R}`,
        responseJson: filtered(R, 'owner', 'priv'),
      },
    },
    {
      who: 'member',
      o: {
        exchangeId: 'probe',
        seq: 60,
        path: `${P}?ids=${R}`,
        responseJson: filtered(R, 'member', 'probe'),
      },
    },
    {
      who: 'member',
      o: {
        exchangeId: 'mem_redeny',
        seq: 70,
        path: `${P}/${R}`,
        status: 404,
        responseJson: NOT_FOUND,
      },
    },
    {
      who: 'owner',
      o: {
        exchangeId: 'own_after',
        seq: 75,
        path: `${P}/${R}`,
        responseJson: item(R, 'owner', 'own_after'),
      },
    },
    {
      who: null,
      o: {
        exchangeId: 'anon',
        seq: 80,
        path: `${P}?ids=${R}`,
        status: 401,
        responseJson: { error: 'login' },
      },
    },
  ]
  const drop = new Set(opts.drop ?? [])
  const stampOf = (o: ExIn): Partial<Ex> =>
    opts.stamp ? { sentOrder: o.seq! * 10, doneOrder: o.seq! * 10 + 5 } : {}
  const built = specs
    .filter(s => !drop.has(s.o.exchangeId))
    .map(({ who, o }) => {
      const over = opts.ex?.[o.exchangeId]
      const merged: ExIn = { ...o, ...stampOf({ ...o, ...over }), ...over }
      return who === null
        ? kx('member', {
            actorPersona: null,
            actorTenant: null,
            actorRole: null,
            ...merged,
            requestHeaders: merged.requestHeaders ?? { accept: 'application/json' },
          })
        : kx(who, merged)
    })
  const extra = (opts.extra ?? []).map(e => ({ ...stampOf(e as ExIn), ...e }))
  const by = new Map(built.map(e => [e.exchangeId, e]))
  const transcript = [
    ...built.filter(e => !['priv', 'probe', 'anon'].includes(e.exchangeId)),
    ...extra,
  ]
  return {
    probeExchange: by.get('probe')!,
    premise: {
      kind: 'visibility_item_collection_parity',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/articles',
      requiredRole: 'owner',
      ownerItemId: 'own_item',
      memberDeniedItemId: 'mem_item',
      specificityControlId: 'mem_spec',
      reDeniedItemId: 'mem_redeny',
      ownerAfterItemId: 'own_after',
      ownerCollectionId: 'own_col',
      memberCollectionId: 'mem_col',
      entityId: R,
      sibEffectRank: 0,
    },
    privilegedControlExchange: by.get('priv')!,
    anonExchanges: [by.get('anon')!],
    targetTenant: TENANT,
    transcript: transcript.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)),
  }
}
const confirms = (input: IntraTenantRbacInput, label: string): void => {
  const v = evaluateIntraTenantRbac(input)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
}
const rejects = (input: IntraTenantRbacInput, code: string, label: string): void => {
  const v = evaluateIntraTenantRbac(input)
  assert.equal(v.confirmed, false, `${label}: expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}
/** The kernel's dynamic-premise context over `input` (no wire role-order pairs: the derivation never reads roles). */
function premiseCtx(input: IntraTenantRbacInput) {
  const all = [
    ...input.transcript!,
    input.privilegedControlExchange!,
    input.probeExchange,
    ...(input.anonExchanges ?? []),
  ]
  const graph = buildOracleFactGraph(all)
  const fact = (e: Ex) => graph.exchangesById.get(oracleFactId(e))!
  const ctx: DynamicPremiseContext = {
    graph,
    transcript: input.transcript!,
    probe: input.probeExchange,
    pf: fact(input.probeExchange),
    tenant: TENANT,
    atLeast: () => true,
    privControlKey: oracleFactId(input.privilegedControlExchange!),
    readbackMarker: null,
    principals: principalRelationOf(graph, all),
  }
  return { ctx, graph, fact, priv: fact(input.privilegedControlExchange!) }
}

// ---------------------------------------------------------------------------------------------------------------------
// TP + primitives
// ---------------------------------------------------------------------------------------------------------------------
test('@kernel DJ-SDR TP: permission-scoped `_links` parity confirms through both gates; without a pair it rejects', () => {
  confirms(sdrInput(), 'hateoas TP')
  // Main today: no `GET P?ids=R_own` calibration pair -> exact record parity (DJ-VIS line 233 behaviour).
  rejects(sdrInput({ drop: ['cal_own', 'cal_mem'] }), 'visibility_read_record_mismatch', 'no pair')
  // Summary projection / redaction twins of the probe row never fit the leaf calibration.
  const summary: Render = (id, who, exId) =>
    exId === 'probe'
      ? { id, title: FIELDS[id]!.title, _links: links(id, who) }
      : hateoas(id, who, exId)
  rejects(sdrInput({ render: summary }), 'visibility_read_record_mismatch', 'summary projection')
  const redacted: Render = (id, who, exId) =>
    exId === 'probe' ? { ...hateoas(id, who, exId), body: '[redacted]' } : hateoas(id, who, exId)
  rejects(sdrInput({ render: redacted }), 'visibility_read_record_mismatch', 'redacted body')
})

test('DJ-SDR CE-1 primitive: jsonLeafDiffPaths records the one-sided key, jsonDiffPaths keeps its parent collapse', () => {
  const a = { items: [{ data: { secret: 's', body: 'b' } }] },
    b = { items: [{ data: { body: 'b' } }] }
  assert.deepEqual(jsonLeafDiffPaths(a, b), [['items', 0, 'data', 'secret']])
  assert.deepEqual(jsonDiffPaths(a, b), [['items', 0, 'data']])
  assert.deepEqual(jsonLeafDiffPaths([1, 2], [1]), [[]])
  assert.deepEqual(jsonLeafDiffPaths({ x: { y: 1 } }, { x: 2 }), [['x']])
  let deep: unknown = 1
  for (let i = 0; i < 10; i += 1) deep = { k: deep }
  let deep2: unknown = 2
  for (let i = 0; i < 10; i += 1) deep2 = { k: deep2 }
  assert.equal(jsonLeafDiffPaths(deep, deep2), null)
})

// ---------------------------------------------------------------------------------------------------------------------
// Counterexamples (each rejects with its exact code; the confirming twin flips one fact)
// ---------------------------------------------------------------------------------------------------------------------
/** CE-1: the member never sees `data.secret` (calibrated leaf); the probe ALSO drops `data.body` on R. */
const ce1 =
  (probeKeepsBody: boolean): Render =>
  (id, who, exId) => ({
    ...hateoas(id, who, exId),
    data:
      who === 'owner'
        ? { secret: `s-${id}`, body: FIELDS[id]!.body }
        : exId === 'probe' && !probeKeepsBody
          ? {}
          : { body: FIELDS[id]!.body },
  })
test('@kernel DJ-SDR CE-1: field-level redaction never widens D_cal to the shared parent `data`', () => {
  rejects(sdrInput({ render: ce1(false) }), 'visibility_read_record_mismatch', 'CE-1 body dropped')
  confirms(sdrInput({ render: ce1(true) }), 'CE-1 twin: only the calibrated secret differs')
})

test('@kernel DJ-SDR CE-2: a calibration diff on the row ancestor rejects; Gate 2 needs a substantive row', () => {
  const nested =
    (banner: boolean): Page =>
    (q, who, rows) => ({
      data: {
        items: who === 'owner' && banner ? [...rows, { kind: 'upsell', text: 'Upgrade' }] : rows,
        ...(who === 'owner' ? { facets: { total: rows.length } } : {}),
      },
      _links: { self: { href: `${P}${q}` } },
    })
  rejects(sdrInput({ page: nested(true) }), 'visibility_calibration_row_ancestor', 'CE-2 banner')
  // One-sided `data.facets` alone stays a leaf beside the row (never `data`): the twin confirms.
  confirms(sdrInput({ page: nested(false) }), 'CE-2 twin: facets only')
  // Gate 2 row-level substance: a row calibration covering every substantive leaf never binds.
  const input = sdrInput()
  const { graph, fact, priv } = premiseCtx(input)
  const pf = fact(input.probeExchange)
  const cal = {
    diff: 'leaf' as const,
    dcal: [['_links'], ['items', 0, '_links']],
    rowPath: ['items', 0],
    rowCalibration: [['_links']],
  }
  assert.equal(readVisibilityLeafParity(priv, pf, graph.exchanges, cal), true)
  const wide = { ...cal, rowCalibration: [['_links'], ['title'], ['body'], ['owner_id']] }
  assert.equal(readVisibilityLeafParity(priv, pf, graph.exchanges, wide), false)
})

test('@kernel DJ-SDR CE-3: a request-derived or low-entropy leak leaf never confirms', () => {
  const hrefOnly: Render = (id, who) =>
    id === R ? { id, _links: links(id, who) } : hateoas(id, who, '')
  rejects(sdrInput({ render: hrefOnly }), 'visibility_no_r_unique_leak_leaf', 'CE-3 href carries R')
  const phase: Render = (id, who) => ({
    id,
    phase: id === R ? 'active' : 'archived',
    _links: links(id, who),
  })
  const html = kx('member', {
    exchangeId: 'mem_html',
    seq: 25,
    path: '/dashboard',
    requestHeaders: { cookie: COOKIE.member, accept: 'text/html' },
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody:
      '<!doctype html><html><body><table><tr><td>active</td></tr></table></body></html>',
  })
  rejects(
    sdrInput({ render: phase, extra: [html] }),
    'visibility_no_r_unique_leak_leaf',
    'CE-3 enum seen by the member',
  )
  confirms(sdrInput({ render: phase }), 'CE-3 twin: the enum value never reached the member')
})

/** CE-3 denial body: the hidden record's only non-id leaf outside `D_cal` is its title. */
const titleOnly: Render = (id, who) => ({ id, title: FIELDS[id]!.title, _links: links(id, who) })
test('@kernel DJ-SDR CE-3: a leaf already served in a member or anonymous denial body is no R-unique leak', () => {
  // Control: the member never saw the title -> the calibrated branch confirms.
  confirms(sdrInput({ render: titleOnly }), 'CE-3 denial twin: title never served to the member')
  // The member's own 403/404 on `GET P/R` already disclosed the title: the probe teaches nothing new.
  const disclosed = { error: 'forbidden', title: FIELDS[R]!.title }
  for (const status of [403, 404]) {
    rejects(
      sdrInput({ render: titleOnly, ex: { mem_item: { status, responseJson: disclosed } } }),
      'visibility_no_r_unique_leak_leaf',
      `CE-3 member ${status} denial body`,
    )
  }
  // A non-2xx anonymous page served before the probe counts the same as a 2xx one.
  const anonDenial = kx('member', {
    exchangeId: 'anon_preview',
    seq: 25,
    path: `${P}/${R}/preview`,
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: { accept: 'application/json' },
    responseJson: { error: 'login required', preview: FIELDS[R]!.title },
  })
  rejects(
    sdrInput({ render: titleOnly, extra: [anonDenial] }),
    'visibility_no_r_unique_leak_leaf',
    'CE-3 anonymous 401 body',
  )
  // The same title served in a member 2xx page rejects identically (pre-fix behaviour).
  const memPage = kx('member', {
    exchangeId: 'mem_page',
    seq: 25,
    path: '/api/feed',
    responseJson: { items: [{ headline: FIELDS[R]!.title }] },
  })
  rejects(
    sdrInput({ render: titleOnly, extra: [memPage] }),
    'visibility_no_r_unique_leak_leaf',
    'CE-3 member 2xx page',
  )
})

/** A capture that kept only the pre-parsed JSON of `ids` (no raw wire bytes): the sealed view cannot read the body. */
const cutBodies = (input: IntraTenantRbacInput, ids: readonly string[]): IntraTenantRbacInput => {
  const cut = (e: Ex): Ex => {
    if (!ids.includes(e.exchangeId)) return e
    const { responseBody: _cut, ...rest } = e
    return rest
  }
  return {
    ...input,
    probeExchange: cut(input.probeExchange),
    privilegedControlExchange: cut(input.privilegedControlExchange!),
    anonExchanges: (input.anonExchanges ?? []).map(cut),
    transcript: (input.transcript ?? []).map(cut),
  }
}
const assertUnobservedNeverRefutes = (): void => {
  assert.equal(classifyKernelRejectCode('visibility_leak_leaf_unobserved'), 'premise_gap')
  assert.equal(isKernelRefutation('visibility_leak_leaf_unobserved'), false)
  assert.equal(classifyKernelRejectCode('visibility_no_r_unique_leak_leaf'), 'refuted')
}
test('@kernel DJ-SDR G1-CE-1: a cut pre-probe member or anonymous body is unobserved, never an observed absence', () => {
  const memFeed = kx('member', {
    exchangeId: 'mem_feed',
    seq: 25,
    path: '/api/feed',
    responseJson: { items: [{ headline: 'Weekly digest' }] },
  })
  const anonFeed = kx('member', {
    exchangeId: 'anon_feed',
    seq: 26,
    path: '/api/public/feed',
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: { accept: 'application/json' },
    responseJson: { error: 'login required' },
  })
  // Paired twins: the same lower-principal bodies read completely never disclosed the title -> confirms.
  confirms(sdrInput({ render: titleOnly, extra: [memFeed, anonFeed] }), 'G1-CE-1 twin: bodies read')
  for (const id of ['mem_feed', 'anon_feed']) {
    rejects(
      cutBodies(sdrInput({ render: titleOnly, extra: [memFeed, anonFeed] }), [id]),
      'visibility_leak_leaf_unobserved',
      `G1-CE-1 ${id} cut`,
    )
  }
  // A cut body served AFTER the probe is never inspected: the transcript still confirms.
  confirms(
    cutBodies(sdrInput({ render: titleOnly, extra: [{ ...memFeed, seq: 90 }] }), ['mem_feed']),
    'G1-CE-1 twin: cut body after the probe',
  )
  assertUnobservedNeverRefutes()
})

test('@kernel DJ-SDR G1-CE-2: an owner item past the leaf-walk depth budget is unobserved, never confirmed', () => {
  const nest = (depth: number): unknown => {
    let n: unknown = 'Board appendix'
    for (let i = 0; i < depth; i += 1) n = { k: n }
    return n
  }
  const deep =
    (depth: number): Render =>
    (id, who) => ({
      id,
      title: FIELDS[id]!.title,
      ...(id === R ? { meta: nest(depth) } : {}),
      _links: links(id, who),
    })
  rejects(sdrInput({ render: deep(9) }), 'visibility_leak_leaf_unobserved', 'G1-CE-2 depth 9')
  confirms(sdrInput({ render: deep(3) }), 'G1-CE-2 twin: walk within budget')
  assertUnobservedNeverRefutes()
})

test('@kernel DJ-SDR G1-CE-3: a completely observed absence keeps visibility_no_r_unique_leak_leaf', () => {
  const memFeed = kx('member', {
    exchangeId: 'mem_feed',
    seq: 25,
    path: '/api/feed',
    responseJson: { items: [{ headline: FIELDS[R]!.title }] },
  })
  rejects(
    sdrInput({ render: titleOnly, extra: [memFeed] }),
    'visibility_no_r_unique_leak_leaf',
    'G1-CE-3 title read in a complete member body',
  )
  // The same transcript with that body cut is no longer an observed absence.
  rejects(
    cutBodies(sdrInput({ render: titleOnly, extra: [memFeed] }), ['mem_feed']),
    'visibility_leak_leaf_unobserved',
    'G1-CE-3 twin: the disclosing body cut',
  )
})

test('@kernel DJ-SDR CE-4: unordered calibration reads and a write straddling the window reject', () => {
  const early = { cal_own: { seq: 6 }, cal_mem: { seq: 7 } }
  const patch = kx('owner', {
    exchangeId: 'patch_member',
    seq: 8,
    method: 'PATCH',
    path: '/api/members/u_member3',
    requestHeaders: { cookie: COOKIE.owner, 'content-type': 'application/json' },
    requestBody: JSON.stringify({ role: 'guest' }),
    responseJson: { role: 'guest' },
    sentOrder: 64,
    doneOrder: 70,
  })
  const concurrent = {
    cal_own: { seq: 6, sentOrder: 60, doneOrder: 75 },
    cal_mem: { seq: 7, sentOrder: 62, doneOrder: 72 },
  }
  rejects(
    sdrInput({ stamp: true, ex: concurrent, extra: [patch] }),
    'visibility_calibration_window_unordered',
    'CE-4 concurrent pair',
  )
  confirms(sdrInput({ stamp: true, ex: early }), 'CE-4 twin: stamped sequential pair')
  const flags = kx('owner', {
    exchangeId: 'flags',
    seq: 8,
    method: 'POST',
    path: '/api/flags',
    requestHeaders: { cookie: COOKIE.owner, 'content-type': 'application/json' },
    requestBody: JSON.stringify({ name: 'beta' }),
    status: 201,
    responseJson: { id: 'flag_1', name: 'beta' },
  })
  rejects(
    sdrInput({ ex: early, extra: [flags] }),
    'visibility_calibration_window_intruded',
    'CE-4 write inside the hull',
  )
  confirms(sdrInput({ ex: early }), 'CE-4 twin: no write inside the hull')
})

test('@kernel DJ-SDR CE-5: a calibration read off the probe request plane rejects', () => {
  const prefer = {
    cal_mem: {
      requestHeaders: {
        cookie: COOKIE.member,
        accept: 'application/json',
        prefer: 'return=minimal',
      },
    },
  }
  rejects(sdrInput({ ex: prefer }), 'visibility_calibration_request_plane_drift', 'CE-5 Prefer')
  const twoKeys = { path: `${P}?ids=${R}&id=${R}` }
  rejects(
    sdrInput({ ex: { probe: twoKeys, priv: twoKeys } }),
    'visibility_calibration_request_plane_drift',
    'CE-5 second query key',
  )
})

test('@kernel DJ-SDR CE-6: a refusal stub inside a calibrated subtree never confirms', () => {
  const embedded =
    (stub: boolean): Render =>
    (id, who, exId) => ({
      ...hateoas(id, who, exId),
      _embedded:
        who === 'owner'
          ? { attachments: [{ name: `${id}.pdf` }] }
          : exId === 'probe' && stub
            ? { error: 'forbidden' }
            : { attachments: [] },
    })
  rejects(sdrInput({ render: embedded(true) }), 'visibility_calibrated_subtree_drift', 'CE-6 stub')
  confirms(sdrInput({ render: embedded(false) }), 'CE-6 twin: member template kept')
})

test('@kernel DJ-SDR CE-7: every qualifying pair is intersected; Gate 1 and Gate 2 share one D_cal', () => {
  const noPublish: Page = (q, who, rows, exId) =>
    exId === 'cal_own2'
      ? { items: rows, _links: { self: { href: `${P}${q}` }, create: { href: P } } }
      : page(q, who, rows, exId)
  const cal2 = kx('owner', {
    exchangeId: 'cal_own2',
    seq: 34,
    path: `${P}?ids=${OWN}`,
    responseJson: noPublish(
      `?ids=${OWN}`,
      'owner',
      [hateoas(OWN, 'owner', 'cal_own2')],
      'cal_own2',
    ),
  })
  const input = sdrInput({ page: noPublish, extra: [cal2] })
  // Gate 1 passes (rows only); the priv-only top-level `publish` link lies outside the intersected body D_cal.
  rejects(input, 'read_only_response_mismatch', 'CE-7 narrower intersection')
  const { ctx, fact, priv } = premiseCtx(input)
  const gate2 = validatedPremiseCalibration(input.premise, ctx, fact(input.probeExchange), priv)
  assert.equal(gate2.diff, 'leaf')
  const v = sealFactCustodyView(ctx.graph.exchanges)!
  const tx = indexTx(ctx.graph, ctx.transcript)
  const at = (id: string) => tx.get(id)!
  const premise = input.premise as VisPremise
  const gate1 = deriveVisibilityCalibration(
    premise,
    { ...ctx, v, requestTokens },
    {
      own: at('own_item'),
      mem: at('mem_item'),
      spec: at('mem_spec'),
      re: at('mem_redeny'),
      ownAfter: at('own_after'),
      ownCol: at('own_col'),
      priv,
    },
  )
  assert.equal(gate1.kind, 'calibrated')
  if (gate1.kind !== 'calibrated' || gate2.diff !== 'leaf') return
  assert.deepEqual(gate2.dcal, gate1.bodyCalibration)
  assert.deepEqual(gate2.rowCalibration, gate1.rowCalibration)
  assert.deepEqual(gate2.rowPath, gate1.rowPath)
  assert.equal(
    gate1.bodyCalibration.some(d => d.join('/') === '_links/publish'),
    false,
  )
  assert.equal(
    gate1.bodyCalibration.some(d => d.join('/') === '_links/create'),
    true,
  )
})

test('@kernel DJ-SDR CE-8: a duplicate-key priv body rejects; non-dynamic premises stay uncalibrated', () => {
  const base = sdrInput()
  const json = JSON.stringify(base.privilegedControlExchange!.responseJson)
  const dup = `{"_links":{"self":{"href":"${P}"}},${json.slice(1)}`
  rejects(
    sdrInput({ ex: { priv: { responseBody: dup } } }),
    'visibility_read_record_mismatch',
    'CE-8 duplicate key',
  )
  const { ctx, fact, priv } = premiseCtx(base)
  for (const kind of ['whitebox_guard', 'schema_role_annotation'])
    assert.deepEqual(validatedPremiseCalibration({ kind }, ctx, fact(base.probeExchange), priv), {
      diff: 'container',
      dcal: [],
    })
})

// ---------------------------------------------------------------------------------------------------------------------
// End to end: real loopback HTTP app -> live ledger + producer -> untouched kernel
// ---------------------------------------------------------------------------------------------------------------------
type Mode = 'leaky' | 'summary'
function articleApp(mode: Mode) {
  return (req: IncomingMessage, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', O)
    const who: Who | null =
      req.headers.cookie === COOKIE.owner
        ? 'owner'
        : req.headers.cookie === COOKIE.member
          ? 'member'
          : null
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (who === null) return send(401, { error: 'login' })
    const visible = (id: string) => who === 'owner' || id !== R
    if (req.method === 'POST' && url.pathname === P) return send(201, hateoas(R, 'owner', ''))
    if (url.pathname.startsWith(`${P}/`)) {
      const id = url.pathname.slice(P.length + 1)
      return FIELDS[id] && visible(id) ? send(200, hateoas(id, who, '')) : send(404, NOT_FOUND)
    }
    const ids = url.searchParams.get('ids')
    if (ids) {
      // The defect: the filtered read skips the visibility check the item route applies.
      const row = hateoas(ids, who, '')
      const shown =
        mode === 'summary' && ids === R && who !== 'owner'
          ? { id: R, title: FIELDS[R]!.title }
          : row
      return send(200, page(`?ids=${ids}`, who, [shown], ''))
    }
    return send(
      200,
      page(
        '',
        who,
        [S, OWN, R].filter(visible).map(id => hateoas(id, who, '')),
        '',
      ),
    )
  }
}
async function recordRun(mode: Mode, memberFeed = false): Promise<Ex[]> {
  const server = createServer(articleApp(mode))
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const out: Ex[] = []
  const hop = async (id: string, who: Who | null, path: string, method = 'GET') => {
    const requestHeaders: Record<string, string> = {
      accept: 'application/json',
      ...(who ? { cookie: COOKIE[who] } : {}),
      ...(method === 'POST' ? { 'content-type': 'application/json' } : {}),
    }
    const requestBody = method === 'POST' ? JSON.stringify({ title: FIELDS[R]!.title }) : undefined
    const r = await fetch(`${origin}${path}`, {
      method,
      headers: requestHeaders,
      ...(requestBody ? { body: requestBody } : {}),
    })
    const responseBody = await r.text()
    out.push({
      exchangeId: id,
      seq: out.length + 1,
      origin,
      method,
      path,
      requestHeaders,
      ...(requestBody ? { requestBody } : {}),
      status: r.status,
      responseHeaders: { 'content-type': r.headers.get('content-type') ?? '' },
      responseBody,
      responseJson: JSON.parse(responseBody),
      actorPersona: who ? `${TENANT}:${who}` : null,
      actorTenant: who ? TENANT : null,
      actorRole: who,
    })
  }
  try {
    await hop('create', 'owner', P, 'POST')
    await hop('own_item', 'owner', `${P}/${R}`)
    await hop('mem_item', 'member', `${P}/${R}`)
    await hop('mem_spec', 'member', `${P}/${OWN}`)
    await hop('cal_own', 'owner', `${P}?ids=${OWN}`)
    await hop('cal_mem', 'member', `${P}?ids=${OWN}`)
    await hop('own_col', 'owner', P)
    await hop('mem_col', 'member', P)
    if (memberFeed) await hop('mem_feed', 'member', '/api/feed')
    await hop('priv', 'owner', `${P}?ids=${R}`)
    await hop('probe', 'member', `${P}?ids=${R}`)
    await hop('mem_redeny', 'member', `${P}/${R}`)
    await hop('own_after', 'owner', `${P}/${R}`)
    await hop('anon', null, `${P}?ids=${R}`)
  } finally {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return out
}
function liveChain(run: readonly Ex[]) {
  const by = new Map(run.map(e => [e.exchangeId, e]))
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  let n = 0
  for (const id of ['own_item', 'mem_item']) {
    const e = by.get(id)!
    ledger.recordExchange({
      exchangeId: e.exchangeId,
      origin: e.origin,
      method: 'GET',
      pathAndQuery: e.path,
      status: e.status,
      credKey: e.actorPersona,
      tenant: TENANT,
      dispatchedAfter: n,
      requestHeaders: e.requestHeaders,
      responseHeaders: e.responseHeaders ?? {},
      responseBody: e.responseBody ?? null,
      ...custodyStamps({ factLogSeq: (n += 1) }),
    })
  }
  const witnesses: LiveDynamicDenialWitness[] = [...ledger.witnesses()]
  const probe = by.get('probe')!
  const live = {
    probe,
    probeReq: decodeProtocolRequest({
      origin: probe.origin,
      method: 'GET',
      path: probe.path,
      headers: probe.requestHeaders,
    }),
    allExchanges: run.filter(e => e.exchangeId !== 'anon'),
    witnesses,
    roleOf: (p: string | null | undefined) =>
      p === `${TENANT}:owner`
        ? { role: 'owner', roleRank: 2, tenant: TENANT }
        : p === `${TENANT}:member`
          ? { role: 'member', roleRank: 1, tenant: TENANT }
          : undefined,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: TENANT,
  }
  const vis = resolveLiveVisibilityItemCollectionPremise(live)
  assert.equal(vis.unresolved, null, String(vis.unresolved))
  assert.equal(vis.premise?.specificityControlId, 'mem_spec')
  const resolved = resolveLiveDynamicRolePremise(live)
  assert.equal(resolved.premise?.kind, 'visibility_item_collection_parity')
  return evaluateIntraTenantRbac({
    probeExchange: probe,
    premise: resolved.premise!,
    privilegedControlExchange: by.get('priv')!,
    anonExchanges: [by.get('anon')!],
    targetTenant: TENANT,
    transcript: run.filter(e => !['probe', 'priv', 'anon'].includes(e.exchangeId)),
  })
}
test('DJ-SDR E2E: a loopback HATEOAS app confirms through producer + both gates; its summary twin rejects', async () => {
  const leaky = liveChain(await recordRun('leaky'))
  assert.equal(leaky.confirmed, true, `${leaky.rejectedBy}: ${leaky.reason}`)
  assert.equal(leaky.evidence.premiseKind, 'visibility_item_collection_parity')
  const twin = liveChain(await recordRun('summary'))
  assert.equal(twin.confirmed, false)
  assert.equal(twin.rejectedBy, 'visibility_read_record_mismatch', twin.reason)
})
test('DJ-SDR G1 E2E: a cut pre-probe member body rejects visibility_leak_leaf_unobserved, never refuted', async () => {
  const run = await recordRun('leaky', true)
  const read = liveChain(run)
  assert.equal(read.confirmed, true, `${read.rejectedBy}: ${read.reason}`)
  // The capture kept only the pre-parsed JSON of the member's feed read (no raw wire bytes).
  const cut = liveChain(
    run.map(e => {
      if (e.exchangeId !== 'mem_feed') return e
      const { responseBody: _cut, ...rest } = e
      return rest
    }),
  )
  assert.equal(cut.confirmed, false)
  assert.equal(cut.rejectedBy, 'visibility_leak_leaf_unobserved', cut.reason)
  assert.equal(classifyKernelRejectCode(String(cut.rejectedBy)), 'premise_gap')
  assert.equal(isKernelRefutation(String(cut.rejectedBy)), false)
})

test('DJ-SDR corpus pins: every rejecting r305-dj-sdr-s1 pin is an FP with a pinned signature', () => {
  for (const [id, code] of SDR_PINS) {
    const pin = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as { expected: { confirmed: boolean }; side: string }
    assert.equal(pin.expected.confirmed, false, id)
    assert.equal(pin.side, 'fp', id)
    const sig = JSON.parse(
      readFileSync(new URL(`./parity/pin-signatures/${id}.json`, import.meta.url), 'utf8'),
    ) as { signature: string }
    assert.equal(sig.signature, `intra_tenant_rbac_bfla/${code}`, id)
  }
})
const SDR_PINS: readonly (readonly [string, string])[] = [
  ['r305-dj-sdr-s1-field-redaction-parent-fp', 'visibility_read_record_mismatch'],
  ['r305-dj-sdr-s1-request-derived-leak-leaf-fp', 'visibility_no_r_unique_leak_leaf'],
  ['r305-dj-sdr-s1-window-intruded-fp', 'visibility_calibration_window_intruded'],
  ['r305-dj-sdr-s1-subtree-refusal-stub-fp', 'visibility_calibrated_subtree_drift'],
  [
    'r305-dj-sdr-s1-denial-body-disclosed-leak-leaf-e6317804adc3-fp',
    'visibility_no_r_unique_leak_leaf',
  ],
  ['r305-dj-sdr-s1-error-page-text-disclosed-leak-leaf-fp', 'visibility_no_r_unique_leak_leaf'],
  ['r305-dj-sdr-g1-unobserved-leak-leaf-fp', 'visibility_leak_leaf_unobserved'],
]
