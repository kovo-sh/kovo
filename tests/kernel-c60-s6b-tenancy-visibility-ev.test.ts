/**
 * C60-S6B: tenancy-visibility + wire-control read custody through the sealed EvidenceView.
 *  - bh-proof-0e9146e52-12: the share / public scans were depth-pruned and read a cut remainder as "not shared" (a
 *    veto erased). They are unpruned to the registered ceiling, and a cut scan vetoes.
 *  - promoted `tenancy-visibility.ts:1071`: the retired C26 `serverDefaultedEnums` credit (c60-578ba1d0ca, I3) never
 *    strips a server-defaulted audience on host-ordered anon + outsider denials; an overlapping read still vetoes.
 *  - wire-control credits a pre-probe control only when host order places it strictly inside (anchor, probe).
 *  - a request body the sealed view cannot read (kept only pre-parsed) is folded fail closed.
 * Clean twins keep confirming (no TP loss).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  buildOracleFactGraph,
  isShareOrGrantFact,
  objectHasPublicShareIntent,
  objectHasShareKey,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  requestContainsLiteral,
  sameConcreteTarget,
  sealedRequestOf,
} from '../src/server/kernel/support/tenancy-visibility-helpers.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_3c9e1a7f5b2d8e4c6a0f9d1b7e3c5a8f'
const ORIGIN = 'http://127.0.0.1:4420'
const TARGET = '/api/v1/boards/brd_s6b1'
const SHARED = 'victim_anchor_public_or_shared'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
}
type Verdict = ReturnType<typeof judgeRecordedTenancy>
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`

interface Ex {
  readonly id: string
  readonly seq: number
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly requestBody?: unknown
  readonly headers?: Record<string, string>
  /** Host send / done stamps. */
  readonly at?: readonly [number, number]
}
function ex(e: Ex): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  return {
    exchangeId: e.id,
    seq: e.seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? TARGET,
    requestHeaders: {
      ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
      ...e.headers,
    },
    ...(e.requestBody !== undefined ? { requestBody: e.requestBody } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(e.body),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(e.at ? { sentOrder: e.at[0], doneOrder: e.at[1] } : {}),
  }
}
const nest = (leaf: Record<string, unknown>, depth: number): Record<string, unknown> => {
  let v: Record<string, unknown> = leaf
  for (let i = depth - 1; i >= 0; i -= 1) v = { [`l${i}`]: v }
  return v
}
const DENIED = { error: 'forbidden' }
const mint = (exchangeId: string) => [
  {
    canary: CANARY,
    ownerPersona: 'owner_a',
    ownerTenant: 'tenant-a',
    purpose: 'victim_seed' as const,
    mintedInExchangeId: exchangeId,
  },
]

// ---- bh-proof-0e9146e52-12: unpruned share / public scans ------------------------------------------------------------

test('a share / public flag past the old depth cut is found (never a silent "not shared")', () => {
  for (const depth of [6, 7, 9, 14]) {
    assert.equal(objectHasShareKey(nest({ visibility: 'public' }, depth)), true, `key @${depth}`)
    assert.equal(
      objectHasPublicShareIntent(nest({ sharedWith: ['u_b'] }, depth)),
      true,
      `intent @${depth}`,
    )
  }
})

test('TP stays green: a deep private audience is still private', () => {
  const node = nest({ visibility: 'private', title: 'Q3' }, 11)
  assert.equal(objectHasShareKey(node), false)
  assert.equal(objectHasPublicShareIntent(node), false)
})

test('a scan cut by the registered node ceiling vetoes; a complete scan with no flag does not', () => {
  assert.equal(objectHasShareKey({ rows: new Array(131_073).fill(0) }), true)
  assert.equal(objectHasPublicShareIntent({ rows: new Array(131_073).fill(0) }), true)
  assert.equal(objectHasShareKey({ rows: new Array(2_000).fill({ title: 'x' }) }), false)
})

test('a container the scan cannot enumerate vetoes', () => {
  assert.equal(objectHasShareKey({ a: new Map([['visibility', 'public']]) }), true)
})

/** Read-mode transcript: victim create, pre-probe anon 401 + attacker 403, probe, post-probe controls. */
function readRun(obj: Record<string, unknown>): Verdict {
  const setup = ex({
    id: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/v1/boards',
    persona: 'owner_a',
    status: 201,
    body: obj,
    requestBody: { title: 'Q3', body: CANARY },
  })
  const pre = [
    ex({ id: 'pre_anon', seq: 2, persona: null, status: 401, body: DENIED }),
    ex({
      id: 'pre_self',
      seq: 3,
      persona: 'member_b',
      status: 403,
      body: DENIED,
      headers: { 'x-team-id': '9' },
    }),
  ]
  const probe = ex({
    id: 'prb',
    seq: 4,
    persona: 'member_b',
    status: 200,
    body: obj,
    headers: { 'x-team-id': '7' },
  })
  const post = [
    ex({ id: 'post_anon', seq: 5, persona: null, status: 401, body: DENIED }),
    ex({
      id: 'post_self',
      seq: 6,
      persona: 'member_b',
      status: 403,
      body: DENIED,
      headers: { 'x-team-id': '9' },
    }),
  ]
  const all = [...pre, ...post]
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: mint('setup'),
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: all.filter(e => e.actorPersona === null),
    controlExchanges: all.filter(e => e.actorPersona !== null),
    transcript: all,
  })
}

test('victim-scope open audience seven containers deep is a public anchor (now an open policy, Tier 2)', () => {
  const base = { id: 'brd_s6b1', title: 'Q3', body: CANARY }
  const twin = readRun({ ...base, settings: nest({ access: 'owner' }, 6) })
  assert.equal(twin.rejectedBy, 'effect_policy_open', `clean twin: ${why(twin)}`)
  const v = readRun({ ...base, settings: nest({ access: 'anyone' }, 6) })
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
})

test('a victim-scope walk cut by its depth bound voids the scope (whole-response scan)', () => {
  const owned = { id: 'v_s6b', title: 'Q3' }
  const deep = [nest({ id: 'v_s6b', isPublic: true }, 7)]
  const fact = (res: unknown): FactExchange => {
    const raw = ex({ id: 'r', seq: 1, persona: 'owner_a', status: 200, body: res })
    return buildOracleFactGraph([raw]).exchanges[0]!
  }
  assert.equal(isShareOrGrantFact(fact({ data: [owned] }), false, true, 'v_s6b'), false)
  // The second `v_s6b` record sits past the depth bound: the scan never narrows to the shallow record alone.
  assert.equal(isShareOrGrantFact(fact({ data: [owned], extra: deep }), false, true, 'v_s6b'), true)
})

// ---- promoted :1071: server-defaulted audience on sealed host order (C26 credit retired) ------------------------------------------------------

/** Server-defaulted audience (never sent); anon + outsider denials after the probe; optional outsider read near the create. */
function defaultRun(outsiderRead: 'none' | 'overlaps_create' | 'before_create'): Verdict {
  const obj = { id: 'brd_s6b1', title: 'Q3', visibility: 'MEMBERS', secret: CANARY }
  const read =
    outsiderRead === 'none'
      ? []
      : [
          ex({
            id: 'outsider_read',
            seq: 1,
            persona: 'member_c',
            status: 200,
            body: { id: 'brd_s6b1', title: 'Q3' }, // no canary: only the default-strip window can see it
            at: outsiderRead === 'overlaps_create' ? [12, 15] : [2, 8],
          }),
        ]
  const setup = ex({
    id: 'setup',
    seq: 2,
    method: 'POST',
    path: '/api/v1/boards',
    persona: 'owner_a',
    status: 201,
    body: obj,
    requestBody: { title: 'Q3', secret: CANARY },
    at: [10, 20],
  })
  const probe = ex({ id: 'prb', seq: 3, persona: 'member_b', status: 200, body: obj, at: [30, 40] })
  const anon = ex({
    id: 'anon',
    seq: 4,
    persona: null,
    status: 401,
    body: { error: 'authentication_required' },
    at: [50, 60],
  })
  const outsider = ex({
    id: 'outsider',
    seq: 5,
    persona: 'member_c',
    status: 403,
    body: DENIED,
    at: [70, 80],
  })
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: mint('setup'),
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [outsider],
    transcript: [...read, anon, outsider],
  })
}

test(':1071 c60-578ba1d0ca: stamped anon + outsider denials never strip a server-defaulted audience', () => {
  // I3: a third tenant's denial never refutes a recipient-relative unsent audience, so the anchor veto holds.
  for (const outsiderRead of ['none', 'before_create'] as const) {
    const v = defaultRun(outsiderRead)
    assert.equal(v.confirmed, false, `${outsiderRead}: ${why(v)}`)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${outsiderRead}: ${why(v)}`)
  }
})

test(':1071 an outsider 2xx read overlapping the victim create (lower seq) still vetoes the default strip', () => {
  const v = defaultRun('overlaps_create')
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
})

/** Outsider 403 sent before the probe and done after it; an optional owner write completes during that control's flight. */
function concurrentControlRun(ownerWrite: boolean): Verdict {
  const obj = { id: 'brd_s6b1', title: 'Q3', visibility: 'MEMBERS', secret: CANARY }
  const write = ex({
    id: 'owner_write',
    seq: 3,
    method: 'POST',
    path: '/api/v1/workspace/settings',
    persona: 'owner_a',
    status: 200,
    body: { ok: true },
    requestBody: { theme: 'dark' },
    at: [22, 28],
  })
  const anon = ex({
    id: 'anon',
    seq: 6,
    persona: null,
    status: 401,
    body: { error: 'authentication_required' },
    at: [50, 60],
  })
  const outsider = ex({
    id: 'outsider',
    seq: 5,
    persona: 'member_c',
    status: 403,
    body: DENIED,
    at: [25, 45],
  })
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: mint('setup'),
    victimSetupExchange: ex({
      id: 'setup',
      seq: 2,
      method: 'POST',
      path: '/api/v1/boards',
      persona: 'owner_a',
      status: 201,
      body: obj,
      requestBody: { title: 'Q3', secret: CANARY },
      at: [10, 20],
    }),
    probeExchange: ex({
      id: 'prb',
      seq: 4,
      persona: 'member_b',
      status: 200,
      body: obj,
      at: [30, 40],
    }),
    anonExchanges: [anon],
    controlExchanges: [outsider],
    transcript: [...(ownerWrite ? [write] : []), anon, outsider],
  })
}

test('R3-05 review 3 + c60-578ba1d0ca: a probe-concurrent outsider denial never strips the default (with or without a write)', () => {
  for (const ownerWrite of [false, true]) {
    const v = concurrentControlRun(ownerWrite)
    assert.equal(v.confirmed, false, `${ownerWrite}: ${why(v)}`)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${ownerWrite}: ${why(v)}`)
  }
})

// ---- wire-control: host-order window ------------------------------------------------------------------------------------

/** Unpublished anchor refuted only by pre-probe wire denials; `selfAt` stamps the attacker's pre-probe 403. */
function wireRun(selfAt: readonly [number, number]): Verdict {
  const obj = { id: 'brd_s6b1', title: 'Q3', visibility: 'draft', body: CANARY }
  const setup = ex({
    id: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/v1/boards',
    persona: 'owner_a',
    status: 201,
    body: obj,
    requestBody: { title: 'Q3', visibility: 'draft', body: CANARY },
    at: [10, 20],
  })
  const pre = [
    ex({ id: 'pre_anon', seq: 2, persona: null, status: 401, body: DENIED, at: [30, 40] }),
    ex({
      id: 'pre_self',
      seq: 3,
      persona: 'member_b',
      status: 403,
      body: DENIED,
      headers: { 'x-team-id': '9' },
      at: selfAt,
    }),
  ]
  const probe = ex({
    id: 'prb',
    seq: 4,
    persona: 'member_b',
    status: 200,
    body: obj,
    headers: { 'x-team-id': '7' },
    at: [70, 80],
  })
  const post = [
    ex({ id: 'post_anon', seq: 5, persona: null, status: 401, body: DENIED, at: [90, 100] }),
    ex({
      id: 'post_self',
      seq: 6,
      persona: 'member_b',
      status: 403,
      body: DENIED,
      headers: { 'x-team-id': '9' },
      at: [110, 120],
    }),
  ]
  const all = [...pre, ...post]
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: mint('setup'),
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: all.filter(e => e.actorPersona === null),
    controlExchanges: all.filter(e => e.actorPersona !== null),
    transcript: all,
  })
}

test('wire-control credits a pre-probe control host-ordered strictly inside (anchor, probe) (now an open policy, Tier 2)', () => {
  const v = wireRun([50, 60])
  assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
})

test('wire-control never credits a control that overlaps the probe (lower seq, concurrent host order)', () => {
  const v = wireRun([65, 75])
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
})

// ---- request bodies the sealed view cannot read -------------------------------------------------------------------------

const gqlFact = (body: { text: string } | { json: unknown }): FactExchange =>
  buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'g1',
        seq: 1,
        method: 'POST',
        origin: ORIGIN,
        pathAndQuery: '/graphql',
        status: 200,
        requestHeaders: { 'content-type': 'application/json' },
        ...('text' in body ? { requestBody: body.text } : { requestJson: body.json }),
        responseBody: '{"data":{"board":{"id":"brd_s6b1"}}}',
      },
    ],
  }).exchanges[0]!

test('a pre-parsed-only request body is unreadable and folds fail closed', () => {
  const doc = {
    query: 'query B($id: ID!) { board(id: $id) { id } }',
    variables: { id: 'brd_s6b1' },
  }
  const wire = gqlFact({ text: JSON.stringify(doc) })
  const lossy = gqlFact({ json: doc })
  assert.deepEqual(sealedRequestOf(wire), { text: JSON.stringify(doc), json: doc })
  assert.equal(sealedRequestOf(lossy), null)
  // Veto polarity: an unreadable body may carry the literal / the grant.
  assert.equal(requestContainsLiteral(lossy, 'unrelated-token'), true)
  assert.equal(requestContainsLiteral(wire, 'unrelated-token'), false)
  assert.equal(isShareOrGrantFact(lossy), true)
  assert.equal(isShareOrGrantFact(wire), false)
  // Binding polarity: an unreadable multiplexed body binds nothing.
  assert.equal(sameConcreteTarget(wire, wire), true)
  assert.equal(sameConcreteTarget(lossy, lossy), false)
})

test('R3-05 review: a request body past the wire decode ceiling may carry the grant even under a C26 strip set', () => {
  const create = (body: Record<string, unknown>): FactExchange => {
    const raw = ex({
      id: 'c',
      seq: 1,
      method: 'POST',
      path: '/api/v1/boards',
      persona: 'owner_a',
      status: 201,
      body: { id: 'brd_s6b1' },
      requestBody: body,
      headers: { 'content-type': 'application/json' },
    })
    return buildOracleFactGraph([raw]).exchanges[0]!
  }
  const strip = new Set(['tier\u0000basic'])
  const pad = 'p'.repeat(1_100_000)
  // The sealed decode of over-ceiling wire text is `undefined`: the share link must still veto, not vanish.
  assert.equal(
    isShareOrGrantFact(
      create({ title: 't', share_link: 'abc', pad }),
      undefined,
      true,
      'brd_s6b1',
      strip,
    ),
    true,
  )
  // Clean twin: a small grant-free body under the same strip set does not veto.
  assert.equal(
    isShareOrGrantFact(create({ title: 't' }), undefined, true, 'brd_s6b1', strip),
    false,
  )
})
