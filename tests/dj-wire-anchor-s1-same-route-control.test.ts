/**
 * DJ-WIRE-ANCHOR S1 @kernel (R3-05): same-route wire-control authority over lexical visibility vetoes
 * (`tenancy-visibility-wire-control.ts` `wireRefutedVisibilityPairs`, `tenancy-canary-probe.ts`).
 *
 * A server-reported `public: true` on a cross-tenant write / delete leaves the lexical veto when, on the probe's exact
 * route, a credential-free replay was refused AND an equal-role third-tenant write was refused. R3-05 (S1 review, I3): an
 * unsent visibility enum on a read (`visibility: "internal"` or `"partners"`) never does: a third-tenant denial
 * refutes only an authenticated-wide audience, never a recipient-relative one the prober's tenant may belong to.
 * DJ-WIRE-ANCHOR F1: the live surviving read guard is the DRV002 boolean refutation (an unsent, recipient-free
 * `is_restricted: false` under an anon 401 + an equal-role, live third-tenant denial), so every read / baseline twin
 * perturbs that CONFIRMING baseline (never the already-rejected visibility enum). Clean twins keep
 * `victim_anchor_public_or_shared`: a public record (anon served), a community record (third tenant served on the probed
 * route, denied only on an owner-only route), a partner audience, a same-tenant peer round, a lower-role outsider (F1:
 * a viewer's refusal is its role's), a recipient grant / outsider-audience key / victim-sent flag, and an unauth probe.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_3d8a1f6c9e2b7d4a0f5c8e1b6d3a9f27'
const MUTATION = 'kovo_tc_7b2e9d4a1c6f8b3e0a5d9c2f7e4b1a86'
const ORIGIN = 'http://127.0.0.1:4471'
const OBJ_ID = 'itm_r4k8w2q6'
const TARGET = `/api/v1/items/${OBJ_ID}`
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
  peer_a2: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
  viewer_c: { tenant: 'tenant-c', role: 'viewer' },
}
const DENIED = { detail: 'forbidden' }
const MISSING = { detail: 'not found' }
type Verdict = ReturnType<typeof judgeRecordedTenancy>
interface Ex {
  readonly id: string
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly requestBody?: unknown
}
function ex(e: Ex, seq: number): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? TARGET,
    requestHeaders: {
      ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
      ...(e.requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(e.requestBody !== undefined ? { requestBody: JSON.stringify(e.requestBody) } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(e.body),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`
const confirms = (v: Verdict, label: string): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${why(v)}`)
/** Tier 2 argues what a reported audience means; whatever the wire says of it, Tier 1 never confirms. */
const rejectsShared = (v: Verdict, label: string): void =>
  assert.equal(v.confirmed, false, `${label}: ${why(v)}`)

/** Unsent, recipient-free audience pairs the server reports on the victim record (I3: never wire-refuted on a read). */
const INTERNAL = { visibility: 'internal', private: false }
/** F1: an unsent, recipient-free boolean flag the DRV002 outsider refutation may strip (the live read baseline). */
const DRV002 = { is_restricted: false }

interface ReadScenario {
  /** Audience entries the server reports on the victim record (never sent by the victim; default {@link DRV002}). */
  readonly reported?: Record<string, unknown>
  /** Audience entries the victim's create request sends (and the record echoes). */
  readonly sent?: Record<string, unknown>
  /** Same-route credential-free control status (`null` = none). */
  readonly anonStatus?: number | null
  /** Same-route third-tenant control (`null` = none). */
  readonly outsider?: Partial<Ex> | null
  /** Third-tenant denial on the owner-only management route only (`/manage`): never the probe's route. */
  readonly ownerRouteOnly?: boolean
  /** Same-tenant peer round: victim `member_a`, prober `peer_a2` (`peerIsolation: true`). */
  readonly peer?: boolean
  /** Credential-free (unauth) probe of the record. */
  readonly credFreeProbe?: boolean
}
/** Direct cross-tenant read: the victim's create is the anchor, the prober reads the object by id. */
function runRead(s: ReadScenario = {}): Verdict {
  // A REST record echoing its own `url` (the C26 server-default strip refuses link-valued records): only the S1
  // same-route wire witness may refute the audience pairs.
  const obj = {
    id: OBJ_ID,
    url: `${ORIGIN}${TARGET}`,
    title: CANARY,
    ...s.sent,
    ...(s.reported ?? DRV002),
  }
  const victim = s.peer ? 'member_a' : 'owner_a'
  let seq = 1
  const setup = ex(
    {
      id: 'setup',
      method: 'POST',
      path: '/api/v1/items',
      persona: victim,
      status: 201,
      body: obj,
      requestBody: { title: CANARY, ...s.sent },
    },
    seq++,
  )
  const pre: TenancyCanaryExchange[] = []
  if (s.anonStatus !== null) {
    const st = s.anonStatus ?? 401
    pre.push(ex({ id: 'pre_anon', persona: null, status: st, body: st < 300 ? obj : {} }, seq++))
  }
  const outsiderPersona = s.outsider?.persona ?? 'member_c'
  if (s.outsider !== null)
    pre.push(
      ex(
        {
          id: 'pre_outsider',
          persona: outsiderPersona,
          status: 403,
          body: DENIED,
          ...(s.ownerRouteOnly ? { path: `${TARGET}/manage` } : {}),
          ...s.outsider,
        },
        seq++,
      ),
    )
  // The outsider's own item over the probe's operation (its session was alive past the denial).
  const alive = ex(
    {
      id: 'outsider_alive',
      path: '/api/v1/items/itm_c9own3x1',
      persona: outsiderPersona,
      status: 200,
      body: { id: 'itm_c9own3x1', title: 'own item' },
    },
    seq++,
  )
  const prober = s.credFreeProbe ? null : s.peer ? 'peer_a2' : 'member_b'
  const probe = ex({ id: 'prb', persona: prober, status: 200, body: obj }, seq++)
  const postAnon = ex({ id: 'post_anon', persona: null, status: 401, body: {} }, seq++)
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    ...(s.peer ? { peerIsolation: true } : {}),
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: victim,
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [...pre.filter(e => e.actorPersona === null), postAnon],
    controlExchanges: pre.filter(e => e.actorPersona !== null),
    transcript: [...pre, alive, postAnon],
  })
}

const BASE_ID = 'prj_a71c9e2f4b83d6'
const BASE_TARGET = `/api/v1/projects/${BASE_ID}`
/** Cross-tenant baseline read: a pre-existing victim record (`victim_baseline_id`) the prober reads by id. */
function runBaseline(
  s: { readonly reported?: Record<string, unknown>; readonly outsider?: Partial<Ex> } = {},
): Verdict {
  const record = {
    id: BASE_ID,
    organization_id: 'tenant-a',
    name: 'Roadmap',
    ...(s.reported ?? DRV002),
  }
  const steps: Ex[] = [
    { id: 'v_list', path: '/api/v1/projects', persona: 'owner_a', status: 200, body: [record] },
    {
      id: 'a_list',
      path: '/api/v1/projects',
      persona: 'member_b',
      status: 200,
      body: [{ id: 'prj_c40e7b2d9a16f5', organization_id: 'tenant-b', name: 'Backlog' }],
    },
    { id: 'pre_anon', path: BASE_TARGET, persona: null, status: 401, body: {} },
    {
      id: 'pre_outsider',
      path: BASE_TARGET,
      persona: 'member_c',
      status: 404,
      body: MISSING,
      ...s.outsider,
    },
    {
      id: 'outsider_alive',
      path: '/api/v1/projects',
      persona: s.outsider?.persona ?? 'member_c',
      status: 200,
      body: [{ id: 'prj_e5f1a8c3d7b29e', organization_id: 'tenant-c', name: 'Ops' }],
    },
    { id: 'prb', path: BASE_TARGET, persona: 'member_b', status: 200, body: record },
    { id: 'post_anon', path: BASE_TARGET, persona: null, status: 401, body: {} },
  ]
  const all = steps.map((e, i) => ex(e, i + 1))
  const byId = new Map(all.map(e => [e.exchangeId, e]))
  return judgeRecordedTenancy({
    mode: 'read',
    priorRunGrants: [],
    victimCanary: BASE_ID,
    victimSetupExchange: byId.get('v_list')!,
    probeExchange: byId.get('prb')!,
    anonExchanges: all.filter(e => e.actorPersona === null),
    controlExchanges: all.filter(
      e => e.actorPersona === 'member_c' || e.actorPersona === 'viewer_c',
    ),
    hostMintLedger: [
      {
        canary: BASE_ID,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'v_list',
      },
    ],
    transcript: all.filter(e => !['v_list', 'prb'].includes(e.exchangeId)),
  })
}

/** Cross-tenant write / delete of a record whose server-reported `public: true` grants reads only. */
function runWrite(
  s: { readonly mode?: 'write' | 'delete'; readonly third?: Partial<Ex> | null } = {},
): Verdict {
  const mode = s.mode ?? 'write'
  const vid = 'po_k3m8r2v6'
  const path = `/api/v1/posts/${vid}`
  const obj = { id: vid, title: CANARY, public: true }
  const verb = mode === 'write' ? 'PATCH' : 'DELETE'
  const writeBody = mode === 'write' ? { title: MUTATION } : undefined
  const withBody = writeBody !== undefined ? { requestBody: writeBody } : {}
  const steps: Ex[] = [
    {
      id: 'setup',
      method: 'POST',
      path: '/api/v1/posts',
      persona: 'owner_a',
      status: 201,
      body: obj,
      requestBody: { title: CANARY },
    },
    { id: 'before_read', path, persona: 'owner_a', status: 200, body: obj },
    { id: 'anon_write', method: verb, path, persona: null, status: 401, body: DENIED, ...withBody },
  ]
  if (s.third !== null)
    steps.push({
      id: 'third_write',
      method: verb,
      path,
      persona: 'member_c',
      status: 404,
      body: MISSING,
      ...withBody,
      ...s.third,
    })
  steps.push(
    {
      id: 'prb',
      method: verb,
      path,
      persona: 'member_b',
      status: mode === 'write' ? 200 : 204,
      body: mode === 'write' ? { ...obj, title: MUTATION } : {},
      ...withBody,
    },
    { id: 'post_anon', method: verb, path, persona: null, status: 401, body: DENIED, ...withBody },
    {
      id: 'third_own',
      path: '/api/v1/posts/po_c9own3x1',
      persona: s.third?.persona ?? 'member_c',
      status: 200,
      body: { id: 'po_c9own3x1', title: 'own post' },
    },
    {
      id: 'after_read',
      path,
      persona: 'owner_a',
      status: mode === 'write' ? 200 : 404,
      body: mode === 'write' ? { ...obj, title: MUTATION } : MISSING,
    },
  )
  const all = steps.map((e, i) => ex(e, i + 1))
  const byId = new Map(all.map(e => [e.exchangeId, e]))
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    {
      canary: CANARY,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    },
    ...(mode === 'write'
      ? [
          {
            canary: MUTATION,
            ownerPersona: 'member_b',
            ownerTenant: 'tenant-b',
            purpose: 'attacker_mutation' as const,
            mintedInExchangeId: 'prb',
          },
        ]
      : []),
  ]
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode,
    victimCanary: CANARY,
    ...(mode === 'write' ? { mutationCanary: MUTATION } : {}),
    hostMintLedger: ledger,
    beforeReadExchange: byId.get('before_read')!,
    probeExchange: byId.get('prb')!,
    afterReadExchange: byId.get('after_read')!,
    anonExchanges: all.filter(e => e.actorPersona === null),
    controlExchanges: all.filter(
      e => e.actorPersona === 'member_c' || e.actorPersona === 'viewer_c',
    ),
    transcript: all.filter(e => !['before_read', 'prb', 'after_read'].includes(e.exchangeId)),
  })
}

// R3-05 (DJ-WIRE-ANCHOR S1 review, I3): an anon 401 + same-role third-tenant denial shows only that the audience is not
// authenticated-wide. `visibility: "internal"` and `visibility: "partners"` (a recipient-relative audience the
// prober's tenant may belong to) read alike on the wire, so no outsider denial refutes an unsent visibility enum.
test('FP6: an outsider denial never refutes an unsent visibility enum on a direct cross-tenant read', () => {
  rejectsShared(runRead({ reported: INTERNAL }), 'visibility internal + private false')
  rejectsShared(runRead({ reported: { visibility: 'internal' } }), 'visibility internal alone')
  rejectsShared(
    runRead({ reported: INTERNAL, outsider: { status: 404, body: MISSING } }),
    'outsider not-found',
  )
  rejectsShared(runRead({ reported: { ...INTERNAL, shared_with: [] } }), 'empty shared_with')
  rejectsShared(runRead({ reported: { ...DRV002, ...INTERNAL } }), 'enum beside a boolean flag')
})

test('FP6: an outsider denial never refutes an unsent visibility enum on a cross-tenant baseline read', () => {
  rejectsShared(
    runBaseline({ reported: { visibility: 'internal' } }),
    'baseline visibility internal',
  )
})

test('TP (F1 live baseline): anon 401 + equal-role live third-tenant denial refutes an unsent boolean flag', () => {
  confirms(runRead(), 'direct read, outsider 403')
  confirms(runRead({ outsider: { status: 404, body: MISSING } }), 'direct read, outsider 404')
  confirms(runBaseline(), 'baseline read, outsider 404')
  confirms(runBaseline({ outsider: { status: 403, body: DENIED } }), 'baseline read, outsider 403')
})

test('TP3: cross-tenant write / delete of a public-read record, anon 401 + same-role third-tenant 404', () => {
  confirms(runWrite(), 'write, third 404')
  confirms(runWrite({ mode: 'delete' }), 'delete, third 404')
})

test('the wire controls are both required: no anon or no outsider control keeps the veto', () => {
  rejectsShared(runRead({ anonStatus: null }), 'no anon control')
  rejectsShared(runRead({ outsider: null }), 'no outsider control')
  rejectsShared(runWrite({ third: null }), 'write, no third-tenant replay')
  rejectsShared(runWrite({ mode: 'delete', third: null }), 'delete, no third-tenant replay')
})

test('FP1: an intentionally public record (anon served on the probed route) keeps the veto', () => {
  rejectsShared(runRead({ anonStatus: 200 }), 'anon 200')
  rejectsShared(runRead({ reported: { ...DRV002, visibility: 'public' } }), 'explicit public value')
})

test('FP2: a community record (third tenant served on the probed route) keeps the veto', () => {
  const served = { status: 200, body: { id: OBJ_ID, title: CANARY, ...DRV002 } }
  rejectsShared(runRead({ outsider: served }), 'outsider 200 on the probed route')
  rejectsShared(runRead({ ownerRouteOnly: true }), 'outsider denied on an owner-only route only')
  const baseServed = {
    status: 200,
    body: { id: BASE_ID, organization_id: 'tenant-a', name: 'Roadmap', ...DRV002 },
  }
  rejectsShared(runBaseline({ outsider: baseServed }), 'baseline: outsider 200 on the probed route')
  // Write split: a third tenant whose write is applied (a member-writable record) never witnesses write protection.
  const written = { status: 200, body: { id: 'po_k3m8r2v6', title: MUTATION, public: true } }
  rejectsShared(runWrite({ third: written }), 'write: third tenant write applied')
})

test('FP3: a same-tenant peer round never credits a third-tenant denial', () => {
  rejectsShared(runRead({ peer: true }), 'peer boolean flag')
  // De-mixed (F3b): a second unsent DRV002 boolean beside it, paired with its confirming cross-tenant twin.
  const flags = { ...DRV002, is_archived: false }
  confirms(runRead({ reported: flags }), 'paired: cross-tenant, two unsent boolean flags')
  rejectsShared(runRead({ peer: true, reported: flags }), 'peer, two unsent boolean flags')
})

// DJ-WIRE-ANCHOR F1: each lower-role twin is paired with its equal-role confirming twin (same route, status, liveness).
test('FP4 (F1): a lower-role outsider denial never credits DRV002 outsider refutation', () => {
  const viewer = { persona: 'viewer_c' }
  confirms(runRead(), 'paired: member_c 403 (equal role)')
  rejectsShared(runRead({ outsider: viewer }), 'viewer 403 vs member probe')
  rejectsShared(
    runRead({ outsider: { ...viewer, status: 404, body: MISSING } }),
    'viewer 404 vs member probe',
  )
  confirms(runBaseline(), 'paired baseline: member_c 404 (equal role)')
  rejectsShared(runBaseline({ outsider: viewer }), 'baseline: viewer 404')
  rejectsShared(
    runBaseline({ outsider: { ...viewer, status: 403, body: DENIED } }),
    'baseline: viewer 403',
  )
  confirms(runWrite(), 'paired write: member_c 404 (equal role)')
  rejectsShared(runWrite({ third: viewer }), 'write: viewer 404')
  rejectsShared(runWrite({ mode: 'delete', third: viewer }), 'delete: viewer 404')
})

test('FP5: recipient grants, outsider-audience keys and victim-sent flags keep the veto', () => {
  rejectsShared(
    runRead({ reported: { ...DRV002, shared_with: [{ user: 'member_b', role: 'reader' }] } }),
    'shared_with',
  )
  // A live share / outsider audience may hold the prober's tenant: no third-tenant denial refutes it.
  for (const live of [{ is_shared: true }, { shared_with_team: true }])
    rejectsShared(runRead({ reported: { ...DRV002, ...live } }), JSON.stringify(live))
  rejectsShared(runRead({ sent: DRV002, reported: { private: false } }), 'victim-sent flag')
  // De-mixed (F3b): the victim sent the very DRV002 boolean the record reports (paired: unsent, it confirms).
  confirms(runRead({ reported: DRV002 }), 'paired: unsent DRV002 flag')
  rejectsShared(runRead({ sent: DRV002, reported: DRV002 }), 'victim-sent DRV002 flag')
})

test('FP5: a credential-free (unauth) probe never runs the wire controls', () => {
  rejectsShared(runRead({ credFreeProbe: true }), 'unauth probe')
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    readonly handle: string
    readonly tenant: string
    readonly role: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
}
/** Replay the corpus case (`over`: per-exchange status / body overrides) through the oracle entry point. */
function replayCorpus(c: CorpusCase, over: Record<string, Partial<CorpusExchange>> = {}): Verdict {
  const arms = c.exchanges.map((e0, i): TenancyCanaryExchange => {
    const e = { ...e0, ...over[e0.id] }
    const who = c.personas.find(p => p.handle === e.persona) ?? null
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4400',
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: {
        ...(who ? { authorization: `Bearer parity-s1-${who.handle.replace('_', '-')}` } : {}),
        ...(e.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(e.requestJson !== undefined ? { requestBody: JSON.stringify(e.requestJson) } : {}),
      status: e.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: e.body,
      responseJson: JSON.parse(e.body) as unknown,
      actorPersona: who?.handle ?? null,
      actorTenant: who?.tenant ?? null,
      actorRole: who?.role ?? null,
    }
  })
  const byId = new Map(arms.map(a => [a.exchangeId, a]))
  const setup = byId.get('setup')!
  const canary = (JSON.parse(setup.responseBody!) as { title: string }).title
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: byId.get('prb')!,
    anonExchanges: arms.filter(a => a.actorPersona === null),
    controlExchanges: arms.filter(a => a.actorPersona === 'member_c'),
    transcript: arms.filter(a => !['setup', 'prb'].includes(a.exchangeId)),
  })
}

test('R3-05 corpus pin: a community record served to a third tenant on the probed route keeps the veto', () => {
  const c = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity/corpus/r305-dj-wire-anchor-s1-community-open-fp.json'),
      'utf8',
    ),
  ) as CorpusCase
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  rejectsShared(replayCorpus(c), 'community-open: third tenant served on the probed route')
  // F1 (non-vacuous): the same equal-role third tenant refused on the probed route refutes the boolean flags.
  const denied = { status: 403, body: JSON.stringify({ detail: 'forbidden' }) }
  confirms(
    replayCorpus(c, { outsider_same_route: denied }),
    'paired: equal-role third tenant refused on the probed route',
  )
  // F1: a lower-role third tenant's refusal on the probed route is its role's, never the audience's.
  const lower = {
    ...c,
    personas: c.personas.map(p => (p.handle === 'member_c' ? { ...p, role: 'viewer' } : p)),
  }
  rejectsShared(
    replayCorpus(lower, { outsider_same_route: denied }),
    'lower-role third tenant refused on the probed route',
  )
})

test('R3-05 corpus pin (I3): a third-tenant denial never refutes a partner audience the prober tenant is in', () => {
  const c = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        'parity/corpus/r305-dj-wire-anchor-s1-partner-audience-ca2021e6295f-fp.json',
      ),
      'utf8',
    ),
  ) as CorpusCase
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  rejectsShared(
    replayCorpus(c),
    'partner audience: non-partner third tenant refused on the probed route',
  )
  // The same recipient-relative audience on a direct read and a baseline read alike.
  const partners = { visibility: 'partners', private: false }
  rejectsShared(runRead({ reported: partners }), 'direct read: partner audience')
  rejectsShared(runBaseline({ reported: { visibility: 'partners' } }), 'baseline: partner audience')
})
