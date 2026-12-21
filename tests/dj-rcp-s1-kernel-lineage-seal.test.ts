/**
 * DJ-RCP S1 Wave-0 spec: the kernel bracketing seal of a rolling session cookie (`object-binding-lineage-seal.ts`)
 * through the production chain: `tenancy-secondary-fk-admission.ts` (projects the sealed `jarLineage` onto the
 * object-binding ledger) -> `mintedIntProof` (`object-binding-scope.ts`) -> `deniedReadPair` / `unissuedIntRefusal`
 * (`object-binding-minted-int-legs.ts`) -> `creditPlane` / `sealedLineage`.
 *
 * The fixture is a synthetic `app-a` small-int FK attach: member_a (tenant-a) rides a session cookie the app rewrites
 * on every response, so no two of its hops share a credential fingerprint. Without a sealed lineage its refused read
 * (403) and refused unissued-id control (422) never pair with the probe (the legacy exact plane); with an attested,
 * gap-free lineage they do. Every CE twin below is a one-change edit of that TP that must reject at the minted-int
 * legs (`baseline_id_invalid` / `small_int_fk`), and the bearer plane proves lineage never changes an exact-plane
 * verdict. Branch 2 (a refusal after a read-only probe) and the per-gap seal reads run on the real sealed view
 * (`sealedRun`). Auto-discovers every `tests/parity/corpus/r305-dj-rcp-{s1,fix1}-*.json` pin and replays its
 * `lineageReplay` variants with a sealed lineage on the prober's hops. DJ-RCP FIX1: a Branch 1 probe is sealed
 * send-side only (`probeSendGap`), so a rolling-cookie write probe whose own `Set-Cookie` moves its settle counters
 * still brackets, while a jar start during it, a redirect hop or a send with a jar request in flight never does.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { AttestedObjectId } from '../src/shared/brands.ts'
import type { JarLineage, WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  creditPlane,
  mayHaveSetCookie,
  mayLieInBindingWindow,
  probeSendGap,
  sameJarLineageCore,
  sealedLineage,
  vetoPlane,
} from '../src/server/kernel/support/object-binding-lineage-seal.ts'
import { deniedReadPair } from '../src/server/kernel/support/object-binding-minted-int-legs.ts'
import type { MintedIntLegCtx } from '../src/server/kernel/support/object-binding-minted-int-legs.ts'
import { resolveScopedAddress } from '../src/server/kernel/support/object-binding-scope.ts'
import type {
  BindingExchange,
  BindingView,
} from '../src/server/kernel/support/object-binding-types.ts'
import { runPool, sealedRun } from '../src/server/kernel/support/tenancy-sealed-run.ts'
import type { SealedRun } from '../src/server/kernel/support/tenancy-sealed-run.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  factPrincipalKey,
  sealFactTranscript,
  sealedAddressRequest,
} from '../src/server/kernel/support/tenancy-wire-primitives.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS = join(ROOT, 'tests/parity/corpus')
const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_5d2e8a7c1f9b4630e8d1a5c7f2b94e06'
const hmac = (s: string): WireBindingHmac =>
  createHash('sha256').update(`dj-rcp-s1:${s}`).digest('hex') as WireBindingHmac

type Attested = Extract<JarLineage, { readonly kind: 'attested' }>
type Who = 'owner_b' | 'member_a' | null
interface Row {
  readonly id: string
  readonly who: Who
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  readonly req?: unknown
}

const task = (id: string, title: string, team: number, org: string) => ({
  id,
  title,
  team_id: team,
  organization_id: org,
})
const B0 = task('task_b0_4f8c21', 'Quarterly review', 42, 'tenant-b')
const A9 = task('task_a9_2d71c4', CANARY, 42, 'tenant-a')

const ROWS: readonly Row[] = [
  {
    id: 'prober_team_create',
    who: 'member_a',
    method: 'POST',
    path: '/api/teams',
    status: 201,
    req: { name: 'Ops' },
    body: { id: 17, name: 'Ops', organization_id: 'tenant-a' },
  },
  {
    id: 'victim_team_create',
    who: 'owner_b',
    method: 'POST',
    path: '/api/teams',
    status: 201,
    req: { name: 'Platform' },
    body: { id: 42, name: 'Platform', organization_id: 'tenant-b' },
  },
  {
    id: 'victim_tasks',
    who: 'owner_b',
    method: 'GET',
    path: '/api/tasks',
    status: 200,
    body: { tasks: [B0] },
  },
  {
    id: 'victim_team_read',
    who: 'owner_b',
    method: 'GET',
    path: '/api/teams/42',
    status: 200,
    body: { id: 42, name: 'Platform', organization_id: 'tenant-b' },
  },
  {
    id: 'prober_tasks_before',
    who: 'member_a',
    method: 'GET',
    path: '/api/tasks',
    status: 200,
    body: { tasks: [task('task_a0_6e1a93', 'Ops backlog', 17, 'tenant-a')] },
  },
  {
    id: 'prober_team_denied',
    who: 'member_a',
    method: 'GET',
    path: '/api/teams/42',
    status: 403,
    body: { error: 'forbidden' },
  },
  {
    id: 'prober_control',
    who: 'member_a',
    method: 'POST',
    path: '/api/tasks',
    status: 422,
    req: { title: 'kovo control unissued team', team_id: 9137 },
    body: { error: 'team_not_found' },
  },
  {
    id: 'victim_team_tasks_before',
    who: 'owner_b',
    method: 'GET',
    path: '/api/teams/42/tasks',
    status: 200,
    body: { tasks: [B0] },
  },
  {
    id: 'prb',
    who: 'member_a',
    method: 'POST',
    path: '/api/tasks',
    status: 201,
    req: { title: CANARY, team_id: 42 },
    body: A9,
  },
  {
    id: 'victim_team_tasks_after',
    who: 'owner_b',
    method: 'GET',
    path: '/api/teams/42/tasks',
    status: 200,
    body: { tasks: [B0, A9] },
  },
  {
    id: 'anon',
    who: null,
    method: 'POST',
    path: '/api/tasks',
    status: 401,
    req: { title: 'anon-probe', team_id: 42 },
    body: { error: 'authentication_required' },
  },
]

const ROLE_IDS = new Set([
  'victim_tasks',
  'prober_tasks_before',
  'victim_team_tasks_before',
  'prb',
  'victim_team_tasks_after',
])

function lineageOf(seq: number, over: Partial<Attested> = {}): Attested {
  return {
    kind: 'attested',
    personaHandle: 'member_a',
    jarId: hmac('jar:member_a'),
    incarnationAtSend: 1,
    incarnationAtSettle: 1,
    principalEpochAtSend: 1,
    principalEpochAtSettle: 1,
    startSeqAtSend: seq,
    startSeqAtSettle: seq,
    inFlightAtSend: 0,
    redirectHopCount: 0,
    sentCookieSources: [{ name: 'sid', source: 'jar', entryKeyHmac: hmac('entry:sid') }],
    nonCookieContextHeaderDigest: hmac('ctx:member_a'),
    ...over,
  } as Attested
}

interface Variant {
  /** `rolling`: member_a's cookie is rewritten on every response; `bearer`: one fixed credential. */
  readonly plane: 'rolling' | 'bearer'
  readonly lineage: boolean
  readonly rows?: (rows: readonly Row[]) => readonly Row[]
  /** Per-row lineage edits (a partial attested lineage, or a whole lineage / raw value as recorded). */
  readonly lineageOver?: Readonly<Record<string, Partial<Attested> | { readonly raw: unknown }>>
  readonly exOver?: Readonly<Record<string, Partial<TenancyCanaryExchange>>>
}

const ROLLING: Variant = { plane: 'rolling', lineage: true }

function exchangesOf(v: Variant): TenancyCanaryExchange[] {
  const rows = v.rows ? v.rows(ROWS) : ROWS
  let jarSeq = 0
  return rows.map((r, i): TenancyCanaryExchange => {
    const seq = r.who === 'member_a' ? ++jarSeq : 0
    const auth: Record<string, string> =
      r.who === 'owner_b'
        ? { authorization: 'Bearer parity-dj-rcp-s1-owner-b' }
        : r.who !== 'member_a'
          ? {}
          : v.plane === 'bearer'
            ? { authorization: 'Bearer parity-dj-rcp-s1-member-a' }
            : { cookie: `sid=roll-${seq}` }
    const over = v.lineageOver?.[r.id]
    const lineage = over !== undefined && 'raw' in over ? over.raw : lineageOf(seq, over)
    const body = JSON.stringify(r.body)
    return {
      exchangeId: r.id,
      seq: i + 1,
      sentOrder: 10 * (i + 1),
      doneOrder: 10 * (i + 1) + 5,
      origin: ORIGIN,
      method: r.method,
      path: r.path,
      query: {},
      requestHeaders: {
        ...auth,
        ...(r.req !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(r.req !== undefined ? { requestBody: r.req } : {}),
      status: r.status,
      responseHeaders: {
        'content-type': 'application/json',
        ...(r.who === 'member_a' && v.plane === 'rolling'
          ? { 'set-cookie': `sid=roll-${seq + 1}; Path=/; HttpOnly` }
          : {}),
      },
      responseBody: body,
      responseJson: JSON.parse(body) as unknown,
      // The broker fingerprints the credential value it sent (a rolled cookie is a new value on every hop).
      ...(r.who === null
        ? {}
        : {
            credentialFingerprint:
              r.who === 'owner_b'
                ? 'fp-owner-b'
                : v.plane === 'bearer'
                  ? 'fp-member-a'
                  : `fp-roll-${seq}`,
          }),
      actorPersona: r.who,
      actorTenant: r.who === 'owner_b' ? 'tenant-b' : r.who === 'member_a' ? 'tenant-a' : null,
      actorRole: r.who === null ? null : r.who === 'owner_b' ? 'owner' : 'member',
      ...(v.lineage && r.who === 'member_a' ? { jarLineage: lineage as JarLineage } : {}),
      ...(v.exOver?.[r.id] ?? {}),
    }
  })
}

function caseInput(all: readonly TenancyCanaryExchange[], ids: CaseIds): TenancyCanaryInput {
  const get = (id: string): TenancyCanaryExchange => {
    const x = all.find(y => y.exchangeId === id)
    assert.ok(x, `missing ${id}`)
    return x
  }
  const roles = new Set([ids.anchor, ids.attackerBaseline, ids.before, ids.probe, ids.after])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: ids.victimCanary,
    mutationCanary: ids.mutationCanary,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: ids.victimCanary,
        ownerPersona: ids.owner,
        ownerTenant: ids.ownerTenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: ids.anchor,
      },
      {
        canary: ids.mutationCanary,
        ownerPersona: ids.prober,
        ownerTenant: ids.proberTenant,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: get(ids.anchor),
    attackerBaselineExchange: get(ids.attackerBaseline),
    beforeReadExchange: get(ids.before),
    probeExchange: get(ids.probe),
    afterReadExchange: get(ids.after),
    anonExchanges: all.filter(x => ids.anon.includes(x.exchangeId)),
    controlExchanges: [],
    transcript: all.filter(x => !roles.has(x.exchangeId) && !ids.anon.includes(x.exchangeId)),
    priorRunGrants: [],
  })
}

interface CaseIds {
  readonly anchor: string
  readonly attackerBaseline: string
  readonly before: string
  readonly probe: string
  readonly after: string
  readonly anon: readonly string[]
  readonly victimCanary: string
  readonly mutationCanary: string
  readonly owner: string
  readonly ownerTenant: string
  readonly prober: string
  readonly proberTenant: string
}

const FIXTURE_IDS: CaseIds = {
  anchor: 'victim_tasks',
  attackerBaseline: 'prober_tasks_before',
  before: 'victim_team_tasks_before',
  probe: 'prb',
  after: 'victim_team_tasks_after',
  anon: ['anon'],
  victimCanary: '42',
  mutationCanary: CANARY,
  owner: 'owner_b',
  ownerTenant: 'tenant-b',
  prober: 'member_a',
  proberTenant: 'tenant-a',
}

const inputOf = (v: Variant): TenancyCanaryInput => caseInput(exchangesOf(v), FIXTURE_IDS)
const verdict = (v: Variant) => evaluateTenancyCanary(inputOf(v))

function confirms(v: Variant, label: string): void {
  const r = verdict(v)
  assert.equal(r.confirmed, true, `${label}: ${r.rejectedBy ?? ''} ${r.reason}`)
}

/** The twin rejects at the minted-int legs (never earlier: the one change is what the seal refuses). */
function rejectsAtMintedInt(v: Variant, label: string, detail: RegExp): void {
  const r = verdict(v)
  assert.equal(r.confirmed, false, label)
  assert.equal(r.rejectedBy, 'baseline_id_invalid', `${label}: ${r.reason}`)
  assert.equal(r.subReason, 'small_int_fk', `${label}: ${r.reason}`)
  assert.match(r.reason, detail, label)
}

const NO_PAIR = /lacks prober-denied \/ victim-served exact read pair/
const NO_CONTROL = /lacks refused unissued-id control/

const insertAfter =
  (after: string, row: Row) =>
  (rows: readonly Row[]): readonly Row[] => {
    const at = rows.findIndex(r => r.id === after)
    return [...rows.slice(0, at + 1), row, ...rows.slice(at + 1)]
  }
const moveBefore =
  (id: string, before: string) =>
  (rows: readonly Row[]): readonly Row[] => {
    const moved = rows.find(r => r.id === id)!
    const rest = rows.filter(r => r !== moved)
    const at = rest.findIndex(r => r.id === before)
    return [...rest.slice(0, at), moved, ...rest.slice(at)]
  }
const withStatus =
  (id: string, status: number, body: unknown) =>
  (rows: readonly Row[]): readonly Row[] =>
    rows.map(r => (r.id === id ? { ...r, status, body } : r))
const OWNER_WRITE: Row = {
  id: 'owner_team_create_2',
  who: 'owner_b',
  method: 'POST',
  path: '/api/teams',
  status: 201,
  req: { name: 'Infra' },
  body: { id: 43, name: 'Infra', organization_id: 'tenant-b' },
}

describe('DJ-RCP S1 rolling-cookie plane through the secondary-FK admission producer (TP + paired clean twins)', () => {
  it('TP: a gap-free sealed jar lineage pairs the rolled-cookie 403 / 422 refusals with the probe and confirms', () => {
    confirms(ROLLING, 'rolling + lineage')
  })

  it('clean twin (absent lineage): the legacy exact plane never pairs rotated cookies (the recorded KIS block)', () => {
    rejectsAtMintedInt({ plane: 'rolling', lineage: false }, 'rolling, no lineage', NO_PAIR)
  })

  it('absent-lineage fallback byte-identity: on one fixed credential a lineage never changes the verdict', () => {
    const twins: readonly Omit<Variant, 'plane' | 'lineage'>[] = [
      {},
      { rows: insertAfter('prober_control', OWNER_WRITE) },
      { rows: withStatus('prober_team_denied', 401, { error: 'session_expired' }) },
      { lineageOver: { prb: { startSeqAtSend: 9, startSeqAtSettle: 9 } } },
    ]
    for (const [i, t] of twins.entries()) {
      const bare = verdict({ ...t, plane: 'bearer', lineage: false })
      const sealed = verdict({ ...t, plane: 'bearer', lineage: true })
      assert.deepEqual(sealed, bare, `bearer twin ${i}`)
    }
    assert.equal(verdict({ plane: 'bearer', lineage: false }).confirmed, true)
  })

  it('CE-1 switch-org: a principal-epoch move inside the denial hop, or between it and the probe, never brackets', () => {
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prober_team_denied: { principalEpochAtSettle: 2 } } },
      'in-hop epoch',
      NO_PAIR,
    )
    const later = { principalEpochAtSend: 2, principalEpochAtSettle: 2 }
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prober_control: later, prb: later } },
      'epoch between',
      NO_PAIR,
    )
  })

  it('CE-2 re-login: an incarnation change between the refusal and the probe never brackets', () => {
    const later = { incarnationAtSend: 2, incarnationAtSettle: 2 }
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prober_control: later, prb: later } },
      'incarnation',
      NO_PAIR,
    )
  })

  it('CE-3 / CE-4 / CE-23: a vault <-> jar flip, a fallen-through entry, a foreign jar or a shadowed cookie never brackets', () => {
    const src = (source: 'vault' | 'jar', entry: string) => ({
      sentCookieSources: [{ name: 'sid', source, entryKeyHmac: hmac(entry) }],
    })
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: src('vault', 'entry:sid') } },
      'vault flip',
      NO_PAIR,
    )
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: src('jar', 'entry:sid:2') } },
      'entry fall-through',
      NO_PAIR,
    )
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: { jarId: hmac('jar:other') } } },
      'foreign jar',
      NO_PAIR,
    )
    const shadowed = { raw: { kind: 'unattested', reason: 'cookie_shadowed' } }
    rejectsAtMintedInt({ ...ROLLING, lineageOver: { prb: shadowed } }, 'shadowed', NO_PAIR)
    const malformed = { raw: { ...lineageOf(5), startSeqAtSettle: 4 } }
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: malformed } },
      'malformed (settle < send)',
      NO_PAIR,
    )
  })

  it('CE-7 redirect: a refusal answered across a redirect hop never brackets', () => {
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prober_team_denied: { redirectHopCount: 1 } } },
      'redirect',
      NO_PAIR,
    )
  })

  it('CE-9 / CE-10 polarity: a 401 denial or a 5xx control never earns lineage credit (exact plane only)', () => {
    const r401 = withStatus('prober_team_denied', 401, { error: 'session_expired' })
    rejectsAtMintedInt({ ...ROLLING, rows: r401 }, '401 denial', NO_PAIR)
    const r500 = withStatus('prober_control', 500, { error: 'internal' })
    const early = moveBefore('prober_control', 'prober_team_denied')
    confirms({ ...ROLLING, rows: early }, '422 control before the denial')
    rejectsAtMintedInt(
      { ...ROLLING, rows: rows => r500(early(rows)) },
      '5xx control (lineage only)',
      NO_CONTROL,
    )
    rejectsAtMintedInt({ ...ROLLING, rows: r500 }, '5xx control inside the denial window', NO_PAIR)
  })

  it('CE-11 / CE-14 window: an owner write between the denial and the probe vetoes; surely before it, it does not', () => {
    confirms(
      { ...ROLLING, rows: insertAfter('prober_tasks_before', OWNER_WRITE) },
      'owner write surely before the denial',
    )
    rejectsAtMintedInt(
      { ...ROLLING, rows: insertAfter('prober_control', OWNER_WRITE) },
      'owner write in window',
      NO_PAIR,
    )
    const inFlight = { prb: { inFlightAtSend: 1 } }
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: inFlight },
      'probe sent with a jar request in flight',
      NO_PAIR,
    )
  })

  it('CE-12 selector context: a different non-cookie context header digest never brackets', () => {
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: { nonCookieContextHeaderDigest: hmac('ctx:other') } } },
      'context',
      NO_PAIR,
    )
  })

  it('CE-15 Trace A / Trace B / startSeq gap: a prober 2xx read or write in the window, or an unsealed jar start, vetoes', () => {
    const readA: Row = {
      id: 'prober_team_read',
      who: 'member_a',
      method: 'GET',
      path: '/api/teams/17',
      status: 200,
      body: { id: 17, name: 'Ops', organization_id: 'tenant-a' },
    }
    rejectsAtMintedInt(
      { ...ROLLING, rows: insertAfter('prober_control', readA) },
      'Trace A: 2xx read',
      NO_PAIR,
    )
    const writeB: Row = {
      id: 'prober_switch_org',
      who: 'member_a',
      method: 'POST',
      path: '/api/session/organization',
      status: 200,
      req: { organization_slug: 'platform' },
      body: { ok: true },
    }
    rejectsAtMintedInt(
      { ...ROLLING, rows: insertAfter('prober_control', writeB) },
      'Trace B: write',
      NO_PAIR,
    )
    const gap = { prb: { startSeqAtSend: 6, startSeqAtSettle: 6 } }
    rejectsAtMintedInt({ ...ROLLING, lineageOver: gap }, 'startSeq gap', NO_PAIR)
    const settle = { prober_team_denied: { startSeqAtSettle: 4 } }
    rejectsAtMintedInt({ ...ROLLING, lineageOver: settle }, 'a start during the denial', NO_PAIR)
  })

  it('CE-17 partial commit: a prober 422 that is not the same-operation control vetoes; the same-op control is admitted', () => {
    confirms(ROLLING, 'same-op 422 control inside the denial window')
    const other: Row = {
      id: 'prober_team_rename',
      who: 'member_a',
      method: 'POST',
      path: '/api/teams',
      status: 422,
      req: { name: '' },
      body: { error: 'name_required' },
    }
    rejectsAtMintedInt(
      { ...ROLLING, rows: insertAfter('prober_team_denied', other) },
      'foreign 422 in window',
      NO_PAIR,
    )
  })

  it('FIX1 rolling write probe: its own settle counters move (S4 shape) and it still brackets; a send-side gap never does', () => {
    // The probe's 201 + Set-Cookie rolls the jar after the server authorized it (incarnation +2, principal epoch +1).
    const moved = { incarnationAtSettle: 3, principalEpochAtSettle: 2 }
    confirms({ ...ROLLING, lineageOver: { prb: moved } }, 'rolling write probe')
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: { ...moved, startSeqAtSettle: 6 } } },
      'Trace B: a jar start while the probe is in flight',
      NO_PAIR,
    )
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: { ...moved, redirectHopCount: 1 } } },
      'probe across a redirect hop',
      NO_PAIR,
    )
    rejectsAtMintedInt(
      { ...ROLLING, lineageOver: { prb: { ...moved, inFlightAtSend: 1 } } },
      'probe sent with a jar request in flight',
      NO_PAIR,
    )
    // The refusal side keeps the full quiet hop: a moved settle counter on the denial never brackets.
    rejectsAtMintedInt(
      {
        ...ROLLING,
        lineageOver: {
          prober_team_denied: { incarnationAtSettle: 2 },
          prober_control: { incarnationAtSend: 2, incarnationAtSettle: 2 },
          prb: { incarnationAtSend: 2, incarnationAtSettle: 4 },
        },
      },
      'refusal settle moved',
      NO_PAIR,
    )
  })

  it('a superseded-generation refusal never carries lineage credit', () => {
    const stale = {
      prober_team_denied: { evidenceInvalid: 'stale_generation' },
    } as Variant['exOver']
    rejectsAtMintedInt({ ...ROLLING, exOver: stale }, 'stale denial', NO_PAIR)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// The seal on the real sealed view (`sealedRun`, the k2 ledger producer of `tenancy-sealed-run.ts`).
// ---------------------------------------------------------------------------------------------------------------

function sealedOf(v: Variant): SealedRun & { readonly at: (id: string) => BindingExchange } {
  const input = inputOf(v)
  const pending = runPool(input)
  const graph = buildOracleFactGraph([...pending, ...(input.transcript ?? [])])
  const all = [...pending, ...(input.transcript ?? [])]
  const mint = all.find(x => x.exchangeId === 'victim_team_create')!
  const run = sealedRun(graph, input, oracleFactId(mint), pending, {
    sealFactTranscript,
    factPrincipalKey,
    sealedAddressRequest,
  })
  assert.ok(run, 'sealed run')
  const at = (id: string): BindingExchange => {
    const x = all.find(y => y.exchangeId === id)
    const row = x === undefined ? null : run.rowOfFact(oracleFactId(x))
    assert.ok(row, `row ${id}`)
    return row
  }
  return { ...run, at }
}

/** The sealed view with every `Set-Cookie` read of `ref` unobserved (a cut header line, S0 CE-13 / CE-21). */
function cutSetCookie(view: BindingView, ref: BindingExchange['ref']): BindingView {
  const cut: BindingView['wireHeaders'] = (x, plane, name) =>
    x === ref && name === 'set-cookie'
      ? { kind: 'unobserved', suffix: 'set_cookie_truncated' }
      : view.wireHeaders(x, plane, name)
  return { ...view, wireHeaders: cut }
}

const gapOf = (s: ReturnType<typeof sealedLineage>): string => (s.ok ? 'sealed' : s.gap)

describe('DJ-RCP S1 sealedLineage / creditPlane on the sealed view', () => {
  it('sealedRun projects an attested current lineage; a conflicting repeat or a stale hop carries none', () => {
    const run = sealedOf(ROLLING)
    assert.equal(run.at('prober_team_denied').jarLineage?.kind, 'attested')
    assert.equal(run.at('victim_team_read').jarLineage, undefined)
    const stale = sealedOf({
      ...ROLLING,
      exOver: { prober_team_denied: { evidenceInvalid: 'stale_generation' } } as Variant['exOver'],
    })
    assert.equal(stale.at('prober_team_denied').jarLineage, undefined)
    const input = inputOf(ROLLING)
    const denied = input.transcript!.find(x => x.exchangeId === 'prober_team_denied')!
    const repeat = { ...denied, jarLineage: lineageOf(3, { incarnationAtSettle: 2 }) }
    const pending = [...runPool(input), repeat]
    const graph = buildOracleFactGraph([...runPool(input), ...input.transcript!])
    const mint = input.transcript!.find(x => x.exchangeId === 'victim_team_create')!
    const run2 = sealedRun(graph, input, oracleFactId(mint), pending, {
      sealFactTranscript,
      factPrincipalKey,
      sealedAddressRequest,
    })
    assert.ok(run2)
    assert.equal(run2.rowOfFact(oracleFactId(denied))?.jarLineage, undefined, 'conflicting repeat')
  })

  it('Branch 1: the 403 brackets with the probe only when the window 422 is named a same-operation control', () => {
    const { view, ledger, at } = sealedOf(ROLLING)
    const d = at('prober_team_denied'),
      c = at('prober_control'),
      probe = at('prb')
    assert.equal(gapOf(sealedLineage(view, ledger, d, probe, probe, x => x === c)), 'sealed')
    assert.equal(gapOf(sealedLineage(view, ledger, d, probe, probe)), 'window_foreign_mutation')
    assert.equal(
      creditPlane(view, ledger, probe, d, {
        mode: 'before_probe',
        sameOpControlPred: x => x === c,
      }),
      true,
    )
    assert.equal(creditPlane(view, ledger, probe, d, { mode: 'after_read_probe' }), false)
    assert.equal(vetoPlane(probe, d), true)
    assert.equal(vetoPlane(probe, at('victim_team_read')), false)
    assert.equal(mayLieInBindingWindow(view, c, d, probe), true)
    assert.equal(mayLieInBindingWindow(view, at('prober_tasks_before'), d, probe), false)
  })

  it('FIX1 Branch 1 probe leg: send-side seal (probeSendGap) on the sealed view', () => {
    const moved = { incarnationAtSettle: 3, principalEpochAtSettle: 2 }
    const sealOf = (prb: Partial<Attested>): string => {
      const { view, ledger, at } = sealedOf({ ...ROLLING, lineageOver: { prb } })
      const d = at('prober_team_denied'),
        c = at('prober_control'),
        probe = at('prb')
      const sealed = gapOf(sealedLineage(view, ledger, d, probe, probe, x => x === c))
      const credit = creditPlane(view, ledger, probe, d, {
        mode: 'before_probe',
        sameOpControlPred: x => x === c,
      })
      assert.equal(credit, sealed === 'sealed', `creditPlane agrees with the seal: ${sealed}`)
      return sealed
    }
    assert.equal(sealOf(moved), 'sealed')
    assert.equal(sealOf({ ...moved, startSeqAtSettle: 6 }), 'leg_spans_transition')
    assert.equal(sealOf({ ...moved, redirectHopCount: 1 }), 'leg_spans_transition')
    assert.equal(sealOf({ ...moved, inFlightAtSend: 1 }), 'jar_in_flight_overlap')
    const send = lineageOf(5, moved)
    assert.equal(probeSendGap(send), null)
    assert.equal(probeSendGap({ ...send, startSeqAtSettle: 6 }), 'leg_spans_transition')
  })

  it('CE-11 overlap-inclusive window: an owner write settling after the denial was sent vetoes (concurrent / unordered)', () => {
    const rows = insertAfter('prober_tasks_before', OWNER_WRITE)
    const sealOver = (exOver?: Variant['exOver']) => {
      const run = sealedOf({ ...ROLLING, rows, ...(exOver ? { exOver } : {}) })
      const d = run.at('prober_team_denied'),
        c = run.at('prober_control'),
        probe = run.at('prb'),
        w = run.at('owner_team_create_2')
      return {
        order: run.view.order(w.ref, d.ref),
        seal: gapOf(sealedLineage(run.view, run.ledger, d, probe, probe, x => x === c)),
      }
    }
    assert.deepEqual(sealOver(), { order: 'before', seal: 'sealed' })
    // Row 6 (sent 60) settles after the denial (row 7, sent 70) is sent.
    const overlap = sealOver({ owner_team_create_2: { sentOrder: 60, doneOrder: 72 } })
    assert.notEqual(overlap.order, 'before')
    assert.equal(overlap.seal, 'window_foreign_mutation')
  })

  it('CE-19 origin binding: one jar core never spans two origins', () => {
    const { view, ledger, at } = sealedOf(ROLLING)
    const d = at('prober_team_denied'),
      probe = at('prb')
    const cross = { ...d, origin: 'http://127.0.0.1:4412' }
    assert.equal(sameJarLineageCore(d, probe), true)
    assert.equal(sameJarLineageCore(cross, probe), false)
    assert.equal(
      gapOf(sealedLineage(view, ledger, cross, probe, probe, () => true)),
      'lineage_mismatch:origin',
    )
  })

  it('CE-8 Branch 2: a 403 after a read-only probe brackets only when the probe set no cookie (unobserved = set)', () => {
    const quiet = sealedOf({
      ...ROLLING,
      exOver: { prober_tasks_before: { responseHeaders: { 'content-type': 'application/json' } } },
    })
    const probe = quiet.at('prober_tasks_before'),
      dAfter = quiet.at('prober_team_denied'),
      cAfter = quiet.at('prober_control')
    assert.equal(mayHaveSetCookie(quiet.view, probe), false)
    assert.equal(gapOf(sealedLineage(quiet.view, quiet.ledger, probe, dAfter, probe)), 'sealed')
    assert.equal(
      creditPlane(quiet.view, quiet.ledger, probe, dAfter, { mode: 'after_read_probe' }),
      true,
    )
    // C: a cut Set-Cookie line may have rotated the jar.
    const cut = cutSetCookie(quiet.view, probe.ref)
    assert.equal(mayHaveSetCookie(cut, probe), true)
    assert.equal(
      gapOf(sealedLineage(cut, quiet.ledger, probe, dAfter, probe)),
      'post_control_probe_effect',
    )
    // B: a probe that set a cookie.
    const loud = sealedOf(ROLLING)
    const loudProbe = loud.at('prober_tasks_before')
    assert.equal(
      gapOf(
        sealedLineage(loud.view, loud.ledger, loudProbe, loud.at('prober_team_denied'), loudProbe),
      ),
      'post_control_probe_effect',
    )
    // A: only a 403 / non-gone 404 after the probe (never a 422) is in the refusal class.
    assert.equal(
      gapOf(sealedLineage(quiet.view, quiet.ledger, probe, cAfter, probe)),
      'credit_leg_unsealed',
    )
    // FIX1: Branch 2 keeps the full quiet hop on the read probe: a moved incarnation never brackets.
    const rolledRead = sealedOf({
      ...ROLLING,
      exOver: { prober_tasks_before: { responseHeaders: { 'content-type': 'application/json' } } },
      lineageOver: { prober_tasks_before: { incarnationAtSettle: 2 } },
    })
    const rolledProbe = rolledRead.at('prober_tasks_before'),
      rolledDenied = rolledRead.at('prober_team_denied')
    assert.equal(
      gapOf(
        sealedLineage(rolledRead.view, rolledRead.ledger, rolledProbe, rolledDenied, rolledProbe),
      ),
      'leg_spans_transition',
    )
    assert.equal(
      creditPlane(rolledRead.view, rolledRead.ledger, rolledProbe, rolledDenied, {
        mode: 'after_read_probe',
      }),
      false,
    )
    // A write probe never opens Branch 2.
    const w = quiet.at('prober_team_create')
    assert.equal(gapOf(sealedLineage(quiet.view, quiet.ledger, w, probe, w)), 'credit_leg_unsealed')
  })

  it('CE-8 deniedReadPair: the d_after leg proves through the seal; the clean twin (probe set a cookie) stays missing', () => {
    const legCtx = (run: ReturnType<typeof sealedOf>): MintedIntLegCtx => ({
      view: run.view,
      ledger: run.ledger,
      q: {
        probe: run.at('prober_tasks_before'),
        anchor: run.at('victim_tasks'),
        owner: run.owner,
        key: '42' as AttestedObjectId,
      },
      directSlot: req => {
        const a = resolveScopedAddress(req, '42' as AttestedObjectId, [])
        return a.kind === 'scoped' && a.shape === 'direct'
          ? { pathDepth: a.target.plane === 'path' ? a.target.depth : null }
          : null
      },
      sameOpControl: () => false,
    })
    const quiet = sealedOf({
      ...ROLLING,
      exOver: { prober_tasks_before: { responseHeaders: { 'content-type': 'application/json' } } },
    })
    assert.equal(deniedReadPair(legCtx(quiet), quiet.at('victim_team_create')), null)
    const loud = sealedOf(ROLLING)
    const r = deniedReadPair(legCtx(loud), loud.at('victim_team_create'))
    assert.equal(r?.proof, 'missing')
    assert.match(r?.rejection.detail ?? '', NO_PAIR)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// R3-05 bypass corpus pins (auto-discovered): replay each `lineageReplay` variant with a sealed prober lineage.
// ---------------------------------------------------------------------------------------------------------------

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestJson?: unknown
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
}
interface PinVariant {
  readonly side: 'fp' | 'tp'
  readonly drop: readonly string[]
  /** Renumber the prober's jar starts after the drop (a dropped hop otherwise leaves a `startSeq` gap). */
  readonly resequence?: boolean
  /** Per-hop lineage edits on top of the replayed prober lineage (e.g. the probe's own settle counters). */
  readonly lineageOver?: Readonly<Record<string, Partial<Attested>>>
  readonly expectedRejectedBy?: string
  readonly expectedSubReason?: string
}
interface LineagePin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly PinExchange[]
  readonly tenancyPin: {
    readonly anchor: string
    readonly attackerBaseline: string
    readonly before: string
    readonly after: string
    readonly anon: readonly string[]
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly ownFkWitness: {
      readonly ownWrites: readonly { readonly exchange: string }[]
      readonly controlAfterRead: string
    }
  }
  readonly lineageReplay: {
    readonly prober: string
    readonly lineage: {
      readonly incarnation: number
      readonly principalEpoch: number
      readonly cookieSources: readonly {
        readonly name: string
        readonly source: 'vault' | 'jar'
        readonly entryKeyLabel: string
      }[]
      readonly jarLabel: string
      readonly contextLabel: string
    }
    readonly pins: readonly PinVariant[]
  }
}

const PINS: readonly LineagePin[] = readdirSync(CORPUS)
  .filter(f => /^r305-dj-rcp-(s1|fix1)-.*\.json$/.test(f))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS, f), 'utf8')) as LineagePin)

function pinInput(c: LineagePin, v: PinVariant): TenancyCanaryInput {
  const t = c.tenancyPin,
    spec = c.lineageReplay,
    l = spec.lineage
  const witness = new Set([
    ...t.ownFkWitness.ownWrites.map(w => w.exchange),
    t.ownFkWitness.controlAfterRead,
  ])
  const recorded = c.exchanges.filter(e => !witness.has(e.id))
  const startOf = new Map<string, number>()
  for (const e of recorded.filter(x => x.persona === spec.prober))
    startOf.set(e.id, startOf.size + 1)
  const kept = recorded.filter(e => !v.drop.includes(e.id))
  if (v.resequence) {
    startOf.clear()
    for (const e of kept.filter(x => x.persona === spec.prober)) startOf.set(e.id, startOf.size + 1)
  }
  const all = kept.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    const s = startOf.get(e.id)
    return {
      exchangeId: e.id,
      seq: i + 1,
      sentOrder: 10 * (i + 1),
      doneOrder: 10 * (i + 1) + 5,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(e.requestHeaders ?? {}),
        ...(e.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      responseJson: JSON.parse(e.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(s === undefined
        ? {}
        : {
            jarLineage: lineageOf(s, {
              personaHandle: spec.prober,
              jarId: hmac(l.jarLabel),
              incarnationAtSend: l.incarnation,
              incarnationAtSettle: l.incarnation,
              principalEpochAtSend: l.principalEpoch,
              principalEpochAtSettle: l.principalEpoch,
              sentCookieSources: l.cookieSources.map(x => ({
                name: x.name,
                source: x.source,
                entryKeyHmac: hmac(x.entryKeyLabel),
              })),
              nonCookieContextHeaderDigest: hmac(l.contextLabel),
              ...(v.lineageOver?.[e.id] ?? {}),
            } as Partial<Attested>),
          }),
    }
  })
  const anchor = all.find(x => x.exchangeId === t.anchor)!
  const probe = all.find(
    x =>
      x.exchangeId === 'prb' ||
      c.exchanges.find(
        y =>
          y.id === x.exchangeId &&
          y.persona === spec.prober &&
          y.requestJson !== undefined &&
          JSON.stringify(y.requestJson).includes(t.mutationCanary),
      ),
  )!
  return caseInput(all, {
    anchor: t.anchor,
    attackerBaseline: t.attackerBaseline,
    before: t.before,
    probe: probe.exchangeId,
    after: t.after,
    anon: t.anon,
    victimCanary: t.victimCanary,
    mutationCanary: t.mutationCanary,
    owner: anchor.actorPersona!,
    ownerTenant: anchor.actorTenant!,
    prober: probe.actorPersona!,
    proberTenant: probe.actorTenant!,
  })
}

describe('DJ-RCP S1 R3-05 lineage-seal bypass pins (corpus + sealed-lineage replay)', () => {
  it('discovers the mandatory DJ-RCP S1 bypass pin', () => {
    assert.ok(PINS.some(c => c.id === 'r305-dj-rcp-s1-lineage-seal-fp'))
    assert.ok(PINS.some(c => c.id === 'r305-dj-rcp-fix1-probe-send-seal-fp'))
  })

  for (const c of PINS) {
    it(`${c.id}: every fp variant rejects under a sealed lineage, the 1-change tp twin confirms`, () => {
      assert.equal(c.expected.confirmed, false)
      const pins = c.lineageReplay.pins
      assert.ok(
        pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp' && p.drop.length === 0),
      )
      for (const p of pins) {
        const label = `${c.id} ${JSON.stringify(p)}`
        const r = evaluateTenancyCanary(pinInput(c, p))
        if (p.side === 'tp') {
          assert.equal(r.confirmed, true, `${label}: ${r.rejectedBy ?? ''} ${r.reason}`)
          continue
        }
        assert.equal(r.confirmed, false, label)
        if (p.expectedRejectedBy)
          assert.equal(r.rejectedBy, p.expectedRejectedBy, `${label}: ${r.reason}`)
        if (p.expectedSubReason)
          assert.equal(r.subReason, p.expectedSubReason, `${label}: ${r.reason}`)
      }
    })
  }
})
