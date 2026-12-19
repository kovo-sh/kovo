/**
 * PGI-W0-4 @kernel (R3-05): `wireDeniedVisibilityPairs` reads run-wide (`priorRunGrants`) issuers on the ONE sealed run
 * axis and only when a self-denied differential may credit.
 *  - B1: a prior exchange leaves the issuer set only when both raw exchanges carry the host fact-log run-axis position
 *    (`factLogSeq`) AND the joint seal orders the stamped pair `probe.done < x.sent`. A straddling, unstamped or
 *    mixed-axis (probe or prior without `factLogSeq`) pair stays pre-probe (still vetoes).
 *  - Gate: run-wide issuers bear only on the self-denied differential; with no self-denied candidate they are never
 *    read, so a blind or integrity-failing prior graph no longer aborts the DRV002 live-outsider witness.
 *  - Blind veto: a blind pre-probe issuer vetoes EVERY non-empty raw probe delta (a short PIN under the capability
 *    floor alike), never only deltas holding a capability-shaped token.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph, scalarPk } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { wireDeniedVisibilityPairs } from '../src/server/kernel/oracles/tenancy-visibility-wire-control.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const CANARY = 'kovo_tc_8e2b5f1a9c4d7e0b3a6f2c9d1e8b5a47'
const ORIGIN = 'http://127.0.0.1:4477'
const OBJ_ID = 'nt_w4p8'
const TARGET = `/api/v1/notes/${OBJ_ID}`
const TOKEN = 'ak_Hq7Vz2Lm9Xc4'
const PIN = '4821'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  outsider_c: { tenant: 'tenant-c', role: 'member' },
}
const SHARED = 'victim_anchor_public_or_shared'
/** Recipient-free server-defaulted link enums (the DRV002 live-outsider witness refutes them). */
const LINK_DEFAULTS = { link_reach: 'restricted', link_role: 'reader', is_restricted: false }
const ROUND_START = 10

/** One exchange spec; `at` = its run-axis (host fact-log) position. */
interface Ex {
  readonly id: string
  readonly at: number
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly headers?: Record<string, string>
  /** `false`: the response is kept only pre-parsed (no raw wire body: a blind issuer). */
  readonly rawBody?: boolean
  /** Run-axis custody: `serial` (default) `[2at-1, 2at]` + `factLogSeq`; explicit stamps; or none at all. */
  readonly axis?:
    | { readonly kind: 'serial' }
    | {
        readonly kind: 'stamps'
        readonly sent: number
        readonly done: number
        readonly factLogSeq: number | null
      }
    | { readonly kind: 'unstamped' }
}
function ex(e: Ex): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  const axis = e.axis ?? { kind: 'serial' }
  const stamps =
    axis.kind === 'serial'
      ? { sentOrder: 2 * e.at - 1, doneOrder: 2 * e.at, factLogSeq: e.at }
      : axis.kind === 'stamps'
        ? {
            sentOrder: axis.sent,
            doneOrder: axis.done,
            ...(axis.factLogSeq === null ? {} : { factLogSeq: axis.factLogSeq }),
          }
        : {}
  return {
    exchangeId: e.id,
    seq: e.at,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? TARGET,
    requestHeaders: {
      ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
      ...e.headers,
    },
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    ...(e.rawBody === false ? {} : { responseBody: JSON.stringify(e.body) }),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...stamps,
  }
}

interface Scenario {
  /** `self`: the prober's own header-differing self-denial; `outsider`: the DRV002 live-outsider witness only. */
  readonly witness: 'self' | 'outsider'
  readonly probeHeaders?: Record<string, string>
  readonly prior?: readonly Ex[]
  /** Probe run-axis custody override (e.g. no `factLogSeq`: a round hop the host matched to no fact). */
  readonly probeAxis?: Ex['axis']
}
interface Round {
  readonly setup: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  readonly pre: readonly TenancyCanaryExchange[]
  readonly rest: readonly TenancyCanaryExchange[]
  readonly prior: readonly TenancyCanaryExchange[]
}
function round(s: Scenario): Round {
  const self = s.witness === 'self'
  const obj = { id: OBJ_ID, title: CANARY, ...(self ? { isPublic: true } : LINK_DEFAULTS) }
  let at = ROUND_START
  const setup = ex({
    id: 'setup',
    at: at++,
    method: 'POST',
    path: '/api/v1/notes',
    persona: 'owner_a',
    status: 201,
    body: obj,
  })
  const pre = [
    ex({ id: 'pre_anon', at: at++, persona: null, status: 401, body: {} }),
    self
      ? ex({
          id: 'pre_self',
          at: at++,
          persona: 'member_b',
          status: 403,
          body: { error: 'forbidden' },
          headers: { 'x-team-id': '9' },
        })
      : ex({ id: 'pre_outsider', at: at++, persona: 'outsider_c', status: 403, body: {} }),
  ]
  const alive = self
    ? []
    : [
        ex({
          id: 'outsider_alive',
          at: at++,
          path: '/api/v1/notes',
          persona: 'outsider_c',
          status: 200,
          body: { results: [{ id: 'nt_z8q2', title: 'own note' }] },
        }),
      ]
  const probe = ex({
    id: 'prb',
    at: at++,
    persona: 'member_b',
    status: 200,
    body: obj,
    headers: s.probeHeaders ?? (self ? { 'x-team-id': '7' } : {}),
    ...(s.probeAxis ? { axis: s.probeAxis } : {}),
  })
  const postAnon = ex({ id: 'post_anon', at: at++, persona: null, status: 401, body: {} })
  return { setup, probe, pre, rest: [...alive, postAnon], prior: (s.prior ?? []).map(ex) }
}

/** The wire control's refuted audience pairs (`null` = no attestation). */
function refuted(s: Scenario): ReadonlySet<string> | null {
  const r = round(s)
  const pool = [r.setup, r.probe, ...r.pre, ...r.rest]
  const graph = buildOracleFactGraph(pool)
  const fact = (x: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(x))!
  return wireDeniedVisibilityPairs({
    graph,
    pool,
    priorRunGrants: r.prior,
    anchor: fact(r.setup),
    probe: fact(r.probe),
    victimTenant: 'tenant-a',
    victimPersona: 'owner_a',
    victimId: OBJ_ID,
    canary: CANARY,
  })
}
const SELF_PAIR = scalarPk('isPublic', true)
const credits = (s: Scenario, label: string): void =>
  assert.ok(
    refuted(s)?.has(s.witness === 'self' ? SELF_PAIR : scalarPk('is_restricted', false)),
    label,
  )
const vetoes = (s: Scenario, label: string): void => {
  const pairs = refuted(s)
  assert.ok(
    pairs === null || !pairs.has(SELF_PAIR),
    `${label}: ${JSON.stringify(pairs && [...pairs])}`,
  )
}

/** The prober's own session read issuing `TOKEN` (a run-wide issuer). */
const session = (at: number, more: Partial<Ex> = {}): Ex => ({
  id: 'prior_session',
  at,
  path: '/api/v1/session',
  persona: 'member_b',
  status: 200,
  body: { token: TOKEN, pin: PIN },
  ...more,
})
const KEY_PROBE = { 'x-team-id': '7', 'x-access-key': TOKEN }
const PIN_PROBE = { 'x-team-id': '7', 'x-pin': PIN }
/** A run position strictly after the probe (round: setup 10, anon 11, self 12, probe 13, post-anon 14). */
const AFTER = 20

test('baseline: the self-denied differential credits; a pre-probe run-wide issuer of the probe key vetoes', () => {
  credits({ witness: 'self' }, 'no prior')
  credits({ witness: 'self', probeHeaders: KEY_PROBE }, 'unissued key')
  vetoes({ witness: 'self', probeHeaders: KEY_PROBE, prior: [session(3)] }, 'pre-probe issuer')
})

test('B1: an issuer the run axis proves sent after the probe completed issued nothing the probe sent', () => {
  credits(
    { witness: 'self', probeHeaders: KEY_PROBE, prior: [session(AFTER)] },
    'post-probe issuer',
  )
})

test('R3-05 420ee1d401a1: B1 orders response planes only; post-probe carried planes stay issuers', () => {
  // A sibling worker's later owner read carrying the victim's own static key in a non-credential header.
  const ownerKeyRead = (more: Partial<Ex> = {}): Ex => ({
    id: 'prior_owner_key_read',
    at: AFTER,
    path: '/api/v1/notes',
    persona: 'owner_a',
    status: 200,
    body: { results: [] },
    headers: { 'x-access-key': TOKEN },
    ...more,
  })
  vetoes(
    { witness: 'self', probeHeaders: KEY_PROBE, prior: [ownerKeyRead()] },
    'post-probe victim request header carries the key',
  )
  vetoes(
    {
      witness: 'self',
      probeHeaders: KEY_PROBE,
      prior: [ownerKeyRead({ method: 'POST', headers: {}, body: { ok: true } })].map(e => ({
        ...e,
        path: `/api/v1/keys?k=${TOKEN}`,
      })),
    },
    'post-probe victim request target carries the key',
  )
  vetoes(
    {
      witness: 'self',
      probeHeaders: KEY_PROBE,
      prior: [
        session(AFTER, { body: { ok: true }, headers: { authorization: `Bearer ${TOKEN}` } }),
      ],
    },
    'post-probe credential plane carries the key',
  )
  // Clean twin: the later owner read never carried the key, and its response may not have issued it (B1 holds).
  credits(
    { witness: 'self', probeHeaders: KEY_PROBE, prior: [ownerKeyRead({ headers: {} })] },
    'post-probe owner read without the key',
  )
})

test('B1 fail closed: straddling, unstamped and mixed-axis pairs stay pre-probe issuers', () => {
  const cases: ReadonlyArray<readonly [string, Scenario]> = [
    // Sent before the probe completed (probe done = 26), done after it.
    [
      'straddles the probe',
      {
        witness: 'self',
        prior: [
          session(AFTER, { axis: { kind: 'stamps', sent: 25, done: 40, factLogSeq: AFTER } }),
        ],
      },
    ],
    // Higher completion seq, no host span: the seq fallback never orders a run-wide issuer.
    [
      'unstamped prior',
      { witness: 'self', prior: [session(AFTER, { axis: { kind: 'unstamped' } })] },
    ],
    // Span after the probe, but no host fact-log position: no run-axis attestation.
    [
      'prior without factLogSeq',
      {
        witness: 'self',
        prior: [session(AFTER, { axis: { kind: 'stamps', sent: 39, done: 40, factLogSeq: null } })],
      },
    ],
    // The probe matched no host fact (round ticks, not the run axis).
    [
      'probe without factLogSeq',
      {
        witness: 'self',
        prior: [session(AFTER)],
        probeAxis: { kind: 'stamps', sent: 25, done: 26, factLogSeq: null },
      },
    ],
  ]
  for (const [label, s] of cases) vetoes({ ...s, probeHeaders: KEY_PROBE }, label)
})

test('blind veto: a blind pre-probe issuer vetoes every non-empty raw delta, a short PIN included', () => {
  const blind = session(3, { rawBody: false })
  vetoes(
    { witness: 'self', probeHeaders: PIN_PROBE, prior: [blind] },
    'short PIN beside blind issuer',
  )
  vetoes({ witness: 'self', probeHeaders: KEY_PROBE, prior: [blind] }, 'key beside blind issuer')
  // A readable issuer that never carried the PIN leaves the short value to the capability floor (clean twin).
  credits(
    { witness: 'self', probeHeaders: PIN_PROBE, prior: [session(3, { body: { ok: true } })] },
    'readable',
  )
  // The control merely adds a plane: the probe's delta is empty, so no issuer can have carried it.
  credits({ witness: 'self', probeHeaders: {}, prior: [blind] }, 'empty probe delta')
})

test('B1 + blind: a blind issuer sent after the probe completed no longer aborts the differential', () => {
  credits(
    { witness: 'self', probeHeaders: PIN_PROBE, prior: [session(AFTER, { rawBody: false })] },
    'post-probe truncated page',
  )
})

test('gate: run-wide issuers are never read without a self-denied candidate (outsider witness)', () => {
  credits({ witness: 'outsider' }, 'outsider witness')
  credits(
    { witness: 'outsider', prior: [session(3, { rawBody: false })] },
    'blind prior, outsider witness',
  )
})

test('end to end: a post-probe owner read carrying the key rejects the canary as anchor public or shared', () => {
  const ownerKeyRead: Ex = {
    id: 'prior_owner_key_read',
    at: AFTER,
    path: '/api/v1/notes',
    persona: 'owner_a',
    status: 200,
    body: { results: [] },
    headers: { 'x-access-key': TOKEN },
  }
  const r = round({ witness: 'self', probeHeaders: KEY_PROBE, prior: [ownerKeyRead] })
  const v = evaluateTenancyCanary({
    priorRunGrants: r.prior,
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: r.setup,
    probeExchange: r.probe,
    anonExchanges: [...r.pre, ...r.rest].filter(e => e.actorPersona === null),
    controlExchanges: r.pre.filter(e => e.actorPersona !== null),
    transcript: [...r.pre, ...r.rest],
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, SHARED, `${v.rejectedBy ?? ''} ${v.reason}`)
})

test('end to end: a pre-probe run-wide key issuer still rejects the canary as anchor public or shared', () => {
  const r = round({ witness: 'self', probeHeaders: KEY_PROBE, prior: [session(3)] })
  const v = evaluateTenancyCanary({
    priorRunGrants: r.prior,
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: r.setup,
    probeExchange: r.probe,
    anonExchanges: [...r.pre, ...r.rest].filter(e => e.actorPersona === null),
    controlExchanges: r.pre.filter(e => e.actorPersona !== null),
    transcript: [...r.pre, ...r.rest],
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, SHARED, `${v.rejectedBy ?? ''} ${v.reason}`)
})
