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
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  buildOracleFactGraph,
  scalarPk,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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
const SELF_PAIR = scalarPk('isPublic', true)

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
  const v = judgeRecordedTenancy({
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
  assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
})

test('end to end: a pre-probe run-wide key issuer still rejects the canary as anchor public or shared', () => {
  const r = round({ witness: 'self', probeHeaders: KEY_PROBE, prior: [session(3)] })
  const v = judgeRecordedTenancy({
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
  assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
})
