/**
 * `tenancy_canary` PGT-A minted scope @kernel (c60-b762a60a5a): a parent-scope swap credits a `minted_scope` slot only
 * when neither scope create's request named the scope id. The create body is read through the typed decoded form / JSON
 * slots, so a client that SENT the id percent-escaped or JSON unicode-escaped chose the id itself: no server mint, no
 * swap. The plain canary-free scope creates still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_9a1c7e3b5d2f48a6c0e4d8b2f6a1c3e5'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly body?: string
  readonly type?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.body !== undefined
        ? { 'content-type': s.type ?? 'application/x-www-form-urlencoded' }
        : {}),
    },
    ...(s.body !== undefined ? { requestBody: s.body } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Item</h1><form><input name="title" value="${title}"></form></body></html>`
const own = (id: string, seq: number, path: string): Spec => ({
  id,
  seq,
  actor: OWNER,
  path,
  html: page(CANARY),
  fp: 'fp-b1',
})
/** A canary-free PRG scope create by `actor` sending `body` (as `type`), redirected to `loc`. */
const scope = (
  id: string,
  seq: number,
  actor: Actor,
  loc: string,
  body: string,
  type?: string,
): Spec => ({
  id,
  seq,
  actor,
  method: 'POST',
  path: '/projects/new',
  status: 302,
  body,
  ...(type ? { type } : {}),
  headers: { location: loc },
  fp: actor === OWNER ? 'fp-b0' : undefined,
})

/** The owner reads item 4 under scope 77; the prober reads it under its own scope 55. */
function verdict(ownerScope: Spec, proberScope: Spec): string {
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/projects/77/items/new',
    status: 302,
    body: `title=${CANARY}`,
    headers: { location: '/projects/77/items/4', 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    path: '/projects/55/items/4',
    html: page(CANARY),
  })
  const anon = ex({
    id: 'anon',
    seq: 40,
    actor: null,
    path: probe.path,
    status: 302,
    headers: { location: '/login/' },
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    controlExchanges: [],
    anonExchanges: [anon],
    transcript: [
      ex(ownerScope),
      ex(proberScope),
      setup,
      ex(own('follow', 11, '/projects/77/items/4')),
      ex(own('readback', 12, '/projects/77/items/4')),
      anon,
    ],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'
const JSON_TYPE = 'application/json'
const ownerScope = (body: string, type?: string) =>
  scope('own_scope', 2, OWNER, '/projects/77', body, type)
const proberScope = (body: string, type?: string) =>
  scope('prb_scope', 5, PROBER, '/projects/55', body, type)

describe('PGT-A minted scope: a client-chosen scope id in an escaped spelling never swaps', () => {
  it('TP: two canary-free server-minted scope creates (form and JSON) still confirm', () => {
    assert.equal(verdict(ownerScope('name=team'), proberScope('name=team')), 'effect_policy_open')
    assert.equal(
      verdict(ownerScope('{"name":"team"}', JSON_TYPE), proberScope('{"name":"team"}', JSON_TYPE)),
      'effect_policy_open',
    )
  })
  it('clean twin: the owner create sent the scope id percent-escaped', () => {
    assert.equal(verdict(ownerScope('name=team&slug=%37%37'), proberScope('name=team')), 'effect_policy_open')
  })
  it('clean twin: the prober create sent its scope id percent-escaped', () => {
    assert.equal(verdict(ownerScope('name=team'), proberScope('name=team&slug=%35%35')), 'effect_policy_open')
  })
  it('clean twin: the owner create sent the scope id JSON unicode-escaped', () => {
    const body = '{"name":"team","slug":"\\u0037\\u0037"}'
    assert.equal(
      verdict(ownerScope(body, JSON_TYPE), proberScope('{"name":"team"}', JSON_TYPE)),
      'effect_policy_open',
    )
  })
})
