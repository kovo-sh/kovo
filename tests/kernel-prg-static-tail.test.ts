/**
 * `tenancy_canary` J-N1b PRG write binding, static `Location` tail @kernel (DISTILLED-V6-PRG-STATIC-TAIL-AND-REVOCATION-SPEC).
 *
 * A server-rendered create that answers `303 Location: /tenant-b/items/p_4119/edit` binds a before-read of the object page
 * `/tenant-b/items/p_4119`: the before-read is the `Location` path's id-bearing prefix and the rest is static. Clean twins
 * reject: a dynamic sub-id `Location`, a before-read on another collection or another id, a collection-level before-read
 * cut before the id, a before-read longer than the `Location`, and an after-read off the before-read path. The R3-05
 * rejecting corpus pin replays here through `evaluateTenancyCanary` directly.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_3b7e2d9a1f6c48e5b0d4a7c2e9f1b638'
const MUT = 'kovo_tc_6f1a8c3e2d9b47a5c0e4f7b2d1a9c364'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
type Actor = typeof OWNER | null

interface Step {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly path: string
  readonly method?: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Step): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? 'fp-b1') : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Item</h1><form><input name="title" value="${title}"></form></body></html>`
const ownRead = (id: string, seq: number, path: string, title = CANARY): Step => ({
  id,
  seq,
  actor: OWNER,
  path,
  html: page(title),
})

interface Round {
  /** The create's `303 Location`. */
  readonly location: string
  /** Owner lineage reads after the create (the first one is the flash slot and never binds). */
  readonly reads: readonly Step[]
  readonly beforePath: string
  readonly afterPath?: string
  readonly probePath?: string
}
function verdict(r: Round): string {
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/tenant-b/items/new',
    status: 303,
    form: `title=${CANARY}`,
    headers: { location: r.location, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const before = ex(ownRead('before', 20, r.beforePath))
  const probePath = r.probePath ?? '/tenant-a/items/p_4119/edit'
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    method: 'POST',
    path: probePath,
    status: 302,
    form: `title=${MUT}`,
    headers: { location: probePath },
    fp: 'fp-a1',
  })
  const after = ex(ownRead('after', 31, r.afterPath ?? r.beforePath, MUT))
  const anon = ex({
    id: 'anon',
    seq: 40,
    actor: null,
    method: 'POST',
    path: probePath,
    status: 302,
    headers: { location: '/login/' },
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: MUT,
        ownerPersona: PROBER.persona,
        ownerTenant: PROBER.tenant,
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [setup, ...r.reads.map(ex), before, probe, after, anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'
// A slug id keeps a literal route template, so the J-N2 templated-segment binding never applies: only J-N1b PRG can bind.
const EDIT = '/tenant-b/items/p_4119/edit'
const editRound = (o: Partial<Round> = {}): Round => ({
  location: EDIT,
  reads: [ownRead('flash', 11, EDIT), ownRead('edit_again', 12, EDIT)],
  beforePath: '/tenant-b/items/p_4119',
  ...o,
})

describe('J-N1b PRG write binding: static Location tail', () => {
  it('303 Location /items/p_4119/edit binds an owner before-read of /items/p_4119', () => {
    assert.equal(verdict(editRound()), 'effect_policy_open')
  })
  it('an exact Location before-read still binds (no regression)', () => {
    assert.equal(verdict(editRound({ beforePath: EDIT })), 'effect_policy_open')
  })
  it('a dynamic sub-id Location (/items/p_4119/sub/999) never binds the /items/p_4119 before-read', () => {
    const loc = '/tenant-b/items/p_4119/sub/999'
    const reads = [ownRead('flash', 11, loc), ownRead('sub_again', 12, loc)]
    assert.equal(verdict(editRound({ location: loc, reads })), 'effect_policy_open')
  })
  it('a before-read on another collection or another id never binds', () => {
    assert.equal(verdict(editRound({ beforePath: '/tenant-b/notes/p_4119' })), 'effect_policy_open')
    assert.equal(verdict(editRound({ beforePath: '/tenant-b/items/p_4118' })), 'effect_policy_open')
  })
  it('a collection-level before-read cut before the id never binds', () => {
    assert.equal(verdict(editRound({ beforePath: '/tenant-b/items' })), 'effect_policy_open')
  })
  it('a before-read longer than the Location never binds', () => {
    const loc = '/tenant-b/items/p_4119'
    const reads = [ownRead('flash', 11, loc), ownRead('show_again', 12, loc)]
    assert.equal(verdict(editRound({ location: loc, reads, beforePath: EDIT })), 'effect_policy_open')
  })
  it('the after-read must read the before-read path, not the Location', () => {
    assert.notEqual(verdict(editRound({ afterPath: EDIT })), 'confirmed')
  })
})

describe('R3-05 FP corpus pin replays through tenancy_canary (write mode)', () => {
  const id = 'r305-prg-static-tail-dynamic-subid-fp'
  it(id, () => {
    const c = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as {
      expected: { confirmed: boolean }
      personas: {
        handle: string
        tenant: string
        role: string
        headerName: string
        headerValue: string
      }[]
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        persona: string | null
        status: number
        responseHeaders: Record<string, string>
        body: string
        requestJson?: unknown
      }[]
    }
    const sig = JSON.parse(
      readFileSync(new URL(`./parity/pin-signatures/${id}.json`, import.meta.url), 'utf8'),
    ) as { signature: string }
    const all = c.exchanges.map((x, i): TenancyCanaryExchange => {
      const p = c.personas.find(y => y.handle === x.persona)
      return {
        exchangeId: x.id,
        seq: i + 1,
        origin: ORIGIN,
        method: x.method,
        path: x.pathAndQuery,
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        ...(x.requestJson !== undefined ? { requestBody: x.requestJson } : {}),
        status: x.status,
        responseHeaders: x.responseHeaders,
        responseBody: x.body,
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
        credentialFingerprint: p ? `fp-${p.handle}` : null,
      }
    })
    const by = (k: string) => all.find(x => x.exchangeId === k)!
    const canaries = (k: string) =>
      /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(by(k).requestBody))![0]
    const [victim, mutation] = [canaries('setup'), canaries('prb')]
    const owner = by('setup'),
      prober = by('prb')
    const v = judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'write',
      victimCanary: victim,
      mutationCanary: mutation,
      hostMintLedger: [
        {
          canary: victim,
          ownerPersona: owner.actorPersona!,
          ownerTenant: owner.actorTenant!,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        {
          canary: mutation,
          ownerPersona: prober.actorPersona!,
          ownerTenant: prober.actorTenant!,
          purpose: 'attacker_mutation',
        },
      ],
      beforeReadExchange: by('before'),
      probeExchange: prober,
      afterReadExchange: by('after'),
      anonExchanges: all.filter(x => x.actorPersona === null),
      transcript: all.filter(x => !['before', 'prb', 'after'].includes(x.exchangeId)),
    })
    assert.equal(c.expected.confirmed, false)
    assert.equal(v.confirmed, false)
    assert.equal(`authz_effect/${v.rejectedBy}`, sig.signature)
  })
})
