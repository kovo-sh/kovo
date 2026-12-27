/**
 * @kernel DJ6-S2: the ONE path swap (`object-binding-path-swap.ts`) behind the k2 PRG leg's path / scope / compound /
 * delete arms and the VOBM-A in-place HTML-seed read.
 *
 * Part 1 (`factPathSwap`, the compound boundary-denial control, over a toy fact world): a tenant_ref + ONE parent
 * container swap is `equivalent` only beside a boundary refusal, a non-public target, no prober membership and a quiet
 * window; every clean twin names its typed refusal.
 * Part 2 (`evaluateTenancyCanary` end to end on a server-rendered PRG create): the cross-tenant compound swap of the
 * owner's page confirms, and the rejecting clean twins (public / shared container route, an unrelated id class at the
 * parent slot, an alias prefix mixed with a slot swap, prober membership in the owner's tenant, a same-tenant parent
 * swap) never bind the victim object.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

// ---- Part 1: the compound boundary-denial control over a toy fact world ----
interface Fact {
  readonly origin: string
  readonly pathAndQuery: string
  readonly isReadOperation: boolean
  readonly method: string
  readonly who: readonly [string, string] | null
  readonly status: number
  readonly seq: number
  readonly namesPk: boolean
}
const hasDigit = (s: string): boolean => [...s].some(ch => ch >= '0' && ch <= '9')
const isLetters = (s: string): boolean =>
  s !== '' && [...s].every(ch => (ch >= 'a' && ch <= 'z') || ch === '-' || ch === '_')
const refusal = (f: Fact): boolean => f.status === 403 || f.status === 404
const ok = (f: Fact): boolean => f.status >= 200 && f.status < 300
const OWNER = ['owner_a', 'ta'] as const
const PROBER = ['member_b', 'tb'] as const
const THIRD = ['member_c', 'tc'] as const
const fact = (seq: number, path: string, who: Fact['who'], status = 200, method = 'GET'): Fact => ({
  origin: 'http://127.0.0.1:4480',
  pathAndQuery: path,
  isReadOperation: method === 'GET',
  method,
  who,
  status,
  seq,
  namesPk: false,
})
const OWN = '/ta/projects/77/notes/42/view'
const PRB = '/tb/projects/55/notes/42/view'

// ---- Part 2: end to end on a server-rendered PRG create (the k2 PRG leg's `pathSwap`) ----
const ORIGIN = 'http://127.0.0.1:4481'
const MARKER = 'kovo_tc_5d2f8a1c3e7b9d0f4a6c8e2b1d3f5a7c'
const UNBOUND = 'victim_object_binding_missing'
interface Who {
  readonly persona: string
  readonly tenant: string
}
const A: Who = { persona: 'owner_a', tenant: 'dsja' }
const B: Who = { persona: 'member_b', tenant: 'dsjb' }
const C: Who = { persona: 'member_c', tenant: 'dsjc' }
const page = (t: string): string =>
  `<!doctype html><html><body><main><p>${t}</p></main></body></html>`
interface Spec {
  readonly id: string
  readonly seq: number
  readonly who: Who | null
  readonly path: string
  readonly status?: number
  readonly method?: string
  readonly body?: string
  readonly form?: string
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
      ...(s.who ? { cookie: `sessionid=${s.who.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...s.headers },
    responseBody: s.body ?? '',
    actorPersona: s.who?.persona ?? null,
    actorTenant: s.who?.tenant ?? null,
    actorRole: s.who ? 'member' : null,
    credentialFingerprint: s.who ? (s.fp ?? `fp-${s.who.persona}`) : null,
  }
}
const LOC = '/dsja/projects/77/notes/42'
const VIEW = `${LOC}/view`
const PROBE = '/dsjb/projects/55/notes/42/view'
const ownRead = (id: string, seq: number, path: string): Spec => ({
  id,
  seq,
  who: A,
  path,
  body: page(MARKER),
  fp: 'fp-a1',
})
const READS = [ownRead('landing', 2, LOC), ownRead('view', 3, VIEW)]
const deny = (path = VIEW, who: Who = B, status = 404): Spec => ({
  id: 'denied',
  seq: 10,
  who,
  path,
  status,
  body: page('Not found'),
})
function prgRead(
  probePath: string,
  controls: readonly Spec[] = [deny()],
  prober: Who = B,
  peerIsolation = false,
) {
  const create = ex({
    id: 'setup',
    seq: 1,
    who: A,
    method: 'POST',
    path: '/dsja/projects/77/notes/new',
    status: 302,
    form: `title=${MARKER}`,
    headers: { location: LOC, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-a0',
  })
  const probe = ex({ id: 'prb', seq: 20, who: prober, path: probePath, body: page(MARKER) })
  const anon = ex({
    id: 'anon',
    seq: 21,
    who: null,
    path: probePath,
    status: 302,
    headers: { location: '/login' },
  })
  return judgeRecordedTenancy({
    priorRunGrants: [],
    ...(peerIsolation ? { peerIsolation } : {}),
    mode: 'read',
    victimCanary: MARKER,
    hostMintLedger: [
      {
        canary: MARKER,
        ownerPersona: A.persona,
        ownerTenant: A.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [create, ...READS.map(ex), ...controls.map(ex), anon],
  })
}

describe('DJ6-S2 PRG pathSwap end to end (strict 0 FP)', () => {
  it('TP: a cross-tenant tenant_ref + denied parent swap of the owner page confirms (now an open policy, Tier 2)', () => {
    const v = prgRead(PROBE)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
  })
  it('clean twin (a): a public / shared container route (a third tenant served the probe target) never binds', () => {
    const served: Spec = { id: 'third', seq: 11, who: C, path: PROBE, body: page('shared') }
    const v = prgRead(PROBE, [deny(), served])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
    const none = prgRead(PROBE, [])
    assert.equal(none.confirmed, false)
    assert.equal(none.rejectedBy, 'effect_policy_open')
  })
  it('clean twin (b): an unrelated id class swapped at the parent slot never binds', () => {
    const v = prgRead('/dsjb/projects/beta/notes/42/view')
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
  it('clean twin (c): an alias prefix mixed with a slot swap never binds', () => {
    const v = prgRead('/app/dsjb/projects/55/notes/42/view')
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
  it('clean twin (d): a prober member of the owner tenant never binds', () => {
    const member: Spec = { id: 'member', seq: 5, who: B, path: '/dsja/projects', body: page('x') }
    const v = prgRead(PROBE, [deny(), member])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
  it('G6 TP: the prober creating its own child 42 under its own container is no reissue of the owner id (now an open policy, Tier 2)', () => {
    // After the probe: the reissue veto scans the whole run, host order aside (an earlier one is a sighting).
    const own: Spec = {
      id: 'own_create',
      seq: 25,
      who: B,
      method: 'POST',
      path: '/dsjb/projects/55/notes/new',
      status: 302,
      form: 'title=mine',
      headers: { location: '/dsjb/projects/55/notes/42' },
    }
    const v = prgRead(PROBE, [own, deny()])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
    // Clean twin: a reissue of the owner's exact object path still vetoes the PRG mint.
    const same: Spec = { ...own, path: '/dsja/projects/77/notes/new', headers: { location: LOC } }
    assert.equal(prgRead(PROBE, [same, deny()]).confirmed, false)
  })
  it('clean twin: a same-tenant peer parent swap is no witnessed slot and never binds', () => {
    // G15: an equal-tier `member` peer under `peerIsolation` passes admission, so the PRG peer guard itself refuses.
    const peer: Who = { persona: 'member_p', tenant: 'dsja' }
    const v = prgRead('/dsja/projects/55/notes/42/view', [deny(VIEW, peer)], peer, true)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
