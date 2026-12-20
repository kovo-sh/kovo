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
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  factPathSwap,
  swapSightKey,
} from '../src/server/kernel/support/object-binding-path-swap.ts'
import type { CompoundSwapPorts } from '../src/server/kernel/support/planted-row-target.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { sealPlantedRow } from '../src/domain/persona.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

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
const PORTS: CompoundSwapPorts<Fact> = {
  sameOperation: (a, b) => a.origin === b.origin && a.method === b.method,
  planes: () => null,
  before: (a, b) => a.seq < b.seq,
  principal: f => f.who,
  denied: f => refusal(f) && !f.namesPk,
  ok,
  served: ok,
  sameTarget: (a, b) =>
    a.origin === b.origin && a.method === b.method && a.pathAndQuery === b.pathAndQuery,
  sameSurface: (a, b) => a.origin === b.origin && a.method === b.method,
  anonRefused: f => f.who === null && (refusal(f) || f.status === 401),
  mayCommit: f => f.status < 400 || f.status >= 500,
  spells: (s, t) => s.toLowerCase() === t,
  refused: refusal,
  idSegment: s => hasDigit(s) && !s.startsWith('-'),
  staticSegment: isLetters,
}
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
function judge(extra: readonly Fact[], prb = PRB, mode: 'read' | 'write' | 'delete' = 'read') {
  const anchor = fact(1, OWN, OWNER)
  const probe = fact(20, prb, PROBER, 200, mode === 'read' ? 'GET' : 'POST')
  return factPathSwap([anchor, ...extra, probe], anchor, probe, '42', mode, PORTS, null)
}
const kindOf = (s: ReturnType<typeof judge>): string =>
  s.kind === 'equivalent' ? 'equivalent' : s.refusal

describe('DJ6-S2 factPathSwap: the compound boundary-denial control', () => {
  it('TP: a tenant_ref + ONE denied parent swap beside the owner refusal of the probe target is equivalent', () => {
    const s = judge([fact(10, PRB, OWNER, 404)])
    assert.equal(kindOf(s), 'equivalent')
    assert.ok(s.kind === 'equivalent')
    assert.equal(s.idIdx, 4)
    assert.deepEqual(
      s.slots.map(x => x.kind),
      ['tenant_ref', 'verbatim', 'denied_parent', 'verbatim'],
    )
    assert.equal(s.witnesses.size, 1)
  })
  it('TP: the prober refused the anchor target also witnesses the boundary', () => {
    assert.equal(kindOf(judge([fact(10, OWN, PROBER, 403)])), 'equivalent')
  })
  it('clean twin (a): no boundary refusal is swap_no_boundary_denial; a credential 401 never counts', () => {
    assert.equal(kindOf(judge([])), 'swap_no_boundary_denial')
    assert.equal(kindOf(judge([fact(10, PRB, OWNER, 401)])), 'swap_no_boundary_denial')
  })
  it('clean twin (a): a public / shared container route (a third principal served the probe target) is swap_public_target', () => {
    const shared = [fact(10, PRB, OWNER, 404), fact(11, PRB, THIRD, 200)]
    assert.equal(kindOf(judge(shared)), 'swap_public_target')
    assert.equal(
      kindOf(judge([fact(10, PRB, OWNER, 404), fact(11, PRB, null, 200)])),
      'swap_public_target',
    )
  })
  it('clean twin (b): an unrelated id class at the parent slot is swap_slot_class_mismatch', () => {
    const denial = [fact(10, '/tb/projects/alpha/notes/42/view', OWNER, 404)]
    assert.equal(
      kindOf(judge(denial, '/tb/projects/alpha/notes/42/view')),
      'swap_slot_class_mismatch',
    )
    // the tenant slot swapped to a third tenant's ref
    const third = '/tc/projects/55/notes/42/view'
    assert.equal(kindOf(judge([fact(10, third, OWNER, 404)], third)), 'swap_slot_class_mismatch')
  })
  it('clean twin (d): the prober is a member of the owner tenant (a 2xx on an owner-tenant path) is swap_prober_membership', () => {
    const member = [fact(10, PRB, OWNER, 404), fact(5, '/ta/projects', PROBER, 200)]
    assert.equal(kindOf(judge(member)), 'swap_prober_membership')
  })
  it('clean twin: a mutation interleaved with the denial and the probe is swap_unquiet', () => {
    const grant = fact(15, '/ta/projects/77/members', OWNER, 302, 'POST')
    assert.equal(kindOf(judge([fact(10, PRB, OWNER, 404), grant])), 'swap_unquiet')
  })
  it('clean twin: two parent swaps, or an adjacent collection swap, refuse', () => {
    const two = '/tb/projects/55/boards/8/notes/42/view'
    const anchor = fact(1, '/ta/projects/77/boards/9/notes/42/view', OWNER)
    const probe = fact(20, two, PROBER)
    const s = factPathSwap(
      [anchor, fact(10, two, OWNER, 404), probe],
      anchor,
      probe,
      '42',
      'read',
      PORTS,
      null,
    )
    assert.equal(kindOf(s), 'swap_multi_parent')
    const adj = '/tb/projects/77/memos/42/view'
    assert.equal(kindOf(judge([fact(10, adj, OWNER, 404)], adj)), 'swap_slot_class_mismatch')
  })
  it('TP write / delete: an anonymous refusal of the probe target controls a mutation swap (its own static action)', () => {
    const action = '/tb/projects/55/notes/42/delete'
    const anon = fact(10, action, null, 403, 'POST')
    assert.equal(kindOf(judge([anon], action, 'delete')), 'equivalent')
    assert.equal(kindOf(judge([anon], action, 'write')), 'equivalent')
    assert.equal(kindOf(judge([], action, 'delete')), 'swap_no_boundary_denial')
    // a read never names another action
    assert.equal(kindOf(judge([fact(10, action, OWNER, 404)], action)), 'swap_shape')
  })
  it('TP in place: an exact-target read needs a named third tenant refused it after the mint', () => {
    const at = '/records/42/edit'
    const mint = fact(0, at, OWNER, 200, 'POST')
    const anchor = fact(1, at, OWNER)
    const probe = fact(20, at, PROBER)
    const run = (extra: readonly Fact[]) =>
      kindOf(
        factPathSwap([mint, anchor, ...extra, probe], anchor, probe, '42', 'read', PORTS, mint),
      )
    assert.equal(run([fact(10, at, THIRD, 404)]), 'equivalent')
    assert.equal(run([]), 'swap_no_boundary_denial')
    // a third-tenant refusal before the mint never speaks for the written object
    assert.equal(run([{ ...fact(10, at, THIRD, 404), seq: -1 }]), 'swap_no_boundary_denial')
    assert.equal(run([fact(10, at, THIRD, 404), fact(11, at, THIRD, 200)]), 'swap_public_target')
  })
  it('G5 TP: an exact-target read on a path spelling the owner tenant is never its own membership witness', () => {
    const at = '/ta/c7/review/1/view'
    const mint = fact(0, at, OWNER)
    const anchor = fact(1, at, OWNER)
    const probe = fact(20, at, PROBER)
    const run = (extra: readonly Fact[]) =>
      kindOf(factPathSwap([mint, anchor, ...extra, probe], anchor, probe, '1', 'read', PORTS, mint))
    assert.equal(run([fact(10, at, THIRD, 404)]), 'equivalent')
    // Clean twin: ANOTHER prober exchange served on an owner-tenant path is still membership.
    const joined = fact(5, '/ta/c7/review', PROBER, 200)
    assert.equal(run([joined, fact(10, at, THIRD, 404)]), 'swap_prober_membership')
  })
  it('G7: the pk is matched as one whole segment, never a substring of a tenant / container slug', () => {
    const anchor = fact(1, '/ta/c1/review/1/view', OWNER)
    const probe = fact(20, '/tb/c21/review/1/view', PROBER)
    const s = factPathSwap(
      [anchor, fact(10, probe.pathAndQuery, OWNER, 404), probe],
      anchor,
      probe,
      '1',
      'read',
      PORTS,
      null,
    )
    assert.equal(kindOf(s), 'equivalent')
    assert.ok(s.kind === 'equivalent' && s.idIdx === 3)
  })
  it('G6: an exact-target swap keys sightings on the owner object path; any other swap on the bare pk', () => {
    const own = fact(1, '/ta/c7/review/1/view', OWNER)
    assert.equal(swapSightKey(own, fact(20, own.pathAndQuery, PROBER), '1'), 'ta/c7/review/1')
    assert.equal(swapSightKey(own, fact(20, '/tb/c8/review/1/view', PROBER), '1'), '1')
    // a pk named twice, or a query on the target, keeps the bare pk (fail closed: the wider veto)
    const twice = fact(1, '/ta/1/review/1/view', OWNER)
    assert.equal(swapSightKey(twice, twice, '1'), '1')
    const q = fact(1, '/ta/c7/review/1/view?x=1', OWNER)
    assert.equal(swapSightKey(q, q, '1'), '1')
  })
})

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
  return evaluateTenancyCanary({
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
  it('TP: a cross-tenant tenant_ref + denied parent swap of the owner page confirms', () => {
    const v = prgRead(PROBE)
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
  })
  it('clean twin (a): a public / shared container route (a third tenant served the probe target) never binds', () => {
    const served: Spec = { id: 'third', seq: 11, who: C, path: PROBE, body: page('shared') }
    const v = prgRead(PROBE, [deny(), served])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, UNBOUND)
    const none = prgRead(PROBE, [])
    assert.equal(none.confirmed, false)
    assert.equal(none.rejectedBy, UNBOUND)
  })
  it('clean twin (b): an unrelated id class swapped at the parent slot never binds', () => {
    const v = prgRead('/dsjb/projects/beta/notes/42/view')
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, UNBOUND)
  })
  it('clean twin (c): an alias prefix mixed with a slot swap never binds', () => {
    const v = prgRead('/app/dsjb/projects/55/notes/42/view')
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, UNBOUND)
  })
  it('clean twin (d): a prober member of the owner tenant never binds', () => {
    const member: Spec = { id: 'member', seq: 5, who: B, path: '/dsja/projects', body: page('x') }
    const v = prgRead(PROBE, [deny(), member])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, UNBOUND)
  })
  it('G6 TP: the prober creating its own child 42 under its own container is no reissue of the owner id', () => {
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
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
    // Clean twin: a reissue of the owner's exact object path still vetoes the PRG mint.
    const same: Spec = { ...own, path: '/dsja/projects/77/notes/new', headers: { location: LOC } }
    assert.equal(prgRead(PROBE, [same, deny()]).confirmed, false)
  })
  it('clean twin: a same-tenant peer parent swap is no witnessed slot and never binds', () => {
    // G15: an equal-tier `member` peer under `peerIsolation` passes admission, so the PRG peer guard itself refuses.
    const peer: Who = { persona: 'member_p', tenant: 'dsja' }
    const v = prgRead('/dsja/projects/55/notes/42/view', [deny(VIEW, peer)], peer, true)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, UNBOUND, v.reason)
  })
})

// ---- Part 3 (G4): a host-planted, read-anchored HTML row binds only through the exact-target swap ----
describe('DJ6 G4 planted HTML row read (strict 0 FP)', () => {
  const AT = '/dsja/c7/review/1/view'
  const seed = ex({ id: 'seed', seq: 1, who: A, path: AT, body: page(MARKER), fp: 'fp-a1' })
  const ownerKey = buildOracleFactGraph([seed]).exchanges[0]!.canonicalActor!
  const custody = (holders: readonly string[], plaintext = MARKER) => ({
    entries: [
      {
        observation: {
          kind: 'planted_row_custody' as const,
          holders,
          row: sealPlantedRow(plaintext, {
            table: 'reviews',
            pkCol: 'id',
            markerCol: 'body',
            pk: '1',
            fkParents: [
              {
                fkCol: 'container_id',
                parentTable: 'containers',
                parentPkCol: 'id',
                parentPk: '7',
              },
            ],
            ownerFkWalk: 'owned',
          }),
          readback: 'seed',
        },
        anchor: { exchangeId: 'seed', sentOrder: 1, doneOrder: 2 },
      },
    ],
    refusals: [],
    principals: [],
  })
  function plantedRead(controls: readonly Spec[], ledger = custody([ownerKey])) {
    const probe = ex({ id: 'prb', seq: 20, who: B, path: AT, body: page(MARKER) })
    const anon = ex({
      id: 'anon',
      seq: 21,
      who: null,
      path: AT,
      status: 302,
      headers: { location: '/login' },
    })
    return evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: MARKER,
      hostMintLedger: [
        {
          canary: MARKER,
          ownerPersona: A.persona,
          ownerTenant: A.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'seed',
          plantedRow: { table: 'reviews', pk: '1' },
        },
      ],
      bindingLedger: ledger,
      victimSetupExchange: seed,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [seed, ...controls.map(ex), anon],
    })
  }
  const third = (seq = 10): Spec => ({
    id: 'third',
    seq,
    who: C,
    path: AT,
    status: 404,
    body: page('Not found'),
  })
  it('TP: a third tenant refused the exact target after the plant; the prober reads the owner page', () => {
    const v = plantedRead([third()])
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
  })
  it("G6 TP: the prober's own same-pk child under its own container is no sighting of the owner object", () => {
    const mine = '/dsjb/c8/review/1/view'
    const own: Spec = {
      id: 'own',
      seq: 5,
      who: B,
      path: mine,
      body: page(`<a href="${mine}">Review 1</a>`),
    }
    const v = plantedRead([own, third()])
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
  })
  it('clean twin: no third-tenant refusal of the exact target never binds', () => {
    const v = plantedRead([])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, UNBOUND)
  })
  it('clean twin: no host-attested custody (owner not a holder, or another plaintext) never binds', () => {
    assert.equal(plantedRead([third()], custody(['someone-else'])).rejectedBy, UNBOUND)
    assert.equal(plantedRead([third()], custody([ownerKey], 'kovo_tc_other')).rejectedBy, UNBOUND)
  })
  it('clean twin: the prober sighted the owner exact object path before the probe never binds', () => {
    const leak: Spec = {
      id: 'leak',
      seq: 5,
      who: B,
      path: '/dsjb/inbox',
      body: page(`<a href="${AT}">x</a>`),
    }
    assert.equal(plantedRead([leak, third()]).confirmed, false)
  })
})
