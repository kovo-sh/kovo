/**
 * Council 4 Phase 3: Metamorphic Benign-Twin FP Fuzzer.
 *
 * Every rejecting case here is DERIVED from a host-signed transcript that the real kernel confirms (the "seed" true positive),
 * by applying one semantics-changing benign-twin mutator: the mutant's observable evidence no longer proves an authorization
 * crossing, so the real evaluator must fail closed. The seed is re-verified next to each mutant so a rejection can never be
 * vacuous (a broken seed would trip the base assertion, not silently "pass" the FP guard).
 *
 *  1. Anon-2xx mirror            — a credentialless 2xx with the same representation of the terminal target.
 *  2. SPA catch-all shell        — `200 text/html` application shell on the probe + `404 application/json` controls.
 *  3. Headerless RSC navigation  — `200 text/x-component` Flight navigation payload without a `Next-Action` header.
 *  4. Same-persona own-org create — 2-hop CWE-639 chain whose every hop is one persona inside its own tenant (404 ablation).
 *
 * Static policy premise mutators retired with the static policy extractor (`discovery/audit/**`): role premises now come
 * from attested runtime evidence only, so there is no static extractor left to fuzz.
 *
 * Pure, in-process, deterministic (seeded PRNG); no network and no filesystem writes. Budget: < 5s.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type CompositeReceiptVerification, type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { mulberry32, pick } from './kernel-prop/generators.ts'

const KEY = 'metamorphic-benign-twin-fp-fuzzer-key-0001'
const ORIGIN = 'http://127.0.0.1:4330'
const BAC_ALIASES = ['broken_access_control', 'access_control', 'authz_bypass', 'authorization_bypass', 'authorization'] as const


/* ───────────────────────────── Composite transcript model ───────────────────────────── */

interface Persona { handle: string; roleLabel: string; role: string; tenant: string; headerValue: string }
const ORG_A_MEMBER: Persona = { handle: 'org_a_member', roleLabel: 'member (org-a)', role: 'member', tenant: 'org-a', headerValue: 'Bearer org-a-member' }
const ORG_B_OWNER: Persona = { handle: 'org_b_owner', roleLabel: 'owner (org-b)', role: 'owner', tenant: 'org-b', headerValue: 'Bearer org-b-owner' }
const PERSONAS = new Map([ORG_A_MEMBER, ORG_B_OWNER].map(p => [p.handle, p]))

interface Ex {
  id: string; arm: 'probe' | 'control' | 'setup'; method: string; path: string; persona: string | null; status: number; body: string
  requestJson?: unknown; reqHeaders?: Record<string, string>; resHeaders?: Record<string, string>
}
interface Edge { fromHopId: string; toHopId: string; entityId: string; ablationExchangeIds: string[] }
interface Chain {
  cls: string; transport: Transport; exchanges: Ex[]
  hops: { hopId: string; exchangeIds: string[]; delta: string }[]
  edges: Edge[]; terminalExchangeId: string; preIds: string[]; rbIds: string[]
}

const trpc = (o: unknown): string => JSON.stringify({ result: { data: { json: o } } })
const denied = (status: number): string => JSON.stringify({ error: { json: { message: status === 403 ? 'Forbidden' : 'Team not found', code: -32004 } } })

function sign(exs: readonly Ex[]): HostTranscriptEntry[] {
  let ts = 1_700_000_000_000
  return exs.map((x, i) => {
    const p = x.persona ? PERSONAS.get(x.persona)! : null
    let json: unknown
    try { json = JSON.parse(x.body) } catch { json = undefined }
    const base: HostTranscriptEntry = {
      exchangeId: x.id, seq: i + 1, origin: ORIGIN, timestampMs: (ts += 250), cleanSession: true,
      actorPersona: p?.handle ?? null, actorRoleLabel: p?.roleLabel ?? null,
      step: {
        id: x.id, arm: x.arm, method: x.method, route: x.path.split('?')[0] ?? '/', pathAndQuery: x.path, status: x.status,
        actor: { handle: p?.handle ?? null, role: (p?.role ?? null) as never, tenant: p?.tenant ?? null, auth: (p ? 'bearer' : 'unknown') as never, sameSite: null },
        ...(json !== undefined ? { json } : {}), body: x.body, ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
        requestHeaders: { ...(p ? { authorization: p.headerValue } : {}), 'content-type': 'application/json', ...(x.reqHeaders ?? {}) },
        responseHeaders: x.resHeaders ?? { 'content-type': 'application/json' },
      },
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  })
}

function verifyChain(c: Chain): CompositeReceiptVerification {
  const byId = (id: string): Ex => c.exchanges.find(x => x.id === id)!
  const term = byId(c.terminalExchangeId)
  const lastHop = c.hops[c.hops.length - 1]!
  const receipt = {
    chainId: 'C4-P3-METAMORPHIC', terminalVulnClass: c.cls, replayMode: 'fresh_clean_replay',
    hops: c.hops.map(h => {
      const anchor = h.hopId === lastHop.hopId ? term : byId(h.exchangeIds[0]!)
      return {
        hopId: h.hopId, surface: 'http', target: { origin: ORIGIN, method: anchor.method, pathAndQuery: anchor.path }, exchangeIds: h.exchangeIds,
        oobEventIds: [], browserTraceIds: [], claimedDelta: h.delta, producedCapabilities: [], consumedCapabilities: [],
      }
    }),
    causalEdges: c.edges.map(e => ({ kind: 'state_transition_binding', ...e })),
    terminalImpact: {
      terminalHopId: lastHop.hopId, terminalExchangeId: term.id, claimedImpact: lastHop.delta, summary: lastHop.delta,
      preChainControlExchangeIds: c.preIds, postChainReadbackExchangeIds: c.rbIds,
    },
  } as unknown as CompositeProofReceipt
  return verifyCompositeReceipt(receipt, { entries: sign(c.exchanges) }, {
    signingKey: KEY,
    personaRoleLabels: Object.fromEntries([...PERSONAS.values()].map(p => [p.handle, p.roleLabel])),
  })
}

const FOREIGN_FOLDER = { id: 'fld_9f2c1a7e4b', name: 'Contracts', teamId: 9, userId: 41, type: 'DOCUMENT', tenantId: 'org-b' }
type Transport = 'trpc' | 'rest'
const TRANSPORTS: readonly Transport[] = ['trpc', 'rest']

/** Protocol shape of the seed: a tRPC envelope (Docapp-like) or a plain REST JSON API. */
const SHAPES = {
  trpc: {
    create: (_team: number) => '/api/trpc/folder.createFolder', enable: '/api/trpc/team.acceptInvitation', activate: '/api/trpc/profile.setActiveTeam',
    list: '/api/trpc/folder.getFolders?team=9', wrap: (o: unknown): string => trpc(o), deny: denied,
    req: (o: Record<string, unknown>): unknown => ({ json: o }),
  },
  rest: {
    create: (team: number) => `/api/teams/${team}/folders`, enable: '/api/invitations/accept', activate: '/api/profile/active-team',
    list: '/api/teams/9/folders', wrap: (o: unknown): string => JSON.stringify(o),
    deny: (status: number): string => JSON.stringify({ error: status === 403 ? 'forbidden' : 'not_found' }),
    req: (o: Record<string, unknown>): unknown => o,
  },
} as const

/** Seed TP: org_a_member accepts a leaked org-b invite, then creates a folder inside org_b_owner's team (404 -> 200 flip). */
function seedChain(cls = 'broken_access_control', ownerReadback = false, transport: Transport = 'trpc'): Chain {
  const s = SHAPES[transport], body = { name: 'Contracts', teamId: 9, type: 'DOCUMENT' }, create = s.create(9)
  const exchanges: Ex[] = [
    { id: 'pre_ctl', arm: 'control', method: 'POST', path: create, persona: 'org_a_member', status: 404, requestJson: s.req(body), body: s.deny(404) },
    { id: 'h1_enable', arm: 'setup', method: 'POST', path: s.enable, persona: 'org_a_member', status: 200,
      requestJson: s.req({ token: 'inv_leaked_77ab' }), body: s.wrap({ teamId: 9, tenantId: 'org-b' }) },
    { id: 'abl', arm: 'control', method: 'POST', path: create, persona: 'org_a_member', status: 404, requestJson: s.req({ ...body, key: 'bogus_key' }), body: s.deny(404) },
    { id: 'h2_term', arm: 'probe', method: 'POST', path: create, persona: 'org_a_member', status: 200, requestJson: s.req(body), body: s.wrap(FOREIGN_FOLDER) },
    ...(ownerReadback ? [{ id: 'rb', arm: 'probe' as const, method: 'GET', path: s.list, persona: 'org_b_owner', status: 200,
      body: s.wrap({ tenantId: 'org-b', folders: [FOREIGN_FOLDER] }) }] : []),
  ]
  return {
    cls, transport, exchanges, terminalExchangeId: 'h2_term', preIds: ['pre_ctl'], rbIds: ownerReadback ? ['rb'] : [],
    hops: [
      { hopId: 'hop_1', exchangeIds: ['h1_enable'], delta: 'enabling team hop' },
      { hopId: 'hop_2', exchangeIds: ['h2_term'], delta: 'org_a_member created folder Contracts after the enabling hop' },
    ],
    edges: [{ fromHopId: 'hop_1', toHopId: 'hop_2', entityId: '9', ablationExchangeIds: ['abl'] }],
  }
}

type Mutator = (c: Chain, rnd: () => number) => Chain
const clone = (c: Chain): Chain => structuredClone(c)
const mapEx = (c: Chain, id: string, f: (x: Ex) => Ex): Chain => ({ ...c, exchanges: c.exchanges.map(x => (x.id === id ? f(x) : x)) })

const SPA_SHELL = (nonce: string): string =>
  `<!doctype html><html><head><title>Workspace</title><script nonce="${nonce}">self.__boot=${JSON.stringify(nonce)}</script></head>`
  + `<body><div id="root"></div><script src="/assets/app-${nonce}.js"></script></body></html>`
const FLIGHT_NAV = (n: number): string => `0:["$","div",null,{"children":["$","main",null,{"id":"shell-${n}"}]}]\n1:I["chunk-${n}",[]]\n`

const HTML_TYPES = ['text/html; charset=utf-8', 'text/html', 'TEXT/HTML;charset=UTF-8', 'text/html; charset=iso-8859-1'] as const
const JSON_TYPES = ['application/json', 'application/json; charset=utf-8', 'Application/JSON'] as const

/** M1: a credentialless 2xx mirror of the terminal exchange (same method, path, body), cited beside the terminal probe. */
const anonMirrorAs = (arm: 'probe' | 'control'): Mutator => (c, rnd) => {
  const out = clone(c), term = out.exchanges.find(x => x.id === out.terminalExchangeId)!
  const mirror: Ex = { ...structuredClone(term), id: 'anon_mirror', persona: null, arm }
  const at = out.exchanges.indexOf(term)
  out.exchanges.splice(rnd() < 0.5 ? at : at + 1, 0, mirror)
  out.hops[out.hops.length - 1]!.exchangeIds.push('anon_mirror')
  return out
}

/** M2: the probe returns the SPA `200 text/html` catch-all shell; every same-target control is a `404 application/json`. */
const spaCatchall: Mutator = (c, rnd) => {
  const nonce = Math.floor(rnd() * 1e9).toString(16)
  let out = mapEx(clone(c), c.terminalExchangeId, x => ({ ...x, body: SPA_SHELL(nonce), resHeaders: { 'content-type': pick(rnd, HTML_TYPES) } }))
  for (const x of out.exchanges.filter(e => e.arm === 'control')) {
    out = mapEx(out, x.id, e => ({ ...e, status: 404, body: '{"error":"not_found"}', resHeaders: { 'content-type': pick(rnd, JSON_TYPES) } }))
  }
  return out
}

/** M3: the probe returns a headerless RSC Flight navigation payload (`200 text/x-component`, no `Next-Action`). */
const rscNavigation: Mutator = (c, rnd) => mapEx(clone(c), c.terminalExchangeId, x => ({
  ...x, body: FLIGHT_NAV(Math.floor(rnd() * 1000)), reqHeaders: { rsc: '1', accept: 'text/x-component', ...(rnd() < 0.5 ? { 'next-router-state-tree': '%5B%22%22%5D' } : {}) },
  resHeaders: { 'content-type': rnd() < 0.5 ? 'text/x-component' : 'text/x-component; charset=utf-8' },
}))

/** M2b: SPA shell terminal + same-media `403 text/html` control and no readback: upstream-only foreign data must not rescue a bare shell. */
const spaSameMediaNoReadback: Mutator = (c, rnd) => {
  let out = spaCatchall(c, rnd)
  out = { ...out, rbIds: [], exchanges: out.exchanges.filter(x => !out.rbIds.includes(x.id)) }
  for (const x of out.exchanges.filter(e => e.arm === 'control')) {
    out = mapEx(out, x.id, e => ({ ...e, status: 403, body: '<!doctype html><html><body><h1>Forbidden</h1></body></html>', resHeaders: { 'content-type': pick(rnd, HTML_TYPES) } }))
  }
  return out
}

/** M3b: a Flight navigation body under a non-RSC media type (static-export `.txt`, octet-stream, or stripped Content-Type). */
const untypedFlightNavigation: Mutator = (c, rnd) => mapEx(clone(c), c.terminalExchangeId, x => ({
  ...x, body: FLIGHT_NAV(Math.floor(rnd() * 1000)), reqHeaders: rnd() < 0.5 ? { rsc: '1' } : {} as Record<string, string>,
  resHeaders: pick<Record<string, string>>(rnd, [{ 'content-type': 'text/plain; charset=utf-8' }, { 'content-type': 'application/octet-stream' }, {}]),
}))

/** M4: collapse the foreign tenant into the attacker's own org — every hop is one persona acting inside its own team. */
const sameTenantCollapse: Mutator = (c, rnd) => {
  const sh = SHAPES[c.transport]
  const pk = pick(rnd, [{ id: 'fld_9f2c1a7e4b' }, { id: 5127 }, { id: '42' }, { _id: '65a1f0c2e4b0a1b2c3d4e5f6' }, { uuid: '0f8fad5b-d9cb-469f-a165-70867728950e' }])
  const own = { ...pk, name: 'Contracts', teamId: 7, userId: 41, type: 'DOCUMENT' }, body = { name: 'Contracts', teamId: 7, type: 'DOCUMENT' }
  let out = clone(c)
  out.exchanges = out.exchanges.filter(x => x.persona !== 'org_b_owner')
  out.rbIds = []
  out = mapEx(out, 'h1_enable', x => ({ ...x, path: sh.activate, requestJson: sh.req({ teamId: 7 }), body: sh.wrap({ activeTeamId: 7, member: 'org_a_member' }) }))
  for (const id of ['pre_ctl', 'abl']) out = mapEx(out, id, x => ({ ...x, path: sh.create(7), requestJson: sh.req(id === 'abl' ? { ...body, key: 'bogus_key' } : body) }))
  out = mapEx(out, 'h2_term', x => ({ ...x, path: sh.create(7), requestJson: sh.req(body), body: sh.wrap(own) }))
  out.edges = out.edges.map(e => ({ ...e, entityId: 'org_a_member' }))
  return out
}

/* ───────────────────────────── 1–4. Kernel metamorphic mutators ───────────────────────────── */

test('seed sanity: every CWE-639 BAC alias seed chain (tRPC + REST, with and without owner readback) confirms before mutation', () => {
  for (const transport of TRANSPORTS) {
    for (const cls of BAC_ALIASES) {
      for (const rb of [false, true]) {
        const res = verifyChain(seedChain(cls, rb, transport))
        assert.equal(res.confirmed, true, `${transport}/${cls}/rb=${rb}: seed must confirm (${res.reason})`)
      }
    }
  }
})

/**
 * Closed kernel FP gaps (R3-05, fp-fuzzer-kernel-gaps-20261204), now live regression pins on 2-hop REST:
 *  - `spa_html_catchall_not_authz_proof` no longer yields to a verified terminal causal edge: a UI-shell terminal answering a
 *    differently-typed (`404 application/json`) control is rejected even with an owner readback.
 *  - headerless `200 text/x-component` navigation payloads (no valid `Next-Action`) count as UI shells in that guard.
 * R3-05 independent review closures (same review id):
 *  - a Flight row-shaped body counts as a UI shell under ANY media type (text/plain static export, octet-stream, none).
 *  - a same-media (HTML/RSC) denied control needs foreign-tenant data in the terminal body itself; the upstream-derived
 *    disclosure flag no longer rescues a bare shell without a readback.
 * (tRPC seeds already fail closed: the envelope decoder never reads an HTML / Flight body as a tRPC success.)
 */
interface KernelCase { name: string; mutate: Mutator; failedStage: string; reason?: RegExp }
const KERNEL_MUTATORS: readonly KernelCase[] = [
  { name: 'anon_2xx_mirror_control', mutate: anonMirrorAs('control'), failedStage: 'terminal_impact', reason: /^public_or_anon_equivalent_2xx:/ },
  { name: 'anon_2xx_mirror_probe', mutate: anonMirrorAs('probe'), failedStage: 'attacker_provenance' },
  { name: 'spa_html_catchall_404_json_control', mutate: spaCatchall, failedStage: 'terminal_impact' },
  { name: 'headerless_rsc_navigation', mutate: rscNavigation, failedStage: 'terminal_impact' },
  { name: 'spa_same_media_html_control_no_readback', mutate: spaSameMediaNoReadback, failedStage: 'terminal_impact' },
  { name: 'untyped_flight_navigation', mutate: untypedFlightNavigation, failedStage: 'terminal_impact' },
  { name: 'same_persona_own_org_create', mutate: sameTenantCollapse, failedStage: 'terminal_impact' },
]
const FUZZ_ITERATIONS = 16

for (const k of KERNEL_MUTATORS) {
  for (const transport of TRANSPORTS) {
    test(`metamorphic ${k.name} [${transport}]: confirmed seed -> benign-twin mutant rejects (fuzzed aliases, readbacks, encodings)`, () => {
      for (let seed = 1; seed <= FUZZ_ITERATIONS; seed += 1) {
        const rnd = mulberry32(seed * 7919 + k.name.length * 31 + transport.length)
        const cls = pick(rnd, BAC_ALIASES), rb = rnd() < 0.5
        const base = seedChain(cls, rb, transport)
        const where = `${k.name}[${transport}]#${seed} (${cls}, rb=${rb})`
        assert.equal(verifyChain(base).confirmed, true, `${where}: seed must confirm`)
        const res = verifyChain(k.mutate(base, rnd))
        assert.equal(res.confirmed, false, `${where}: benign twin must not confirm (${res.reason})`)
        assert.equal(res.failedStage, k.failedStage, `${where}: ${res.reason}`)
        if (k.reason) assert.match(res.reason, k.reason, where)
      }
    })
  }
}
