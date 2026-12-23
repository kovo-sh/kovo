/**
 * @kernel
 * OB-R5 (3/4) sole graph authority (`support/tenancy-graph-binding.ts`): the tenancy victim-node binding enforces the k2
 * selector's FP vetoes and reads every graph code through one exhaustive role table, and the secondary-FK oracle
 * replays its FK node through the same authority (`graphNodeRefutation`), never its own graph call.
 *   - `foreign_held`: a probe on an owner-minted container whose id a non-owner exchange holds is refuted with the
 *     legacy ladder's `probe_target_object_mismatch`; the clean twin (no foreign holder) promotes the container;
 *   - `prg_unbound`: a PRG-created node whose PRG leg refuses the probe (no owner readback rendered the canary) binds
 *     nothing; the clean twin (an owner readback of the created page) binds the node; on a write the veto defers to the
 *     legacy ladder (its earlier gates, e.g. the same-object anonymous control, keep their order);
 *   - graph codes: the graph's `owner_is_probe_principal` still refutes through `graphNodeRefutation`;
 *   - end to end: both vetoed rounds reject and both clean twins confirm through `evaluateTenancyCanary`;
 *   - sole authority: no tenancy oracle calls `resolveObjectBindingGraph` itself.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { VICTIM_NODE_PORT } from '../src/server/kernel/oracles/tenancy-canary-primitives.ts'
import * as locationId from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  victimNodeBinding,
  type VictimClaimShape,
} from '../src/server/kernel/support/tenancy-graph-binding.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_3d9a1f7c5e2b48d6a0c4e8b2f6d1a957'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer obr5-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer obr5-b' }
const OUTSIDER = { persona: 'member_c', tenant: 'tenant-c', role: 'member', auth: 'Bearer obr5-c' }
type Actor = typeof OWNER | null
const CROSS_TENANT: VictimClaimShape = { isBaseline: false, unauth: false, peer: false }
const BOARD = 'brd7q2k'
const CARD = 'crd5w9m'

interface Wire {
  readonly status: number
  readonly body: unknown
  readonly html?: string
  readonly req?: string
  readonly headers?: Readonly<Record<string, string>>
}

function ex(id: string, seq: number, actor: Actor, method: string, path: string, w: Wire) {
  const text = w.html ?? JSON.stringify(w.body)
  const x: TenancyCanaryExchange = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(w.req === undefined ? {} : { requestBody: w.req }),
    status: w.status,
    responseHeaders: { ...(w.html === undefined ? JSON_HDR : HTML_HDR), ...w.headers },
    responseBody: text,
    ...(w.html === undefined ? { responseJson: w.body } : {}),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
    ...(actor ? { credentialFingerprint: `fp:${actor.persona}` } : {}),
  }
  return x
}

/** One read-mode round: `before` -> victim create `setup` -> `probe` -> `after`, with an anonymous denied control. */
function round(
  before: readonly TenancyCanaryExchange[],
  setup: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
  after: readonly TenancyCanaryExchange[],
) {
  const anon = ex('anon', 90, null, 'GET', probe.path, {
    status: 404,
    body: { detail: 'not found' },
  })
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...before, ...after, anon],
  }
  const pool = [...before, setup, probe, ...after, anon]
  const graph = buildOracleFactGraph(pool, [
    {
      value: CANARY,
      tenant: OWNER.tenant,
      persona: OWNER.persona,
      mintExchangeId: oracleFactId(setup),
      mintSeq: null,
    },
  ])
  const node = { anchor: setup, mintedFactKey: oracleFactId(setup), fallbackId: null }
  return {
    input,
    graph,
    node: {
      ...node,
      pending: pool,
      priorRun: buildOracleFactGraph([]),
      dbCreate: { kind: 'unattested' as const },
    },
  }
}

/** The canary's own port with the anchor's innermost canary record pinned to `inner` (the selector starts from it). */
const portOf = (inner: string) => ({
  anchor: {
    innermostRecord: () => inner,
    listedTarget: (_g: unknown, _i: unknown, id: string | null) => id,
    listingAudience: () => false,
  },
  alias: VICTIM_NODE_PORT.alias,
  seal: locationId,
})

const bind = (r: ReturnType<typeof round>, inner: string) =>
  victimNodeBinding(r.graph, r.input, r.node, CROSS_TENANT, portOf(inner))

// foreign_held: the owner's board, the owner's card create nested in it, the member's GET of the board.
const boardMint = ex('board', 1, OWNER, 'POST', '/api/boards', { status: 201, body: { id: BOARD } })
const cardCreate = ex('setup', 2, OWNER, 'POST', `/api/boards/${BOARD}/cards`, {
  status: 201,
  body: { id: CARD, board_id: BOARD, title: CANARY },
  req: JSON.stringify({ title: CANARY }),
})
const boardProbe = ex('prb', 3, MEMBER, 'GET', `/api/boards/${BOARD}`, {
  status: 200,
  body: { id: BOARD, card: { id: CARD, title: CANARY } },
})
/** A third tenant's listing served the board id after the probe: the board is no owner-exclusive object. */
const foreignPeek = ex('peek', 4, OUTSIDER, 'GET', '/api/boards', {
  status: 200,
  body: { boards: { first: BOARD } },
})

test('foreign_held: a probe on a container a non-owner exchange holds is refuted (legacy ladder code)', () => {
  const v = bind(round([boardMint], cardCreate, boardProbe, [foreignPeek]), CARD)
  assert.equal(v.kind, 'refuted', JSON.stringify(v))
  assert.equal(v.kind === 'refuted' && v.code, 'probe_target_object_mismatch')
  assert.match(v.kind === 'refuted' ? v.detail : '', /object-binding selector foreign_held/)
})

test('foreign_held clean twin: with no foreign holder the selector promotes the owner container', () => {
  const v = bind(round([boardMint], cardCreate, boardProbe, []), CARD)
  assert.equal(v.kind, 'bound', JSON.stringify(v))
  assert.equal(v.kind === 'bound' && v.id, BOARD)
})

// prg_unbound: the owner's server-rendered create redirects to the card page; the member GETs that page.
const prgCreate = ex('setup', 2, OWNER, 'POST', '/cards', {
  status: 303,
  body: null,
  html: '',
  req: JSON.stringify({ title: CANARY }),
  headers: { location: `/cards/${CARD}` },
})
const cardPage = `<html><body><h1>${CANARY}</h1></body></html>`
/** Two owner renders of the created page (the first sits in the PRG flash slot, the second anchors the node). */
const ownerReadbacks = [3, 4].map(seq =>
  ex(`own${seq}`, seq, OWNER, 'GET', `/cards/${CARD}`, { status: 200, body: null, html: cardPage }),
)
const pageProbe = (seq: number) =>
  ex('prb', seq, MEMBER, 'GET', `/cards/${CARD}`, {
    status: 200,
    body: null,
    html: cardPage,
  })

test('prg_unbound: a PRG-created node whose PRG leg refuses the probe binds nothing', () => {
  const v = bind(round([], prgCreate, pageProbe(3), []), CARD)
  assert.equal(v.kind, 'refuted', JSON.stringify(v))
  assert.equal(v.kind === 'refuted' && v.code, 'victim_object_binding_missing')
  assert.match(v.kind === 'refuted' ? v.detail : '', /object-binding selector prg_unbound/)
})

test('prg_unbound clean twin: an owner readback of the created page binds the PRG node', () => {
  const v = bind(round(ownerReadbacks, prgCreate, pageProbe(5), []), CARD)
  assert.equal(v.kind, 'bound', JSON.stringify(v))
  assert.equal(v.kind === 'bound' && v.id, CARD)
})

test('graph codes: a prober holding the owner persona is still refuted through the sole graph authority', () => {
  const asOwner = ex(
    'prb',
    3,
    { ...OWNER, tenant: MEMBER.tenant },
    'GET',
    `/api/boards/${BOARD}/cards/${CARD}`,
    {
      status: 200,
      body: { id: CARD, board_id: BOARD, title: CANARY },
    },
  )
  const v = bind(round([boardMint], cardCreate, asOwner, []), CARD)
  assert.equal(v.kind, 'refuted', JSON.stringify(v))
  assert.equal(v.kind === 'refuted' && v.code, 'owner_is_probe_principal')
})

test('end to end: both vetoed rounds reject and both clean twins confirm through evaluateTenancyCanary', () => {
  const fh = evaluateTenancyCanary(round([boardMint], cardCreate, boardProbe, [foreignPeek]).input)
  assert.equal(fh.confirmed, false)
  assert.match(fh.reason, /^probe_target_object_mismatch: object-binding selector foreign_held/)
  assert.equal(evaluateTenancyCanary(round([], prgCreate, pageProbe(3), []).input).confirmed, false)
  for (const twin of [
    round([boardMint], cardCreate, boardProbe, []),
    round(ownerReadbacks, prgCreate, pageProbe(5), []),
  ]) {
    const v = evaluateTenancyCanary(twin.input)
    assert.equal(v.confirmed, true, v.reason)
  }
})

test('sole authority: no tenancy oracle calls the object-binding graph itself', () => {
  const dir = new URL('../src/server/kernel/oracles/', import.meta.url)
  const callers = readdirSync(dir)
    .filter(f => f.startsWith('tenancy-') && f.endsWith('.ts'))
    .filter(f => readFileSync(new URL(f, dir), 'utf8').includes('resolveObjectBindingGraph'))
  assert.deepEqual(callers, [])
})

test('prg_unbound on a write defers to the legacy ladder (no pre-emptive refutation)', () => {
  const after = ex('after', 4, OWNER, 'GET', `/cards/${CARD}`, {
    status: 200,
    body: null,
    html: cardPage,
  })
  const write = ex('prb', 3, MEMBER, 'POST', `/cards/${CARD}`, {
    status: 303,
    body: null,
    html: '',
    req: JSON.stringify({ title: 'kovo_tc_8c2e5a1f9d4b47e3a6c0d8b2f5e1a739' }),
    headers: { location: `/cards/${CARD}` },
  })
  const r = round([], prgCreate, write, [after])
  const input: TenancyCanaryInput = {
    ...r.input,
    mode: 'write',
    mutationCanary: 'kovo_tc_8c2e5a1f9d4b47e3a6c0d8b2f5e1a739',
    afterReadExchange: after,
  }
  // The PRG leg refuses the write (no owner readback rendered the canary); the selector's veto is left to the ladder.
  const v = bind({ ...r, input }, CARD)
  assert.ok(v.kind === 'bound' || !/selector prg_unbound/.test(v.detail), JSON.stringify(v))
  assert.equal(evaluateTenancyCanary(input).confirmed, false)
})
