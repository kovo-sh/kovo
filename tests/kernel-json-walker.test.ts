// @kernel
/**
 * Deep Audit R2 L02 P0-2 / P1-4: kernel JSON walks are bounded only by the registered
 * `WITNESS_RESPONSE_MAX_JSON_LEAVES` node budget (and `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`), never by ad-hoc
 * 32-element / 128-key / depth-4 micro-caps, and a truncated walk never proves absence.
 *
 *  1. `walkJsonBounded`: visits past element 32 / depth 4, reports `budget_exhausted` on either ceiling.
 *  2. `isReadOnlyDirectoryOrMetadataImpact` (P0-2): substantive content past element 32 or depth 4 is NOT
 *     directory-only (TP confirms end to end); a clean >32-item directory still rejects; an over-budget
 *     catalog-only response stays directory-only (veto fails closed, R3-05) and its composite rejects.
 *  3. Victim-setup IDOR prior-visibility guard (P1-4): an attacker-visible value at index 40 of a prior read
 *     MUST reject (clean-twin FP); the clean twin without it confirms; an over-budget prior read fails closed;
 *     a victim value at index 40 of the terminal read confirms (TP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { isReadOnlyDirectoryOrMetadataImpact } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { flattenJson, flattenJsonPathExact } from '../src/server/proof-kernel/reflection.ts'
import { hasSubstantiveJson } from '../src/server/kernel/fact-graph/predicates.ts'
import { findNumericField } from '../src/server/kernel/support/hydrate-2.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  leafVisitor,
  walkJsonBounded,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../src/server/run-safety-budgets.ts'
import { citedSteps } from './helpers/webhook-delivery-readback.ts'

const EDGE = 'https://edge.example.test'
const SIGNING_KEY = 'da2-k3-kernel-json-walker-test-signing-key-0123456789'
const META = { id: 'doc_55120', title: 'Roadmap', folder: 'planning' }
const nest = (depth: number, leaf: Record<string, unknown>): Record<string, unknown> =>
  depth <= 0 ? leaf : { metadata: nest(depth - 1, leaf) }

// ============================================================================
// 1. walkJsonBounded
// ============================================================================

test('@kernel DA2-K3 walkJsonBounded: kernel-local ceilings equal the registered run-safety budgets (no drift)', () => {
  assert.equal(KERNEL_JSON_WALK_MAX_NODES, WITNESS_RESPONSE_MAX_JSON_LEAVES)
  assert.equal(KERNEL_JSON_WALK_MAX_DEPTH, VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
})

test('@kernel DA2-K3 walkJsonBounded: walks past element 32 and depth 4, completes within budget', () => {
  const seen: string[] = []
  const items = Array.from({ length: 64 }, (_, i) => ({ v: `item-${i}` }))
  const walk = walkJsonBounded(
    { items, deep: nest(8, { v: 'deep-leaf' }) },
    leafVisitor(v => void seen.push(String(v))),
  )
  assert.equal(walk.kind, 'complete')
  assert.ok(seen.includes('item-40') && seen.includes('item-63'), 'elements past 32 are visited')
  assert.ok(seen.includes('deep-leaf'), 'leaves past depth 4 are visited')
})

test('@kernel DA2-K3 walkJsonBounded: node budget and depth ceiling report budget_exhausted (never complete)', () => {
  const big = Array.from({ length: WITNESS_RESPONSE_MAX_JSON_LEAVES + 1 }, (_, i) => i)
  const nodes = walkJsonBounded(
    big,
    leafVisitor(() => undefined),
  )
  assert.equal(nodes.kind, 'budget_exhausted')
  assert.equal(nodes.kind === 'budget_exhausted' && nodes.ceiling, 'nodes')
  assert.equal(nodes.nodesVisited, WITNESS_RESPONSE_MAX_JSON_LEAVES)
  const deep = walkJsonBounded(
    nest(VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 1, { v: 1 }),
    leafVisitor(() => undefined),
  )
  assert.equal(deep.kind === 'budget_exhausted' && deep.ceiling, 'depth')
  const fits = walkJsonBounded(
    nest(VERIFY_PAYLOAD_MAX_LEAF_DEPTH - 1, { v: 1 }),
    leafVisitor(() => undefined),
  )
  assert.equal(fits.kind, 'complete')
  const halted = walkJsonBounded(
    { a: 1, b: big },
    leafVisitor(() => undefined, { onEntry: () => 'halt' }),
  )
  assert.equal(halted.kind, 'complete', 'a visitor halt is a reached verdict, not truncation')
})

// ============================================================================
// 2. isReadOnlyDirectoryOrMetadataImpact (P0-2)
// ============================================================================

const actor = (handle: string): ImpactStep['actor'] => ({
  handle,
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
})
const MEMBER_A = actor('member_a'),
  HELPER_A = actor('helper_a')

function signed(
  exchangeId: string,
  s: Omit<ImpactStep, 'id' | 'route' | 'body'>,
  seq: number,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id: exchangeId,
    ...s,
    route: s.pathAndQuery!.split('?')[0]!,
    body: JSON.stringify(s.json),
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: EDGE,
    step,
    seq,
    timestampMs: 1_000 + seq * 100,
    cleanSession: true,
    actorPersona: s.actor.handle,
    actorRoleLabel: 'member (tenant-a)',
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}
const DOC_PATH = '/api/v1/docs/doc_55120'
const term = (json: unknown, path = DOC_PATH) =>
  signed(
    't',
    { arm: 'probe', method: 'GET', status: 200, pathAndQuery: path, json, actor: MEMBER_A },
    1,
  )
const listing = (n: number, at: number | null, extra: Record<string, unknown>) =>
  Array.from({ length: n }, (_, i) => ({ ...META, id: `doc_${i}`, ...(i === at ? extra : {}) }))
const PRIVATE = { content: 'Unreleased roadmap draft for the next planning cycle.' }

test('@kernel DA2-K3 directory-only: substantive content past element 32 / depth 4 is not directory-only; clean twins still are', () => {
  assert.equal(
    isReadOnlyDirectoryOrMetadataImpact(term({ docs: listing(40, 35, PRIVATE) })),
    false,
    'content at element 35',
  )
  assert.equal(
    isReadOnlyDirectoryOrMetadataImpact(term(listing(40, 39, PRIVATE), '/v1/members')),
    false,
    'top-level array element 39',
  )
  assert.equal(
    isReadOnlyDirectoryOrMetadataImpact(term({ doc: nest(6, PRIVATE) })),
    false,
    'content at depth 7',
  )
  const wideRows = listing(32, null, { name: 'Atlas', slug: 'atlas', status: 'active' })
  assert.equal(
    isReadOnlyDirectoryOrMetadataImpact(term({ docs: wideRows, ...PRIVATE })),
    false,
    'content after 128+ visited keys',
  )
  // Clean twins: fully catalog-only listings longer than 32 elements remain directory-only.
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term({ docs: listing(40, null, {}) })), true)
  assert.equal(
    isReadOnlyDirectoryOrMetadataImpact(term(listing(40, null, {}), '/v1/members')),
    true,
  )
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term({ doc: nest(6, META) })), true)
})

test('@kernel DA2-K3 directory-only: an over-budget catalog-only response stays directory-only (veto fails closed)', () => {
  const huge = listing(Math.ceil(WITNESS_RESPONSE_MAX_JSON_LEAVES / 3) + 8, null, {})
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term({ docs: huge })), true)
  assert.equal(
    isReadOnlyDirectoryOrMetadataImpact(
      term({ doc: nest(VERIFY_PAYLOAD_MAX_LEAF_DEPTH + 2, META) }),
    ),
    true,
  )
  // Non-catalog content inside the visited prefix still clears the veto.
  assert.equal(
    isReadOnlyDirectoryOrMetadataImpact(term({ docs: [listing(1, 0, PRIVATE)[0], ...huge] })),
    false,
  )
})

function bacChain(json: unknown) {
  const create = signed(
    'setup_create',
    {
      arm: 'control',
      method: 'POST',
      status: 201,
      pathAndQuery: '/api/v1/docs',
      json: { id: 'doc_55120', tenantId: 'tenant-a', status: 'draft' },
      requestJson: { title: 'Roadmap' },
      actor: HELPER_A,
    },
    1,
  )
  const ctl = signed(
    'ctl',
    {
      arm: 'control',
      method: 'GET',
      status: 403,
      pathAndQuery: DOC_PATH,
      json: { error: 'forbidden' },
      actor: MEMBER_A,
    },
    2,
  )
  const prb = signed(
    'prb',
    { arm: 'probe', method: 'GET', status: 200, pathAndQuery: DOC_PATH, json, actor: MEMBER_A },
    3,
  )
  const receipt: CompositeProofReceipt = {
    chainId: 'DA2-K3-bac',
    terminalVulnClass: 'broken_access_control',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: EDGE, method: 'GET', pathAndQuery: DOC_PATH },
        exchangeIds: ['setup_create', 'prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'member_a read documents created by helper_a after a same-route 403 control.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'prb',
      summary: 'member_a read documents created by helper_a.',
      claimedImpact: 'member_a read documents created by helper_a.',
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: [create, ctl, prb] },
    { signingKey: SIGNING_KEY },
  )
}

test('@kernel DA2-K3 verifyCompositeReceipt: >32-item disclosure confirms (TP); clean >32-item directory rejects at terminal_impact', () => {
  const tp = bacChain({ docs: listing(40, 35, PRIVATE) })
  assert.equal(tp.confirmed, true, `content at element 35 must confirm: ${tp.reason}`)
  const hugeClean = bacChain({
    docs: listing(Math.ceil(WITNESS_RESPONSE_MAX_JSON_LEAVES / 3) + 8, null, {}),
  })
  assert.equal(
    hugeClean.confirmed,
    false,
    'R3-05: over-budget clean directory listing must not confirm',
  )
  const clean = bacChain({ docs: listing(40, null, {}) })
  assert.equal(clean.confirmed, false, 'clean 40-item directory listing must not confirm')
  assert.equal(
    clean.failedStage,
    'terminal_impact',
    `expected terminal_impact, got ${clean.failedStage}: ${clean.reason}`,
  )
})

// ============================================================================
// 3. Victim-setup IDOR prior-visibility guard (P1-4)
// ============================================================================

const ORIGIN = 'https://app.example.test'
function entry(
  exchangeId: string,
  o: {
    arm: ImpactStep['arm']
    method: string
    pathAndQuery: string
    status: number
    timestampMs: number
    actorPersona: 'user_a' | 'user_b' | null
    json: unknown
  },
): HostTranscriptEntry {
  const actorHandle = o.actorPersona
  const tenant =
    actorHandle === 'user_a' ? 'tenant_a' : actorHandle === 'user_b' ? 'tenant_b' : null
  const step: ImpactStep = {
    id: exchangeId,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pathAndQuery.split('?')[0]!,
    pathAndQuery: o.pathAndQuery,
    actor: {
      handle: actorHandle,
      role: actorHandle ? 'member' : null,
      tenant,
      auth: actorHandle ? 'bearer' : 'unknown',
      sameSite: null,
    },
    json: o.json,
    body: JSON.stringify(o.json),
    requestHeaders: actorHandle ? { authorization: `Bearer tok-${actorHandle}` } : {},
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs: o.timestampMs,
    seq: o.timestampMs,
    actorPersona: actorHandle,
    actorRoleLabel: actorHandle ? `member (${tenant})` : null,
    ...(tenant !== null ? { actorTenant: tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const PROBE_PATH = '/api/notes?id=note_a9c4e7'
const idorReceipt = (): CompositeProofReceipt => ({
  chainId: 'DA2-K3-vsi',
  terminalVulnClass: 'idor',
  hops: [
    {
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes' },
      exchangeIds: ['ex_setup'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Victim creates fresh private resource.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
    {
      hopId: 'hop_2',
      surface: 'http',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: PROBE_PATH },
      exchangeIds: ['ex_probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Attacker accesses victim private resource across accounts.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
  ],
  causalEdges: [
    {
      kind: 'value_binding',
      fromHopId: 'hop_1',
      toHopId: 'hop_2',
      valueDigest: sha256Hex('note_a9c4e7'),
      sourceExchangeId: 'ex_setup',
      targetExchangeId: 'ex_probe',
    },
  ],
  terminalImpact: {
    terminalHopId: 'hop_2',
    terminalExchangeId: 'ex_probe',
    claimedImpact:
      'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
    summary:
      'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
    preChainControlExchangeIds: ['ex_ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
})

const setup = entry('ex_setup', {
  arm: 'setup',
  method: 'POST',
  pathAndQuery: '/api/notes',
  status: 201,
  timestampMs: 1000,
  actorPersona: 'user_a',
  json: { id: 'note_a9c4e7', title: 'Quarterly plan', content: 'Secret medical record' },
})
const ctrl = entry('ex_ctrl', {
  arm: 'control',
  method: 'GET',
  pathAndQuery: PROBE_PATH,
  status: 403,
  timestampMs: 1500,
  actorPersona: 'user_b',
  json: { error: 'forbidden' },
})
const probe = (json: unknown) =>
  entry('ex_probe', {
    arm: 'probe',
    method: 'GET',
    pathAndQuery: PROBE_PATH,
    status: 200,
    timestampMs: 2000,
    actorPersona: 'user_b',
    json,
  })
const priorRead = (json: unknown) =>
  entry('ex_att_pre', {
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/api/templates',
    status: 200,
    timestampMs: 900,
    actorPersona: 'user_b',
    json,
  })
const templates = (n: number, at: number | null) =>
  Array.from({ length: n }, (_, i) => ({
    name: i === at ? 'Secret medical record' : `template body ${i}`,
  }))
const verifyIdor = (entries: HostTranscriptEntry[]) => {
  const transcript = { entries }
  return verifyCompositeReceipt(idorReceipt(), transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}
const ownNote = { id: 'note_b0001', title: 'My groceries', content: 'Secret medical record' }

test('@kernel DA2-K3 victim-setup IDOR: prior-attacker-visible value at index 40 MUST reject (clean-twin FP)', () => {
  const res = verifyIdor([priorRead({ templates: templates(48, 40) }), setup, ctrl, probe(ownNote)])
  assert.equal(
    res.confirmed,
    false,
    'value already visible to the attacker at element 40 must reject',
  )
  assert.ok(
    res.reason.includes('owner_planted_content_not_served'),
    `expected victim_data_unproven, got: ${res.reason}`,
  )
})

test('@kernel DA2-K3 victim-setup IDOR: clean twin without the prior value confirms; over-budget prior read fails closed', () => {
  const clean = verifyIdor([
    priorRead({ templates: templates(48, null) }),
    setup,
    ctrl,
    probe(ownNote),
  ])
  assert.equal(
    clean.confirmed,
    true,
    `clean twin (value never previously visible) must confirm: ${clean.reason}`,
  )
  const huge = verifyIdor([
    priorRead({ templates: templates(WITNESS_RESPONSE_MAX_JSON_LEAVES, null) }),
    setup,
    ctrl,
    probe(ownNote),
  ])
  assert.equal(huge.confirmed, false, 'a truncated prior read never proves the victim value unseen')
  // c60-fdef1e36c6: the exhausted prior walk now vetoes the setup candidate itself (bound id not provably absent).
  assert.match(huge.reason, /Attacker-origin violation on "hop_1" \("ex_setup"\)/)
})

test('@kernel DA2-K3 victim-setup IDOR: victim value at index 40 of the terminal read confirms (TP past element 32)', () => {
  const rows = Array.from({ length: 48 }, (_, i) =>
    i === 40
      ? { id: 'note_a9c4e7', content: 'Secret medical record' }
      : { id: `row_${i}`, content: `public row ${i}` },
  )
  const res = verifyIdor([setup, ctrl, probe({ rows })])
  assert.equal(res.confirmed, true, `victim content at element 40 must confirm: ${res.reason}`)
})

// HEURISTIC-PURGE-WAVE-4 (S7-N19 / S7-028): the retired private walk cages (depth 4..8, 16..64 items, 256 leaves) now
// ride the registered budget: a leaf at depth 5+ or array item 17+ is seen, and a walk past a ceiling fails closed.
const nestIn = (levels: number, leaf: unknown): unknown =>
  levels === 0 ? leaf : { n: nestIn(levels - 1, leaf) }
const pastCeiling = (leaf: unknown): unknown => nestIn(KERNEL_JSON_WALK_MAX_DEPTH + 2, leaf)

test('@kernel W4 flattenJson sees depth 7 / item 17; path-exact reads exhausted past a ceiling or on a path collision', () => {
  const items = Array.from({ length: 20 }, (_, i) => ({ id: `row_${i}` }))
  const flat = flattenJson({ items, deep: nestIn(7, 'leaf-at-depth-8') })
  assert.equal(flat.get('items[16].id'), 'row_16')
  assert.equal(flat.get(`deep${'.n'.repeat(7)}`), 'leaf-at-depth-8')
  assert.equal(flattenJsonPathExact({ items }).kind, 'path_exact')
  assert.equal(flattenJsonPathExact(pastCeiling('x')).kind, 'exhausted')
  assert.equal(flattenJsonPathExact({ 'a.b': 1, a: { b: 2 } }).kind, 'exhausted')
})

test('@kernel W4 hasSubstantiveJson: deep / item-33 data is substantive; denial-only or past-ceiling data is not', () => {
  const rows = Array.from({ length: 40 }, (_, i) =>
    i === 32 ? { body: 'private note' } : { status: 'x' },
  )
  assert.equal(hasSubstantiveJson({ rows }), true)
  assert.equal(hasSubstantiveJson(nestIn(7, { body: 'private note' })), true)
  assert.equal(hasSubstantiveJson(nestIn(7, { ok: false, body: 'private note' })), false)
  assert.equal(hasSubstantiveJson({ rows: [{ status: 'x' }, 'forbidden'] }), false)
  assert.equal(hasSubstantiveJson(pastCeiling({ body: 'private note' })), false)
})

test('@kernel W4 findNumericField: breadth-first past depth 4 / item 32; a value past the walk budget yields nothing', () => {
  assert.equal(findNumericField(nestIn(6, { total: 42 }), ['total']), 42)
  assert.equal(findNumericField({ rows: [...Array(40).fill({}), { total: 7 }] }, ['total']), 7)
  assert.equal(
    findNumericField({ a: { b: { total: 9 } }, total: 3 }, ['total']),
    3,
    'shallowest field wins',
  )
  assert.equal(findNumericField({ total: 3, deep: pastCeiling(1) }, ['total']), undefined)
})

test('@kernel W4 webhookReadbackBound: a delivery past the walk budget never binds; within it, depth 6 still binds', () => {
  const at = (o: Partial<ImpactStep>): ImpactStep => ({
    id: 's',
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/api/deliveries',
    status: 200,
    actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
    origin: 'https://hooks.acme.test',
    requestHeaders: {}, // recorded and empty: an unrecorded plane never binds a readback
    ...o,
  })
  const evt = 'evt_7Qm2xK9p'
  const steps = [
    at({
      id: 'ctl',
      method: 'POST',
      pathAndQuery: '/webhooks/settlement',
      status: 401,
      startedAt: 20,
      endedAt: 30,
    }),
    at({ id: 'base', startedAt: 50, endedAt: 60, json: { data: [] } }),
    at({
      id: 'prb',
      arm: 'probe',
      method: 'POST',
      pathAndQuery: '/webhooks/settlement',
      startedAt: 100,
      endedAt: 110,
    }),
    at({
      id: 'rb',
      startedAt: 200,
      endedAt: 210,
      json: { data: [{ id: evt, reference: 'invoice-77-settled' }] },
    }),
  ]
  const delivery = { event_id: evt, reference: 'invoice-77-settled' }
  assert.equal(webhookReadbackBound(citedSteps(steps), 0, 2, nestIn(6, delivery)), true)
  assert.equal(
    webhookReadbackBound(citedSteps(steps), 0, 2, { ...delivery, pad: pastCeiling('x') }),
    false,
  )
})
