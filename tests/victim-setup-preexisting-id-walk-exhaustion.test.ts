/**
 * @kernel
 * c60-fdef1e36c6 (QA-799F24772 `walk-exhaustion-treated-as-absent`): the victim-setup pre-existing-id veto for a
 * value-binding `boundDigest` fails closed.
 *
 * - A prior 2xx response whose JSON walk hits the registered depth / node ceiling never proves the bound id absent:
 *   an id nested past the depth ceiling or listed after the node ceiling vetoes the candidate (rejecting FP pins).
 * - Numeric JSON leaves count: a numeric pre-existing id (prior response or POST setup body) whose decimal text hashes
 *   to `boundDigest` vetoes the candidate.
 * - A clean principal_b read of an id verifiably absent from every completely walked prior response still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
  type VerifiedEdgeResult,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import type { ChainPersonas } from '../src/server/kernel/authz/owner-planted-control.ts'
import { isDynamicResourceIdSegment } from '../src/server/kernel/receipts/composite-terminal-1.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app.example.test'
const KEY = 'c60-principal-setup-walk-exhaustion-key'
const MINTED = 'note_a9c4e7'
const NUMERIC_ID = 4503599627370497
// Mirrors of the registered kernel JSON walk ceilings (`KERNEL_JSON_WALK_MAX_DEPTH` / `_MAX_NODES`).
const PAST_DEPTH = 20
const PAST_NODES = 5000

interface EntryOpts {
  readonly arm: 'setup' | 'control' | 'probe'
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly timestampMs: number
  readonly actor: string | null
  readonly tenant: string | null
  readonly json: unknown
  readonly requestJson?: unknown
  readonly requestBody?: string
}

function entry(exchangeId: string, o: EntryOpts): HostTranscriptEntry {
  const step: ImpactStep = {
    id: exchangeId,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pathAndQuery.split('?')[0]!,
    pathAndQuery: o.pathAndQuery,
    actor: {
      handle: o.actor,
      role: o.actor ? 'member' : null,
      tenant: o.tenant,
      auth: o.actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    json: o.json,
    body: JSON.stringify(o.json),
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    requestHeaders: o.actor ? { authorization: `Bearer tok-${o.actor}` } : {},
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs: o.timestampMs,
    seq: o.timestampMs,
    actorPersona: o.actor,
    actorRoleLabel: o.actor ? `member (${o.tenant})` : null,
    ...(o.tenant !== null ? { actorTenant: o.tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const receipt = (id: string): CompositeProofReceipt => ({
  chainId: 'c60-principal-setup-walk-exhaustion',
  terminalVulnClass: 'idor',
  hops: [
    {
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes' },
      exchangeIds: ['ex_setup'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Victim creates a fresh private resource.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
    {
      hopId: 'hop_2',
      surface: 'http',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/notes/${id}` },
      exchangeIds: ['ex_probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Attacker reads the victim resource across accounts.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
  ],
  causalEdges: [
    {
      kind: 'value_binding',
      fromHopId: 'hop_1',
      toHopId: 'hop_2',
      valueDigest: sha256Hex(id),
      sourceExchangeId: 'ex_setup',
      targetExchangeId: 'ex_probe',
    },
  ],
  terminalImpact: {
    terminalHopId: 'hop_2',
    terminalExchangeId: 'ex_probe',
    claimedImpact:
      'Distinct non-elevated attacker read the victim resource created in the setup hop.',
    summary: 'Distinct non-elevated attacker read the victim resource created in the setup hop.',
    preChainControlExchangeIds: ['ex_ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
})

const CREATE_BODY = { title: 'Private', content: 'Secret medical record' }

/** `setupText`: the setup's raw request wire text (read before the `setupBody` record). */
interface TranscriptOpts {
  readonly prior?: unknown
  readonly setupBody?: unknown
  readonly setupText?: string
}

/** An unrelated principal's 2xx feed read before setup, then victim setup, and principal_b refused once, then served. */
function transcript(id: string | number, o: TranscriptOpts = {}): HostTranscriptEntry[] {
  const path = `/api/notes/${id}`,
    resource = { id, ownerId: 'user_a', ...CREATE_BODY }
  return [
    ...(o.prior === undefined
      ? []
      : [
          entry('ex_prior', {
            arm: 'control',
            method: 'GET',
            pathAndQuery: '/api/feed',
            status: 200,
            timestampMs: 500,
            actor: 'user_c',
            tenant: 'tenant_c',
            json: o.prior,
          }),
        ]),
    entry('ex_setup', {
      arm: 'setup',
      method: 'POST',
      pathAndQuery: '/api/notes',
      status: 201,
      timestampMs: 1000,
      actor: 'user_a',
      tenant: 'tenant_a',
      requestJson: o.setupBody ?? CREATE_BODY,
      ...(o.setupText !== undefined ? { requestBody: o.setupText } : {}),
      json: resource,
    }),
    entry('ex_ctrl', {
      arm: 'control',
      method: 'GET',
      pathAndQuery: path,
      status: 403,
      timestampMs: 1500,
      actor: 'user_b',
      tenant: 'tenant_b',
      json: { error: 'forbidden' },
    }),
    entry('ex_probe', {
      arm: 'probe',
      method: 'GET',
      pathAndQuery: path,
      status: 200,
      timestampMs: 2000,
      actor: 'user_b',
      tenant: 'tenant_b',
      json: resource,
    }),
  ]
}

function verify(entries: HostTranscriptEntry[]) {
  const tx: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt(MINTED), tx, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(tx),
    attackerPersonas: ['user_b'],
  })
}

const nest = (v: unknown, depth: number): unknown => (depth === 0 ? v : { d: nest(v, depth - 1) })
const wide = (v: unknown) => ({
  items: [...Array.from({ length: PAST_NODES }, (_, i) => ({ id: `row_${i}` })), { id: v }],
})

test('c60-fdef1e36c6 clean principal_b setup TP: id absent from a completely walked prior response confirms', () => {
  const bare = verify(transcript(MINTED))
  assert.equal(bare.confirmed, true, bare.reason)
  const unrelated = verify(transcript(MINTED, { prior: { items: [{ id: 'note_other1' }] } }))
  assert.equal(unrelated.confirmed, true, unrelated.reason)
  // Fully walkable shallow + wide-but-in-budget prior responses that never carry the id stay clean.
  const inBudget = verify(transcript(MINTED, { prior: nest({ id: 'note_other1' }, 8) }))
  assert.equal(inBudget.confirmed, true, inBudget.reason)
})

test('c60-fdef1e36c6 FP pin: a pre-existing id past the depth or node walk ceiling vetoes (never absent)', () => {
  for (const [label, prior] of [
    ['shallow (control)', { items: [{ id: MINTED }] }],
    ['past depth ceiling', nest({ id: MINTED }, PAST_DEPTH)],
    ['past node ceiling', wide(MINTED)],
  ] as const) {
    const r = verify(transcript(MINTED, { prior }))
    assert.equal(r.confirmed, false, `${label}: ${r.reason}`)
  }
})

const helpers: ChainPersonas<HostTranscriptEntry> = {
  canonKey: h => h?.trim().toLowerCase() || null,
  tenantOf: e => e.actorTenant ?? null,
  sameAccount: (a, b) => a.actorPersona === b.actorPersona,
  isLoginCap: () => false,
  isAllowedAttacker: a => a === 'user_b',
  isForbiddenShortcut: () => false,
  roleOf: e => e.step.actor?.role ?? null,
  isElevatedActor: () => false,
  isCredentialless: e => !e.actorPersona,
}

/** The object the owner-planted core finds over a host-verified value-binding edge (the numeric id plane the edge codec skips). */
function candidate(id: string | number, o: TranscriptOpts = {}) {
  const entries = transcript(id, o)
  const entriesById = new Map(entries.map(e => [e.exchangeId, e]))
  const edge: VerifiedEdgeResult = {
    edgeIndex: 0,
    kind: 'value_binding',
    fromHopId: 'hop_1',
    toHopId: 'hop_2',
    verified: true,
    reason: 'host-verified',
    evidence: {
      valueDigest: sha256Hex(String(id)),
      digestPair: { from: 'ex_setup', to: 'ex_probe' },
    },
  }
  const verdict = evaluateCompositeAuthzTerminal<HostTranscriptEntry>({
    receipt: receipt(String(id)),
    entriesById,
    verifiedEdges: [edge],
    termEx: entriesById.get('ex_probe'),
    contract: 'access_control',
    isPrivEscCls: false,
    helpers,
    isObjectId: isDynamicResourceIdSegment,
    movedSinceBaseline: () => false,
  })
  return verdict.kind === 'qualified' ? verdict : verdict.planted
}

test('c60-fdef1e36c6 candidate veto: string ids past either walk ceiling are pre-existing', () => {
  assert.notEqual(candidate(MINTED), null, 'clean setup selects a candidate')
  assert.notEqual(candidate(MINTED, { prior: { items: [{ id: 'note_other1' }] } }), null)
  assert.equal(candidate(MINTED, { prior: { items: [{ id: MINTED }] } }), null)
  assert.equal(candidate(MINTED, { prior: nest({ id: MINTED }, PAST_DEPTH) }), null)
  assert.equal(candidate(MINTED, { prior: wide(MINTED) }), null)
  // An exhausted prior walk proves nothing absent even when the id is nowhere in the seen prefix.
  assert.equal(candidate(MINTED, { prior: nest({ id: 'note_other1' }, PAST_DEPTH) }), null)
})

test('c60-fdef1e36c6 candidate veto: numeric pre-existing ids matching boundDigest are caught', () => {
  assert.notEqual(candidate(NUMERIC_ID), null, 'clean numeric setup selects a candidate')
  assert.notEqual(candidate(NUMERIC_ID, { prior: { items: [{ id: 17 }] } }), null)
  assert.equal(candidate(NUMERIC_ID, { prior: { items: [{ id: NUMERIC_ID }] } }), null)
  assert.equal(candidate(NUMERIC_ID, { prior: nest({ id: NUMERIC_ID }, PAST_DEPTH) }), null)
  assert.equal(candidate(NUMERIC_ID, { prior: wide(NUMERIC_ID) }), null)
  // The setup principal POSTed the numeric id itself: an echoed literal, never a freshly minted one.
  assert.equal(candidate(NUMERIC_ID, { setupBody: { ...CREATE_BODY, parentId: NUMERIC_ID } }), null)
})

test('c60-fdef1e36c6 candidate veto: opaque setup wire text is token-scanned, escaped text stays unproven', () => {
  // Newline-joined frame text (no single JSON reading) without the id keeps the freshly minted candidate.
  const frames = (f: object) =>
    `${JSON.stringify({ op: 'create', ...f })}\n${JSON.stringify({ op: 'ping' })}`
  assert.notEqual(candidate(MINTED, { setupText: frames(CREATE_BODY) }), null)
  assert.notEqual(candidate(MINTED, { setupText: 'create Private diary' }), null)
  // The setup principal sent the id itself in opaque text: an echoed literal, never a minted one.
  assert.equal(candidate(MINTED, { setupText: frames({ ...CREATE_BODY, id: MINTED }) }), null)
  assert.equal(candidate(MINTED, { setupText: `create ${MINTED} Private` }), null)
  // Escaped or percent-encoded spellings defeat a raw token scan: the walk stays unproven (fail closed).
  assert.equal(candidate(MINTED, { setupText: frames({ ...CREATE_BODY, ref: 'a\\u0062' }) }), null)
  assert.equal(candidate(MINTED, { setupText: 'create note%5Fa9c4e7 Private' }), null)
})
