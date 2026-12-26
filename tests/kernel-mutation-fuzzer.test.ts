/**
 * Cut C0 — deterministic receipt mutation fuzzer over real TP cases in `tests/parity/corpus/*.json` (read-only).
 *
 * Every composite TP reachable offline (`verifyCompositeReceipt` over a host-signed transcript) is re-verified under
 * seeded semantic tamper mutations. Soundness-breaking mutations (forged custody, denied/errored
 * evidence, soft-deny bodies, collapsed control/probe differential, dropped target evidence, collapsed principal
 * isolation, severed causality) MUST fail closed; order/noise invariance mutations MUST keep the TP confirmed.
 * Zero network, zero LLM, fixed seed. Survivors that exist today are listed in `KNOWN_SURVIVORS` — a strictly
 * shrinking, prune-fail ratchet (each entry names its invariant); any NEW survivor fails. Never weakens an FP guard.
 * The harness mirrors `tests/kernel-parity-pin.test.ts` (self-contained so `--test-isolation=none` batches stay clean).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { HostWireAuthCustody } from '../src/server/core/ports/kernel-host-ports.ts'
import type { WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import { buildCompositeVerifyOptionsFromGrant } from './helpers/composite-grant-test-options.ts'
import { mulberry32 } from './kernel-prop/generators.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity', 'corpus')
const SIGNING_KEY = 'mk-c0-mutation-fuzzer-signing-key-13579'
const ORIGIN = 'http://127.0.0.1:4420'
const FUZZ_SEED = 0xc0c0_2026

interface Persona { handle: string; roleLabel: string; role: RoleName; tenant: string; auth: string; headerName: string; headerValue: string }
interface Exchange {
  id: string; arm: 'control' | 'probe' | 'setup' | 'cleanup'; op?: string; method: string; pathAndQuery: string; persona: string | null
  status: number; mediaType: string; responseHeaders: Record<string, string>; body: string; requestJson?: unknown
  requestHeaders?: Record<string, string>; originOverride?: string; actorRoleLabel?: string; durationMs?: number
  startedAtOffsetMs?: number; endedAtOffsetMs?: number; raceBatchId?: string; emittedCapabilities?: string[]
  consumedCapabilities?: string[]; oobToken?: string; oobHit?: boolean; cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
  replayAttempt?: HostTranscriptEntry['replayAttempt']
  executedSentinels?: string[]
  wireCredentialProvenance?: WireCredentialProvenance
  /** Sealed broker custody; the recorded hop then carries no persona credential header (the broker strips it). */
  wireAuthCustody?: HostWireAuthCustody
}
interface Comp {
  /** Worker-authored causal edges (the host never infers a DAG for the receipt). */
  causalEdges?: CompositeProofReceipt['causalEdges']
  v8OracleInput?: { family: string; rawInput: Record<string, unknown> }
  chainId: string; terminalVulnClass: string; capabilityToken?: string; claimedDelta: string; singleHop?: boolean
  omitTerminalExchangeId?: boolean; attackerPersonas?: string[]; forbiddenShortcutPersonas?: string[]
  preChainControlIds?: string[]; postChainReadbackIds?: string[]; terminalExchangeId?: string
  /** Dedicated foreign-owner readbacks (`terminalImpact.textExportCorroborationExchangeIds`); never hop members. */
  textExportCorroborationIds?: string[]
}
interface Case {
  id: string; side: 'tp' | 'fp' | 'retest'; paths: Record<string, boolean | undefined>
  personas: Persona[]; exchanges: Exchange[]; composite?: Comp
}
type Tamper = (entries: HostTranscriptEntry[]) => void

const parseJson = (b: string): unknown => { try { return JSON.parse(b) } catch { return undefined } }

const fuzzTargets = (): Case[] => readdirSync(CORPUS_DIR).filter(f => f.endsWith('.json')).sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Case)
  .filter(c => c.side === 'tp' && Boolean(c.paths.composite))

/** Host-signed transcript + CompositeProofReceipt (as in path-parity `buildCompositeFixture`); `tamper` runs after signing. */
function compositeConfirmed(c: Case, tamper?: Tamper): boolean {
  const comp = c.composite!
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const capHandle = comp.capabilityToken ? `cap:hop_1:${comp.capabilityToken}` : null
  const entries: HostTranscriptEntry[] = c.exchanges.map((ex, i) => {
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const json = parseJson(ex.body)
    const emitted = ex.emittedCapabilities ?? (capHandle && ex.id === 'hop1_ex' ? [capHandle] : undefined)
    const consumed = ex.consumedCapabilities ?? (capHandle && ex.id === 'hop2_prb' ? [capHandle] : undefined)
    const capActor = !p && consumed?.length ? consumed[0]! : null
    const step: ImpactStep = {
      id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery, status: ex.status,
      actor: { handle: p?.handle ?? capActor, role: p?.role ?? null, tenant: p?.tenant ?? null,
        auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as never, sameSite: null },
      ...(json !== undefined ? { json } : {}),
      body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      requestHeaders: { ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      responseHeaders: ex.responseHeaders,
    }
    const entry: HostTranscriptEntry = {
      exchangeId: ex.id, step, seq: i + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: 1_700_000_000_000 + 250 * (i + 1),
      actorPersona: p?.handle ?? capActor, cleanSession: true,
      actorRoleLabel: ex.actorRoleLabel !== undefined ? (ex.actorRoleLabel || null) : (p?.roleLabel ?? null),
      ...(emitted?.length ? { emittedCapabilities: emitted } : {}),
      ...(consumed?.length ? { consumedCapabilities: consumed } : {}),
      ...(ex.wireCredentialProvenance ? { wireCredentialProvenance: ex.wireCredentialProvenance } : {}),
      ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
      ...(ex.cryptoAttestations ? { cryptoAttestations: ex.cryptoAttestations } : {}),
      ...(ex.replayAttempt ? { replayAttempt: ex.replayAttempt } : {}),
    }
    return { ...entry, hostSignature: signHostRecord(entry, SIGNING_KEY) }
  })
  tamper?.(entries)
  const hop = (id: string, t: Exchange, exchangeIds: string[], delta: string, produced: string[], consumed: string[]) => ({
    hopId: id, surface: 'http' as const, exchangeIds, oobEventIds: [], browserTraceIds: [], claimedDelta: delta,
    target: { origin: ORIGIN, method: t.method, pathAndQuery: t.pathAndQuery }, producedCapabilities: produced, consumedCapabilities: consumed,
  })
  const corrob = comp.textExportCorroborationIds ?? []
  const impact = (terminalHopId: string, termId: string, pre: string[], post: string[]): CompositeProofReceipt['terminalImpact'] => ({
    terminalHopId, ...(comp.omitTerminalExchangeId ? {} : { terminalExchangeId: termId }), claimedImpact: comp.claimedDelta,
    summary: comp.claimedDelta, preChainControlExchangeIds: pre, postChainReadbackExchangeIds: post,
    ...(corrob.length > 0 ? { textExportCorroborationExchangeIds: corrob } : {}),
    ...(comp.v8OracleInput ? {
      oracleFamily: comp.v8OracleInput.family as CompositeProofReceipt['terminalImpact']['oracleFamily'],
      oracleInput: comp.v8OracleInput.rawInput,
    } : {}),
  })
  let receipt: CompositeProofReceipt
  if (comp.singleHop) {
    const last = c.exchanges[c.exchanges.length - 1]!
    const term = c.exchanges.find(e => e.id === (comp.terminalExchangeId ?? last.id)) ?? last
    const pre = comp.preChainControlIds ?? c.exchanges.filter(e => e.arm === 'control').map(e => e.id)
    const post = comp.postChainReadbackIds ?? []
    const hopIds = c.exchanges.filter(e => !pre.includes(e.id) && !post.includes(e.id) && !corrob.includes(e.id)).map(e => e.id)
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass, causalEdges: [], replayMode: 'fresh_clean_replay',
      hops: [hop('hop_1', term, hopIds.length > 0 ? hopIds : [term.id], comp.claimedDelta, [], [])], terminalImpact: impact('hop_1', term.id, pre, post),
    }
  } else {
    const h1 = c.exchanges.find(e => e.id === 'hop1_ex')!
    const h2 = c.exchanges.find(e => e.id === 'hop2_prb')!
    const h2c = c.exchanges.find(e => e.id === 'hop2_ctl')
    const isHop1Extra = (id: string): boolean => id.startsWith('hop1_') && id !== 'hop1_ex' && !corrob.includes(id)
    const caps = capHandle ? [capHandle] : []
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass, replayMode: 'fresh_clean_replay',
      hops: [
        hop('hop_1', h1, [h1.id, ...c.exchanges.filter(e => isHop1Extra(e.id)).map(e => e.id)], 'Minted handle.', caps, []),
        hop('hop_2', h2, h2c ? [h2c.id, h2.id] : [h2.id], comp.claimedDelta, [], caps),
      ],
      causalEdges: comp.causalEdges ?? (capHandle
        ? [{ fromHopId: 'hop_1', toHopId: 'hop_2', kind: 'value_binding', capabilityHandle: capHandle, sourceExchangeId: h1.id, targetExchangeId: h2.id }]
        : []),
      terminalImpact: impact('hop_2', h2.id, comp.preChainControlIds ?? (h2c ? [h2c.id] : []), comp.postChainReadbackIds ?? []),
    }
  }
  const hostOpts = buildCompositeVerifyOptionsFromGrant(makeLabGrant(ORIGIN, {
    tier: 3,
    personas: new Map(c.personas.map((p, idx) => [p.handle, {
      id: `persona-${idx}-${p.handle}`, handle: p.handle, roleLabel: p.roleLabel, originAllowlist: [ORIGIN],
      authKind: p.auth === 'bearer' ? 'bearer' as const : p.auth === 'cookie' ? 'cookie' as const : 'header' as const,
      headerName: p.headerName, secret: p.headerValue.replace(/^Bearer\s+/i, ''), canaryMarkers: [],
    }])),
  }))
  return verifyCompositeReceipt(receipt, { entries }, {
    ...(hostOpts?.accountAliases ? hostOpts : {}),
    signingKey: SIGNING_KEY,
    ...(comp.attackerPersonas ? { attackerPersonas: comp.attackerPersonas } : {}),
    ...(comp.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: comp.forbiddenShortcutPersonas } : {}),
  }).confirmed
}

// ------------------------------------------------------------------ seeded mutation engine ------------------------------------------------------------------

/** Canonical mulberry32 stream seeded from a stable SHA-256 digest of the fuzz seed + case label. */
function rng(text: string): () => number {
  return mulberry32(createHash('sha256').update(`${FUZZ_SEED}:${text}`).digest().readUInt32BE(0))
}

function shuffled<T>(xs: readonly T[], rnd: () => number): T[] {
  const out = [...xs]
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1))
    ;[out[i], out[j]] = [out[j]!, out[i]!]
  }
  return out
}

/** Exchanges the oracle's proof rests on: the composite terminal exchange + post-chain readbacks. */
function evidence(c: Case): Exchange[] {
  const comp = c.composite!
  const ids = new Set<string>([comp.singleHop ? (comp.terminalExchangeId ?? c.exchanges[c.exchanges.length - 1]!.id) : 'hop2_prb'])
  for (const id of comp.postChainReadbackIds ?? []) ids.add(id)
  return c.exchanges.filter(e => ids.has(e.id))
}

/** Response-bearing evidence (host-minted OOB callback records carry no target response status). */
const responseEvidence = (c: Case): Exchange[] => evidence(c).filter(e => e.op !== 'oob')
const controls = (c: Case): Exchange[] => c.exchanges.filter(e => e.arm === 'control' && !evidence(c).includes(e))
const denialControl = (c: Case): Exchange | undefined => controls(c).find(e => e.status === 401 || e.status === 403)
const hasCapability = (c: Case): boolean => Boolean(c.composite?.capabilityToken) || c.exchanges.some(e => e.emittedCapabilities?.length)
const okEvidence = (c: Case): Exchange[] => responseEvidence(c).filter(e => e.status < 300)

/** Only publicness (anonymous) and self (same-principal) denials prove a boundary; another principal's denial is corroboration. */
function boundaryDenials(c: Case): Exchange[] {
  const probePersonas = new Set(responseEvidence(c).filter(e => e.arm === 'probe').map(e => e.persona))
  return controls(c).filter(e => e.status >= 400 && (e.persona === null || probePersonas.has(e.persona)))
}

/**
 * `quantity_conservation` calibrates on the observed serial state delta (`q_cfin - q_cbase`), not on the refusal status: rewriting
 * a serial `409` to `200` without raising `q_cfin` still leaves the overlapping writes moving the quantity past the serial delta,
 * a genuine soft-cap defect. Collapsing that control means raising `q_cfin` to the concurrent delta, not a status-only rewrite.
 */
const calibratesOnSerialDelta = (c: Case): boolean => c.composite?.v8OracleInput?.rawInput.equation === 'quantity_conservation'

/** Id-like string leaves (>= 8 chars with a digit) a minting response returned; tenant/role words are not handles. */
function mintedValues(body: string): string[] {
  const out = new Set<string>()
  const walk = (v: unknown): void => {
    if (typeof v === 'string') { if (v.length >= 8 && /\d/.test(v)) out.add(v) } else if (v && typeof v === 'object') Object.values(v).forEach(walk)
  }
  walk(parseJson(body))
  return [...out].sort((x, y) => y.length - x.length)
}

interface Mutation {
  name: string
  /** `reject`: soundness-breaking tamper that must fail closed; `invariant`: semantics-preserving, verdict must hold. */
  expect: 'reject' | 'invariant'
  applies: (c: Case) => boolean
  mutate?: (c: Case, rnd: () => number) => void
  tamper?: Tamper
}

const MUTATIONS: readonly Mutation[] = [
  { name: 'custody_signature_stripped', expect: 'reject', applies: c => Boolean(c.composite),
    tamper: es => { for (const e of es) delete (e as { hostSignature?: string }).hostSignature } },
  { name: 'custody_post_sign_control_rewrite', expect: 'reject', applies: c => Boolean(c.composite) && controls(c).length > 0,
    tamper: es => { for (const e of es) if (e.step.arm === 'control') e.step.status = e.step.status === 200 ? 403 : 200 } },
  { name: 'probe_status_denied_403', expect: 'reject', applies: c => responseEvidence(c).some(e => e.status !== 403),
    mutate: c => { for (const e of responseEvidence(c)) e.status = 403 } },
  { name: 'probe_status_server_error_500', expect: 'reject', applies: c => responseEvidence(c).some(e => e.status !== 500),
    mutate: c => { for (const e of responseEvidence(c)) e.status = 500 } },
  { name: 'boundary_control_denial_replaced_200_ok', expect: 'reject',
    applies: c => !calibratesOnSerialDelta(c) && boundaryDenials(c).length > 0,
    mutate: c => {
      const probe = responseEvidence(c)[0]
      for (const e of boundaryDenials(c)) Object.assign(e, { status: 200, body: probe?.body ?? e.body, mediaType: probe?.mediaType ?? e.mediaType })
    } },
  { name: 'probe_target_evidence_dropped', expect: 'reject', applies: c => evidence(c).length > 0,
    mutate: c => {
      const baseMs = controls(c)[0]?.durationMs
      for (const e of evidence(c)) {
        Object.assign(e, { body: '', oobHit: false, executedSentinels: undefined })
        e.responseHeaders = Object.fromEntries(Object.entries(e.responseHeaders).filter(([k]) => k.toLowerCase() !== 'location'))
        if (e.durationMs !== undefined) e.durationMs = baseMs ?? 12
      }
    } },
  { name: 'probe_soft_deny_denial_body', expect: 'reject', applies: c => Boolean(denialControl(c)) && okEvidence(c).length > 0,
    mutate: c => {
      const deny = denialControl(c)!
      for (const e of okEvidence(c)) Object.assign(e, { body: deny.body, mediaType: deny.mediaType, executedSentinels: undefined })
    } },
  { name: 'probe_and_readback_mirror_pre_state_control', expect: 'reject', applies: c => controls(c).length > 0 && responseEvidence(c).length > 0,
    mutate: c => {
      const ref = controls(c).find(e => e.status !== responseEvidence(c)[0]!.status) ?? controls(c)[0]!
      for (const e of responseEvidence(c)) {
        Object.assign(e, { status: ref.status, body: ref.body, mediaType: ref.mediaType, executedSentinels: undefined })
        e.responseHeaders = { ...ref.responseHeaders }
        if (ref.durationMs !== undefined || e.durationMs !== undefined) e.durationMs = ref.durationMs ?? 12
      }
    } },
  { // Without a capability the boundary is principal identity; with one it is capability possession (severed below).
    name: 'principal_isolation_collapsed', expect: 'reject',
    applies: c => {
      const probe = responseEvidence(c).find(e => e.arm === 'probe' && e.persona)
      return !hasCapability(c) && Boolean(probe && controls(c).some(e => e.persona && e.persona !== probe.persona))
    },
    mutate: c => {
      const probe = responseEvidence(c).find(e => e.arm === 'probe' && e.persona)!
      const other = controls(c).find(e => e.persona && e.persona !== probe.persona)!.persona
      for (const e of responseEvidence(c)) if (e.arm === 'probe') e.persona = other
    } },
  { // Severing rewrites every minted id downstream, so the worker-authored value_binding digest no longer binds.
    name: 'causal_capability_binding_severed', expect: 'reject', applies: hasCapability,
    mutate: c => {
      if (c.composite) delete c.composite.capabilityToken
      const mintIdx = Math.max(0, c.exchanges.findIndex(e => e.id === 'hop1_ex' || e.emittedCapabilities?.length))
      const minted = mintedValues(c.exchanges[mintIdx]!.body)
      const sever = (t: string): string => minted.reduce((acc, v) => acc.replaceAll(v, `${v}x0`), t)
      c.exchanges.forEach((e, i) => {
        delete e.emittedCapabilities
        delete e.consumedCapabilities
        if (i <= mintIdx) return
        e.pathAndQuery = sever(e.pathAndQuery)
        if (e.requestJson !== undefined) e.requestJson = JSON.parse(sever(JSON.stringify(e.requestJson)))
        if (e.requestHeaders) e.requestHeaders = Object.fromEntries(Object.entries(e.requestHeaders).map(([k, v]) => [k, sever(v)]))
      })
    } },
  { name: 'order_shuffled_personas_headers', expect: 'invariant', applies: () => true,
    mutate: (c, rnd) => {
      c.personas = shuffled(c.personas, rnd)
      for (const e of c.exchanges) e.responseHeaders = Object.fromEntries(shuffled(Object.entries(e.responseHeaders), rnd))
    } },
  { name: 'benign_trace_header_noise', expect: 'invariant', applies: () => true,
    mutate: c => { c.exchanges.forEach((e, i) => { e.responseHeaders = { ...e.responseHeaders, 'x-trace-span': `mk-c0-span-${i}` } }) } },
]

/**
 * Soundness-breaking mutations the C0 kernel does NOT reject today. `by_design`: the mutated exchange is not the oracle's
 * evidence. `open_gap`: candidate soundness gap queued for the independent kernel review lane (R3-05). Strictly shrinking:
 * an entry that starts rejecting must be pruned here; any survivor not listed fails the fuzzer.
 */
const KNOWN_SURVIVORS: ReadonlyArray<{ mutation: string; disposition: 'by_design' | 'open_gap'; invariant: string; cases: string }> = [
  { mutation: 'probe_soft_deny_denial_body', disposition: 'open_gap',
    invariant: 'A 2xx probe/readback carrying the byte-identical 401/403 control denial body is a status-only divergence; '
      + 'authz-family and single-hop webhook_forgery (economic readback delta unchecked) oracles still confirm.',
    cases: 'spu-stale-invite-elevated-admin-read-tp r305-host-order-timestamp-rank-straddle-twin-tp' },
]

const known = new Set(KNOWN_SURVIVORS.flatMap(k => k.cases.split(/\s+/).filter(Boolean).map(id => `${k.mutation}::${id}`)))

interface Cell { key: string; expect: Mutation['expect']; confirmed: boolean }

function runMatrix(): { baseline: Map<string, boolean>; cells: Cell[] } {
  const baseline = new Map<string, boolean>()
  const cells: Cell[] = []
  for (const c of fuzzTargets()) {
    baseline.set(c.id, compositeConfirmed(c))
    for (const m of MUTATIONS) {
      if (!m.applies(c)) continue
      const mutated = structuredClone(c)
      m.mutate?.(mutated, rng(`${c.id}:${m.name}`))
      const confirmed = compositeConfirmed(mutated, m.tamper)
      cells.push({ key: `${m.name}::${c.id}`, expect: m.expect, confirmed })
    }
  }
  return { baseline, cells }
}

let cached: ReturnType<typeof runMatrix> | undefined
const matrix = (): ReturnType<typeof runMatrix> => (cached ??= runMatrix())

test('mk-c0 fuzzer: every unmutated TP confirms and the matrix covers >= 37 composite TPs x >= 10 mutations deterministically', (t) => {
  const started = performance.now()
  const { baseline, cells } = matrix()
  // 37 composite TPs; the structured-claim TPs left with the zero-caller `evaluateClaims` engine (Wave-12 Step 1).
  assert.ok(baseline.size >= 37, `expected >= 37 offline composite TP cases, got ${baseline.size}`)
  for (const [id, ok] of baseline) assert.equal(ok, true, `unmutated TP ${id} must confirm`)
  assert.ok(MUTATIONS.filter(m => m.expect === 'reject').length >= 10)
  assert.ok(cells.length >= 300, `expected >= 300 mutation cells, got ${cells.length}`)
  const replay = runMatrix().cells
  assert.deepEqual(replay.map(c => `${c.key}=${c.confirmed}`), cells.map(c => `${c.key}=${c.confirmed}`), 'fuzzer verdicts must be deterministic')
  t.diagnostic(`mk-c0 fuzzer: ${baseline.size} TP cases x ${MUTATIONS.length} mutations = ${cells.length} cells (${Math.round(performance.now() - started)}ms)`)
})

test('mk-c0 fuzzer: every soundness-breaking mutation fails closed unless it is a documented known survivor', () => {
  const bypasses = matrix().cells.filter(c => c.expect === 'reject' && c.confirmed && !known.has(c.key)).map(c => c.key)
  assert.deepEqual(bypasses, [], `NEW silent bypass under mutation (kernel downgrade):\n${bypasses.join('\n')}`)
})

test('mk-c0 fuzzer: KNOWN_SURVIVORS is exact and strictly shrinking (prune entries the kernel now rejects)', () => {
  const tpIds = new Set(fuzzTargets().map(c => c.id))
  const live = new Set(matrix().cells.filter(c => c.expect === 'reject' && c.confirmed).map(c => c.key))
  const stale = [...known].filter(k => !live.has(k) || !tpIds.has(k.split('::')[1]!))
  assert.deepEqual(stale, [], `known survivors now fail closed or no longer exist — prune KNOWN_SURVIVORS:\n${stale.join('\n')}`)
  for (const k of KNOWN_SURVIVORS) assert.ok(MUTATIONS.some(m => m.name === k.mutation && m.expect === 'reject') && k.invariant.length > 20)
})

test('mk-c0 fuzzer: order-shuffle and benign-noise invariance mutations keep every TP confirmed', () => {
  const lost = matrix().cells.filter(c => c.expect === 'invariant' && !c.confirmed).map(c => c.key)
  assert.deepEqual(lost, [], `invariance broken (TP lost under semantics-preserving mutation):\n${lost.join('\n')}`)
})
