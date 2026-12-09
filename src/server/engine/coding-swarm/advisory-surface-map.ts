/**
 * Advisory Surface Map + first-principles autonomous verification prompt for `coding-swarm-minimal`
 * (`FIRST-PRINCIPLES-EXPLORE: a`).
 *
 * Uncages workers from single-obligation lock-in while preserving every hard guardrail:
 *   - `buildMinimalSwarmSystemPrompt`: byte-identical run-constant system prompt (shared KV-cache prefix across
 *     every worker) granting first-principles exploration freedom across auth/tenancy middleware, route handlers,
 *     RPC endpoints, and Server Actions while settling every defect strictly through `kovo-run --prove` (`rt.kernel`).
 *   - `buildAdvisorySurfaceMap` / `renderAdvisorySurfaceMap`: renders the coverage ledger's LLM-ranked route & RPC
 *     families (plus live wire / `/surface/` templates and `opId`s) together with peer-board touch/confirmation status,
 *     separated into (a) suggested starting focus for this worker, (b) untouched high-priority families, and
 *     (c) already-claimed / confirmed families on the peer board.
 *   - `selectBackstopUntouchedFamilies` / `renderBackstopUntouchedSection`: feeds the non-idle Earned Completion
 *     backstop (`coverage-yield.ts`) so an early-stopping worker pivots to untouched high-ranked families instead of
 *     stalling on a single stale endpoint.
 *
 * Target-agnostic (REST, GraphQL, RPC, Next-Action across any framework) and zero arbitrary numeric item caps:
 * inline rendering is bounded strictly by physical byte budgets (`resolveSwarmSessionBriefMaxBytes`).
 */
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import {
  byString,
  extractApiNamespace,
  extractRouteFamily,
  normalizeRouteShape,
  SAFE_METHODS,
  type FamilyPriorityRanks,
} from '../../core/coverage/obligation-priority.ts'
import type {
  KovoScanRuntime,
  OpenFrontierSnapshot,
  RuntimeSurfaceTemplate,
  RuntimeWireTemplate,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { MinimalSwarmBoard } from './board.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE, type SwarmFloorPersona } from './swarm-floor.ts'

/** Minimal runtime surface needed to assemble the run-constant system prompt. */
export interface AdvisoryPromptRuntime {
  readonly allowedOrigins?: KovoScanRuntime['allowedOrigins']
  readonly personas?: readonly SwarmFloorPersona[]
  readonly repo: KovoScanRuntime['repo']
  readonly kernel: Pick<KovoScanRuntime['kernel'], 'listOracles' | 'runProofScript'>
}

export interface AdvisoryFamilyEntry {
  readonly family: string
  readonly namespace: string
  /** 0-based LLM triage rank when ranked, else `null`. */
  readonly rank: number | null
  readonly methods: readonly string[]
  readonly samplePaths: readonly string[]
  readonly opIds: readonly string[]
  readonly actionNames: readonly string[]
  readonly parameterized: boolean
  readonly mutating: boolean
  readonly openObligations: number
  readonly attempts: number
  /** All workers that have claimed/probed/posted on this family on the peer board. */
  readonly touchedBy: readonly string[]
  /** Sibling workers (excluding the viewing `workerId`, when supplied) touching this family. */
  readonly siblingTouchedBy: readonly string[]
  /** Workers (including deterministic floor) with a kernel-settled confirmation in this family. */
  readonly confirmedBy: readonly string[]
  readonly confirmedCount: number
}

export interface AdvisorySurfaceMapInput {
  readonly frontier?: OpenFrontierSnapshot | null
  readonly wireTemplates?: readonly RuntimeWireTemplate[]
  readonly surfaceTemplates?: readonly RuntimeSurfaceTemplate[]
  readonly familyPriorityRanks?: FamilyPriorityRanks
  readonly board?: MinimalSwarmBoard
  /** Viewing worker id (excluded from `siblingTouchedBy`, never excluded from `touchedBy` or `confirmedBy`). */
  readonly workerId?: string
  /** Suggested starting focus family for this worker (hint, not a lock-in). */
  readonly suggestedFocusFamily?: string | null
}

export interface AdvisorySurfaceMap {
  /** Every non-static route/RPC family in priority order (LLM rank first, then structural risk, then name). */
  readonly families: readonly AdvisoryFamilyEntry[]
  readonly suggestedFocus: AdvisoryFamilyEntry | null
  readonly untouchedFamilies: readonly AdvisoryFamilyEntry[]
  readonly peerActiveOrConfirmed: readonly AdvisoryFamilyEntry[]
}

export interface RenderedAdvisoryMap {
  readonly text: string
  readonly fullText: string
  readonly omitted: number
}

/** `id`, its unauthenticated mark, and the origins it is scoped to (the broker refuses it elsewhere). */
export function personaPromptLabel(p: SwarmFloorPersona): string {
  const scope = p.originAllowlist ? ` [origins: ${p.originAllowlist.join(' ') || 'none'}]` : ''
  return `${p.id}${p.authenticated ? '' : ' (unauthenticated)'}${scope}`
}

/**
 * Run-constant system prompt: byte-identical for every worker of a run so all workers share one KV-cache prefix.
 * Grants first-principles exploration freedom while preserving the untouched host proof kernel and peer board dedup.
 */
export function buildMinimalSwarmSystemPrompt(rt: AdvisoryPromptRuntime, target: string): string {
  const personas = rt.personas ?? []
  const personaLine =
    personas.length > 0 ? personas.map(personaPromptLabel).join(', ') : 'anonymous'
  const oracles = rt.kernel.listOracles?.() ?? []
  const repoGuidance = rt.repo
    ? 'A read-only source checkout is available. Reason from first principles across the codebase: inspect authentication, authorization, session, and tenant-isolation middleware or helpers first; grep across route handlers, API controllers, RPC endpoints, GraphQL resolvers, and Server Actions for missing, bypassed, or inconsistent permission checks (such as accepting caller-supplied tenant, organization, account, or resource IDs without deriving ownership from the authenticated session or target record), and trace cross-file data and state flows.'
    : 'Black-box run: no source checkout. Explore reachable routes, RPC/GraphQL operations, and cross-persona state flows from first principles.'
  return [
    'You are one autonomous worker in a concurrent defensive QA swarm verifying multi-tenant HTTP and RPC contracts of an authorized target.',
    'The Advisory Surface Map and starting focus in your opening brief are a starting hint and coverage tracker — NOT a rigid single-obligation lock-in.',
    'You are free to investigate the full repository and live target surface from first principles and pivot whenever you uncover stronger leads.',
    `Target: ${target}`,
    `In-scope origins: ${(rt.allowedOrigins ?? [new URL(target).origin]).join(', ')}`,
    `Configured personas (never invent credentials): ${personaLine}`,
    oracles.length > 0 ? `Confirmation-kernel oracles: ${oracles.join(', ')}` : '',
    repoGuidance,
    'Workflow: explore control vs. variant requests across authenticated multi-tenant personas with kovo-run scripts,',
    'check sibling updates and post brief claims or discoveries on the shared peer board with kovo-board so siblings',
    'avoid duplicating the same route family or confirmed defect, and verify every real defect end-to-end through',
    'kovo-run --prove. Only the host confirmation-kernel verdict counts (never self-assert a finding); host coverage',
    'updates passively on every --prove. Reply without a tool call only when high-value leads are exhausted.',
    // The script API contract is static per host capability (KV-prefix stable).
    rt.kernel.runProofScript ? CODING_SWARM_PROOF_API_PREAMBLE : '',
  ]
    .filter(Boolean)
    .join('\n')
}

interface FamilyAccumulator {
  readonly methods: Set<string>
  readonly samplePaths: Set<string>
  readonly opIds: Set<string>
  readonly actionNames: Set<string>
  openObligations: number
  attempts: number
}

function compareAdvisoryFamilies(a: AdvisoryFamilyEntry, b: AdvisoryFamilyEntry): number {
  const rankA = a.rank ?? Number.MAX_SAFE_INTEGER
  const rankB = b.rank ?? Number.MAX_SAFE_INTEGER
  if (rankA !== rankB) return rankA - rankB
  const riskA = Number(a.parameterized) + Number(a.mutating)
  const riskB = Number(b.parameterized) + Number(b.mutating)
  if (riskB !== riskA) return riskB - riskA
  if (b.openObligations !== a.openObligations) return b.openObligations - a.openObligations
  return byString(a.family, b.family)
}

/**
 * Assemble the prioritized Advisory Surface Map from open coverage obligations, wire / `/surface/` templates
 * (including `opId`s for RPC / GraphQL / Server Actions), LLM triage ranks, and live peer-board status.
 */
export function buildAdvisorySurfaceMap(input: AdvisorySurfaceMapInput): AdvisorySurfaceMap {
  const groups = new Map<string, FamilyAccumulator>()
  const addRoute = (
    pathTemplate: string,
    method: string | undefined,
    opts?: {
      readonly opId?: string
      readonly actionName?: string
      readonly openDelta?: number
      readonly attempts?: number
    },
  ): void => {
    if (!pathTemplate || hasStaticAssetExtension(pathTemplate)) return
    const family = extractRouteFamily(pathTemplate)
    let g = groups.get(family)
    if (g === undefined) {
      g = {
        methods: new Set(),
        samplePaths: new Set(),
        opIds: new Set(),
        actionNames: new Set(),
        openObligations: 0,
        attempts: 0,
      }
      groups.set(family, g)
    }
    const normMethod = method?.trim().toUpperCase()
    if (normMethod) g.methods.add(normMethod)
    g.samplePaths.add(normalizeRouteShape(pathTemplate))
    if (opts?.opId?.trim()) g.opIds.add(opts.opId.trim())
    if (opts?.actionName?.trim()) g.actionNames.add(opts.actionName.trim())
    if (opts?.openDelta) g.openObligations += opts.openDelta
    if (opts?.attempts) g.attempts += opts.attempts
  }

  for (const o of [...(input.frontier?.pending ?? []), ...(input.frontier?.blocked ?? [])]) {
    addRoute(o.pathTemplate, o.method, { openDelta: 1, attempts: o.attempts })
  }
  for (const t of input.wireTemplates ?? []) {
    addRoute(t.pathTemplate, t.method, t.opId ? { opId: t.opId } : undefined)
  }
  for (const t of input.surfaceTemplates ?? []) {
    addRoute(t.pathTemplate, t.method, {
      ...(t.opId ? { opId: t.opId } : {}),
      ...('exportName' in t && typeof t.exportName === 'string'
        ? { actionName: t.exportName }
        : {}),
    })
  }

  const opIdsByFamily = new Map<string, readonly string[]>()
  for (const [family, g] of groups) {
    if (g.opIds.size > 0) opIdsByFamily.set(family, [...g.opIds].sort(byString))
  }
  const peerStatus = input.board?.familyPeerStatus(opIdsByFamily)
  const ranks = input.familyPriorityRanks

  const families: AdvisoryFamilyEntry[] = [...groups.entries()].map(([family, g]) => {
    const methods = [...g.methods].sort(byString)
    const samplePaths = [...g.samplePaths].sort(byString)
    const opIds = [...g.opIds].sort(byString)
    const peer = peerStatus?.get(family)
    const touchedBy = peer?.touchedBy ?? []
    const siblingTouchedBy =
      input.workerId !== undefined ? touchedBy.filter(w => w !== input.workerId) : touchedBy
    return {
      family,
      namespace: extractApiNamespace(family),
      rank: ranks?.get(family) ?? null,
      methods,
      samplePaths,
      opIds,
      actionNames: [...g.actionNames].sort(byString),
      parameterized: samplePaths.some(p => p.split('/').includes('{id}')),
      mutating: methods.some(m => !SAFE_METHODS.has(m)),
      openObligations: g.openObligations,
      attempts: g.attempts,
      touchedBy,
      siblingTouchedBy,
      confirmedBy: peer?.confirmedBy ?? [],
      confirmedCount: peer?.confirmedCount ?? 0,
    }
  })
  families.sort(compareAdvisoryFamilies)

  const focusKey =
    input.suggestedFocusFamily && input.suggestedFocusFamily.trim().length > 0
      ? extractRouteFamily(input.suggestedFocusFamily)
      : null
  const suggestedFocus =
    focusKey !== null ? (families.find(f => f.family === focusKey) ?? null) : null
  const untouchedFamilies: AdvisoryFamilyEntry[] = []
  const peerActiveOrConfirmed: AdvisoryFamilyEntry[] = []
  for (const entry of families) {
    if (suggestedFocus !== null && entry.family === suggestedFocus.family) continue
    if (entry.siblingTouchedBy.length > 0 || entry.confirmedCount > 0) {
      peerActiveOrConfirmed.push(entry)
    } else {
      untouchedFamilies.push(entry)
    }
  }
  return { families, suggestedFocus, untouchedFamilies, peerActiveOrConfirmed }
}

/**
 * Assign distinct starting focus families for `workerCount` concurrent slots in priority order, preferring families
 * not yet touched or confirmed on the peer board so workers fan out immediately without startup collision.
 */
export function assignStartingFocusFamilies(
  families: readonly AdvisoryFamilyEntry[],
  workerCount: number,
): (string | null)[] {
  const untouched = families.filter(f => f.touchedBy.length === 0 && f.confirmedCount === 0)
  const fallback = families.filter(f => f.touchedBy.length > 0 || f.confirmedCount > 0)
  const ordered = [...untouched, ...fallback]
  const out: (string | null)[] = []
  for (let i = 0; i < workerCount; i++) {
    out.push(ordered[i]?.family ?? null)
  }
  return out
}

/** One compact, high-signal line per route/RPC family. */
export function renderAdvisoryFamilyLine(entry: AdvisoryFamilyEntry): string {
  const parts = [
    entry.rank !== null ? `[rank #${entry.rank + 1}]` : '',
    entry.family,
    `| methods=${entry.methods.join(',') || '?'}`,
    `| paths=${entry.samplePaths.join(',')}`,
    entry.opIds.length > 0 ? `| opIds=${entry.opIds.join(',')}` : '',
    entry.actionNames.length > 0 ? `| actionNames=${entry.actionNames.join(',')}` : '',
    entry.openObligations > 0 ? `| open=${entry.openObligations}` : '',
    entry.siblingTouchedBy.length > 0
      ? `| siblings=${entry.siblingTouchedBy.length} (${entry.siblingTouchedBy.join(',')})`
      : '| siblings=0',
    entry.confirmedCount > 0
      ? `| confirmed=${entry.confirmedCount} (${entry.confirmedBy.join(',')})`
      : '| confirmed=0',
  ]
  return parts.filter(Boolean).join(' ')
}

/**
 * Render `lines` head-first (preserving top-ranked entries) within a physical byte ceiling. When truncated, emits a
 * single omission marker pointing to the spilled file; zero arbitrary item-count caps.
 */
function renderHeadWithinBytes(
  lines: readonly string[],
  maxBytes: number,
  hint: string,
): { readonly text: string; readonly omitted: number } {
  const full = lines.join('\n')
  if (Buffer.byteLength(full, 'utf8') <= maxBytes) return { text: full, omitted: 0 }
  const markerReserve = Buffer.byteLength(
    `\n… [${lines.length} lower-priority line(s) omitted — ${hint}]`,
    'utf8',
  )
  const budget = Math.max(0, maxBytes - markerReserve)
  const kept: string[] = []
  let used = 0
  for (const line of lines) {
    const bytes = Buffer.byteLength(line, 'utf8') + (kept.length > 0 ? 1 : 0)
    if (used + bytes > budget) break
    kept.push(line)
    used += bytes
  }
  const omitted = lines.length - kept.length
  const marker = `… [${omitted} lower-priority line(s) omitted — ${hint}]`
  if (kept.length === 0 && Buffer.byteLength(marker, 'utf8') > maxBytes) {
    return { text: '', omitted: lines.length }
  }
  const text = kept.length > 0 ? `${kept.join('\n')}\n${marker}` : marker
  return { text, omitted }
}

/**
 * Render the Advisory Surface Map with three explicit sections:
 *   (a) suggested starting focus for THIS worker,
 *   (b) remaining untouched high-priority families,
 *   (c) already-claimed / confirmed families on the peer board.
 */
export function renderAdvisorySurfaceMap(
  map: AdvisorySurfaceMap,
  opts: { readonly maxBytes?: number; readonly fullMapPath?: string } = {},
): RenderedAdvisoryMap {
  if (map.families.length === 0) return { text: '', fullText: '', omitted: 0 }
  const lines: string[] = [
    '## Advisory Surface Map (starting hint & coverage tracker — NOT a single-obligation lock-in)',
    '### (a) Suggested starting focus for this worker:',
    map.suggestedFocus
      ? `- ${renderAdvisoryFamilyLine(map.suggestedFocus)}`
      : '- (none assigned — pick from the top untouched high-priority families below)',
    '### (b) Remaining untouched high-priority families:',
    ...(map.untouchedFamilies.length > 0
      ? map.untouchedFamilies.map(e => `- ${renderAdvisoryFamilyLine(e)}`)
      : ['- (none — all listed families have peer activity or confirmations)']),
    '### (c) Already-claimed / confirmed on peer board (avoid duplicating):',
    ...(map.peerActiveOrConfirmed.length > 0
      ? map.peerActiveOrConfirmed.map(e => `- ${renderAdvisoryFamilyLine(e)}`)
      : ['- (none yet)']),
  ]
  const fullText = lines.join('\n')
  if (opts.maxBytes === undefined) return { text: fullText, fullText, omitted: 0 }
  const hint = opts.fullMapPath
    ? `full map: sed -n 'A,Bp' ${opts.fullMapPath}`
    : 'full map truncated at physical brief byte ceiling'
  const bounded = renderHeadWithinBytes(lines, opts.maxBytes, hint)
  return { text: bounded.text, fullText, omitted: bounded.omitted }
}

/**
 * Untouched high-priority families for the non-idle Earned Completion backstop: skips every family already touched
 * or confirmed on the peer board (by any worker, including self and deterministic floor).
 */
export function selectBackstopUntouchedFamilies(
  map: AdvisorySurfaceMap,
): readonly AdvisoryFamilyEntry[] {
  return map.families.filter(f => f.touchedBy.length === 0 && f.confirmedCount === 0)
}

/** Render the non-idle backstop steer block pointing an early-stopping worker at untouched high-ranked families. */
export function renderBackstopUntouchedSection(
  untouched: readonly AdvisoryFamilyEntry[],
  maxBytes?: number,
): string {
  if (untouched.length === 0) return ''
  const lines: string[] = [
    'Advisory Surface Map — untouched high-priority families remaining (non-idle backstop):',
    ...untouched.map(e => `- ${renderAdvisoryFamilyLine(e)}`),
    'Do not stall on a single stale endpoint: pivot freely to any untouched high-priority family above or related cross-file auth/tenancy logic, post a brief claim with kovo-board, and prove every real defect with kovo-run --prove.',
  ]
  if (maxBytes === undefined) return lines.join('\n')
  return renderHeadWithinBytes(
    lines,
    maxBytes,
    'additional untouched families omitted at brief byte ceiling',
  ).text
}
