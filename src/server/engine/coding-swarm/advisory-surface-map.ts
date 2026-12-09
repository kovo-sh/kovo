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
 * Compiled Next.js Server Actions (`#next-action:<40|42-hex>` opIds harvested from live page chunks) render FIRST in a
 * dedicated wire-ready section (page path, `Next-Action` id, export name); while any exist, uncompiled static
 * `#action:<export>` source symbols collapse to a per-family count in the inline brief (the spilled full map keeps them).
 *
 * Target-agnostic (REST, GraphQL, RPC, Next-Action across any framework) and zero arbitrary numeric item caps:
 * inline rendering is bounded strictly by physical byte budgets (`resolveSwarmSessionBriefMaxBytes`).
 */
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import {
  byString,
  extractApiNamespace,
  extractRouteFamily,
  normalizeRouteShape,
  type FamilyPriorityRanks,
} from '../../core/coverage/obligation-priority.ts'
import type {
  KovoScanRuntime,
  OpenFrontierSnapshot,
  RuntimeSurfaceTemplate,
  RuntimeWireTemplate,
} from '../../core/ports/kovo-scan-runtime.ts'
import { stripSyntheticOperationFragment } from '../../protocol/wire-target.ts'
import type { MinimalSwarmBoard } from './board.ts'
import { codingSwarmProofApiPreamble, type SwarmFloorPersona } from './swarm-floor.ts'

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

/** One compiled, wire-ready Server Action: invoke as `POST <pagePath>` with header `Next-Action: <actionId>`. */
export interface AdvisoryCompiledAction {
  readonly opId: string
  readonly pagePath: string
  readonly actionId: string
  readonly exportName: string | null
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
  /** Compiled `#next-action:` operations (shared wire-target id rule), sorted by page path then id. */
  readonly compiledActions: readonly AdvisoryCompiledAction[]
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
    'The map and /surface/ are NOT complete: when source reveals an operation whose live wire id or path ' +
      'parameters are missing, resolve them live with kovo-run scripts (kovo.get), never with curl or wget.',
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
    // The script API contract is static per host capability (KV-prefix stable); minimal offers only `bash`.
    rt.kernel.runProofScript ? codingSwarmProofApiPreamble('bash') : '',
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

/** Uncompiled static Server Action symbol (`METHOD /page#action:<export>` from the repo route IR): no wire id. */
const isStaticActionOpId = (opId: string): boolean => opId.includes('#action:')

/** `METHOD /path#next-action:<id>` -> compiled action, validated by the shared wire-target rule; else `null`. */
function compiledActionOf(
  opId: string | undefined,
  exportName: string | undefined,
): AdvisoryCompiledAction | null {
  const at = opId?.trim().indexOf(' ') ?? -1
  if (!opId || at < 0) return null
  const wire = stripSyntheticOperationFragment(opId.trim().slice(at + 1))
  if (!wire.ok || wire.suffix?.protocol !== 'next-action') return null
  return {
    opId: opId.trim(),
    pagePath: wire.path,
    actionId: wire.suffix.opId,
    exportName: exportName?.trim() || null,
  }
}

function collectCompiledActions(input: AdvisorySurfaceMapInput): AdvisoryCompiledAction[] {
  const byId = new Map<string, AdvisoryCompiledAction>()
  const templates = [...(input.surfaceTemplates ?? []), ...(input.wireTemplates ?? [])]
  for (const t of templates) {
    const exportName =
      'exportName' in t && typeof t.exportName === 'string' ? t.exportName : undefined
    const action = compiledActionOf(t.opId, exportName)
    if (!action) continue
    const key = `${action.pagePath}#${action.actionId}`
    const prev = byId.get(key)
    if (!prev || (!prev.exportName && action.exportName)) byId.set(key, action)
  }
  return [...byId.values()].sort(
    (a, b) => byString(a.pagePath, b.pagePath) || byString(a.actionId, b.actionId),
  )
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
    const family = extractRouteFamily(pathTemplate, opts?.opId)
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
      namespace: extractApiNamespace(family, undefined),
      rank: ranks?.get(family) ?? null,
      methods,
      samplePaths,
      opIds,
      actionNames: [...g.actionNames].sort(byString),
      parameterized: samplePaths.some(p => p.split('/').includes('{id}')),
      mutating: methods.some(m => isStateChangingMethod(m)),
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
      ? extractRouteFamily(input.suggestedFocusFamily, undefined)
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
  const compiledActions = collectCompiledActions(input)
  return { families, suggestedFocus, untouchedFamilies, peerActiveOrConfirmed, compiledActions }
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

/** Board / lease label prefix of an area derived from broker-observed wire templates. */
const HTTP_AREA_PREFIX = 'http:'

/**
 * Lease label of the HTTP area a wire template belongs to: the shared opId-aware API namespace of its route family,
 * so object-id segments never lead an area and a Server Action / RPC op multiplexed on a page path gets its own
 * `#<protocol>` area (`http:/page#next-action`) instead of collapsing into the bare page.
 */
export function httpAreaOf(template: {
  readonly pathTemplate: string
  readonly opId?: string
}): string {
  const family = extractRouteFamily(template.pathTemplate, template.opId)
  return `${HTTP_AREA_PREFIX}${extractApiNamespace(family, undefined)}`
}

/**
 * Take the next starting focus family for a leased area from a priority-ordered focus queue (the full
 * `assignStartingFocusFamilies` order, mutated in place). An HTTP area takes the best remaining family inside its own
 * opId-aware namespace (same key as `httpAreaOf` and `AdvisoryFamilyEntry.namespace`), so its focus is a family the
 * advisory map actually lists; any other area takes the queue head. `undefined` when nothing matches.
 */
export function takeAreaFocusFamily(queue: string[], area: string): string | undefined {
  if (!area.startsWith(`${HTTP_AREA_PREFIX}/`)) return queue.shift()
  const namespace = extractApiNamespace(area.slice(HTTP_AREA_PREFIX.length), undefined)
  const idx = queue.findIndex(f => extractApiNamespace(f, undefined) === namespace)
  return idx < 0 ? undefined : queue.splice(idx, 1)[0]
}

/**
 * One compact, high-signal line per route/RPC family. `collapseStaticActions` replaces uncompiled `#action:<export>`
 * opIds with their count (used while compiled wire-ready actions are listed above the families).
 */
export function renderAdvisoryFamilyLine(
  entry: AdvisoryFamilyEntry,
  opts: { readonly collapseStaticActions?: boolean } = {},
): string {
  const staticActions = opts.collapseStaticActions ? entry.opIds.filter(isStaticActionOpId) : []
  const opIds =
    staticActions.length > 0 ? entry.opIds.filter(o => !isStaticActionOpId(o)) : entry.opIds
  const parts = [
    entry.rank !== null ? `[rank #${entry.rank + 1}]` : '',
    entry.family,
    `| methods=${entry.methods.join(',') || '?'}`,
    `| paths=${entry.samplePaths.join(',')}`,
    opIds.length > 0 ? `| opIds=${opIds.join(',')}` : '',
    staticActions.length > 0
      ? `| staticActions=${staticActions.length} (uncompiled source symbols, no Next-Action id)`
      : '',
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

/** Wire-ready compiled Server Action line: exact page path, `Next-Action` header id, and export name. */
function renderCompiledActionLine(action: AdvisoryCompiledAction): string {
  const name = action.exportName ? ` | export=${action.exportName}` : ''
  return `- POST ${action.pagePath} | Next-Action: ${action.actionId}${name} | opId=${action.opId}`
}

/**
 * Render the Advisory Surface Map: compiled wire-ready Server Actions first (when any), then three sections:
 *   (a) suggested starting focus for THIS worker,
 *   (b) remaining untouched high-priority families,
 *   (c) already-claimed / confirmed families on the peer board.
 * While compiled actions exist, the inline `text` collapses uncompiled `#action:` symbols per family; `fullText`
 * (the spilled full map) keeps them.
 */
export function renderAdvisorySurfaceMap(
  map: AdvisorySurfaceMap,
  opts: {
    readonly maxBytes?: number
    readonly fullMapPath?: string
    /** The worker's assigned focus label, rendered in (a) when it names no listed family. */
    readonly focusLabel?: string
  } = {},
): RenderedAdvisoryMap {
  if (map.families.length === 0 && map.compiledActions.length === 0)
    return { text: '', fullText: '', omitted: 0 }
  const linesFor = (collapseStaticActions: boolean): string[] => {
    const line = (e: AdvisoryFamilyEntry) =>
      `- ${renderAdvisoryFamilyLine(e, { collapseStaticActions })}`
    return [
      '## Advisory Surface Map (starting hint & coverage tracker — NOT a single-obligation lock-in)',
      ...(map.compiledActions.length > 0
        ? [
            '### Compiled Next.js Server Actions (wire-ready: POST the page path with the exact Next-Action header id):',
            ...map.compiledActions.map(renderCompiledActionLine),
          ]
        : []),
      '### (a) Suggested starting focus for this worker:',
      map.suggestedFocus
        ? line(map.suggestedFocus)
        : opts.focusLabel
          ? `- ${opts.focusLabel} (your assigned area: no listed family matches it exactly; map it from source + below)`
          : '- (none assigned — pick from the top untouched high-priority families below)',
      '### (b) Remaining untouched high-priority families:',
      ...(map.untouchedFamilies.length > 0
        ? map.untouchedFamilies.map(line)
        : ['- (none — all listed families have peer activity or confirmations)']),
      '### (c) Already-claimed / confirmed on peer board (avoid duplicating):',
      ...(map.peerActiveOrConfirmed.length > 0
        ? map.peerActiveOrConfirmed.map(line)
        : ['- (none yet)']),
    ]
  }
  const fullText = linesFor(false).join('\n')
  const lines = linesFor(map.compiledActions.length > 0)
  if (opts.maxBytes === undefined) return { text: lines.join('\n'), fullText, omitted: 0 }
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
