/**
 * Host-injected worker lease section (TURN-KILLER-SYSTEMIC-BC: b).
 *
 * The dispatch DAG JSON `lease` array (or `--lease`) is the single source of truth for a worker's file lease. This
 * module renders it as a canonical prompt section (`SOFT_LEASE_HEADING`: `## File Area Hint (Soft Lease; Hard Fence
 * Below)`; a `--allow-kernel` stream keeps `HOST_LEASE_HEADING`), so briefs no longer need a hand-written lease list.
 * When a brief still carries a manual `Strictly Scoped File Lease` section (or an earlier host section),
 * it is replaced in place by the canonical section: identical path sets are `deduplicated`; divergent sets are
 * `unioned` (RELAX-LEASING a) as soft area-ownership hints, reporting the DAG-only / brief-only paths. Listing a path
 * never authorizes it at landing: the hard kernel / parity / agent-doc fence (dispatch-lease-overrun.mts) still
 * applies to every path the DAG lease (and `--allow-kernel`) does not grant.
 *
 * `injectLeaseWithTurn0Neighborhood` (THROUGHPUT-LAYER3-END2END: c) additionally appends the static
 * `## Turn-0 Symbol & Caller Neighborhood` map (`repo-symbol-neighborhood.mts`) for the concrete leased source files,
 * so workers start from exports / imports / callers / tests instead of a repo-wide `rg` sweep. It is fail-open: a map
 * error never blocks dispatch, it is reported as a structured `unavailable` outcome next to the unchanged injection.
 * The dispatcher's `buildDispatchPlan` runs it for every DAG job that declares a `lease` and logs the outcome with `formatLeaseBriefTelemetry`. Both sections are byte-budgeted: whatever would
 * push the brief past `maxBytes` is omitted and reported (`max_prompt_bytes`), never truncated. A kernel job that loses
 * its lease section to that budget still gets the section's kernel lines (`KERNEL_LINES_HEADING`).
 */

import { KERNEL_FENCE_GLOBS } from './dispatch-lease-overrun.mts'
import { kernelSessionLines } from './kovo-dispatch-kernel-launch.mts'
import {
  formatTurn0SymbolNeighborhood,
  TURN0_NEIGHBORHOOD_HEADING,
} from './repo-symbol-neighborhood.mts'
import type { Turn0Symbols } from './symbol-facts.mts'
import type { SymbolMapLoad } from './symbol-map.mts'

/** Heading of a kernel-leased (`--allow-kernel`) stream: its leased kernel files are a strict grant. */
export const HOST_LEASE_HEADING = '## Strictly Scoped File Lease (Host-Injected from DAG)'
/** Heading of every other stream: the lease is a soft area hint; only the hard fence binds (FIX-NO-COMMITS: a). */
const SOFT_LEASE_HEADING = '## File Area Hint (Soft Lease; Hard Fence Below)'
/** The kernel lines alone, for a brief too long for the lease section. */
const KERNEL_LINES_HEADING = '## Kernel Job (Host-Injected)'
/** Hard fence of the brief: never auto-widened (kovo-dispatch-lease-widen.mts `isHardFencedPath`). */
const HARD_FENCE_GLOBS = [...KERNEL_FENCE_GLOBS, '.agents/**', 'AGENTS.md', 'CLAUDE.md']

/** A brief's manual lease section, or an earlier host section (re-injection replaces it in place). */
const MANUAL_LEASE_HEADING =
  /^(#{1,6})[ \t]+(?:Strictly Scoped File Lease|File Area Hint \(Soft Lease)\b/i
const ANY_HEADING = /^(#{1,6})[ \t]+\S/
const FENCE = /^[ \t]*(```|~~~)/
const BULLET = /^[ \t]*[-*+][ \t]+(.*\S)[ \t]*$/
const CODE_SPAN = /`([^`]+)`/

export type LeasePromptInjectInput = {
  promptText: string
  lease: readonly string[]
  /** The job is on the kernel lane: `allowKernel` or `kernelReview` (`isKernelJob`). */
  allowKernel: boolean
}

export type LeasePromptInjection =
  | { kind: 'unchanged'; reason: 'empty_lease' | 'max_prompt_bytes'; promptText: string }
  | { kind: 'injected'; promptText: string }
  /** The lease section did not fit: only the kernel lines were appended. */
  | { kind: 'kernel_lines'; promptText: string }
  | { kind: 'deduplicated'; replacedSections: number; promptText: string }
  | {
      kind: 'unioned'
      replacedSections: number
      /** The rendered soft-hint area: DAG lease + brief paths, sorted and deduplicated. */
      lease: string[]
      /** Paths in the DAG lease that the brief's manual section omits. */
      dagOnly: string[]
      /** Paths the brief's manual section lists that the DAG lease does not grant. */
      briefOnly: string[]
      promptText: string
    }

type ManualSection = { heading: string; start: number; end: number; paths: string[] }

function normalizeLease(lease: readonly string[]): string[] {
  const paths = lease.map(entry => entry.trim())
  const blank = paths.findIndex(path => path === '')
  if (blank !== -1)
    throw new TypeError(`lease entry ${blank} is blank; DAG lease paths must be non-empty`)
  return [...new Set(paths)].sort()
}

/** Render the canonical host lease section for a non-empty, normalized lease (`granted`: its DAG part). */
function renderLeaseSection(
  lease: readonly string[],
  granted: readonly string[],
  allowKernel: boolean,
): string {
  const paths = normalizeLease(lease)
  const fence = HARD_FENCE_GLOBS.map(g => `\`${g}\``).join(', ')
  const lines = [
    allowKernel ? HOST_LEASE_HEADING : SOFT_LEASE_HEADING,
    '',
    'Source of truth: the dispatch DAG JSON `lease` array (unioned with the brief lease). These paths are your ' +
      'primary area (soft ownership hints).',
    '',
    ...paths.map(path => `- \`${path}\``),
    '',
    `HARD FENCE: ${fence} are protected: never touch them unless explicitly authorized (kernel paths need ` +
      '`--allow-kernel`).',
    '',
    'Outside the hard fence, brief prose such as "do not touch unleased files" does NOT forbid directly coupled ' +
      'callers, tests and `scripts/*-baseline.json` you need for compilation or green checks: edit them and proceed ' +
      '(the landing logs `SOFT_LEASE_WIDENED`). Only when a HARD-FENCED file is required: stop without committing ' +
      'and end your final message with one `LEASE_WIDEN: <repo-relative path>` line per file.',
  ]
  if (allowKernel) {
    lines.push(
      '',
      'Kernel files are leased: behavioral kernel diffs follow the R3-05 independent kernel review lane ' +
        '(`.agents/rules/r3-05-kernel-review.md`); `ACTION MERGE NOW` does not apply.',
      '',
      ...kernelSessionLines(granted),
    )
  }
  return lines.join('\n')
}

/** Locate every manual lease section (outside fenced code) as line ranges `[start, end)`. */
function findManualSections(lines: readonly string[]): ManualSection[] {
  const sections: ManualSection[] = []
  let open: { heading: string; level: number; start: number; paths: string[] } | null = null
  let fenced = false
  const close = (end: number) => {
    if (open) sections.push({ heading: open.heading, start: open.start, end, paths: open.paths })
    open = null
  }
  for (const [index, line] of lines.entries()) {
    if (FENCE.test(line)) {
      fenced = !fenced
      continue
    }
    if (fenced) continue
    const heading = ANY_HEADING.exec(line)
    if (heading && open && heading[1].length <= open.level) close(index)
    const manual = MANUAL_LEASE_HEADING.exec(line)
    if (manual) {
      close(index)
      open = { heading: line.trim(), level: manual[1].length, start: index, paths: [] }
      continue
    }
    const bullet = open ? BULLET.exec(line) : null
    if (open && bullet) open.paths.push((CODE_SPAN.exec(bullet[1])?.[1] ?? bullet[1]).trim())
  }
  close(lines.length)
  return sections
}

/** Every path the brief's own lease section(s) list ([] without one): the lease of a job no DAG node leases. */
export function briefLeasePaths(promptText: string): string[] {
  return findManualSections(promptText.split('\n')).flatMap(section => section.paths)
}

function spliceSections(
  lines: readonly string[],
  sections: readonly ManualSection[],
  canonical: string,
): string {
  const out: string[] = []
  let cursor = 0
  for (const [index, section] of sections.entries()) {
    out.push(...lines.slice(cursor, section.start))
    if (index === 0) out.push(...canonical.split('\n'), '')
    cursor = section.end
    while (cursor < lines.length && lines[cursor].trim() === '') cursor += 1
  }
  out.push(...lines.slice(cursor))
  while (out.length > 0 && out[out.length - 1] === '') out.pop()
  return out.join('\n')
}

/**
 * Inject the DAG lease into a worker prompt. Empty leases leave the prompt untouched; a brief without a manual lease
 * section gets the canonical section appended; manual sections are replaced in place by the canonical section over
 * the union of both path sets (`deduplicated` when identical, else `unioned`).
 */
export function injectLeaseSectionIntoPrompt({
  promptText,
  lease,
  allowKernel,
}: LeasePromptInjectInput): LeasePromptInjection {
  const paths = normalizeLease(lease)
  if (paths.length === 0) return { kind: 'unchanged', reason: 'empty_lease', promptText }

  const lines = promptText.split(/\r?\n/)
  const sections = findManualSections(lines)
  if (sections.length === 0) {
    const canonical = renderLeaseSection(paths, paths, allowKernel)
    const body = promptText.trimEnd()
    return { kind: 'injected', promptText: body ? `${body}\n\n${canonical}\n` : `${canonical}\n` }
  }

  const leased = new Set(paths)
  const briefPaths = new Set(sections.flatMap(section => section.paths).filter(Boolean))
  const dagOnly = paths.filter(path => !briefPaths.has(path))
  const briefOnly = [...briefPaths].filter(path => !leased.has(path)).sort()
  const union = normalizeLease([...paths, ...briefOnly])
  const canonical = renderLeaseSection(union, paths, allowKernel)
  const spliced = `${spliceSections(lines, sections, canonical)}\n`
  const replacedSections = sections.length
  if (dagOnly.length === 0 && briefOnly.length === 0)
    return { kind: 'deduplicated', replacedSections, promptText: spliced }
  return {
    kind: 'unioned',
    replacedSections,
    lease: union,
    dagOnly,
    briefOnly,
    promptText: spliced,
  }
}

export type Turn0NeighborhoodInjectInput = LeasePromptInjectInput & {
  /** The repository's import graph and outlines (symbol-facts.mts `turn0Symbols`, one per dispatch). */
  symbols: Turn0Symbols
  /** UTF-8 byte budget for the resulting brief; a section that would exceed it is omitted, never truncated. */
  maxBytes: number
  /** Budget of the kernel lines alone: they may also take the room `maxBytes` leaves to the seam preamble. */
  kernelMaxBytes: number
}

export type Turn0NeighborhoodOutcome =
  | { kind: 'appended'; files: readonly string[]; load: SymbolMapLoad }
  | { kind: 'skipped'; reason: 'lease_not_injected' | 'no_source_files' }
  | { kind: 'unavailable'; code: 'symbol_map_error'; message: string }
  | { kind: 'omitted'; reason: 'max_prompt_bytes'; promptBytes: number; maxBytes: number }

export type LeasePromptWithNeighborhood = {
  injection: LeasePromptInjection
  neighborhood: Turn0NeighborhoodOutcome
}

/** Drop any earlier Turn-0 neighborhood section (heading up to the next `#`/`##` heading) so re-injection is idempotent. */
function stripNeighborhoodSection(promptText: string): string {
  const lines = promptText.split(/\r?\n/)
  const out: string[] = []
  let skipping = false
  for (const line of lines) {
    if (line.trim() === TURN0_NEIGHBORHOOD_HEADING) skipping = true
    else if (skipping && /^#{1,2}[ \t]+\S/.test(line)) skipping = false
    if (!skipping) out.push(line)
  }
  return out.join('\n')
}

const utf8Bytes = (text: string): number => Buffer.byteLength(text, 'utf8')

const kernelLinesSection = (lease: readonly string[]): string =>
  `\n\n${[KERNEL_LINES_HEADING, '', ...kernelSessionLines(lease)].join('\n')}\n`

/** Room the dispatcher keeps free of rule text and path notes, so a kernel job's lines always have a place. */
export const kernelLinesBytes = (lease: readonly string[]): number =>
  utf8Bytes(kernelLinesSection(lease))

/** The brief when its lease section is over budget: a kernel job keeps its kernel lines while they fit. */
function withoutLeaseSection(
  { promptText, lease, allowKernel }: LeasePromptInjectInput,
  maxBytes: number,
): LeasePromptInjection {
  if (allowKernel) {
    const withLines = `${promptText.trimEnd()}${kernelLinesSection(lease)}`
    if (utf8Bytes(withLines) <= maxBytes) return { kind: 'kernel_lines', promptText: withLines }
  }
  return { kind: 'unchanged', reason: 'max_prompt_bytes', promptText }
}

/**
 * Inject the DAG lease section, then append the Turn-0 symbol/caller neighborhood of the concrete leased source
 * files (the unioned area when the brief listed extra paths). Empty leases pass through untouched; a symbol-map failure keeps the lease injection and
 * surfaces `{ kind: 'unavailable', code: 'symbol_map_error' }` (fail open — dispatch never blocks on the map). A
 * lease section that would exceed `maxBytes` is left out (`max_prompt_bytes`; a kernel job keeps its kernel lines); a
 * neighborhood that would exceed it is `omitted` with the byte counts.
 */
export function injectLeaseWithTurn0Neighborhood({
  symbols,
  maxBytes,
  kernelMaxBytes,
  ...leaseInput
}: Turn0NeighborhoodInjectInput): LeasePromptWithNeighborhood {
  const injected = injectLeaseSectionIntoPrompt(leaseInput)
  if (injected.kind === 'unchanged')
    return { injection: injected, neighborhood: { kind: 'skipped', reason: 'lease_not_injected' } }
  const leasedBytes = utf8Bytes(injected.promptText)
  if (leasedBytes > maxBytes) {
    return {
      injection: withoutLeaseSection(leaseInput, kernelMaxBytes),
      neighborhood: {
        kind: 'omitted',
        reason: 'max_prompt_bytes',
        promptBytes: leasedBytes,
        maxBytes,
      },
    }
  }
  const injection = injected
  let section: ReturnType<typeof formatTurn0SymbolNeighborhood>
  try {
    const lease = injection.kind === 'unioned' ? injection.lease : leaseInput.lease
    section = formatTurn0SymbolNeighborhood({ lease, symbols })
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return { injection, neighborhood: { kind: 'unavailable', code: 'symbol_map_error', message } }
  }
  if (section.kind === 'empty')
    return { injection, neighborhood: { kind: 'skipped', reason: section.reason } }
  const body = stripNeighborhoodSection(injection.promptText).trimEnd()
  const promptText = `${body}\n\n${section.markdown}\n`
  const promptBytes = utf8Bytes(promptText)
  if (promptBytes > maxBytes)
    return {
      injection,
      neighborhood: { kind: 'omitted', reason: 'max_prompt_bytes', promptBytes, maxBytes },
    }
  return {
    injection: { ...injection, promptText },
    neighborhood: { kind: 'appended', files: section.files, load: section.load },
  }
}

/** One `[kovo-dispatch] LEASE_BRIEF` stderr line carrying every field of the injection + neighborhood outcome. */
export function formatLeaseBriefTelemetry(
  stream: string,
  { injection, neighborhood }: LeasePromptWithNeighborhood,
): string {
  const lease =
    injection.kind === 'unchanged'
      ? `lease=unchanged lease_reason=${injection.reason}`
      : injection.kind === 'deduplicated'
        ? `lease=deduplicated replaced_sections=${injection.replacedSections}`
        : injection.kind === 'unioned'
          ? `lease=unioned replaced_sections=${injection.replacedSections} dag_only=${injection.dagOnly.length} ` +
            `brief_only=${injection.briefOnly.length}`
          : injection.kind === 'kernel_lines'
            ? 'lease=kernel_lines lease_reason=max_prompt_bytes'
            : 'lease=injected'
  const turn0 = (() => {
    switch (neighborhood.kind) {
      case 'appended': {
        const { cache, elapsedMs, pruned } = neighborhood.load
        return (
          `turn0=appended files=${neighborhood.files.join(',')} cache=${cache} ` +
          `elapsed_ms=${Math.round(elapsedMs)} pruned=${pruned.length}`
        )
      }
      case 'skipped':
        return `turn0=skipped reason=${neighborhood.reason}`
      case 'unavailable':
        return `turn0=unavailable code=${neighborhood.code} message=${JSON.stringify(neighborhood.message)}`
      case 'omitted':
        return (
          `turn0=omitted reason=${neighborhood.reason} prompt_bytes=${neighborhood.promptBytes} ` +
          `max_bytes=${neighborhood.maxBytes}`
        )
    }
  })()
  return `[kovo-dispatch] LEASE_BRIEF job=${stream} ${lease} ${turn0}`
}
