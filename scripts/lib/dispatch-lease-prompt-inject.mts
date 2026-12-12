/**
 * Host-injected worker lease section (TURN-KILLER-SYSTEMIC-BC: b).
 *
 * The dispatch DAG JSON `lease` array (or `--lease`) is the single source of truth for a worker's file lease. This
 * module renders it as a canonical `## Strictly Scoped File Lease (Host-Injected from DAG)` prompt section, so briefs
 * no longer need a hand-written lease list. When a brief still carries a manual `Strictly Scoped File Lease` section,
 * its listed paths are compared to the typed lease: identical sets are replaced in place by the canonical section,
 * divergent sets fail closed with a structured `lease_section_drift` conflict so the brief and JSON lease can never
 * silently disagree.
 */

export const HOST_LEASE_HEADING = '## Strictly Scoped File Lease (Host-Injected from DAG)'

const MANUAL_LEASE_HEADING = /^(#{1,6})[ \t]+Strictly Scoped File Lease\b/i
const ANY_HEADING = /^(#{1,6})[ \t]+\S/
const FENCE = /^[ \t]*(```|~~~)/
const BULLET = /^[ \t]*[-*+][ \t]+(.*\S)[ \t]*$/
const CODE_SPAN = /`([^`]+)`/

export type LeasePromptInjectInput = {
  promptText: string
  lease: readonly string[]
  allowKernel: boolean
}

export type LeasePromptInjection =
  | { kind: 'unchanged'; reason: 'empty_lease'; promptText: string }
  | { kind: 'injected'; promptText: string }
  | { kind: 'deduplicated'; replacedSections: number; promptText: string }
  | {
      kind: 'conflict'
      code: 'lease_section_drift'
      message: string
      /** Paths in the DAG lease that the brief's manual section omits. */
      dagOnly: string[]
      /** Paths the brief's manual section lists that the DAG lease does not grant. */
      briefOnly: string[]
      /** Manual lease headings found in the brief, in document order. */
      headings: string[]
    }

type ManualSection = { heading: string; start: number; end: number; paths: string[] }

function normalizeLease(lease: readonly string[]): string[] {
  const paths = lease.map(entry => entry.trim())
  const blank = paths.findIndex(path => path === '')
  if (blank !== -1)
    throw new TypeError(`lease entry ${blank} is blank; DAG lease paths must be non-empty`)
  return [...new Set(paths)].sort()
}

/** Render the canonical host lease section for a non-empty, normalized lease. */
function renderLeaseSection(lease: readonly string[], allowKernel: boolean): string {
  const paths = normalizeLease(lease)
  const lines = [
    HOST_LEASE_HEADING,
    '',
    'Source of truth: the dispatch DAG JSON `lease` array. Edit only these paths; any other edit is a lease overrun.',
    '',
    ...paths.map(path => `- \`${path}\``),
  ]
  if (allowKernel) {
    lines.push(
      '',
      'Kernel files are leased: behavioral kernel diffs follow the R3-05 independent kernel review lane ' +
        '(`.agents/rules/r3-05-kernel-review.md`); `ACTION MERGE NOW` does not apply.',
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
 * section gets the canonical section appended; a matching manual section is replaced in place; a divergent one is a
 * structured conflict (fail closed — the caller must not dispatch).
 */
export function injectLeaseSectionIntoPrompt({
  promptText,
  lease,
  allowKernel,
}: LeasePromptInjectInput): LeasePromptInjection {
  const paths = normalizeLease(lease)
  if (paths.length === 0) return { kind: 'unchanged', reason: 'empty_lease', promptText }

  const canonical = renderLeaseSection(paths, allowKernel)
  const lines = promptText.split(/\r?\n/)
  const sections = findManualSections(lines)
  if (sections.length === 0) {
    const body = promptText.trimEnd()
    return { kind: 'injected', promptText: body ? `${body}\n\n${canonical}\n` : `${canonical}\n` }
  }

  const leased = new Set(paths)
  const briefPaths = new Set(sections.flatMap(section => section.paths))
  const dagOnly = paths.filter(path => !briefPaths.has(path))
  const briefOnly = [...briefPaths].filter(path => !leased.has(path)).sort()
  if (dagOnly.length > 0 || briefOnly.length > 0) {
    const headings = sections.map(section => section.heading)
    const drift = [
      dagOnly.length ? `DAG-only: ${dagOnly.join(', ')}` : '',
      briefOnly.length ? `brief-only: ${briefOnly.join(', ')}` : '',
    ]
      .filter(Boolean)
      .join('; ')
    return {
      kind: 'conflict',
      code: 'lease_section_drift',
      message: `brief lease section (${headings.join(' | ')}) diverges from the DAG JSON lease — ${drift}`,
      dagOnly,
      briefOnly,
      headings,
    }
  }

  const spliced = spliceSections(lines, sections, canonical)
  return { kind: 'deduplicated', replacedSections: sections.length, promptText: `${spliced}\n` }
}
