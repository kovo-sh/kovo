/**
 * brief-self-file-caller.mts — `DJ_PRODUCTION_CALLER_SELF_FILE` (every brief carrying a `## Deliverable Check`,
 * wired into scripts/check-worker-brief.mjs `lintWorkerBrief`).
 *
 * `findProductionCallers` (lib/deliverable-production-caller.mts) always skips the rule's declaring `file`: a library
 * export needs a real external caller. A `production_caller` / `member_caller` rule whose only reachable caller is
 * that same file can therefore never pass after the run. The lint rejects it before dispatch when either holds:
 *   1. the rule's `callerGlob` is the declaring `file`, or (with a repo root) its only non-test source match under
 *      the repo is that file;
 *   2. the brief's `Caller Fan-Out Table` rows naming the symbol cite only the declaring file.
 * A "`<name>`: non-runtime — <why>" line (the DJ_PRODUCTION_CALLER_MISSING escape) opts a symbol out.
 */
import { globSync, statSync } from 'node:fs'
import { join, sep } from 'node:path'
import { parseDeliverableCheck, type CallerRule } from './cutover-manifest-check.mts'
import { isTestPath, SOURCE_EXT } from './deliverable-production-caller.mts'
import {
  finding,
  markerJustified,
  NON_RUNTIME,
  scanLines,
  sectionAfter,
  type BriefLine,
  type DesignJamGateFinding,
} from './design-jam-brief-gates.mts'

const FAN_OUT_LABEL = /\bcaller\s+fan[\s-]?out\s+table\b/i
const TABLE_SEPARATOR = /^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?\s*$/
const ROW_PATH = /[\w.@$-]+(?:\/[\w.@$-]+)+/g

const norm = (p: string): string => p.replace(/^\.\//, '')
const callerName = (r: CallerRule): string => (r.kind === 'production_caller' ? r.export : r.name)

/** Non-test source files `glob` matches under `repoRoot` (the same filter the post-run caller search applies). */
function nonTestMatches(repoRoot: string, glob: string): string[] {
  return globSync(glob, {
    cwd: repoRoot,
    exclude: (p: string) => /(?:^|[/\\])(?:node_modules|\.git)$/.test(String(p)),
  })
    .map(f => f.split(sep).join('/'))
    .filter(f => SOURCE_EXT.test(f) && !isTestPath(f) && statSync(join(repoRoot, f)).isFile())
}

/** Data rows (header and separator dropped) of every `Caller Fan-Out Table` in the brief. */
function fanOutRows(lines: readonly BriefLine[]): string[] {
  return lines.flatMap((l, i) => {
    if (l.fenced || !FAN_OUT_LABEL.test(l.text)) return []
    const rows = sectionAfter(lines, i).filter(r => !r.fenced && r.text.trim().startsWith('|'))
    const at = rows.findIndex(r => TABLE_SEPARATOR.test(r.text))
    return (at < 0 ? rows : rows.slice(at + 1)).map(r => r.text)
  })
}

/** The fan-out rows naming `name` cite at least one path, and every cited path is `file`. */
function fanOutSelfOnly(rows: readonly string[], name: string, file: string): boolean {
  const paths = rows
    .filter(r => r.split(/[^\w$]+/).includes(name))
    .flatMap(r => r.match(ROW_PATH) ?? [])
    .map(norm)
  return paths.length > 0 && paths.every(p => p === file)
}

/**
 * `DJ_PRODUCTION_CALLER_SELF_FILE` findings. `repoRoot` (null: skip the glob expansion) resolves a wildcard
 * `callerGlob` against the base checkout; a literal glob equal to the declaring file fails without one.
 */
export function selfFileCallerFindings(
  brief: string,
  repoRoot: string | null,
): DesignJamGateFinding[] {
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind !== 'present') return []
  const lines = scanLines(brief)
  const rows = fanOutRows(lines)
  const matches = new Map<string, string[]>()
  const expand = (root: string, glob: string): string[] => {
    const hit = matches.get(glob) ?? nonTestMatches(root, glob)
    matches.set(glob, hit)
    return hit
  }
  return parsed.manifest.must_exist.flatMap(r => {
    if (r.kind !== 'production_caller' && r.kind !== 'member_caller') return []
    const name = callerName(r)
    const file = norm(r.file)
    const glob = norm(r.callerGlob)
    const globSelf =
      glob === file ||
      (repoRoot !== null && /[*?[{]/.test(glob) && expand(repoRoot, glob).join() === file)
    const why = globSelf
      ? `callerGlob "${r.callerGlob}" reaches only the declaring file ${file}`
      : fanOutSelfOnly(rows, name, file)
        ? `the Caller Fan-Out Table lists only the declaring file ${file} as a caller of ${name}`
        : null
    if (why === null || markerJustified(lines, NON_RUNTIME, name)) return []
    return [
      {
        ...finding(
          'DJ_PRODUCTION_CALLER_SELF_FILE',
          parsed.line,
          `${r.kind} ${name}: ${why}`,
          `a callerGlob / Caller Fan-Out Table row naming a real external caller file of ${name}, or a line ` +
            `"\`${name}\`: non-runtime — <why no production caller>"`,
        ),
        rationale:
          'The post-run production_caller / member_caller search always skips the declaring file, so a caller ' +
          'that lives only there can never satisfy the Deliverable Check.',
      },
    ]
  })
}
