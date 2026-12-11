#!/usr/bin/env node
/**
 * `.agents/{skills,room-skills,rules}/**` single-read hard gate (<10ms, hermetic, read-only).
 *
 * The `read_file` tool silently truncates any file over its platform single-read boundary (46,080 bytes OR
 * 800 lines), so an oversized skill or auto-injected rule loses its bottom sections for every agent that loads
 * it — the same failure class `scripts/check-agents-md-size.ts` guards for `AGENTS.md`. This check walks every
 * `*.md` file under `.agents/skills/`, `.agents/room-skills/` (room-host-only skills), and `.agents/rules/` and
 * fails closed when any one exceeds either boundary, or when a tree cannot be read. `.agents/skills/` is required;
 * `.agents/room-skills/` and `.agents/rules/` are scanned whenever they exist.
 * Fix an over-limit skill by moving a topic into an on-demand reference doc beside its `SKILL.md`
 * (e.g. `.agents/room-skills/room-manager/rules/routing-ladder.md`) behind a one-line relative link; fix an
 * over-limit rule by splitting it into narrower single-topic rule files.
 *
 * Exit 0 when every file fits, 1 otherwise.
 *   node scripts/check-skill-read-limits.ts [--json] [--root <repo-dir>]
 */
import { readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { walkFiles } from './lib/source-walk.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

/** `read_file` single-read platform byte boundary (45 KB). */
export const MAX_SKILL_READ_BYTES = 46_080 // kovo-cap: physical:READ_FILE_SINGLE_READ_BYTES
/** `read_file` single-read platform line boundary. */
export const MAX_SKILL_READ_LINES = 800 // kovo-cap: physical:READ_FILE_SINGLE_READ_LINES

export const SKILLS_DIR = join('.agents', 'skills')
/** Room-host-only skills; optional, but fails closed when present and empty/unreadable (same as RULES_DIR). */
export const ROOM_SKILLS_DIR = join('.agents', 'room-skills')
export const RULES_DIR = join('.agents', 'rules')

/** Scanned doc trees: `required` trees fail closed when missing; every tree fails closed when unreadable. */
const DOC_TREES: readonly { dir: string; required: boolean; fix: string }[] = [
  {
    dir: SKILLS_DIR,
    required: true,
    fix: 'Move a topic into an on-demand reference doc beside its SKILL.md behind a one-line relative link.',
  },
  {
    dir: ROOM_SKILLS_DIR,
    required: false,
    fix: 'Move a topic into an on-demand reference doc beside its SKILL.md behind a one-line relative link.',
  },
  {
    dir: RULES_DIR,
    required: false,
    fix: 'Split the rule into narrower single-topic rule files under .agents/rules/.',
  },
]

export interface SkillFileReport {
  file: string
  bytes: number
  lines: number
  ok: boolean
}

export interface SkillReadLimitsReport {
  ok: boolean
  root: string
  maxBytes: number
  maxLines: number
  files: SkillFileReport[]
  /** One actionable line per violation (over-limit file or unreadable tree); empty on PASS. */
  errors: string[]
}

/** Line count as a single-read tool sees it: a trailing newline does not open an extra line. */
export function countLines(text: string): number {
  if (text.length === 0) return 0
  const breaks = text.split('\n').length - 1
  return text.endsWith('\n') ? breaks : breaks + 1
}

function checkFile(
  report: SkillReadLimitsReport,
  absRoot: string,
  path: string,
  fix: string,
): void {
  const file = relative(absRoot, path)
  let buf: Buffer
  try {
    buf = readFileSync(path)
  } catch (err) {
    report.errors.push(`cannot read ${file}: ${err instanceof Error ? err.message : String(err)}`)
    return
  }
  const bytes = buf.length
  const lines = countLines(buf.toString('utf8'))
  const ok = bytes <= report.maxBytes && lines <= report.maxLines
  report.files.push({ file, bytes, lines, ok })
  if (ok) return
  const over = [
    bytes > report.maxBytes ? `${bytes} bytes > ${report.maxBytes}` : '',
    lines > report.maxLines ? `${lines} lines > ${report.maxLines}` : '',
  ].filter(Boolean)
  report.errors.push(
    `${file} is over the read_file single-read limit (${over.join(', ')}); read_file silently truncates it. ${fix}`,
  )
}

/** Pure check over `<root>/.agents/{skills,room-skills,rules}/**\/*.md`. Never throws. */
export function checkSkillReadLimits(
  root: string = REPO_ROOT,
  maxBytes: number = MAX_SKILL_READ_BYTES,
  maxLines: number = MAX_SKILL_READ_LINES,
): SkillReadLimitsReport {
  const absRoot = resolve(root)
  const report: SkillReadLimitsReport = {
    ok: false,
    root: absRoot,
    maxBytes,
    maxLines,
    files: [],
    errors: [],
  }
  for (const tree of DOC_TREES) {
    const treeDir = join(absRoot, tree.dir)
    let paths: string[]
    try {
      paths = walkFiles(treeDir, { exts: ['.md'] })
    } catch (err) {
      if (!tree.required && (err as NodeJS.ErrnoException).code === 'ENOENT') continue
      report.errors.push(
        `cannot read ${treeDir}: ${err instanceof Error ? err.message : String(err)}`,
      )
      continue
    }
    if (paths.length === 0) report.errors.push(`no *.md files under ${treeDir}`)
    for (const path of paths) checkFile(report, absRoot, path, tree.fix)
  }
  report.ok = report.errors.length === 0
  return report
}

export function formatSkillReadLimitsReport(r: SkillReadLimitsReport): string {
  if (r.ok) {
    const maxB = Math.max(0, ...r.files.map(f => f.bytes))
    const maxL = Math.max(0, ...r.files.map(f => f.lines))
    return `skill-read-limits PASS ${r.files.length} files (largest ${maxB}/${r.maxBytes} bytes, ${maxL}/${r.maxLines} lines)`
  }
  return `skill-read-limits FAIL\n${r.errors.map(e => `  ${e}`).join('\n')}`
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const rootIdx = argv.indexOf('--root')
  if (rootIdx >= 0 && !argv[rootIdx + 1]) {
    console.error('check-skill-read-limits: FAIL — --root requires a directory')
    return 1
  }
  const root = rootIdx >= 0 ? resolve(argv[rootIdx + 1]!) : REPO_ROOT
  const report = checkSkillReadLimits(root)
  const out = argv.includes('--json')
    ? JSON.stringify(report, null, 2)
    : formatSkillReadLimitsReport(report)
  if (report.ok) console.log(out)
  else console.error(out)
  return report.ok ? 0 : 1
}

const isMain =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) {
  main().then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      console.error(
        `check-skill-read-limits: FAIL — ${err instanceof Error ? err.message : String(err)}`,
      )
      process.exitCode = 1
    },
  )
}
