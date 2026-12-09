#!/usr/bin/env node
/**
 * Agent-docs historical decision-tag ban (<10ms, hermetic, read-only).
 *
 * Agent docs once cited past user decisions by shorthand (an all-caps tag followed by the chosen option letter),
 * which every reader had to decode from chat history. Those tags were rewritten into plain English; this check
 * keeps them from coming back. It scans `AGENTS.md` and every `.agents/**\/*.md` file and fails closed (exit 1,
 * one `file:line` diagnostic per hit) on any `TAG: x` match of `HISTORICAL_TAG_RE` outside fenced code blocks.
 *
 * Allowed:
 *   - Fenced code blocks (``` or ~~~, any indent) — illustrative legacy examples and wire-format samples.
 *   - Live operator prompt / wire-format tags in `ALLOWED_TAGS` (e.g. `DECISION:`, `RELEASE:`).
 *   - Mixed-case commit trailers (`Reviewed-by:`, `Kernel-cosmetic:`, `Verdict-flip:`, `Expedited-kernel-fix:`,
 *     `Post-review:`, `Closes-post-review:`, `Agent-docs-author:`) never match the all-caps pattern.
 * An unclosed code fence fails closed: it would otherwise hide the rest of the file from the scan.
 *
 * Exit 0 when clean, 1 on any hit or unreadable doc.
 *   node scripts/check-agent-docs-tags.ts [--json] [--root <repo-dir>]
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

/** An all-caps tag (>= 4 chars) followed by a single option letter: the historical decision shorthand. */
export const HISTORICAL_TAG_RE = /\b[A-Z][A-Z0-9-]{3,}: [a-d]\b/g

/** Live operator prompt / wire-format tags that legitimately take option letters in agent docs. */
export const ALLOWED_TAGS: ReadonlySet<string> = new Set([
  'DECISION',
  'HANDOFF-READY',
  'ACTION',
  'RELEASE',
  'RELEASE-FOLLOWUP',
])

const FENCE_RE = /^\s*(`{3,}|~{3,})/

export interface TagHit {
  file: string
  line: number
  tag: string
  text: string
}

export interface AgentDocsTagsReport {
  ok: boolean
  root: string
  filesScanned: number
  hits: TagHit[]
  /** One `file:line` diagnostic per hit, unclosed fence, or unreadable doc; empty on PASS. */
  errors: string[]
}

function listMarkdown(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...listMarkdown(path))
    else if (entry.isFile() && entry.name.endsWith('.md')) out.push(path)
  }
  return out.sort()
}

/** Full hyphenated token ending at `tagStart + tag.length` (so `X-ACTION` is never read as `ACTION`). */
function fullToken(line: string, tagStart: number, tag: string): string {
  const prefix = /[A-Za-z0-9_-]*$/.exec(line.slice(0, tagStart))?.[0] ?? ''
  return prefix + tag
}

/** Pure scan of one markdown body. Returns hits plus an unclosed-fence error line (or null). */
export function scanMarkdown(
  file: string,
  body: string,
): { hits: TagHit[]; unclosedFenceLine: number | null } {
  const hits: TagHit[] = []
  let fence: { char: string; len: number; line: number } | null = null
  const lines = body.split('\n')
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i]!
    const fenceMatch = FENCE_RE.exec(text)
    if (fence) {
      const closes =
        fenceMatch !== null &&
        fenceMatch[1]![0] === fence.char &&
        fenceMatch[1]!.length >= fence.len &&
        text.trim() === fenceMatch[1]
      if (closes) fence = null
      continue
    }
    if (fenceMatch) {
      fence = { char: fenceMatch[1]![0]!, len: fenceMatch[1]!.length, line: i + 1 }
      continue
    }
    for (const m of text.matchAll(HISTORICAL_TAG_RE)) {
      const tag = m[0].slice(0, m[0].indexOf(':'))
      if (ALLOWED_TAGS.has(fullToken(text, m.index, tag))) continue
      hits.push({ file, line: i + 1, tag: m[0], text: text.trim() })
    }
  }
  return { hits, unclosedFenceLine: fence ? fence.line : null }
}

/** Pure check over `<root>/AGENTS.md` + `<root>/.agents/**\/*.md`. Never throws. */
export function checkAgentDocsTags(root: string = REPO_ROOT): AgentDocsTagsReport {
  const absRoot = resolve(root)
  const report: AgentDocsTagsReport = {
    ok: false,
    root: absRoot,
    filesScanned: 0,
    hits: [],
    errors: [],
  }
  let paths: string[]
  try {
    paths = [join(absRoot, 'AGENTS.md'), ...listMarkdown(join(absRoot, '.agents'))]
  } catch (err) {
    report.errors.push(
      `cannot read ${join(absRoot, '.agents')}: ${err instanceof Error ? err.message : String(err)}`,
    )
    return report
  }
  for (const path of paths) {
    const file = relative(absRoot, path)
    let body: string
    try {
      body = readFileSync(path, 'utf8')
    } catch (err) {
      report.errors.push(`cannot read ${file}: ${err instanceof Error ? err.message : String(err)}`)
      continue
    }
    report.filesScanned++
    const { hits, unclosedFenceLine } = scanMarkdown(file, body)
    for (const h of hits) {
      report.hits.push(h)
      report.errors.push(
        `${h.file}:${h.line}: historical decision tag \`${h.tag}\` — restate the decision in plain English ` +
          '(or move an illustrative example into a fenced code block)',
      )
    }
    if (unclosedFenceLine !== null)
      report.errors.push(
        `${file}:${unclosedFenceLine}: unclosed code fence hides the rest of the file from the tag scan`,
      )
  }
  report.ok = report.errors.length === 0
  return report
}

export function formatAgentDocsTagsReport(r: AgentDocsTagsReport): string {
  if (r.ok) return `agent-docs-tags PASS ${r.filesScanned} files (0 historical decision tags)`
  return `agent-docs-tags FAIL\n${r.errors.map(e => `  ${e}`).join('\n')}`
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const rootIdx = argv.indexOf('--root')
  if (rootIdx >= 0 && !argv[rootIdx + 1]) {
    console.error('check-agent-docs-tags: FAIL — --root requires a directory')
    return 1
  }
  const root = rootIdx >= 0 ? resolve(argv[rootIdx + 1]!) : REPO_ROOT
  const report = checkAgentDocsTags(root)
  const out = argv.includes('--json')
    ? JSON.stringify(report, null, 2)
    : formatAgentDocsTagsReport(report)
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
        `check-agent-docs-tags: FAIL — ${err instanceof Error ? err.message : String(err)}`,
      )
      process.exitCode = 1
    },
  )
}
