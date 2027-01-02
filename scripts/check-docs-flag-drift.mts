#!/usr/bin/env node
/**
 * check-docs-flag-drift.mts — static guard (FLEET-OPS-AUTOMATIONS: d): every `--flag` that
 * `.agents/room-skills/**\/*.md` documents for the `kovo-dispatch` dispatcher must exist in its
 * `--help` text (the module's exported `USAGE`) or be accepted by its argv parser (`parseDispatchArgs`).
 * The dispatcher module is only imported (never spawned), so it carries no landing decision.
 *
 * Attribution (a flag counts only when it belongs to a dispatch invocation):
 *   - inline code span / fenced command line: flags after the dispatcher script up to the span end or a
 *     shell separator (` | `, `&&`, `||`, `;`); fenced lines ending in `\` continue the command;
 *   - a bare `--flag` span attaches to the latest command-bearing span of the same clause, so
 *     "`<dispatcher>` with `--hold`" is checked; "`dispatch-worker.mjs --x` or `--y`" is not.
 * Skipped: placeholder templates (`--<flag>` never matches the flag grammar) and flags whose clause
 * carries a negative-example marker ("never pass", "do not pass", "removed", ...).
 *
 * CLI: node scripts/check-docs-flag-drift.mts [--repo <dir>]   (exit 0 OK, 1 phantom flags, 2 usage)
 * `--repo` selects the docs tree; the dispatcher is always this checkout's sibling `kovo-dispatch.mjs`.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseDispatchArgs } from './lib/kovo-dispatch-args.mts'
import { KovoDispatchUsageError } from './lib/kovo-dispatch-results.mjs'

const SELF = fileURLToPath(import.meta.url)
const DEFAULT_REPO = resolve(SELF, '..', '..')
const DISPATCH_STEM = 'kovo-dispatch'
export const DISPATCH_SCRIPT = `scripts/${DISPATCH_STEM}.mjs`
export const DOCS_ROOT = '.agents/room-skills'

const FLAG_RE = /(?<![\w-])--[a-z][a-z0-9]*(?:-[a-z0-9]+)*/g
const DISPATCH_RE = /kovo-dispatch\.mjs(?![\w.-])/g
const SCRIPT_TOKEN_RE = /[\w./-]+\.(?:mjs|mts|cjs|js|ts|sh|py)(?![\w.-])/
const NEGATIVE_RE =
  /\b(?:never|do not|don't|does not|doesn't|must not|no longer)\s+(?:pass|use|add|accept|support|invent)\b|\bremoved\b|\bdeprecated\b/i
const CLAUSE_SPLIT_RE = /[;()|]|[.!?](?:\s|$)|\s[—–]\s/g
const CLAUSE_BREAK_RE = /[;()|]|[.!?](?:\s|$)|\s[—–]\s/
const SHELL_SEPARATOR_RE = /\s\|\s|&&|\|\||;/

export interface MarkdownInput {
  file: string
  text: string
}
export interface DocumentedFlag {
  file: string
  line: number
  flag: string
}
export interface DocsFlagDriftResult {
  ok: boolean
  phantoms: DocumentedFlag[]
  checked: number
  files: number
}
interface InlineSpan {
  start: number
  end: number
  text: string
}

/** Every `--flag` in help text; `--allow-gemini-research|ops` also yields `--allow-gemini-ops`. */
export function extractHelpFlags(helpText: string): Set<string> {
  const flags = new Set<string>()
  for (const m of helpText.matchAll(/(--[a-z][a-z0-9-]*[a-z0-9])((?:\|[a-z][a-z0-9-]*)*)/g)) {
    flags.add(m[1])
    const stem = m[1].slice(0, m[1].lastIndexOf('-'))
    for (const alt of m[2].split('|').filter(Boolean)) {
      if (stem.length > 2) flags.add(`${stem}-${alt}`)
    }
  }
  return flags
}

/** Whether the real parser rejects `flag` as unknown; any other usage error (missing value, no job) means it knows it. */
function parserRejectsFlag(flag: string): boolean {
  try {
    parseDispatchArgs([flag])
    return false
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    return err.message === `unknown option ${flag}`
  }
}

/** Last clause boundary before `index`, so negative markers only scope their own clause. */
function clauseBefore(text: string, index: number): string {
  let start = 0
  for (const m of text.slice(0, index).matchAll(CLAUSE_SPLIT_RE)) start = m.index + m[0].length
  return text.slice(start, index)
}

/** Flags in `segment` (located at `offset` within `context`) minus negative-example clauses. */
function flagsIn(segment: string, context: string, offset: number): string[] {
  const out: string[] = []
  for (const m of segment.matchAll(FLAG_RE)) {
    if (NEGATIVE_RE.test(clauseBefore(context, offset + m.index))) continue
    out.push(m[0])
  }
  return out
}

/** Text of one command from `index`, cut at the first shell separator. */
function commandTail(text: string, index: number): string {
  const tail = text.slice(index)
  const cut = tail.search(SHELL_SEPARATOR_RE)
  return cut < 0 ? tail : tail.slice(0, cut)
}

/** Inline code spans of a prose line: `{ start, end, text }` (start/end exclude the backticks). */
function inlineSpans(line: string): InlineSpan[] {
  const spans: InlineSpan[] = []
  const re = /(`+)([\s\S]*?[^`])\1(?!`)/g
  for (const m of line.matchAll(re)) {
    const start = m.index + m[1].length
    spans.push({ start, end: start + m[2].length, text: m[2] })
  }
  return spans
}

/** Prose line: dispatch spans, plus bare `--flag` spans in the same clause as a dispatch span. */
function proseLineFlags(line: string): string[] {
  const out: string[] = []
  let owner: 'dispatch' | 'other' | null = null
  let prevEnd = 0
  for (const span of inlineSpans(line)) {
    if (CLAUSE_BREAK_RE.test(line.slice(prevEnd, span.start - 1))) owner = null
    prevEnd = span.end + 1
    const dispatch = [...span.text.matchAll(DISPATCH_RE)]
    if (dispatch.length) {
      owner = 'dispatch'
      for (const d of dispatch) {
        const from = d.index + d[0].length
        out.push(...flagsIn(commandTail(span.text, from), line, span.start + from))
      }
    } else if (/^\s*--[a-z]/.test(span.text)) {
      if (owner === 'dispatch') out.push(...flagsIn(span.text, line, span.start))
    } else if (SCRIPT_TOKEN_RE.test(span.text) || /(?:^|\s)--[a-z]/.test(span.text)) {
      owner = 'other'
    }
  }
  return out
}

/** Documented dispatch flags: `[{ file, line, flag }]` over `[{ file, text }]` markdown inputs. */
export function extractDocumentedDispatchFlags(markdownFiles: MarkdownInput[]): DocumentedFlag[] {
  const found: DocumentedFlag[] = []
  for (const { file, text } of markdownFiles) {
    const lines = text.split('\n')
    let fence: string | null = null
    let continuing = false
    lines.forEach((line, i) => {
      const add = (flags: string[]) =>
        flags.forEach(flag => found.push({ file, line: i + 1, flag }))
      const fenceMark = /^\s*(`{3,}|~{3,})/.exec(line)
      if (fenceMark && (!fence || fenceMark[1][0] === fence[0])) {
        fence = fence ? null : fenceMark[1]
        continuing = false
        return
      }
      if (!fence) {
        add(proseLineFlags(line))
        return
      }
      const hits = [...line.matchAll(DISPATCH_RE)]
      if (continuing) add(flagsIn(commandTail(line, 0), line, 0))
      for (const d of hits) {
        const from = d.index + d[0].length
        add(flagsIn(commandTail(line, from), line, from))
      }
      continuing = (continuing || hits.length > 0) && /\\\s*$/.test(line)
    })
  }
  return found
}

function listMarkdown(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...listMarkdown(p))
    else if (entry.isFile() && entry.name.endsWith('.md')) out.push(p)
  }
  return out.sort()
}

/** Compare the dispatch flags `repoDir`'s docs name against this checkout's dispatcher `--help` + argv parser. */
export async function checkDocsFlagDrift({
  repoDir = DEFAULT_REPO,
}: { repoDir?: string } = {}): Promise<DocsFlagDriftResult> {
  // Literal specifier: the test-impact import graph resolves this edge statically (no opaque dynamic import);
  // `as string` only skips TS module resolution (the dispatcher ships no declaration file), the shape is checked below.
  const dispatchModule: { USAGE?: unknown } = await import('./kovo-dispatch.mjs' as string)
  const { USAGE } = dispatchModule
  if (typeof USAGE !== 'string')
    throw new Error(`${DISPATCH_SCRIPT} does not export a USAGE string`)
  const known = extractHelpFlags(USAGE)
  // Negative control: if the parser's unknown-flag error changes, fail instead of accepting every phantom.
  if (!parserRejectsFlag('--docs-flag-drift-control'))
    throw new Error(
      'parseDispatchArgs no longer reports an unknown flag as "unknown option <flag>"',
    )
  const files = listMarkdown(join(repoDir, DOCS_ROOT)).map(p => ({
    file: relative(repoDir, p).split(sep).join('/'),
    text: readFileSync(p, 'utf8'),
  }))
  const documented = extractDocumentedDispatchFlags(files)
  const phantoms = documented.filter(d => !known.has(d.flag) && parserRejectsFlag(d.flag))
  return { ok: phantoms.length === 0, phantoms, checked: documented.length, files: files.length }
}

async function main(argv: string[]): Promise<number> {
  let repoDir = DEFAULT_REPO
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--repo' && argv[i + 1]) repoDir = resolve(argv[++i])
    else {
      process.stderr.write('usage: node scripts/check-docs-flag-drift.mts [--repo <dir>]\n')
      return 2
    }
  }
  const r = await checkDocsFlagDrift({ repoDir })
  if (r.ok) {
    process.stdout.write(
      `OK docs-flag-drift: ${r.checked} kovo-dispatch flag refs in ${r.files} files\n`,
    )
    return 0
  }
  for (const p of r.phantoms) {
    process.stdout.write(
      `${p.file}:${p.line}: phantom kovo-dispatch flag ${p.flag} (not in --help or the parser)\n`,
    )
  }
  process.stdout.write(`FAIL docs-flag-drift: ${r.phantoms.length} phantom flag ref(s)\n`)
  return 1
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      const detail = err instanceof Error ? (err.stack ?? err.message) : String(err)
      process.stderr.write(`[check-docs-flag-drift] fatal: ${detail}\n`)
      process.exitCode = 1
    },
  )
}
