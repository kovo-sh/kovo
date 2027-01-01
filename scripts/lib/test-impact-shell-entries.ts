/**
 * Shell/npm entrypoints of the test-impact selector: their script invocations are not import-graph edges, so a changed
 * script seeds the entries that run it (transitively), and the suites that spawn or path-reference those entries.
 *
 * Only executing text counts. A `.sh` entry drops its `#` comments, and a script name in it counts only in an
 * invocation context: after a path separator (`scripts/x.mjs`, `"$DIR"/x.sh`) or as the operand of an interpreter /
 * `source` command (`node x.mjs`, `bash x.sh`, `. x.sh`). Help text, labels, and `case` arms naming a script do not run
 * it. `package.json` contributes only its npm `scripts` and `bin` values (every word of a command value executes).
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { posix, resolve } from 'node:path'

/** Directories walked for `.sh` entries. */
const SHELL_ENTRY_DIRS = ['scripts', 'tests']
const NPM_ENTRY = 'package.json'

/** One entrypoint's executing text: a `.sh` file without comments, or `package.json`'s npm command values. */
export type ShellEntry = { readonly file: string; readonly text: string }

/** Every `.sh` under SHELL_ENTRY_DIRS plus `package.json` (npm scripts), read once per call. */
export function shellEntries(root: string): ShellEntry[] {
  const out: ShellEntry[] = []
  const walk = (dir: string): void => {
    if (!existsSync(resolve(root, dir))) return
    for (const e of readdirSync(resolve(root, dir), { withFileTypes: true })) {
      const rel = `${dir}/${e.name}`
      if (e.isDirectory() && e.name !== 'node_modules') walk(rel)
      else if (e.isFile() && e.name.endsWith('.sh'))
        out.push({ file: rel, text: stripShellComments(readFileSync(resolve(root, rel), 'utf8')) })
    }
  }
  for (const dir of SHELL_ENTRY_DIRS) walk(dir)
  const npm = resolve(root, NPM_ENTRY)
  if (existsSync(npm))
    out.push({ file: NPM_ENTRY, text: npmCommandText(readFileSync(npm, 'utf8')) })
  return out
}

/** Each of `files` that a shell script runs → those scripts. */
export function shellScriptsRunning(
  root: string,
  files: Iterable<string>,
): ReadonlyMap<string, readonly string[]> {
  const out = new Map<string, string[]>()
  const named = new Map<string, string[]>()
  for (const f of files) named.set(posix.basename(f), [...(named.get(posix.basename(f)) ?? []), f])
  for (const entry of shellEntries(root)) {
    if (entry.file === NPM_ENTRY) continue
    for (const word of new Set(entry.text.match(/\w(?:[\w.-]*\w)?/g))) {
      const run = (named.get(word) ?? []).filter(f => f !== entry.file)
      if (run.length > 0 && invokes(entry, word))
        for (const f of run) out.set(f, [...(out.get(f) ?? []), entry.file])
    }
  }
  return out
}

/** The entrypoints that run `f` themselves. */
const shellEntriesRunning = (entries: readonly ShellEntry[], f: string): string[] =>
  entries.filter(e => e.file !== f && invokes(e, posix.basename(f))).map(e => e.file)

/**
 * Shell/npm entrypoints that run `f`, transitively (an entry run by another entry). The suites that spawn or
 * path-reference these entries observe `f`.
 */
export function shellEntrySeeds(entries: readonly ShellEntry[], f: string): string[] {
  const hit = new Set<string>()
  const queue = [f]
  for (const script of queue)
    for (const e of shellEntriesRunning(entries, script)) {
      if (hit.has(e) || e === f) continue
      hit.add(e)
      if (e !== NPM_ENTRY) queue.push(e)
    }
  return [...hit].sort()
}

/**
 * Shell text without `#` comments: a `#` starting a word (line start or after whitespace) outside the line's quotes
 * ends the line. Quotes are tracked per line, so an unbalanced quote keeps the rest of its line (over-selects).
 */
function stripShellComments(text: string): string {
  return text
    .split('\n')
    .map(line => {
      let quote: string | undefined
      for (let i = 0; i < line.length; i++) {
        const c = line[i]
        if (quote) {
          if (c === '\\' && quote === '"') i++
          else if (c === quote) quote = undefined
        } else if (c === '\\') i++
        else if (c === '"' || c === "'") quote = c
        else if (c === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i)
      }
      return line
    })
    .join('\n')
}

/** `package.json`'s npm `scripts` and `bin` values, one per line (a malformed manifest throws: the selector's FULL). */
function npmCommandText(json: string): string {
  const pkg = JSON.parse(json) as { scripts?: unknown; bin?: unknown }
  const values = (v: unknown): unknown[] =>
    typeof v === 'string' ? [v] : v && typeof v === 'object' ? Object.values(v) : []
  return [...values(pkg.scripts), ...values(pkg.bin)].filter(v => typeof v === 'string').join('\n')
}

/** Commands whose first operand is a script they run (POSIX `source` / `.`, `exec`, the shells, `node`). */
const RUNS_OPERAND = /(?:^|[\s;&|(`'"])(?:node|bash|sh|source|\.|exec)\s+(?:-\S+\s+)*['"]?$/

/** `name` occurs in `e` not glued to a longer file name, in an invocation context (npm command values: anywhere). */
function invokes(e: ShellEntry, name: string): boolean {
  const text = e.text
  for (let i = text.indexOf(name); i >= 0; i = text.indexOf(name, i + 1)) {
    if (/[\w.-]/.test(text[i - 1] ?? '') || /[\w-]/.test(text[i + name.length] ?? '')) continue
    if (e.file === NPM_ENTRY || text[i - 1] === '/') return true
    const lineStart = text.lastIndexOf('\n', i - 1) + 1
    if (RUNS_OPERAND.test(text.slice(lineStart, i))) return true
  }
  return false
}
