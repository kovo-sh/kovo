/**
 * What the shell scripts and npm commands of a tree run or source (consumer: `test-impact-links.mts`). Nothing imports
 * these files, so the import graph alone does not know them.
 *
 * Only executing text counts. A `.sh` file drops its `#` comments, and a file name in it counts only in an
 * invocation context: after a path separator (`scripts/x.mjs`, `"$DIR"/x.sh`) or as the operand of an interpreter /
 * `source` command (`node x.mjs`, `bash x.sh`, `. x.sh`). Help text, labels, and `case` arms naming a script do not run
 * it. `package.json` contributes only its npm `scripts` and `bin` values (every word of a command value executes).
 */
import { readdirSync, readFileSync } from 'node:fs'
import { posix, resolve } from 'node:path'
import { IGNORED_TOP_DIRS } from './test-impact-graph.ts'

export const NPM_ENTRY = 'package.json'

/** One entrypoint's executing text: a `.sh` file without comments, or `package.json`'s npm command values. */
type ShellEntry = { readonly file: string; readonly text: string }

function treeFiles(root: string, dir = '', out: string[] = []): string[] {
  for (const e of readdirSync(resolve(root, dir), { withFileTypes: true })) {
    const rel = posix.join(dir, e.name)
    if (e.isFile()) out.push(rel)
    else if (e.isDirectory() && e.name !== 'node_modules' && !IGNORED_TOP_DIRS.has(rel))
      treeFiles(root, rel, out)
  }
  return out
}

/**
 * Each file that a shell script or an npm command runs or sources → those scripts (`package.json` for a command). A path
 * in a shell script mostly starts with a variable, so files of one name count alike. `deleted`: files the tree no longer
 * holds, which a script may still name.
 */
export function shellRuns(
  root: string,
  deleted: Iterable<string> = [],
): ReadonlyMap<string, readonly string[]> {
  const files = treeFiles(root)
  const named = Map.groupBy([...files, ...deleted], f => posix.basename(f))
  const out = new Map<string, string[]>()
  for (const file of files) {
    if (file !== NPM_ENTRY && !file.endsWith('.sh')) continue
    const raw = readFileSync(resolve(root, file), 'utf8')
    const entry = { file, text: file === NPM_ENTRY ? npmCommandText(raw) : stripShellComments(raw) }
    for (const word of new Set(entry.text.match(/\w(?:[\w.-]*\w)?/g))) {
      const run = (named.get(word) ?? []).filter(f => f !== file)
      if (run.length > 0 && invokes(entry, word))
        for (const f of run) out.set(f, [...(out.get(f) ?? []), file])
    }
  }
  return out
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
