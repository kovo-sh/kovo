/**
 * The read side of the prover-loop replay's `bash` (`eval-prover-loop-replay.mts`): a command line over the files a
 * prover has mounted, answered in this process. No shell runs: the line arrives as the production parser's
 * words, and only reading is understood (`cat`, `sed -n A,Bp`, `head`, `tail`, `grep` / `rg`, `find`, `ls`, `cd`, `echo`).
 *
 * A filter the replay does not evaluate (`jq`, `wc`, `sort`, ...) passes its input through unfiltered, so the model still
 * sees the file it asked for. A search matches its pattern's `|` alternatives as plain text.
 */

import { posix } from 'node:path'
import { MOUNTS } from '../../src/server/runtime/sandbox/mount-manifest.ts'

/** What one command left: its text, and whether it succeeded (`&&` / `||` read it). */
export interface ShellText {
  readonly exitCode: number
  readonly text: string
}

/** Answers the line's next host command (`kovo-run`, `kovo-board`); `null` when `words` is none. */
export type HostCommand = (words: readonly string[]) => Promise<ShellText> | null

const JOINS = new Set([';', '\n', '&', '&&', '||'])
const PIPES = new Set(['|', '|&'])
const ok = (text: string): ShellText => ({ exitCode: 0, text })
const linesOf = (text: string): string[] => text.replace(/\n$/, '').split('\n')

/** The names directly under `dir` (`[]`: no such directory). */
function namesIn(files: ReadonlyMap<string, string>, dir: string): string[] {
  const root = `${dir.replace(/\/+$/, '')}/`
  const names = [...files.keys()]
    .filter(path => path.startsWith(root))
    .map(path => path.slice(root.length).split('/')[0] ?? '')
  return [...new Set(names)].sort()
}

/** `-n 20`, `-n20`, `-20`: the line count of a `head` / `tail` (10 without one). */
function countOf(args: readonly string[]): number {
  for (const [i, arg] of args.entries()) {
    const n = arg === '-n' ? args[i + 1] : /^-n?(\d+)$/.exec(arg)?.[1]
    if (n !== undefined) return Math.abs(Number(n))
  }
  return 10
}

/** The part of `text` a reading command shows. */
function shown(name: string, args: readonly string[], text: string): string {
  const lines = linesOf(text)
  if (name === 'head') return lines.slice(0, countOf(args)).join('\n')
  if (name === 'tail') return lines.slice(-countOf(args)).join('\n')
  if (name === 'sed') {
    const range = args.map(a => /^(\d+),(\d+|\$)p$/.exec(a)).find(m => m !== null)
    if (!range) return text
    const to = range[2] === '$' ? lines.length : Number(range[2])
    return lines.slice(Number(range[1]) - 1, to).join('\n')
  }
  if (name === 'grep' || name === 'rg') {
    const pattern = args.find(a => !a.startsWith('-')) ?? ''
    const wanted = pattern.replaceAll('\\', '').toLowerCase().split('|')
    const numbered = args.some(a => /^-[a-zA-Z]*n/.test(a) || a === '--line-number')
    return lines
      .flatMap((l, i) =>
        wanted.some(w => l.toLowerCase().includes(w)) ? [numbered ? `${i + 1}:${l}` : l] : [],
      )
      .join('\n')
  }
  return text
}

/** `words` with each relative path of a mounted file or directory made absolute from `cwd`. */
function rootedWords(
  files: ReadonlyMap<string, string>,
  cwd: string,
  words: readonly string[],
): string[] {
  return words.map((word, i) => {
    if (i === 0 || word.startsWith('-') || word.startsWith('/')) return word
    const at = posix.join(cwd, word)
    return files.has(at) || namesIn(files, at).length > 0 ? at : word
  })
}

/** One command of a pipeline; `input`: what the command before it printed (`null`: it is the first). */
function read(
  files: ReadonlyMap<string, string>,
  words: readonly string[],
  input: string | null,
): ShellText {
  const [name = '', ...args] = words
  if (name === '' || name === 'true' || name === 'cd') return ok('')
  if (name === 'echo' || name === 'printf') return ok(args.join(' '))
  const paths = args.filter(a => a.startsWith('/'))
  if (name === 'ls') {
    const listed = paths.map(p => (files.has(p) ? [p] : namesIn(files, p)))
    const missing = paths.find((_, i) => listed[i]?.length === 0)
    return missing === undefined
      ? ok(listed.flat().join('\n'))
      : { exitCode: 2, text: `ls: cannot access '${missing}': No such file or directory` }
  }
  if (name === 'find') {
    const found = [...files.keys()].filter(at =>
      paths.some(p => at === p || at.startsWith(`${p.replace(/\/+$/, '')}/`)),
    )
    return ok(found.join('\n'))
  }
  if (paths.length === 0)
    return input === null
      ? { exitCode: 127, text: `bash: ${name}: no file of this session named` }
      : ok(shown(name, args, input))
  const out = paths.map((path): ShellText => {
    const text = files.get(path)
    if (text !== undefined) return ok(shown(name, args, text))
    const inside = [...files].filter(([at]) => at.startsWith(`${path.replace(/\/+$/, '')}/`))
    if (inside.length === 0)
      return { exitCode: 1, text: `${name}: ${path}: No such file or directory` }
    if (name !== 'rg' && name !== 'grep')
      return { exitCode: 1, text: `${name}: ${path}: Is a directory` }
    const hits = inside.flatMap(([at, body]) =>
      linesOf(shown(name, args, body)).flatMap(l => (l === '' ? [] : [`${at}:${l}`])),
    )
    return { exitCode: hits.length === 0 ? 1 : 0, text: hits.join('\n') }
  })
  return { exitCode: Math.max(...out.map(o => o.exitCode)), text: out.map(o => o.text).join('\n') }
}

/** Run a whole command line (`words`: its quote-removed words, operators included). */
export async function runFrozenLine(
  files: ReadonlyMap<string, string>,
  words: readonly string[],
  host: HostCommand,
): Promise<ShellText> {
  const printed: string[] = []
  let exitCode = 0
  let cwd = MOUNTS.scratch.target as string
  let join = ';'
  let piped: string | null = null
  let command: string[] = []
  for (const word of [...words, ';']) {
    const isPipe = PIPES.has(word)
    if (!isPipe && !JOINS.has(word)) {
      command.push(word)
      continue
    }
    const skipped = (join === '&&' && exitCode !== 0) || (join === '||' && exitCode === 0)
    if (!skipped && command.length > 0) {
      const done: ShellText =
        (await host(command)) ?? read(files, rootedWords(files, cwd, command), piped)
      if (command[0] === 'cd') cwd = posix.resolve(cwd, command[1] ?? '.')
      exitCode = done.exitCode
      piped = done.text
    }
    command = []
    if (isPipe) continue
    if (piped !== null && piped !== '') printed.push(piped)
    piped = null
    join = word
  }
  return { exitCode, text: printed.join('\n') }
}
