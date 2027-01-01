/**
 * `session-tests.mts --fault-tree <dir> <test files...>`: does a test notice the fault planted in `<dir>`? The files run on a
 * tests-only machine from a snapshot of that tree (session-tests-run.mts `runTestFiles`, `fault`). A test that failed there is
 * the answer and never runs again. This node runs, in `<dir>`, only the files the machine gave no answer for, or all
 * of them when there is no machine to ask.
 *
 * A file that failed before any of its cases could (a syntax error, a missing module, a throw at the top level) did not
 * load: that is no answer, for a fault that breaks the build says nothing about a test. Both runners name such a failure
 * after the file itself. A case that fails because it loads or starts a broken module itself is a failed case like any other:
 * its line shows the error.
 */
import { mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { parseTapOutput } from '../runtime-profile.ts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { type Red, runTestFiles, type TestFilesResult, topOf } from './session-tests-run.mts'
import { quoteUntrusted, visibleText } from './tests-only-trust.mts'

/** What run-fast-tests.sh calls a file that it stopped, or whose process ended without a failed case. */
const NOT_ENDED = ['<timeout>', '<process-error>']
/** It cuts the name of a case to this before the error (`evaluateFileExecution`). */
const CASE_NAME_CHARS = 90

/** What a tests-only machine's (quoted) failure of `file` says about the tree; null: the file did not run to its end. */
export function redOnMachine(file: string, reason: string): Red | null {
  const after = (name: string) => {
    if (reason === name) return ''
    return reason.startsWith(`${name} — `) ? reason.slice(name.length + 3) : null
  }
  if (NOT_ENDED.some(name => after(name) !== null)) return null
  const cut = file.length > CASE_NAME_CHARS ? `${file.slice(0, CASE_NAME_CHARS - 1)}…` : file
  const broken = after(quoteUntrusted(file)) ?? after(quoteUntrusted(cut))
  return broken === null ? { kind: 'failed', text: reason } : { kind: 'unloaded', text: broken }
}

type Verdict =
  | { readonly kind: 'passed' }
  | { readonly kind: 'failed' | 'no answer'; readonly text: string }

const ofRed = (red: Red): Verdict =>
  red.kind === 'failed'
    ? { kind: 'failed', text: red.text }
    : { kind: 'no answer', text: `the tree does not load: ${red.text}` }

/** The first error in `tap` that takes several lines, on one: `parseTapOutput` leaves such an error out. */
const longError = (tap: string): string =>
  (/^( *)error: \|-\n((?:\1  .*\n|\n)+)/m.exec(tap)?.[2] ?? '').replace(/\s+/g, ' ').trim()

/** The verdict of a run here, from the TAP it wrote. */
function ofRunHere(
  file: string,
  r: { ok: boolean; output: string; signal: string | null },
): Verdict {
  if (r.ok) return { kind: 'passed' }
  if (r.signal !== null) return { kind: 'no answer', text: `ended by ${r.signal}` }
  const first = parseTapOutput(r.output).cases.find(c => c.status === 'fail')
  if (!first) return { kind: 'no answer', text: 'it ended without a failed case' }
  const error = visibleText(first.error || longError(r.output))
  if (first.name === file) return ofRed({ kind: 'unloaded', text: error })
  const name = visibleText(first.name)
  return ofRed({ kind: 'failed', text: error ? `${name} — ${error}` : name })
}

function verdictsOf(files: readonly string[], ran: TestFilesResult) {
  return files.map((file): { file: string; where: string; verdict: Verdict } => {
    const node = ran.proven.get(file)
    if (node !== undefined) return { file, where: node, verdict: { kind: 'passed' } }
    const red = ran.red.get(file)
    if (red) return { file, where: red.node, verdict: ofRed(red.red) }
    const here = ran.here.get(file)
    return {
      ...{ file, where: 'here' },
      verdict: here ? ofRunHere(file, here) : { kind: 'no answer', text: 'it did not run' },
    }
  })
}

export const FAULT_EXIT = { notCaught: 0, caught: 1, usage: 2, noVerdict: 3 } as const

/**
 * How long a request may go unheard before its files start here. The coordinator opens the answer as soon as it has read
 * the request, so this bounds only a coordinator that is gone; whoever is heard waits for a machine as long as it takes.
 */
const UNHEARD_MS = 30_000

/** Run `named` (paths as in the session's worktree, or inside `tree`) on the code of `tree`; resolves to the exit code. */
export async function runFaultTree(
  tree: string,
  named: readonly string[],
  io: {
    readonly cwd: string
    readonly env: NodeJS.ProcessEnv
    readonly out: (line: string) => void
    readonly unheardMs?: number
  },
): Promise<number> {
  const { env, out } = io
  const at = resolve(io.cwd, tree)
  if (!statSync(at, { throwIfNoEntry: false })?.isDirectory()) {
    out(`session-tests: --fault-tree ${tree} is no directory`)
    return FAULT_EXIT.usage
  }
  const { root, cwd } = topOf(io.cwd, env)
  const top = realpathSync(at)
  const inside = (dir: string, path: string) => {
    const rel = relative(dir, path)
    return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel) ? rel : null
  }
  const files: string[] = []
  for (const name of new Set(named)) {
    const path = resolve(cwd, name)
    const file = inside(top, path) ?? inside(at, path) ?? inside(root, path)
    if (file === null || !statSync(join(top, file), { throwIfNoEntry: false })?.isFile()) {
      out(`session-tests: ${tree} has no file ${name}`)
      return FAULT_EXIT.usage
    }
    if (!files.includes(file)) files.push(file)
  }
  const scratch = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-fault-tests-'))
  const clean = () => rmSync(scratch, { recursive: true, force: true })
  process.once('exit', clean) // a signal ends the run through process.exit
  let ran: TestFilesResult
  try {
    ran = await runTestFiles(files, {
      ...{ root, env, out, budget: null, showPassed: false },
      jobs: Number(env.KOVO_FAST_TEST_JOBS) || Math.max(1, availableParallelism() - 1),
      fault: { tree: top, scratch, unheardMs: io.unheardMs ?? UNHEARD_MS },
    })
  } finally {
    clean()
    process.off('exit', clean)
  }
  const verdicts = verdictsOf(files, ran)
  for (const { file, where, verdict } of verdicts)
    out(`${verdict.kind} ${file} (${where})${verdict.kind === 'passed' ? '' : `: ${verdict.text}`}`)
  const count = (kind: Verdict['kind']) => verdicts.filter(v => v.verdict.kind === kind).length
  const [failed, open] = [count('failed'), count('no answer')]
  const caught = failed > 0
  const word = caught ? 'caught' : open > 0 ? 'no verdict' : 'NOT caught'
  out(
    `session-tests: fault ${word}; ${files.length} file(s): ` +
      `${count('passed')} passed, ${failed} failed, ${open} without an answer`,
  )
  if (caught) return FAULT_EXIT.caught
  return open > 0 ? FAULT_EXIT.noVerdict : FAULT_EXIT.notCaught
}
