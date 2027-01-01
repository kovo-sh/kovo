/**
 * `session-tests.mts --fault-tree <dir> <test files...>`: does a test notice the fault planted in `<dir>`? The files run on a
 * tests-only machine from a snapshot of that tree (session-tests-run.mts `runTestFiles`, `fault`). A test that failed there is
 * the answer and never runs again. This node runs, in `<dir>`, the files the machine gave no answer for, and those no machine
 * has taken after about a minute (`MACHINE_WAIT_MS`), or at once when there is none to ask.
 *
 * A file that failed before any of its cases could (a syntax error, a missing module, a throw at the top level) did not
 * load: that is no answer, for a fault that breaks the build says nothing about a test. Both runners name such a failure
 * after the file itself. A case that fails because it loads or starts a broken module itself is a failed case like any other:
 * its line shows the error.
 *
 * A list of faults (session-tests-fault-list.mts) is one such tree, whose test files each plant and run one fault.
 */
import { mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { parseTapOutput } from '../runtime-profile.ts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import {
  type Red,
  type RunHere,
  runTestFiles,
  type TestFilesResult,
  topOf,
} from './session-tests-run.mts'
import type { OpenFile } from './tests-only-failures.mts'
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

/** What a test file did on a tree with a fault. `skipped`: it passed, but not with every case; `open`: nothing to go by. */
export type Outcome =
  | { readonly kind: 'passed' }
  | { readonly kind: Red['kind'] | 'skipped' | 'open'; readonly text: string }

type Verdict =
  | { readonly kind: 'passed' }
  | { readonly kind: 'failed' | 'no answer'; readonly text: string }
export interface FileVerdict {
  readonly file: string
  readonly where: string
  readonly verdict: Verdict
}

function verdictOf(o: Outcome): Verdict {
  switch (o.kind) {
    case 'passed':
    case 'skipped':
      return { kind: 'passed' }
    case 'failed':
      return { kind: 'failed', text: o.text }
    case 'unloaded':
      return { kind: 'no answer', text: `the tree does not load: ${o.text}` }
    case 'open':
      return { kind: 'no answer', text: o.text }
  }
}

/** The first error in `tap` that takes several lines, on one: `parseTapOutput` leaves such an error out. */
const longError = (tap: string): string =>
  (/^( *)error: \|-\n((?:\1  .*\n|\n)+)/m.exec(tap)?.[2] ?? '').replace(/\s+/g, ' ').trim()

type Ended = Pick<RunHere, 'ok' | 'output' | 'signal'>

/** What a run of `file` did, from the TAP it wrote. */
export function outcomeOfTap(file: string, r: Ended): Outcome {
  if (r.ok) return { kind: 'passed' }
  if (r.signal !== null) return { kind: 'open', text: `ended by ${r.signal}` }
  const first = parseTapOutput(r.output).cases.find(c => c.status === 'fail')
  if (!first) return { kind: 'open', text: 'it ended without a failed case' }
  const error = visibleText(first.error || longError(r.output))
  if (first.name === file) return { kind: 'unloaded', text: error }
  const name = visibleText(first.name)
  return { kind: 'failed', text: error ? `${name} — ${error}` : name }
}

// --- a fault of a list: its generated test file passes, and names the outcome in a skipped case ------------------

const PACKED = 'outcome '

/** The name of the skipped case that says `o`: base64, as a case name keeps neither every character nor every length. */
export const packOutcome = (o: Exclude<Outcome, { kind: 'passed' }>): string =>
  PACKED + Buffer.from(JSON.stringify([o.kind, o.text]), 'utf8').toString('base64')

/** The outcome that the skipped cases `names` of a generated file say; null: none. */
function unpackOutcome(names: readonly string[]): Outcome | null {
  const [name = '', ...more] = names
  if (more.length > 0 || !name.startsWith(PACKED)) return null
  let row: unknown
  try {
    row = JSON.parse(Buffer.from(name.slice(PACKED.length), 'base64').toString('utf8'))
  } catch {
    return null // no answer: the fault runs again
  }
  const [kind, text] = Array.isArray(row) ? (row as unknown[]) : []
  if (kind !== 'failed' && kind !== 'unloaded' && kind !== 'skipped' && kind !== 'open') return null
  return typeof text === 'string' ? { kind, text } : null
}

/** What a machine's row of a generated file says about the fault; null: as little as a file that did not run to its end. */
export function redOfPlanted(left: OpenFile): Red | null {
  if (left.why !== 'skipped') return null // the generated file itself broke
  const o = unpackOutcome((left.names ?? []).map(n => n.replace(/^test: /, '')))
  return o?.kind === 'failed' || o?.kind === 'unloaded'
    ? { kind: o.kind, text: quoteUntrusted(o.text) }
    : null
}

function outcomeOfPlanted(file: string, r: Ended): Outcome {
  const own = outcomeOfTap(file, r)
  if (own.kind !== 'passed')
    return { kind: 'open', text: `the run of the fault broke: ${'text' in own ? own.text : ''}` }
  const skipped = parseTapOutput(r.output).cases.filter(c => c.status === 'skipped')
  if (skipped.length === 0) return own
  return (
    unpackOutcome(skipped.map(c => c.name)) ?? {
      kind: 'open',
      text: 'the run of the fault says nothing',
    }
  )
}

// --- the run ------------------------------------------------------------------------------------------------------

function verdictsOf(
  files: readonly string[],
  ran: TestFilesResult,
  readHere: (file: string, r: Ended) => Outcome,
): FileVerdict[] {
  return files.map(file => {
    const node = ran.proven.get(file)
    if (node !== undefined) return { file, where: node, verdict: { kind: 'passed' } }
    const red = ran.red.get(file)
    if (red) return { file, where: red.node, verdict: verdictOf(red.red) }
    const here = ran.here.get(file)
    const o: Outcome = here ? readHere(file, here) : { kind: 'open', text: 'it did not run' }
    return { file, where: 'here', verdict: verdictOf(o) }
  })
}

export const FAULT_EXIT = { notCaught: 0, caught: 1, usage: 2, noVerdict: 3 } as const

/**
 * How long a request may go unheard before its files start here. The coordinator opens the answer as soon as it has read
 * the request, so this bounds only a coordinator that is gone.
 */
const UNHEARD_MS = 30_000
/** How long the files wait for a machine before they start here. One that comes later still takes what has not started. */
const MACHINE_WAIT_MS = 60_000

export interface FaultIo {
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  readonly out: (line: string) => void
  readonly unheardMs?: number
  readonly waitMs?: number
}

/** `use` with a folder that goes afterwards, whatever ends it. */
export async function inScratch<T>(
  env: NodeJS.ProcessEnv,
  use: (scratch: string) => Promise<T>,
): Promise<T> {
  const scratch = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-fault-tests-'))
  const clean = () => rmSync(scratch, { recursive: true, force: true, maxRetries: 5 })
  process.once('exit', clean) // a signal ends the run through process.exit
  try {
    return await use(scratch)
  } finally {
    clean()
    process.off('exit', clean)
  }
}

/** Run `files` of `tree` for the session in `root`. */
export async function runFaultFiles(
  files: readonly string[],
  o: Pick<FaultIo, 'env' | 'out' | 'unheardMs' | 'waitMs'> & {
    readonly root: string
    readonly tree: string
    readonly scratch: string
    /** The test file behind each of `files`, which are then generated ones; null: they are the test files. */
    readonly behind: readonly string[] | null
  },
): Promise<FileVerdict[]> {
  const { root, env, out, tree, scratch, behind } = o
  const ran = await runTestFiles(files, {
    ...{ root, env, out, budget: null, showPassed: false },
    jobs: Number(env.KOVO_FAST_TEST_JOBS) || Math.max(1, availableParallelism() - 1),
    fault: {
      ...{ tree, scratch, behind },
      ...{ unheardMs: o.unheardMs ?? UNHEARD_MS, waitMs: o.waitMs ?? MACHINE_WAIT_MS },
    },
  })
  return verdictsOf(files, ran, behind ? outcomeOfPlanted : outcomeOfTap)
}

/** Print what the files of one fault say; returns its exit code. */
export function reportFault(
  fault: string,
  verdicts: readonly FileVerdict[],
  out: FaultIo['out'],
): number {
  for (const { file, where, verdict } of verdicts)
    out(`${verdict.kind} ${file} (${where})${verdict.kind === 'passed' ? '' : `: ${verdict.text}`}`)
  const count = (kind: Verdict['kind']) => verdicts.filter(v => v.verdict.kind === kind).length
  const [failed, open] = [count('failed'), count('no answer')]
  const caught = failed > 0
  const word = caught ? 'caught' : open > 0 ? 'no verdict' : 'NOT caught'
  out(
    `session-tests: ${fault} ${word}; ${verdicts.length} file(s): ` +
      `${count('passed')} passed, ${failed} failed, ${open} without an answer`,
  )
  if (caught) return FAULT_EXIT.caught
  return open > 0 ? FAULT_EXIT.noVerdict : FAULT_EXIT.notCaught
}

/** Run `named` (paths as in the session's worktree, or inside `tree`) on the code of `tree`; resolves to the exit code. */
export async function runFaultTree(
  tree: string,
  named: readonly string[],
  io: FaultIo,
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
  const verdicts = await inScratch(env, scratch =>
    runFaultFiles(files, {
      ...{ root, env, out, tree: top, scratch, behind: null },
      ...{ unheardMs: io.unheardMs, waitMs: io.waitMs },
    }),
  )
  return reportFault('fault', verdicts, out)
}
