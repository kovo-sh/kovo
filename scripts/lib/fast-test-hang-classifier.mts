// Scoped worker runner (`run-fast-tests.sh --files a,b` / `--file f`): each file runs in its own hermetic
// `node --test` process group (2 GB heap, --test-force-exit, <= 4 jobs, per-file wall cap) and is classed
// PASS | TEST_FAIL | TEST_TIMEOUT | OPEN_HANDLE_HANG | INCONCLUSIVE (the full runner, run-fast-tests.sh
// evaluateFileExecution, takes its wall-cap verdict from classifyFileRun too). A child killed from outside (no wall cap), a
// spawn failure, or an exit without a TAP summary names no verdict: INCONCLUSIVE (merge-infra-verdict.mts), never
// TEST_FAIL, so a base re-run can never count it as a reproduction. --test-force-exit alone would mask a leaked ref'd
// timer/server/socket as a silent pass, so an exit probe records the ref'd resources still alive. OPEN_HANDLE_HANG
// therefore names two runs, told apart by parseOpenHandleHang: killed at the wall cap (no verdict on base), or exited
// on its own after an all-pass summary with a leaked handle (its cases passed: conclusive on base).
import { spawn } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  buildHermeticNodeTestArgs,
  buildHermeticTestEnv,
  DEFAULT_TEST_NODE_OPTIONS,
  parseTapOutput,
  prepareHermeticTestDir,
  type ParsedTapResult,
} from '../runtime-profile.ts'
import { removeTestSandboxDir } from './fast-test-sandbox-cleanup.mts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
} from './merge-infra-verdict.mts'

export const SCOPED_MAX_CONCURRENCY = 4
export const SCOPED_FILE_TIMEOUT_SEC = 60

export type FileRunClass =
  | 'PASS'
  | 'TEST_FAIL'
  | 'TEST_TIMEOUT'
  | 'OPEN_HANDLE_HANG'
  | 'INCONCLUSIVE'

export interface FileRunEvidence {
  file: string
  tapText: string
  /** How the child ended (`timed_out`: our own per-file limit fired the kill, and `detail` names that limit). */
  exit: ChildExit
  openHandles: readonly string[]
  timeoutSec: number
}

export type FileRunOutcome = { file: string; klass: FileRunClass; line: string }

// Stdio pipes/TTYs exist in every child and in-flight *Req* requests settle on their own; neither
// can pin the event loop open after the test runner is done.
export const liveHandles = (resources: readonly string[]): string[] =>
  resources.filter(r => !/^(?:PipeWrap|TTYWrap)$|Req/.test(r))

/** Tail of an OPEN_HANDLE_HANG detail whose process exited on its own (`; live: <handles>)` follows). */
const MASKED_LEAK = ' (masked by --test-force-exit; live: '

/** Which run an `OPEN_HANDLE_HANG` line reports. */
export type OpenHandleHang =
  | { readonly kind: 'leaked_after_exit' }
  | { readonly kind: 'killed_at_wall_cap' }

/** An `OPEN_HANDLE_HANG` line's detail -> which run it reports; a cut-off line is never `leaked_after_exit`. Pure. */
export function parseOpenHandleHang(detail: string): OpenHandleHang {
  const leaked = detail.includes(MASKED_LEAK) && detail.endsWith(')')
  return { kind: leaked ? 'leaked_after_exit' : 'killed_at_wall_cap' }
}

/**
 * `, while running <case> (<file:line:column>); <case> ...`: the cases a SIGTERM interrupted, as node:test names them in
 * the file's TAP (innermost case only). Empty without such a line: a synchronous loop never lets node:test write one.
 * It belongs right after the limit: readers take the rest of a verdict line for the cases that failed before the kill.
 */
export function whileRunning(tapText: string, repoRoot: string): string {
  const cases = [...tapText.matchAll(/^# Interrupted while running: (.*)$/gm)].map(([, line]) => {
    const text = line!.replace(/\\([\\#])/g, '$1') // the TAP reporter's escapes
    const at = /^(.*) at (.+:\d+:\d+)$/.exec(text)
    if (at === null) return text
    const place = at[2]!
    return `${at[1]} (${place.startsWith(`${repoRoot}/`) ? place.slice(repoRoot.length + 1) : place})`
  })
  return cases.length === 0 ? '' : `, while running ${cases.join('; ')}`
}

export function classifyFileRun(ev: FileRunEvidence): FileRunOutcome {
  const { file, timeoutSec, openHandles } = ev
  const out = (klass: FileRunClass, why: string) => ({
    file,
    klass,
    line: `${klass} ${file}: ${why}`,
  })
  const finished = /^# tests \d+/m.test(ev.tapText)
  const { cases, summary: s }: ParsedTapResult = parseTapOutput(ev.tapText)
  const hang = `all ${s.pass} test(s) passed but process stayed alive past ${timeoutSec}s — unclosed timer/server/socket`
  const failedCases = () => {
    const failed = cases.filter(c => c.status === 'fail').map(c => c.name)
    return out('TEST_FAIL', `${s.fail} of ${s.tests} test(s) failed: ${failed.join('; ')}`)
  }
  // Killed at our own limit: a timing verdict, even when a case failed first (a child of a starved test dies by
  // signal and its assertion names no timing): only a complete all-pass TAP that then hung is an open-handle hang.
  if (ev.exit.kind === 'timed_out') {
    if (finished && s.fail === 0 && s.cancelled === 0 && s.pass > 0)
      return out('OPEN_HANDLE_HANG', hang)
    const failed = cases.filter(c => c.status === 'fail').map(c => c.name)
    const before =
      failed.length > 0
        ? `; ${failed.length} case(s) failed before the kill: ${failed.join('; ')}`
        : ''
    return out('TEST_TIMEOUT', `suite still running at the ${ev.exit.detail} (killed)${before}`)
  }
  // Exited on its own with a complete TAP summary -> a verdict; killed / spawn failure / no summary -> INCONCLUSIVE.
  const exited = (code: number): FileRunOutcome | null => {
    if (!finished) return null
    if (s.fail > 0) return failedCases()
    if (code !== 0 || s.cancelled > 0)
      return out('TEST_FAIL', `exit=${code} cancelled=${s.cancelled} (TAP summary complete)`)
    if (openHandles.length === 0 || s.pass === 0) return out('PASS', `${s.pass} test(s)`)
    return out('OPEN_HANDLE_HANG', `${hang}${MASKED_LEAK}${openHandles.join(',')})`)
  }
  return foldInfraVerdict(childVerdict(ev.exit, 'test process', exited), {
    conclusive: r => r,
    inconclusive: (fault, detail) => out('INCONCLUSIVE', `no verdict (${fault}): ${detail}`),
  })
}

// Exit probe preloaded into the (single, --test-isolation=none) test process.
const PROBE_SRC =
  "import{writeFileSync as w}from'node:fs';process.on('exit',()=>{const p=process.env.KOVO_FAST_TEST_HANDLE_PROBE;" +
  'if(p)w(p,JSON.stringify(process.getActiveResourcesInfo()))})'
const PROBE_IMPORT = `data:text/javascript,${encodeURIComponent(PROBE_SRC)}`

function killGroup(pid: number | undefined): void {
  if (pid === undefined) return
  try {
    process.kill(-pid, 'SIGKILL')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
  }
}

const liveGroups = new Set<number>()

export function runScopedFile(file: string, timeoutSec: number): Promise<FileRunOutcome> {
  const abs = resolve(file)
  if (!existsSync(abs))
    return Promise.resolve({ file, klass: 'TEST_FAIL', line: `TEST_FAIL ${file}: file not found` })
  const sandbox = prepareHermeticTestDir(undefined, 'ks-')
  const tapPath = join(sandbox, 'r.tap')
  const probePath = join(sandbox, 'handles.json')
  const env = buildHermeticTestEnv(sandbox, {
    nodeOptions: DEFAULT_TEST_NODE_OPTIONS,
    extraEnv: { KOVO_FAST_TEST_HANDLE_PROBE: probePath },
  })
  const testFlags = ['--test-force-exit', `--test-reporter-destination=${tapPath}`]
  const args = [
    DEFAULT_TEST_NODE_OPTIONS,
    `--import=${PROBE_IMPORT}`,
    ...buildHermeticNodeTestArgs(abs, testFlags),
  ]
  return new Promise(res => {
    // detached => own process group, so the wall cap reaps grandchildren too (zero strays).
    const child = spawn(process.execPath, args, { env, detached: true, stdio: 'ignore' })
    const pid = child.pid
    if (pid !== undefined) liveGroups.add(pid)
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      killGroup(pid)
    }, timeoutSec * 1000)
    let settled = false
    const settle = (exit: ChildExit): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      killGroup(pid)
      if (pid !== undefined) liveGroups.delete(pid)
      const tapText = existsSync(tapPath) ? readFileSync(tapPath, 'utf8') : ''
      const probe = existsSync(probePath) ? readFileSync(probePath, 'utf8') : '[]'
      removeTestSandboxDir(sandbox)
      const openHandles = liveHandles(JSON.parse(probe) as string[])
      res(classifyFileRun({ file, tapText, exit, openHandles, timeoutSec }))
    }
    child.on('error', err => settle({ kind: 'spawn_error', message: err.message }))
    child.on('close', (code, signal) =>
      settle(closeExit(code, signal, timedOut ? `${timeoutSec}s wall cap` : '')),
    )
  })
}

export function scopedConcurrency(requested: number, fileCount: number): number {
  return Math.max(1, Math.min(SCOPED_MAX_CONCURRENCY, requested, availableParallelism(), fileCount))
}

function positiveInt(flag: string, raw: string | undefined): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1) throw new Error(`${flag} needs a positive integer, got ${raw}`)
  return n
}

async function main(argv: readonly string[]): Promise<number> {
  let timeoutSec = SCOPED_FILE_TIMEOUT_SEC
  let jobs = SCOPED_MAX_CONCURRENCY
  const files: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--file-timeout-sec') timeoutSec = positiveInt(a, argv[++i])
    else if (a === '--concurrency') jobs = positiveInt(a, argv[++i])
    else if (a !== undefined && a !== '') files.push(...a.split(',').filter(Boolean))
  }
  if (files.length === 0) throw new Error('scoped mode needs --files a,b or --file f')
  for (const sig of ['SIGINT', 'SIGTERM'] as const) {
    process.once(sig, () => {
      for (const pid of liveGroups) killGroup(pid)
      process.exit(130)
    })
  }
  const concurrency = scopedConcurrency(jobs, files.length)
  console.log(
    `== scoped fast tests: ${files.length} file(s), concurrency ${concurrency}, wall cap ${timeoutSec}s/file`,
  )
  const queue = [...files]
  const bad: FileRunOutcome[] = []
  const worker = async (): Promise<void> => {
    for (let f = queue.shift(); f !== undefined; f = queue.shift()) {
      const r = await runScopedFile(f, timeoutSec)
      console.log(r.line)
      if (r.klass !== 'PASS') bad.push(r)
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker))
  console.log(`== scoped fast tests: ${files.length - bad.length} passed, ${bad.length} failed`)
  return bad.length === 0 ? 0 : 1
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  main(process.argv.slice(2)).then(
    code => process.exit(code),
    (err: unknown) => {
      console.error(`FAIL: ${err instanceof Error ? err.message : String(err)}`)
      process.exit(2)
    },
  )
}
