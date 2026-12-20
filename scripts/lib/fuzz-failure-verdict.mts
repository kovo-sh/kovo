/**
 * Fuzz-gate failure verdict: tells a failing fuzz CASE (a counterexample: a code verdict) from a suite budget overrun
 * or a timeout (an infra fault: no verdict), without reading any failure text.
 *
 * `runPoolFuzz` runs the suite on a pool node (post-land-pool-verifier `poolRemoteRun`: the gate's own
 * `pick --job worker-gate --exclude-node local` placement; this host never runs it) under the TRUSTED harness this
 * module ships inline (data: URLs, so the landed commit's own copy of this file is never used):
 *   - a node:test reporter that prints one nonce-framed JSON line per LEAF failure `{ name, code, failureType }`
 *     (`code` is the thrown error's own code, node's `cause`; a suite failing only through a subtest is skipped);
 *   - phase 1 runs the suite as landed; a red phase 1 (exit 1) runs phase 2 under a clock preload that freezes the
 *     suite's own budget clocks (`process.threadCpuUsage`, `performance.now`), so no budget check of any test
 *     version (a typed `TestBudgetOverrunError` or an older plain assertion) can fail there.
 * Verdict (`classifyPoolFuzz`, an `InfraVerdict`):
 *   conclusive([]): phase 1 green;
 *   conclusive(names): phase 2 still has failing leaves: the failing cases;
 *   inconclusive('timeout'): red only with live clocks (a budget overrun) or only on per-test timeouts;
 *   inconclusive(...): no node (the pool stayed saturated for the whole `timeoutMs`) / unreachable / transport
 *     fault, a killed or timed-out run, unparseable reporter output, or a red exit with no leaf failure recorded.
 */
import { spawnSync } from 'node:child_process'
import {
  gateVerdict,
  type InfraVerdict,
  conclusive,
  inconclusive,
  verdictExits,
} from './merge-infra-verdict.mts'

import { type PoolRemoteRun, type VerifierPool, poolRemoteRun } from './post-land-pool-verifier.mts'
/** The fuzz suite's `node --test` exit (the last phase's): 0 pass, 1 fail; any other exit names no verdict. */
const FUZZ_EXITS = verdictExits({ 0: 0, 1: 1 })

export const TEST_BUDGET_OVERRUN = 'ERR_TEST_BUDGET_OVERRUN'

/** A test suite's own CPU / wall budget was exceeded: the work is not wrong, the host was slow. */
export class TestBudgetOverrunError extends Error {
  readonly code = TEST_BUDGET_OVERRUN
  readonly budget: {
    readonly kind: 'cpu' | 'wall'
    readonly usedMs: number
    readonly limitMs: number
  }
  constructor(kind: 'cpu' | 'wall', usedMs: number, limitMs: number, what: string) {
    super(`${what} exceeded its ${limitMs}ms ${kind} budget (${Math.round(usedMs)}ms)`)
    this.name = 'TestBudgetOverrunError'
    this.budget = { kind, usedMs, limitMs }
  }
}

/** One leaf failure as the trusted reporter records it. */
interface LeafFailure {
  readonly name: string
  readonly code: string | null
  readonly failureType: string | null
}

/** Infra-only leaf failures: the suite's typed budget overrun, a per-test timeout, or a cancellation it caused. */
const isInfraLeaf = (f: LeafFailure): boolean =>
  f.code === TEST_BUDGET_OVERRUN ||
  f.failureType === 'testTimeoutFailure' ||
  f.failureType === 'cancelledByParent'

const RESULT_MARKER = 'KOVO_R305_POOL_FUZZ'
/** The frozen clocks of phase 2: the suite's own CPU / wall budget reads 0 elapsed, whatever the test version. */
const CLOCK_PRELOAD_JS = 'process.threadCpuUsage=()=>({user:0,system:0});performance.now=()=>0'
const dataUrl = (js: string): string => `data:text/javascript,${encodeURIComponent(js)}`
const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/** The trusted leaf-failure reporter: `<marker> <nonce> leaf<phase> <json>` per leaf failure, on stdout. */
function leafReporterJs(prefix: string): string {
  return [
    'const s0=v=>typeof v==="string"?v:null;',
    'export default async function*(src){for await(const e of src){',
    'if(e.type!=="test:fail")continue;const r=e.data?.details?.error;const t=s0(r?.failureType);',
    'if(t==="subtestsFailed")continue;',
    `yield ${JSON.stringify(prefix)}+JSON.stringify({name:s0(e.data?.name)??"(unnamed)",`,
    'code:s0(r?.cause?.code),failureType:t})+"\\n"}}',
  ].join('')
}

/**
 * The node-side command: phase 1 as landed; on a red exit (1, a failing test) phase 2 under the frozen clocks, after
 * a `<marker> <nonce> phase2` line. Its `$?` is the last phase's (124 = the `timeout` budget expired).
 */
function poolFuzzCommand(suite: string, nonce: string, timeoutMs: number): string {
  const sec = Math.ceil(timeoutMs / 1000)
  const phase = (n: 1 | 2): string => {
    const reporter = dataUrl(leafReporterJs(`${RESULT_MARKER} ${nonce} leaf${n} `))
    const pre = n === 2 ? ['--import', dataUrl(CLOCK_PRELOAD_JS)] : []
    const argv = ['node', '--test', ...pre, `--test-reporter=${reporter}`]
    argv.push('--test-reporter-destination=stdout', suite)
    return `timeout -k 10 ${sec} ${argv.map(shellQuote).join(' ')} </dev/null`
  }
  return [
    phase(1),
    'rc=$?',
    'if [ "$rc" -ne 1 ]; then exit "$rc"; fi',
    `printf '%s %s phase2\\n' ${RESULT_MARKER} ${nonce}`,
    phase(2),
  ].join('\n')
}

type Leaves = { readonly 1: readonly LeafFailure[]; readonly 2: readonly LeafFailure[] }
/** The framed reporter lines of one run, per phase; no verdict when a framed line does not parse. */
function framedLeaves(
  output: string,
  nonce: string,
): InfraVerdict<{ readonly phase2: boolean; readonly leaves: Leaves }> {
  const prefix = `${RESULT_MARKER} ${nonce} `
  const lines = output.split('\n').filter(l => l.startsWith(prefix))
  const leaves: { 1: LeafFailure[]; 2: LeafFailure[] } = { 1: [], 2: [] }
  let phase2 = false
  for (const line of lines) {
    const rest = line.slice(prefix.length)
    if (rest === 'phase2') {
      phase2 = true
      continue
    }
    const n = rest.startsWith('leaf1 ') ? 1 : rest.startsWith('leaf2 ') ? 2 : null
    if (n === null) continue
    try {
      leaves[n].push(JSON.parse(rest.slice('leafN '.length)) as LeafFailure)
    } catch (err) {
      return inconclusive('no_verdict', `fuzz reporter line unparseable: ${(err as Error).message}`)
    }
  }
  return conclusive({ phase2, leaves })
}

/** Fold one framed pool run (the last phase's `$?` + each phase's leaf failures) into the fuzz verdict. */
function classifyPoolFuzz(
  rc: number,
  phase2: boolean,
  leaves: Leaves,
): InfraVerdict<readonly string[]> {
  const exit = gateVerdict(rc, phase2 ? 'fuzz phase 2 (frozen clocks)' : 'fuzz', FUZZ_EXITS)
  if (exit.kind === 'inconclusive') return exit
  if (!phase2)
    return exit.value === 0
      ? conclusive([])
      : inconclusive('no_verdict', `fuzz exited ${exit.value} before any red phase`)
  const cases = leaves[2].filter(f => !isInfraLeaf(f)).map(f => f.name)
  if (cases.length) return conclusive(cases)
  if (exit.value === 0) {
    const names = leaves[1].map(f => f.name).join('; ')
    return inconclusive('timeout', `fuzz red only with live clocks (budget overrun): ${names}`)
  }
  if (leaves[2].length)
    return inconclusive('timeout', `fuzz red only on timeouts: ${leaves[2].length} leaf(s)`)
  return inconclusive('no_verdict', `fuzz exited ${exit.value} with no leaf failure recorded`)
}

/** The suite's verdict at `sha`, run on a pool node; `node` names where it ran (null: it never ran). */
export async function runPoolFuzz(o: {
  readonly repoDir: string
  readonly sha: string
  readonly suite: string
  readonly jobName: string
  readonly timeoutMs: number
  readonly pool: VerifierPool
}): Promise<{ readonly verdict: InfraVerdict<readonly string[]>; readonly node: string | null }> {
  // A suite missing at `sha` would read as a red file: no verdict, never a failing case.
  const has = spawnSync('git', ['-C', o.repoDir, 'cat-file', '-e', `${o.sha}:${o.suite}`])
  if (has.status !== 0)
    return {
      verdict: inconclusive('setup', `fuzz suite ${o.suite} missing at ${o.sha.slice(0, 12)}`),
      node: null,
    }
  // One step wall clock: a saturated pool's wait and the placed run share `timeoutMs` (the run gets what is left).
  const deadlineMs = o.pool.now() + o.timeoutMs
  const job = {
    cmd: (nonce: string) => poolFuzzCommand(o.suite, nonce, Math.max(1, deadlineMs - o.pool.now())),
    jobName: o.jobName,
    sha: o.sha,
    tag: 'R305_POOL_FUZZ',
    deadlineMs,
  }
  const run: PoolRemoteRun = await poolRemoteRun(o.repoDir, o.pool, job)
  if (run.kind === 'defer')
    return { verdict: inconclusive('remote', `fuzz not placed: ${run.reason}`), node: null }
  if (run.kind === 'error') return { verdict: inconclusive('remote', run.detail), node: null }
  const framed = framedLeaves(run.output, run.nonce)
  if (framed.kind === 'inconclusive') return { verdict: framed, node: run.node }
  const { phase2, leaves } = framed.value
  return { verdict: classifyPoolFuzz(run.rc, phase2, leaves), node: run.node }
}
