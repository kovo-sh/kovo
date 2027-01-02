/**
 * The real pre-queue fan-out CLI over a scratch repo and a scripted pool: real registry loader, placement, lease ledger,
 * `pool-scheduler.mjs remote-gate` and batch delivery; `ssh` / `scp` are PATH shims that run the "remote" side here, and
 * the node-side check is a stand-in whose answers per node the test writes (`script`). Its receipts have the shape the
 * real shard prints (tests/pre-enqueue-shard-stream.test.ts pins that shape on the real runner).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  closeSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { FanoutPorts } from '../../scripts/lib/pre-enqueue-sharded.mts'
import type { PreEnqueueResult } from '../../scripts/lib/pre-enqueue-check.mts'
import { KERNEL_MANIFEST_REL } from '../../scripts/lib/kernel-lane.mts'
import { ensureKovoTmpEnv } from '../../scripts/lib/kovo-tmpdir.mjs'
import { formatPlanLine, PLAN_SCRIPT } from '../../scripts/lib/pre-enqueue-plan-overlap.mts'
import { RESULT_MARKER } from '../../scripts/lib/pre-enqueue-tree-result.mts'
import { spawnShardProcess } from '../../scripts/lib/remote-sharded-gate.mts'
import type { SecondRunRow, SuiteCases } from '../../scripts/lib/tests-only-failures.mts'
import { fakeTool } from './fake-tool.ts'
import { IDLE_PROBE, probeFixture } from './pool-probe-fixture.ts'
import { serveFromPool } from './pool-served-repo.ts'
import { runCliBeside } from './run-cli-in-process.ts'
import { spawnAsync } from './spawn-async.ts'

const CLI = fileURLToPath(new URL('../../scripts/lib/pre-enqueue-sharded.mts', import.meta.url))
const SCHEDULER = fileURLToPath(new URL('../../scripts/pool-scheduler.mjs', import.meta.url))
export const PRIMARY = 'rig-primary'
export const LINUX = 'rig-linux'
export const MAC = 'rig-mac'
/** The one file of the kernel lane; no branch has it unless its test adds it. */
export const KERNEL_FILE = 'scripts/k.ts'
export const FILES = Array.from({ length: 10 }, (_, i) => `tests/f${i}.test.ts`)
/** 10 cores, 16 GiB with 13 GiB available, no Claude, Docker or KVM, idle. */
export const MAC_PROBE = '0.00 0.00 10 16777216 13631488 0 0 0 0'
export const MAC_ENTRY = {
  name: MAC,
  testsOnly: true,
  os: 'darwin',
  arch: 'arm64',
  reserveRamGb: 2,
}

/** One node's answers. `first` = the first file of the first list it is handed. */
export interface NodeScript {
  readonly fail?: 'first' | readonly string[]
  readonly skip?: 'first' | readonly string[]
  /** Receipt rows it prints as they are, by file (a real runner's row). */
  readonly rows?: Readonly<Record<string, SuiteCases>>
  /** Its test runs outside the stream (retries, second runs) end without a verdict. */
  readonly loseRetries?: boolean
  /** Its streamed run finishes its first list only after `<node>:<kind>` has started. */
  readonly holdFor?: string
  /** Its streamed run is lost right after its first batch: no receipt. */
  readonly die?: boolean
  /** Its streamed run finishes its second list (its first batch) only after `<node>:<kind>` has started. */
  readonly holdSecondFor?: string
  /** Its streamed run is lost in its second list, after that wait. */
  readonly dieInSecond?: boolean
  /** Its streamed run prints its receipt only after `<node>:<kind>` ended as often as nodes are named here. */
  readonly holdEnd?: readonly string[]
  /** Its streamed run finishes its last file only once each `<node>:<kind>` named here ended, and the gate saw that. */
  readonly holdLastFor?: readonly string[]
  /** This machine asks for no further files until the named one was given some. */
  readonly holdBatchesFor?: string
  /** Its first test run kills this process. */
  readonly kill?: number
  /** Its plan run prints this instead of the plan; '' prints none (it died). */
  readonly plan?: string
  /** Its plan run ends only after `<node>:<kind>` has started. */
  readonly holdPlanFor?: string
  /** Its type check, beside its plan, is red. */
  readonly checks?: 'fail'
  /** Its checks step alone (`--checks-only`) ends only after `<node>:<kind>` has started. */
  readonly holdChecksFor?: string
  /** Printed as it is before its receipt, on stdout and on stderr. */
  readonly prints?: { readonly stdout?: string; readonly stderr?: string }
  /** Where shards run in the test process (`shardsHere`), its own are processes all the same. */
  readonly ownProcess?: true
}
/**
 * What a checks step that runs alone (`--checks-only`) answers. `lose`: no receipt; `die`: killed; `twice`: two receipts;
 * `forged`: a receipt its exit contradicts; `skipped`: no compiler; `vague`: red without a finding.
 */
export type ChecksAnswer =
  | 'pass'
  | 'tsc'
  | 'static'
  | 'lose'
  | 'die'
  | 'twice'
  | 'forged'
  | 'skipped'
  | 'vague'
/** The answers by node; `checksInTurn`: the first such step of the check gets the first one (then: `lose`). */
export interface RigScript {
  readonly [node: string]: NodeScript | readonly ChecksAnswer[] | undefined
  readonly checksInTurn?: readonly ChecksAnswer[]
}
export interface RigRun {
  /** `plan`: a plan alone; the plan beside the checks is `checks`. `gate`: a merge-gate shard (mac-gate-rig.ts);
   *  `batch`: one it pulled; `queue`: the moment one was told END. */
  readonly kind: 'checks' | 'stream' | 'retry' | 'plan' | 'gate' | 'batch' | 'queue'
  readonly node: string
  readonly files: readonly string[]
  /** `end`: it reached its own end (a cancelled run has none). */
  readonly phase: 'start' | 'end'
}

const RECEIPTS = new URL('../../scripts/lib/fast-test-batch-receipts.mts', import.meta.url).href

/** The rig's folder is the HOME of every call, also of one to a tests-only machine: the stand-ins are the same in every rig. */
const RIG_FILES = `const [runs, script] = ['runs.jsonl', 'script.json'].map(f => process.env.HOME + '/' + f)`

const PLAN_STUB = (plan: string, lost: boolean) => `
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
${RIG_FILES}
const node = process.env.KOVO_POOL_NODE
const kind = process.argv.includes('--checks') ? 'checks' : 'plan'
const row = phase => appendFileSync(runs, JSON.stringify({ kind, node, files: [], phase }) + '\\n')
row('start')
const me = existsSync(script) ? (JSON.parse(readFileSync(script, 'utf8'))[node] ?? {}) : {}
if (me.plan === '') process.exit(255)
const started = () => readFileSync(runs, 'utf8').split('\\n').filter(Boolean)
  .map(l => JSON.parse(l)).some(r => r.node + ':' + r.kind === me.holdPlanFor)
if (kind === 'plan' && me.holdPlanFor)
  for (const t0 = Date.now(); !started() && Date.now() - t0 < 30000; )
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20)
console.log(me.plan ?? ${JSON.stringify(plan)})
if (kind === 'plan') { row('end'); process.exit(0) }
if (${lost}) process.exit(75)
row('end')
const phasesMs = { plan: 0, setup: 0, tsc: 1, static: 1, tests: 0 }
if (me.checks === 'fail') {
  const bad = { ok: false, reason: 'tsc', detail: 'TS2322', failedFiles: [], firstError: 'TS2322' }
  console.log(${JSON.stringify(RESULT_MARKER)} + JSON.stringify({ ...bad, elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'x', phasesMs }))
  process.exit(1)
}
console.log(${JSON.stringify(RESULT_MARKER)} + JSON.stringify({ ok: true, tsc: 'ok', ran: [], elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'x', phasesMs }))
`

const TREE_STUB = `
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeSync } from 'node:fs'
${RIG_FILES}
import { createBatchReceipts } from ${JSON.stringify(RECEIPTS)}
const argv = process.argv.slice(2)
const flag = name => argv[argv.indexOf(name) + 1]
const node = process.env.KOVO_POOL_NODE
const answers = JSON.parse(readFileSync(script, 'utf8'))
const me = answers[node] ?? {}
const nap = () => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20)
const until = (what, ready) => {
  for (const t0 = Date.now(); !ready(); nap())
    if (Date.now() - t0 > 30000) { console.log('gave up waiting for ' + what); process.exit(75) }
}
const kind = argv.includes('--checks-only') ? 'checks' : argv.includes('--files-stream') ? 'stream' : 'retry'
const files = kind === 'checks' ? [] : JSON.parse(flag('--files'))
const row = phase => appendFileSync(runs, JSON.stringify({ kind, node, files, phase }) + '\\n')
const begun = () => readFileSync(runs, 'utf8').split('\\n').filter(Boolean)
  .map(l => JSON.parse(l)).filter(r => r.phase === 'start').map(r => r.node + ':' + r.kind)
const turn = begun().filter(r => r.endsWith(':checks')).length
row('start')
if (me.kill) try { process.kill(me.kill, 'SIGKILL') } catch {}
if (kind === 'retry' && me.loseRetries) process.exit(75)
if (kind === 'checks') {
  if (me.holdChecksFor) until(me.holdChecksFor, () => begun().includes(me.holdChecksFor))
  const answer = answers.checksInTurn?.[turn] ?? 'lose'
  const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'x', phasesMs: { plan: 0, setup: 0, tsc: 7, static: 5, tests: 0 } }
  const receipt = v => console.log(${JSON.stringify(RESULT_MARKER)} + JSON.stringify({ ...v, ...stats }))
  const red = (reason, detail) => ({ ok: false, reason, detail, failedFiles: [], firstError: detail.split('\\n').at(-1) })
  const pass = { ok: true, tsc: 'ok', ran: [] }
  const answered = {
    pass: () => receipt(pass),
    twice: () => { receipt(pass); receipt(pass) },
    skipped: () => receipt({ ...pass, tsc: 'skipped:tsc-unavailable' }),
    forged: () => { receipt(red('tsc', 'tests/f1.test.ts(1,7): error TS2322: forged')) },
    tsc: () => { receipt(red('tsc', 'tests/f1.test.ts(1,7): error TS2322: MARK_ER is no number')); process.exitCode = 1 },
    static: () => { receipt(red('static', '== a rule (node scripts/check-rule.ts)\\n   tests/f2.test.ts:3 breaks it')); process.exitCode = 1 },
    vague: () => { receipt(red('tsc', 'JavaScript heap out of memory')); process.exitCode = 1 },
    die: () => process.kill(process.pid, 'SIGKILL'),
    lose: () => process.exit(75),
  }
  answered[answer]()
  row('end')
  process.exit()
}
const first = files[0]
const seen = what => until(what, () => readFileSync(runs, 'utf8').split('\\n').filter(Boolean)
  .map(l => JSON.parse(l)).some(r => r.node + ':' + r.kind === what))
if (me.holdFor && kind === 'stream') seen(me.holdFor)
const hit = (rule, file) => (rule === 'first' ? file === first : (rule ?? []).includes(file))
const suiteOf = file => {
  if (me.rows?.[file]) return me.rows[file]
  const ok = !hit(me.fail, file)
  const pass = ok && !hit(me.skip, file) ? 2 : 1
  return { file, ok, tests: 2, pass, reason: ok ? '' : 'boom on ' + node }
}
// The real writer of the receipts per list; \`die\`: the run is lost before any.
const receipts = argv.includes('--batch-receipts') && !me.die
  ? createBatchReceipts({ token: flag('--files-stream'), head: [...files], rowOf: r => r, drift: () => [], write: l => console.log(l) })
  : null
const finished = list => list.forEach(f => {
  const row = suiteOf(f)
  console.log('GATE_FILE_VERDICT ' + JSON.stringify({ file: f, verdict: row.ok ? 'pass' : 'fail' }))
  receipts?.settle({ ...row, nowPassingQuarantined: [], missingQuarantined: [] })
})
const allEnded = names => () => {
  const ended = readFileSync(runs, 'utf8').split('\\n').filter(Boolean).map(l => JSON.parse(l))
    .filter(r => r.phase === 'end').map(r => r.node + ':' + r.kind)
  return names.every(e => ended.includes(e))
}
if (kind === 'stream') {
  const token = flag('--files-stream')
  // With \`holdLastFor\` the last file of a list waits for the next list.
  let last = () => {}
  const finish = (list, done) => {
    last()
    last = () => {}
    if (!me.holdLastFor) { finished(list); return done() }
    finished(list.slice(0, -1))
    last = () => { finished(list.slice(-1)); done() }
  }
  finish([...files], () => {})
  const inbox = process.cwd() + '/.kovo/gate-batches/' + token
  mkdirSync(inbox, { recursive: true })
  if (me.holdBatchesFor) until('a batch of ' + me.holdBatchesFor, () => existsSync(runs + '.' + me.holdBatchesFor))
  for (let n = 1; ; n++) {
    console.log('[gate-batch] WANT ' + token + ' ' + n + ' ' + inbox)
    until('batch ' + n, () => existsSync(inbox + '/' + n))
    const batch = readFileSync(inbox + '/' + n, 'utf8').split('\\n').filter(Boolean)
    if (batch[0] === 'END') break
    files.push(...batch)
    appendFileSync(runs + '.' + node, '')
    receipts?.deliver(batch)
    if (n === 1 && me.holdSecondFor) seen(me.holdSecondFor)
    if (n === 1 && me.dieInSecond) process.kill(process.pid, 'SIGKILL')
    finish(batch, () => console.log('[gate-batch] DONE ' + token + ' ' + n))
    if (me.die) process.kill(process.pid, 'SIGKILL')
  }
  if (me.holdLastFor) {
    until(me.holdLastFor, allEnded(me.holdLastFor))
    for (const t0 = Date.now(); Date.now() - t0 < 2500; ) nap()
  }
  last()
  if (me.holdEnd) until(me.holdEnd, allEnded(me.holdEnd))
}
const suites = files.map(suiteOf)
const failedFiles = suites.filter(s => !s.ok).map(s => s.file)
const stats = { elapsedMs: 1, selected: files.length, deferredBuild: 0, selection: 'x', suites }
const ok = failedFiles.length === 0
const verdict = ok
  ? { ok, tsc: 'skipped:shard', ran: files, ...stats }
  : { ok, reason: 'fast-test', detail: 'boom on ' + node, failedFiles, firstError: 'boom on ' + node, ...stats }
row('end')
if (me.prints) {
  writeSync(1, me.prints.stdout ?? '')
  writeSync(2, me.prints.stderr ?? '')
}
console.log(${JSON.stringify(RESULT_MARKER)} + JSON.stringify(verdict))
process.exitCode = ok ? 0 : 1
`

export type Fanned =
  | { readonly kind: 'conclusive'; readonly value: { readonly result: PreEnqueueResult } }
  | { readonly kind: 'inconclusive'; readonly detail: string }

/**
 * The `ci-busy` body for a machine without that command: null, so there is none. A tests-only machine that runs this test has
 * its own on PATH, so there a shim gives the answer of a shell that finds no command.
 */
export const missingCiBusy = (): string | null =>
  spawnSync('sh', ['-c', 'command -v ci-busy']).status === 0 ? 'exit 127' : null

/**
 * Each remote run starts node twice to end what still works in its worktree and once to collect old temporary folders,
 * and mostly finds neither. This `node` of a rig's machines looks first: the real one starts when there is a process to
 * end or a folder past the age it is given, when it cannot tell, and for every other program. Until a program has passed
 * once in this test process (noted in the folder `passed`) it always starts, so that a broken one fails every run.
 */
const nodeOfMachines = (passed: string) => `
case "$1 $2" in
"-e "*'worktree cleanup: SIGKILLed'*) what=end ;;
"-e "*'remote-tmp-gc: removed'*) what=collect ;;
*) exec '${process.execPath}' "$@" ;;
esac
if [ ! -e '${passed}'/$what ]; then
  '${process.execPath}' "$@" || exit
  : > '${passed}'/$what
  exit
fi
case $what in
end)
  if root=$(cd -P -- "\${4%/*}" && pwd -P); then
    case "$(readlink /proc/[0-9]*/cwd)" in *"$root/\${4##*/}"*) ;; *) exit 0 ;; esac
  fi ;;
collect)
  if old=$(find "$4/" -maxdepth 1 -name 'kovo-remote-*' -mmin "+$(($5 / 60000 - 1))"); then
    [ -n "$old" ] || exit 0
  fi ;;
esac
exec '${process.execPath}' "$@"
`

const gitIn = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** Write `files` into the repository `local` and commit them; returns the new head. */
const commitIn = (local: string, files: Readonly<Record<string, string>>) => {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(local, rel)), { recursive: true })
    writeFileSync(join(local, rel), text)
  }
  gitIn(local, 'add', '-A')
  gitIn(local, 'commit', '-qm', 'work')
  return gitIn(local, 'rev-parse', 'HEAD')
}

/** What the repositories of a rig are made of: rigs that agree on it start from the same ones. */
interface Repositories {
  readonly files: readonly string[]
  readonly nodes: readonly string[]
  readonly loseChecks: boolean
  readonly served: boolean
  /** Commits on top, which the nodes do not have. */
  readonly more: readonly Readonly<Record<string, string>>[]
}
interface Prepared {
  readonly dir: string
  readonly main: string
  /** The commits on `main`, the newest last. */
  readonly tips: readonly string[]
}
const preparedRigs = new Map<string, Prepared>()
after(() => {
  for (const { dir } of preparedRigs.values()) rmSync(dir, { recursive: true, force: true })
})

/** The checkout and the clone of every node, made once in this process; each rig gets a copy. */
function repositories(o: Repositories): Prepared {
  const key = JSON.stringify(o)
  const known = preparedRigs.get(key)
  if (known) return known
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tests-only-repos-'))
  const local = join(dir, 'local')
  mkdirSync(local)
  gitIn(local, 'init', '-q', '--template=', '-b', 'main')
  // A handful of commits: no process per commit or fetch that finds nothing to tidy.
  gitIn(local, 'config', 'maintenance.auto', 'false')
  const main = commitIn(local, {
    'README.md': 'base\n',
    [KERNEL_MANIFEST_REL]: JSON.stringify({ files: [KERNEL_FILE] }),
  })
  const plan = formatPlanLine({ plan: { tests: [...o.files], selection: 'graph' }, planMs: 1 })
  const tip = commitIn(local, {
    'scripts/lib/gate-priority-lane.sh': 'shift\nexec "$@"\n',
    [PLAN_SCRIPT]: PLAN_STUB(plan, o.loseChecks),
    'scripts/lib/pre-enqueue-check.mts': TREE_STUB,
    ...Object.fromEntries(o.files.map(f => [f, `// ${f}\n`])),
  })
  // Each node is at the base and has the objects of the tip.
  const [first, ...others] = o.nodes.map(name => join(dir, `remote-${name}`))
  gitIn(dir, 'clone', '-q', '--template=', '--branch', 'main', local, first!)
  gitIn(first!, 'reset', '-q', '--hard', main)
  gitIn(first!, 'config', 'maintenance.auto', 'false')
  for (const other of others) cpSync(first!, other, { recursive: true })
  if (o.served) serveFromPool(local)
  const made = { dir, main, tips: [tip, ...o.more.map(files => commitIn(local, files))] }
  preparedRigs.set(key, made)
  return made
}

/**
 * Starts a shard's `remote-gate` as a gate does, but runs the `main` of pool-scheduler.mjs here, unless the script of its node
 * wants a process.
 */
export async function shardsHere(
  script: Readonly<Record<string, { readonly ownProcess?: true } | undefined>>,
): ReturnType<FanoutPorts['loadSpawn']> {
  const { main } = (await import(SCHEDULER)) as {
    main: (argv: readonly string[], io: object) => Promise<number>
  }
  return (argv, logPath) => {
    const [node, file, ...args] = argv
    assert.deepEqual([node, file], [process.execPath, SCHEDULER])
    if (script[args[args.indexOf('--node-name') + 1]!]?.ownProcess)
      return spawnShardProcess(argv, logPath)
    const fd = openSync(logPath, 'a')
    const log = (text: string) => appendFileSync(fd, text)
    const signalTarget = new EventEmitter()
    const run = (words: readonly string[]) =>
      main(words, { stdout: process.stdout, stderr: process.stderr, signalTarget })
    const at = { script: SCHEDULER, env: ensureKovoTmpEnv(process.env), cwd: process.cwd() }
    const done = runCliBeside(run, args, { ...at, stdout: log, stderr: log })
    return {
      done: done.then(r => r.status).finally(() => closeSync(fd)),
      cancel: () => void signalTarget.emit('SIGTERM'),
    }
  }
}

/** The last fan-out here. Its blocking git calls could hold up the ssh timer of one beside it. */
let lastHere: Promise<unknown> = Promise.resolve()

/** `probes`: node -> probe line (null: offline). Unnamed nodes are idle. */
export function fanoutRig(
  t: TestContext,
  o: {
    readonly probes?: Readonly<Record<string, string | null>>
    readonly loseChecks?: boolean
    /** Body of the tests-only machine's `ci-busy` (default: no CI job runs); null: it has no such command. */
    readonly ciBusy?: string | null
    /** The files of the plan (default: `FILES`). */
    readonly files?: readonly string[]
    /** More tests-only machines, by name. */
    readonly moreMacs?: readonly string[]
    /** The checkout is one the pool serves. */
    readonly served?: true
    /** Keep every ssh / scp call, with its environment, for `calls`. */
    readonly keepsCalls?: true
    /** Its machines start no clean-up program that has nothing to do (`nodeOfMachines`). */
    readonly quickCleanUp?: true
    /** Commits on top of the plan's files, which no node has. */
    readonly more?: readonly Readonly<Record<string, string>>[]
  } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tests-only-'))
  // A cancelled run's stand-in may still write its last file. Not `rmSync`: it would block the runs of other cases.
  t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }))
  const local = join(dir, 'local')
  const runsLog = join(dir, 'runs.jsonl')
  const scriptPath = join(dir, 'script.json')
  const moreMacs = (o.moreMacs ?? []).map(name => ({ ...MAC_ENTRY, name }))
  const entries = [{ name: PRIMARY }, { name: LINUX }, MAC_ENTRY, ...moreMacs]
  const made = repositories({
    files: o.files ?? FILES,
    nodes: entries.map(n => n.name),
    loseChecks: o.loseChecks === true,
    served: o.served === true,
    more: o.more ?? [],
  })
  const { main, tips } = made
  let tip = tips.at(-1)!
  cpSync(made.dir, dir, { recursive: true })
  mkdirSync(join(dir, 'tmp'))
  const nodes = entries.map(entry => {
    const repoDir = join(dir, `remote-${entry.name}`)
    const config = join(repoDir, '.git/config')
    const text = readFileSync(config, 'utf8')
    assert.ok(text.includes(made.dir), 'the clone names its origin')
    writeFileSync(config, text.replaceAll(made.dir, dir))
    return { ...entry, repoDir }
  })
  const ciBusy = o.ciBusy === null ? missingCiBusy() : (o.ciBusy ?? 'exit 1')
  if (ciBusy !== null) {
    mkdirSync(join(dir, 'bin'))
    fakeTool(join(dir, 'bin/ci-busy'), ciBusy)
  }
  if (o.quickCleanUp && process.platform === 'linux') {
    mkdirSync(join(dir, '.local/bin'), { recursive: true })
    fakeTool(join(dir, '.local/bin/node'), nodeOfMachines(made.dir))
  }
  /** Every ssh / scp call, when they are kept: its arguments, then the names and values of its environment. */
  const wire = join(dir, 'wire')
  mkdirSync(wire)
  const transport = (tool: 'ssh' | 'scp', send: string) => {
    const kept = `f=$(mktemp '${wire}/${tool}-XXXXXX'); { printf '%s\\n' "$@"; echo '--env--'; env; } > "$f"\n`
    const past = 'while [ "$1" != -- ]; do shift; done\n'
    fakeTool(join(dir, tool), `${o.keepsCalls ? kept : ''}${past}${send}\n`)
    return join(dir, tool)
  }
  const {
    NODE_TEST_CONTEXT: _c,
    KOVO_POOL_LEASES_OFF: _l,
    KOVO_POOL_NODE: _n,
    ...base
  } = process.env
  const env: NodeJS.ProcessEnv = {
    ...base,
    HOME: dir,
    PATH: `${join(dir, 'bin')}:${base.PATH}`,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_MERGE_GATE_PLACE_WAIT_SEC: '0',
    KOVO_MERGE_GATE_PLACE_POLL_SEC: '1',
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, ...nodes] }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({
      [PRIMARY]: IDLE_PROBE,
      [LINUX]: IDLE_PROBE,
      [MAC]: MAC_PROBE,
      ...Object.fromEntries(moreMacs.map(m => [m.name, MAC_PROBE])),
      ...o.probes,
    }),
    KOVO_SSH_BIN: transport('ssh', 'shift 2\nexec sh -c "$*"'),
    KOVO_SCP_BIN: transport('scp', 'shift\nexec cp "${1#*:}" "${2#*:}"'),
  }
  type Script = Readonly<Record<string, NodeScript>>
  type Ended = { status: number | null; stdout: string; stderr: string }
  const run = async (script: Script, start: (input: string) => Promise<Ended>) => {
    writeFileSync(scriptPath, JSON.stringify(script))
    writeFileSync(runsLog, '')
    const primary = { node: PRIMARY, host: PRIMARY }
    const gateFailures = { kind: 'sent', overlap: [], recent: [], unreadable: 0 }
    const { status, stdout, stderr } = await start(
      JSON.stringify({ repo: local, main, tip, merged: tip, primary, gateFailures }),
    )
    assert.equal(status, 0, stderr)
    const runs = readFileSync(runsLog, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as RigRun)
    return { out: JSON.parse(stdout) as Fanned, runs, stderr }
  }
  /** The fan-out and every `remote-gate` it starts, each as a process of its own. */
  const fanout = (script: Script) =>
    run(script, input =>
      spawnAsync(t, process.execPath, [CLI, 'pre-enqueue-fanout'], {
        ...{ cwd: local, env, signal: t.signal, input },
      }),
    )
  /** The same two `main`s in this process, one fan-out at a time; what runs on a node is still a process. */
  const fanoutHere = async (script: Script) => {
    const { main } = await import('../../scripts/lib/pre-enqueue-sharded.mts')
    return run(script, input => {
      const loadSpawn = () => shardsHere(script)
      const ports = { readStdin: () => input, signalTarget: new EventEmitter(), loadSpawn }
      const at = { cwd: local, env, script: CLI }
      const start = () => runCliBeside(argv => main(argv, ports), ['pre-enqueue-fanout'], at)
      const ended = lastHere.then(start)
      lastHere = ended.catch(() => undefined)
      return ended
    })
  }
  const record = (): SecondRunRow[] => {
    try {
      return readFileSync(join(dir, 'state', 'tests-only-second-runs.jsonl'), 'utf8')
        .split('\n')
        .filter(Boolean)
        .map(l => JSON.parse(l) as SecondRunRow)
    } catch {
      return []
    }
  }
  const calls = (tool: 'ssh' | 'scp') => {
    assert.ok(o.keepsCalls, 'the calls of this rig are not kept')
    return readdirSync(wire)
      .filter(f => f.startsWith(`${tool}-`))
      .map(f => {
        const [args = '', environment = ''] = readFileSync(join(wire, f), 'utf8').split('--env--\n')
        return { args, environment }
      })
  }
  return {
    dir,
    calls,
    env,
    git: (...args: string[]) => gitIn(local, ...args),
    local,
    main,
    tips,
    runsLog,
    scriptPath,
    fanout,
    fanoutHere,
    record,
    tip: () => tip,
    change: (files: Readonly<Record<string, string>>) => void (tip = commitIn(local, files)),
  }
}

/** The files `node` finished, over all its runs. */
export const ranOn = (runs: readonly RigRun[], node: string): string[] =>
  runs.filter(r => r.node === node && r.phase === 'end').flatMap(r => r.files)
/** The first list `node` was handed in the stream. */
export const headOf = (runs: readonly RigRun[], node: string): readonly string[] =>
  runs.find(r => r.node === node && r.kind === 'stream' && r.phase === 'start')?.files ?? []

/** The check passed, and every file of the plan ran. */
export const passed = (out: Fanned, why: string) => {
  assert.ok(out.kind === 'conclusive' && out.value.result.ok, why)
  assert.deepEqual([...(out.value.result.ran ?? [])].sort(), FILES)
}

/** Pools for `firstOnMac`, which asks once for each of these objects. */
export const ALL_FREE = {}
export const NO_LINUX = { probes: { [LINUX]: null } } as const
const firstFiles = new Map<object, Promise<string>>()
/** The file the tests-only machine gets first in a new rig made with `o`. */
export function firstOnMac(
  t: TestContext,
  o: Parameters<typeof fanoutRig>[1] = ALL_FREE,
): Promise<string> {
  const known = firstFiles.get(o)
  if (known) return known
  const asked = fanoutRig(t, o)
    .fanoutHere({})
    .then(({ runs }) => {
      const [file] = headOf(runs, MAC)
      assert.ok(file, 'the tests-only node got a shard')
      return file
    })
  firstFiles.set(o, asked)
  return asked
}

/** The file the tests-only machine gets first, and a row of it with every case skipped. */
export const allSkipped = async (t: TestContext, pool: Parameters<typeof fanoutRig>[1]) => {
  const file = await firstOnMac(t, pool)
  const counts = { tests: 4, pass: 0, skipped: 4, todo: 0, skippedNames: null }
  const row: SuiteCases = { file, ok: true, ...counts, reason: '' }
  return { file, row, skips: { rows: { [file]: row } } }
}
