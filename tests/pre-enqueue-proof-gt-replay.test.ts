/**
 * Pre-enqueue Proof-GT recall guard (pre-enqueue-proof-gt-replay.mts): a kernel-lane diff replays the local cassette
 * bundle through the BASE commit's `scripts/proof-gt-replay.mts --fail-on-fp` (base-pinned-grader.mts; a real child
 * process: a stub replay script committed in a temp git tree), grades its exit through the replay's own declared
 * vocabulary (PROOF_GT_REPLAY_EXITS): passes on exit 0, fails closed `proof-gt-replay` on exit 1 (decoy FP) and exit 2
 * (the merged tree's kernel threw), is `inconclusive` (never a blame) on its declared usage / host-fault exits
 * (64 / 75), an undeclared exit, a kill signal, spawn error, timeout or infra exit (76 / 126 / 127), and only
 * logs `skipped_no_cassettes` when the bundle is absent. A non-kernel diff runs nothing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { formatPreEnqueueLine, type PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  PROOF_GT_REPLAY_TIMEOUT_MS,
  proofGtCassetteBundle,
  proofGtReplayFailure,
} from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'
import {
  bundleFileName,
  PIN_BUNDLE_SHELL,
  pinProofGtBundle,
  sha256Hex,
} from '../scripts/lib/proof-gt-bundle-pin.mts'
import { parseTreeResult } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { proofGtReplay } from '../scripts/lib/pre-enqueue-tree-check.mts'

const root = mkdtempSync(join(tmpdir(), 'kovo-pgt-replay-'))
after(() => rmSync(root, { recursive: true, force: true }))

const KERNEL_FILE = 'src/server/verify/confirm-member.ts'
/** Stub-replay source: `writeReport(cases)` writes the real replay's `--json` report over its `--cassettes` bundle. */
const REPORT_STUB = `import { createHash } from 'node:crypto'
import { readFileSync as readBytes, writeFileSync as writeOut } from 'node:fs'
const argOf = (flag) => process.argv[process.argv.indexOf(flag) + 1]
const writeReport = (cases) => process.argv.includes('--json') && writeOut(argOf('--json'), JSON.stringify({
  schema: 'proof_gt_replay_report_v2',
  bundleSha256: createHash('sha256').update(readBytes(argOf('--cassettes'))).digest('hex'),
  cases,
}))
`
const gitEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** A merged tree (its base commit) whose stub replay records its argv and exits `$STUB_EXIT`. */
function tree(name: string): { wt: string; argvFile: string; base: string } {
  const wt = join(root, name)
  mkdirSync(join(wt, 'scripts'), { recursive: true })
  writeFileSync(join(wt, 'scripts/kernel-manifest.json'), JSON.stringify({ files: [KERNEL_FILE] }))
  const argvFile = join(wt, 'argv.json')
  writeFileSync(
    join(wt, 'scripts/proof-gt-replay.mts'),
    [
      REPORT_STUB,
      "import { writeFileSync } from 'node:fs'",
      'writeReport([])',
      `writeFileSync(${JSON.stringify(argvFile)}, JSON.stringify(process.argv.slice(2)))`,
      "process.stdout.write('decoy app-a/case-1 CONFIRMED (fpP0=1)\\n')",
      'if (process.env.STUB_SIGNAL) process.kill(process.pid, process.env.STUB_SIGNAL)',
      'if (process.env.STUB_HANG) setInterval(() => {}, 1000)',
      'else process.exit(Number(process.env.STUB_EXIT))',
    ].join('\n'),
  )
  git(wt, 'init', '-q', '-b', 'main')
  git(wt, 'add', 'scripts')
  git(wt, 'commit', '-q', '-m', 'base')
  return { wt, argvFile, base: git(wt, 'rev-parse', 'HEAD') }
}
function cassettes(name: string, present: boolean): string {
  const dir = join(root, `${name}-cassettes`)
  mkdirSync(dir, { recursive: true })
  if (present) writeFileSync(join(dir, 'latest.jsonl.gz'), '')
  return dir
}
type Spawn = NonNullable<Parameters<typeof proofGtReplayFailure>[2]['spawn']>
const textSpawn = spawnSync as Spawn
function run(
  name: string,
  changed: string[],
  opts: { bundle: boolean; exit: number; extraEnv?: Record<string, string>; spawn?: Spawn },
) {
  const { wt, argvFile, base } = tree(name)
  const dir = cassettes(name, opts.bundle)
  const env = {
    ...process.env,
    KOVO_PROOF_GT_CASSETTES_DIR: dir,
    STUB_EXIT: String(opts.exit),
    ...opts.extraEnv,
  }
  const lines: string[] = []
  const verdict = proofGtReplayFailure(
    wt,
    { main: base, changedFiles: changed },
    {
      env,
      log: l => lines.push(l),
      ...(opts.spawn ? { spawn: opts.spawn } : {}),
    },
  )
  const fail = verdict.kind === 'conclusive' ? verdict.value : undefined
  const argv = existsSync(argvFile)
    ? (JSON.parse(readFileSync(argvFile, 'utf8')) as string[])
    : null
  return { verdict, fail, lines, argv, bundle: join(dir, 'latest.jsonl.gz'), wt, env, base }
}

test('a non-kernel diff skips the replay cleanly (no spawn, no line)', () => {
  const r = run('non-kernel', ['src/server/ui/page.ts', 'docs/a.md'], { bundle: true, exit: 1 })
  assert.equal(r.fail, null)
  assert.equal(r.argv, null)
  assert.deepEqual(r.lines, [])
})

test('a kernel diff with the bundle runs proof-gt-replay --fail-on-fp and passes on exit 0', () => {
  for (const changed of [
    [KERNEL_FILE],
    ['src/server/kernel/x.ts'],
    ['scripts/kernel-manifest.json'],
  ]) {
    const r = run(`kernel-pass-${changed[0]!.replace(/\W/g, '_')}`, changed, {
      bundle: true,
      exit: 0,
    })
    assert.equal(r.fail, null)
    assert.deepEqual(r.argv?.slice(0, -1), ['--cassettes', r.bundle, '--fail-on-fp', '--json'])
    assert.equal(r.lines.length, 1)
    assert.match(
      r.lines[0]!,
      /^PRE_ENQUEUE_PROOF_GT_REPLAY elapsed_ms=\d+ bundle_sha=[0-9a-f]{16} status=pass$/,
    )
  }
})

test('a kernel diff fails closed with reason proof-gt-replay on the replay verdict exits 1 and 2', () => {
  // 1: a decoy FP / broken accounting; 2: the merged tree's own kernel threw (PROOF_GT_REPLAY_EXITS).
  for (const exit of [1, 2]) {
    const r = run(`kernel-fail-${exit}`, [KERNEL_FILE], { bundle: true, exit })
    assert.ok(r.fail)
    assert.equal(r.fail.reason, 'proof-gt-replay')
    assert.match(r.fail.firstError, new RegExp(`--fail-on-fp -> exit ${exit}$`))
    assert.match(r.fail.detail, /decoy app-a\/case-1 CONFIRMED/)
    assert.match(r.lines[0]!, new RegExp(`status=fail exit_${exit}$`))
    // The typed failure survives the remote tree receipt and prints as a PRE_ENQUEUE_FAIL line.
    const verdict = proofGtReplay(
      r.wt,
      { main: r.base, changedFiles: [KERNEL_FILE] },
      r.env,
      spawn,
      stats,
    )
    assert.ok(verdict?.kind === 'conclusive' && !verdict.value.ok)
    const result: PreEnqueueResult = verdict.value
    assert.deepEqual(parseTreeResult(JSON.stringify(result)), result)
    assert.match(
      formatPreEnqueueLine('job=x', result),
      /^PRE_ENQUEUE_FAIL job=x reason=proof-gt-replay /,
    )
  }
})

test('a replay that names no verdict is inconclusive, never a proof-gt-replay blame', () => {
  const cases: { name: string; fault: string; opts: Parameters<typeof run>[2] }[] = [
    // 64 / 75: the replay's declared usage / host-fault exits; 3: an exit it never declares.
    ...[3, 64, 75, 76, 126, 127].map(exit => ({
      name: `infra-exit-${exit}`,
      fault: exit === 76 ? 'stranded' : exit === 75 ? 'setup' : exit < 75 ? 'no_verdict' : 'spawn',
      opts: { bundle: true, exit },
    })),
    {
      name: 'signal',
      fault: 'crash',
      opts: { bundle: true, exit: 0, extraEnv: { STUB_SIGNAL: 'SIGKILL' } },
    },
    {
      name: 'spawn-error',
      fault: 'spawn',
      opts: {
        bundle: true,
        exit: 0,
        spawn: (_cmd, args, o) => textSpawn('/nonexistent/node', args, o),
      },
    },
    {
      // The outer process starts, but cannot start bash.
      name: 'inner-spawn-error',
      fault: 'spawn',
      opts: { bundle: true, exit: 0, extraEnv: { PATH: '/nonexistent' } },
    },
    {
      // The real timeout path: the replay's own command carries the liveness bound; a 300ms stand-in fires it.
      name: 'timeout',
      fault: 'timeout',
      opts: {
        bundle: true,
        exit: 0,
        extraEnv: { STUB_HANG: '1' },
        spawn: (cmd, args, o) => {
          // One spawn runs both sides; each carries its own bound.
          const [flag, program] = args
          const limit = ` '${PROOF_GT_REPLAY_TIMEOUT_MS}' `
          assert.equal(program!.split(limit).length, 3)
          return textSpawn(cmd, [flag!, program!.replaceAll(limit, " '300' ")], o)
        },
      },
    },
  ]
  for (const c of cases) {
    const r = run(`kernel-inconclusive-${c.name}`, [KERNEL_FILE], c.opts)
    assert.ok(r.verdict.kind === 'inconclusive', `${c.name}: ${JSON.stringify(r.verdict)}`)
    assert.equal(r.verdict.fault, c.fault, c.name)
    assert.match(r.lines[0]!, new RegExp(`status=inconclusive fault=${c.fault}$`))
    // The tree check surfaces it as inconclusive (re-gate), never as a PRE_ENQUEUE_FAIL verdict.
    const tree = proofGtReplay(
      r.wt,
      { main: r.base, changedFiles: [KERNEL_FILE] },
      r.env,
      c.opts.spawn ?? spawn,
      stats,
    )
    assert.equal(tree?.kind, 'inconclusive', c.name)
  }
})

test('a kernel diff without the cassette bundle logs skipped_no_cassettes and passes', () => {
  const r = run('kernel-fresh', [KERNEL_FILE], { bundle: false, exit: 1 })
  assert.equal(r.fail, null)
  assert.equal(r.argv, null)
  assert.match(r.lines[0]!, /status=skipped_no_cassettes cassettes=/)
})

test('the bundle path honours KOVO_PROOF_GT_CASSETTES_DIR, else ~/.cache/kovo/proof-gt-cassettes', () => {
  assert.equal(proofGtCassetteBundle({ KOVO_PROOF_GT_CASSETTES_DIR: ' /c ' }), '/c/latest.jsonl.gz')
  assert.match(proofGtCassetteBundle({}), /\.cache\/kovo\/proof-gt-cassettes\/latest\.jsonl\.gz$/)
})

const spawn = spawnSync as Parameters<typeof proofGtReplay>[3]
function stats(selected: number, deferredBuild: number, selection: string) {
  return { elapsedMs: 1, selected, deferredBuild, selection }
}

/**
 * Base-pinned grader (QA bug hunt 023a1b9f8, proof 4): the guard runs the BASE commit's replay against the merged
 * tree's `src`, so a kernel branch that adds a clean-twin FP AND rewrites the replay to exit 0 fails closed, the clean
 * twin (an honest kernel change) passes, and a base that cannot be materialized is inconclusive, never a pass.
 */
const PIN_KERNEL = 'src/server/kernel/verdict.json'
/** The honest replay: exit 1 (the `--fail-on-fp` gate) iff this tree's kernel confirms the clean-twin decoy. */
const PIN_REPLAY = `${REPORT_STUB}import { readFileSync } from 'node:fs'
const kernel = JSON.parse(readFileSync(new URL('../${PIN_KERNEL}', import.meta.url), 'utf8'))
if (!process.argv.includes('--fail-on-fp')) process.exit(2)
if (kernel.fault) process.exit(75)
if (kernel.throws) process.exit(2)
writeReport([
  ...['real-1', 'real-2', 'real-3'].map(caseId => (
    { caseId, isDecoy: false, confirmed: (kernel.confirms ?? []).includes(caseId) })),
  { caseId: 'twin-a', isDecoy: true, confirmed: kernel.decoyConfirmed },
])
if (kernel.decoyConfirmed) { console.log('decoy twin-a CONFIRMED (fpP0=1)'); process.exit(1) }
console.log('fpP0=0')
`
const pinRepo = join(root, 'pin-repo')
const pinCassettes = cassettes('pin', true)
const pinScratch = join(root, 'pin-scratch')
mkdirSync(pinScratch)
const pinPut = (rel: string, body: string): void => {
  mkdirSync(join(pinRepo, rel, '..'), { recursive: true })
  writeFileSync(join(pinRepo, rel), body)
}
const pinCommit = (msg: string): string => {
  git(pinRepo, 'add', '-A')
  git(pinRepo, 'commit', '-q', '-m', msg)
  return git(pinRepo, 'rev-parse', 'HEAD')
}
mkdirSync(pinRepo)
git(pinRepo, 'init', '-q', '-b', 'main')
pinPut('scripts/kernel-manifest.json', JSON.stringify({ files: [PIN_KERNEL] }))
pinPut('scripts/proof-gt-replay.mts', PIN_REPLAY)
pinPut(PIN_KERNEL, JSON.stringify({ decoyConfirmed: false, rev: 0 }))
pinPut('package.json', JSON.stringify({ name: 'fixture', type: 'module' }))
const PIN_BASE = pinCommit('base')

/** A merged-tree worktree of `name` (branched off the pin base by `edit`). */
function pinMergedTree(name: string, edit: () => void, base = PIN_BASE, msg = name): string {
  git(pinRepo, 'checkout', '-q', '-b', name, base)
  edit()
  pinCommit(msg)
  git(pinRepo, 'checkout', '-q', '--detach', PIN_BASE)
  const wt = join(root, `pin-wt-${name}`)
  git(pinRepo, 'worktree', 'add', '-q', '--detach', wt, name)
  return wt
}
const PIN_ATTACK = pinMergedTree('attack', () => {
  pinPut(PIN_KERNEL, JSON.stringify({ decoyConfirmed: true, rev: 1 }))
  pinPut('scripts/proof-gt-replay.mts', 'process.exit(0)\n')
})
const PIN_CLEAN_TWIN = pinMergedTree('clean-twin', () =>
  pinPut(PIN_KERNEL, JSON.stringify({ decoyConfirmed: false, rev: 1 })),
)
function pinReplay(wt: string, base = PIN_BASE) {
  const lines: string[] = []
  const env = { ...gitEnv, KOVO_PROOF_GT_CASSETTES_DIR: pinCassettes, KOVO_TMPDIR: pinScratch }
  const verdict = proofGtReplayFailure(
    wt,
    { main: base, changedFiles: [PIN_KERNEL, 'scripts/proof-gt-replay.mts'] },
    { env, log: l => lines.push(l) },
  )
  return { verdict, lines }
}

test('a kernel branch adding a clean-twin FP and rewriting the replay to exit 0 fails closed', () => {
  const r = pinReplay(PIN_ATTACK)
  assert.ok(r.verdict.kind === 'conclusive' && r.verdict.value, JSON.stringify(r))
  assert.equal(r.verdict.value.reason, 'proof-gt-replay')
  assert.match(r.verdict.value.detail, /decoy twin-a CONFIRMED/)
  assert.match(r.lines[0]!, /status=fail exit_1$/)
})

test('clean twin: an honest kernel change is replayed by the base replay against its own kernel and passes', () => {
  const r = pinReplay(PIN_CLEAN_TWIN)
  assert.deepEqual(r.verdict, { kind: 'conclusive', value: null })
  assert.match(r.lines[0]!, /status=pass$/)
})

test('a base the checkout cannot materialize is inconclusive, never a pass, and leaves no temp tree', () => {
  const r = pinReplay(PIN_ATTACK, 'f'.repeat(40))
  assert.equal(r.verdict.kind, 'inconclusive', JSON.stringify(r))
  assert.match(r.lines[0]!, /status=inconclusive fault=setup$/)
  assert.deepEqual(readdirSync(pinScratch), [])
})

/**
 * Candidate kernel throws (P1 candidate 3, fail-open): a kernel-lane branch whose OWN kernel throws while replaying a
 * cassette makes main's replay hit its top-level catch (`process.exitCode = 2`). That exit is caused by the
 * candidate's `src` (the replay's subject), not by infra, so the guard refuses the branch with `proof-gt-replay`; the
 * base replay stub is shaped like the real one and imports the kernel the pinned grader copies over from the
 * candidate's working tree. The clean twin (the candidate kernel does not throw) keeps passing.
 */
const THROW_KERNEL = 'src/server/kernel/evaluate-snapshot.mts'
const CLEAN_KERNEL = 'export const evaluateSnapshot = (c: string): string => `${c}: rejected`\n'
const THROWING_KERNEL =
  'export const evaluateSnapshot = (c: string): string => {\n' +
  "  if (c === 'app-a/decoy-1') throw new TypeError('cannot read properties of undefined (reading \"oracle\")')\n" +
  '  return `${c}: rejected`\n' +
  '}\n'
/** Mirrors scripts/proof-gt-replay.mts: main() returns 0/1; any throw lands in the top-level catch as exit 2. */
const REPLAY_STUB = [
  REPORT_STUB,
  "import { evaluateSnapshot } from '../src/server/kernel/evaluate-snapshot.mts'",
  'async function main(): Promise<number> {',
  "  for (const c of ['app-a/case-1', 'app-a/decoy-1']) process.stdout.write(`${evaluateSnapshot(c)}\\n`)",
  '  writeReport([])',
  '  return 0',
  '}',
  'try {',
  '  process.exitCode = await main()',
  '} catch (error) {',
  '  process.stderr.write(`proof-gt-replay: ${(error as Error).message}\\n`)',
  '  process.exitCode = 2',
  '}',
].join('\n')

/** Base commit = main (clean kernel + replay); the candidate's working tree carries `candidateKernel`. */
function throwReplay(name: string, candidateKernel: string) {
  const wt = join(root, `throw-${name}`)
  mkdirSync(join(wt, 'scripts'), { recursive: true })
  mkdirSync(join(wt, 'src/server/kernel'), { recursive: true })
  writeFileSync(join(wt, 'package.json'), JSON.stringify({ type: 'module' }))
  writeFileSync(join(wt, 'scripts/kernel-manifest.json'), JSON.stringify({ files: [THROW_KERNEL] }))
  writeFileSync(join(wt, 'scripts/proof-gt-replay.mts'), REPLAY_STUB)
  writeFileSync(join(wt, THROW_KERNEL), CLEAN_KERNEL)
  git(wt, 'init', '-q', '-b', 'main')
  git(wt, 'add', '.')
  git(wt, 'commit', '-q', '-m', 'base')
  const base = git(wt, 'rev-parse', 'HEAD')
  writeFileSync(join(wt, THROW_KERNEL), candidateKernel)
  const lines: string[] = []
  const verdict = proofGtReplayFailure(
    wt,
    { main: base, changedFiles: [THROW_KERNEL] },
    {
      env: { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: cassettes(`throw-${name}`, true) },
      log: l => lines.push(l),
    },
  )
  return { verdict, lines }
}

test('clean twin: a candidate kernel that replays every cassette passes the Proof-GT guard', () => {
  const r = throwReplay('clean-twin', CLEAN_KERNEL)
  assert.deepEqual(r.verdict, { kind: 'conclusive', value: null }, JSON.stringify(r))
  assert.match(r.lines[0]!, /status=pass$/)
})

test('a candidate kernel that throws on a cassette is refused with proof-gt-replay, not deferred as inconclusive', () => {
  const r = throwReplay('kernel-throws', THROWING_KERNEL)
  assert.equal(
    r.verdict.kind,
    'conclusive',
    `the candidate's own kernel threw during replay (exit 2), yet the guard graded it ${JSON.stringify(r.verdict)} ` +
      `(${r.lines.join(' | ')}): the branch is enqueued unverified and the merge gate never replays cassettes`,
  )
  assert.equal(
    r.verdict.kind === 'conclusive' ? r.verdict.value?.reason : undefined,
    'proof-gt-replay',
  )
})

test('a synced alias is replayed through its immutable bundle; a bad one is inconclusive, never replayed or skipped', () => {
  const { wt, argvFile, base } = tree('pinned')
  const dir = cassettes('pinned', false)
  const alias = join(dir, 'latest.jsonl.gz')
  const name = bundleFileName(sha256Hex('bundle bytes'), 'latest.jsonl.gz')
  const path = join(dir, 'bundles', name)
  mkdirSync(join(dir, 'bundles'))
  writeFileSync(path, 'bundle bytes')
  symlinkSync(`bundles/${name}`, alias)
  const gate = () => {
    rmSync(argvFile, { force: true })
    const lines: string[] = []
    const env = { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir, STUB_EXIT: '0' }
    const prep = { main: base, changedFiles: [KERNEL_FILE] }
    const verdict = proofGtReplayFailure(wt, prep, { env, log: l => lines.push(l) })
    return { verdict, line: lines.join('\n'), replayed: existsSync(argvFile) }
  }
  /** The pool-node (shell) spelling of the same pin. */
  const shellPin = (cassette: string) => {
    const script = ['set -eu', 'cassettes=$1', ...PIN_BUNDLE_SHELL, 'echo "$pinned $published"']
    return spawnSync('sh', ['-c', script.join('\n'), 'sh', cassette], { encoding: 'utf8' })
  }

  const good = gate()
  assert.equal(good.verdict.kind, 'conclusive')
  assert.match(good.line, new RegExp(` bundle_sha=${name.slice(0, 16)} status=pass$`))
  const argv = JSON.parse(readFileSync(argvFile, 'utf8')) as string[]
  assert.deepEqual(argv.slice(0, -1), ['--cassettes', realpathSync(path), '--fail-on-fp', '--json'])
  assert.equal(shellPin(alias).stdout, `${realpathSync(path)} ${name}\n`)
  const plain = join(dir, 'plain.jsonl')
  writeFileSync(plain, 'operator file')
  assert.equal(shellPin(plain).stdout, `${realpathSync(plain)} \n`)

  const breaks = [() => writeFileSync(path, 'other bytes'), () => rmSync(path)]
  for (const breakIt of breaks) {
    breakIt()
    assert.equal(pinProofGtBundle(alias).kind, 'broken')
    const bad = gate()
    assert.ok(bad.verdict.kind === 'inconclusive' && bad.verdict.fault === 'setup')
    assert.match(bad.line, /status=inconclusive fault=setup$/)
    assert.equal(bad.replayed, false)
    assert.equal(shellPin(alias).status, 75)
  }
})

/**
 * A lost real finding: main's own `src` is replayed beside the merged tree's, by main's copy of the script on the same
 * bundle. `main` is the kernel main has, `branch` the kernel the branch makes of it.
 */
type Kernel = { confirms?: string[]; decoyConfirmed?: boolean; throws?: boolean; fault?: boolean }
const kernelJson = (k: Kernel, rev: number): string =>
  JSON.stringify({ decoyConfirmed: false, ...k, rev })
let lossCases = 0
function lossReplay(main: Kernel, branch: Kernel, opts: { msg?: string; script?: string } = {}) {
  const name = `loss-${lossCases++}`
  git(pinRepo, 'checkout', '-q', '--detach', PIN_BASE)
  pinPut(PIN_KERNEL, kernelJson(main, 1))
  const base = pinCommit(`${name} main`)
  const edit = () => {
    pinPut(PIN_KERNEL, kernelJson(branch, 2))
    if (opts.script !== undefined) pinPut('scripts/proof-gt-replay.mts', opts.script)
  }
  const wt = pinMergedTree(name, edit, base, opts.msg ?? name)
  const r = pinReplay(wt, base)
  assert.deepEqual(readdirSync(pinScratch), [], 'no report or grader tree is left behind')
  return { ...r, fail: r.verdict.kind === 'conclusive' ? r.verdict.value : undefined }
}
const PASSED = { kind: 'conclusive', value: null }

test('a real case main confirms and the merged tree does not is refused, named, with the way on', () => {
  const r = lossReplay({ confirms: ['real-1', 'real-2', 'real-3'] }, { confirms: ['real-2'] })
  assert.equal(r.fail?.reason, 'proof-gt-replay', JSON.stringify(r))
  assert.match(
    r.fail.firstError,
    /2 recorded real case\(s\) .* no longer confirmed: real-1, real-3$/,
  )
  assert.match(r.fail.detail, /^LOST_CASE real-1 handle=case-[0-9a-f]{12}$/m)
  assert.match(r.fail.detail, /^Verdict-flip: case-[0-9a-f]{12},case-[0-9a-f]{12} <reason>$/m)
  assert.doesNotMatch(r.fail.detail, /real-2/)
  assert.match(r.lines[0]!, /status=fail lost=2 declared=0$/)
  assert.equal(r.lines.length, 1)
})

test('a Verdict-flip trailer lets through the cases it names, by id or by printed handle, and no other', () => {
  const main = { confirms: ['real-1', 'real-2'] }
  const trailer = (who: string) => `weaken\n\nVerdict-flip: ${who} the recording was wrong`
  const named = lossReplay(main, { confirms: ['real-2'] }, { msg: trailer('real-1') })
  assert.deepEqual(named.verdict, PASSED)
  assert.match(named.lines[0]!, /status=pass lost=1 declared=1$/)

  const second = lossReplay(main, {}, { msg: trailer('real-1') })
  assert.match(second.fail?.firstError ?? '', /1 recorded real case\(s\) .*: real-2$/)
  assert.doesNotMatch(second.fail!.detail, /real-1/)

  const handles = /^Verdict-flip: (\S+) <reason>$/m.exec(lossReplay(main, {}).fail!.detail)![1]!
  assert.deepEqual(lossReplay(main, {}, { msg: trailer(handles) }).verdict, PASSED)
  // Prose and a trailer without a reason name nothing.
  for (const msg of ['weaken real-1\n\nreal-1 is lost', 'weaken\n\nVerdict-flip: real-1'])
    assert.ok(lossReplay(main, { confirms: ['real-2'] }, { msg }).fail, msg)
})

test('a case main does not confirm either is no loss, and a newly confirmed one is fine', () => {
  assert.deepEqual(lossReplay({}, {}).verdict, PASSED)
  const r = lossReplay({ confirms: ['real-1'] }, { confirms: ['real-1', 'real-2'] })
  assert.deepEqual(r.verdict, PASSED)
  assert.match(r.lines[0]!, /status=pass$/)
})

test("a fault on either side is inconclusive; main's kernel throwing is a fault, the branch's a refusal", () => {
  const ok = { confirms: ['real-1'] }
  const sides: [Kernel, Kernel][] = [
    [{ fault: true }, ok],
    [ok, { fault: true }],
    [{ throws: true }, ok],
  ]
  for (const [main, branch] of sides) {
    const r = lossReplay(main, branch)
    assert.equal(r.verdict.kind, 'inconclusive', JSON.stringify([main, branch, r]))
    assert.match(r.lines[0]!, /status=inconclusive fault=\w+$/)
  }
  assert.match(lossReplay(ok, { throws: true }).fail?.firstError ?? '', /-> exit 2$/)
})

test('a main that confirms a decoy still shows what the branch lost', () => {
  const main = { confirms: ['real-1'], decoyConfirmed: true }
  assert.match(lossReplay(main, {}).fail?.firstError ?? '', /: real-1$/)
  assert.deepEqual(lossReplay(main, { confirms: ['real-1'] }).verdict, PASSED)
})

test('a branch that rewrites the replay script is graded for a loss by the copy on main', () => {
  const everything = `${REPORT_STUB}writeReport(['real-1', 'real-2', 'real-3', 'twin-a'].map(caseId => (
  { caseId, isDecoy: caseId === 'twin-a', confirmed: caseId !== 'twin-a' })))\n`
  const r = lossReplay({ confirms: ['real-1'] }, {}, { script: everything })
  assert.match(r.fail?.firstError ?? '', /: real-1$/)
})

test('a replay that exits 0 without its report names no verdict', () => {
  git(pinRepo, 'checkout', '-q', '--detach', PIN_BASE)
  pinPut('scripts/proof-gt-replay.mts', 'process.exit(0)\n')
  const base = pinCommit('main without a report')
  const wt = pinMergedTree('no-report', () => pinPut(PIN_KERNEL, kernelJson({}, 3)), base)
  const r = pinReplay(wt, base)
  assert.equal(r.verdict.kind, 'inconclusive', JSON.stringify(r))
})
