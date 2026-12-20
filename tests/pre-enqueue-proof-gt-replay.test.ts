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
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { formatPreEnqueueLine, type PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  PROOF_GT_REPLAY_TIMEOUT_MS,
  proofGtCassetteBundle,
  proofGtReplayFailure,
} from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'
import { parseTreeResult } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { proofGtReplay } from '../scripts/lib/pre-enqueue-tree-check.mts'

const root = mkdtempSync(join(tmpdir(), 'kovo-pgt-replay-'))
after(() => rmSync(root, { recursive: true, force: true }))

const KERNEL_FILE = 'src/server/verify/confirm-member.ts'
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
      "import { writeFileSync } from 'node:fs'",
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
    assert.deepEqual(r.argv, ['--cassettes', r.bundle, '--fail-on-fp'])
    assert.equal(r.lines.length, 1)
    assert.match(r.lines[0]!, /^PRE_ENQUEUE_PROOF_GT_REPLAY elapsed_ms=\d+ status=pass$/)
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
      // The real timeout path: the replay's own spawn options carry the liveness bound; a 300ms stand-in fires it.
      name: 'timeout',
      fault: 'timeout',
      opts: {
        bundle: true,
        exit: 0,
        extraEnv: { STUB_HANG: '1' },
        spawn: (cmd, args, o) => {
          assert.equal(o.timeout, PROOF_GT_REPLAY_TIMEOUT_MS)
          return textSpawn(cmd, args, { ...o, timeout: 300 })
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
