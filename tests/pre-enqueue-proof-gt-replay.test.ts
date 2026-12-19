/**
 * Pre-enqueue Proof-GT recall guard (pre-enqueue-proof-gt-replay.mts): a kernel-lane diff replays the local cassette
 * bundle through the merged tree's own `scripts/proof-gt-replay.mts --fail-on-fp` (a real child process: a stub
 * replay script in a temp tree), passes on exit 0, fails `proof-gt-replay` on a non-zero exit, stays inconclusive
 * (no verdict) on a spawn error or signal kill, and only logs `skipped_no_cassettes` when the bundle is absent. A
 * non-kernel diff runs nothing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { formatPreEnqueueLine, type PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  proofGtCassetteBundle,
  proofGtReplayVerdict,
} from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'
import { parseTreeResult } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { proofGtReplay } from '../scripts/lib/pre-enqueue-tree-check.mts'

const root = mkdtempSync(join(tmpdir(), 'kovo-pgt-replay-'))
after(() => rmSync(root, { recursive: true, force: true }))

const KERNEL_FILE = 'src/server/verify/confirm-member.ts'
/** A merged tree whose stub replay records its argv and exits `$STUB_EXIT`. */
function tree(name: string): { wt: string; argvFile: string } {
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
      'process.exit(Number(process.env.STUB_EXIT))',
    ].join('\n'),
  )
  return { wt, argvFile }
}
function cassettes(name: string, present: boolean): string {
  const dir = join(root, `${name}-cassettes`)
  mkdirSync(dir, { recursive: true })
  if (present) writeFileSync(join(dir, 'latest.jsonl.gz'), '')
  return dir
}
function run(name: string, changed: string[], opts: { bundle: boolean; exit: number }) {
  const { wt, argvFile } = tree(name)
  const dir = cassettes(name, opts.bundle)
  const env = { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir, STUB_EXIT: String(opts.exit) }
  const lines: string[] = []
  const v = proofGtReplayVerdict(wt, changed, { env, log: l => lines.push(l) })
  assert.equal(v.kind, 'conclusive', JSON.stringify(v))
  const fail = v.kind === 'conclusive' ? v.value : null
  const argv = existsSync(argvFile)
    ? (JSON.parse(readFileSync(argvFile, 'utf8')) as string[])
    : null
  return { fail, lines, argv, bundle: join(dir, 'latest.jsonl.gz'), wt, env }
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

test('a kernel diff fails closed with reason proof-gt-replay on a non-zero exit', () => {
  for (const exit of [1, 2]) {
    const r = run(`kernel-fail-${exit}`, [KERNEL_FILE], { bundle: true, exit })
    assert.ok(r.fail)
    assert.equal(r.fail.reason, 'proof-gt-replay')
    assert.match(r.fail.firstError, new RegExp(`--fail-on-fp -> exit ${exit}$`))
    assert.match(r.fail.detail, /decoy app-a\/case-1 CONFIRMED/)
    assert.match(r.lines[0]!, new RegExp(`status=fail exit_${exit}$`))
    // The typed failure survives the remote tree receipt and prints as a PRE_ENQUEUE_FAIL line.
    const verdict = proofGtReplay(r.wt, { changedFiles: [KERNEL_FILE] }, r.env, spawn, stats)
    assert.ok(verdict?.kind === 'conclusive' && !verdict.value.ok)
    const result: PreEnqueueResult = verdict.value
    assert.deepEqual(parseTreeResult(JSON.stringify(result)), result)
    assert.match(
      formatPreEnqueueLine('job=x', result),
      /^PRE_ENQUEUE_FAIL job=x reason=proof-gt-replay /,
    )
  }
})

test('a replay that named no verdict (signal kill, spawn error) is inconclusive, never a tree failure', () => {
  const { wt } = tree('kernel-crash')
  const dir = cassettes('kernel-crash', true)
  const killed = { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir, STUB_EXIT: 'x' }
  writeFileSync(join(wt, 'scripts/proof-gt-replay.mts'), "process.kill(process.pid, 'SIGKILL')\n")
  const lines: string[] = []
  const crash = proofGtReplayVerdict(wt, [KERNEL_FILE], { env: killed, log: l => lines.push(l) })
  assert.ok(crash.kind === 'inconclusive' && crash.fault === 'crash', JSON.stringify(crash))
  assert.match(lines[0]!, /status=fault signal_SIGKILL$/)
  const enobufs = Object.assign(new Error('spawnSync node ENOBUFS'), { code: 'ENOBUFS' })
  const overflow = (() => ({
    error: enobufs,
    status: null,
    signal: 'SIGTERM',
    stdout: '',
    stderr: '',
  })) as never
  const spawnFault = proofGtReplayVerdict(wt, [KERNEL_FILE], {
    env: killed,
    spawn: overflow,
    log: () => {},
  })
  assert.ok(
    spawnFault.kind === 'inconclusive' && spawnFault.fault === 'spawn',
    JSON.stringify(spawnFault),
  )
  // The branch-side gate keeps it inconclusive too (no PRE_ENQUEUE_FAIL blamed on the branch).
  const gate = proofGtReplay(wt, { changedFiles: [KERNEL_FILE] }, killed, spawn, stats)
  assert.equal(gate?.kind, 'inconclusive')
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
