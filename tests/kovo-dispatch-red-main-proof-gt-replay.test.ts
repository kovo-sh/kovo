/**
 * pmr-f1f27defe378: `proof-gt-replay` is a `whole-tree` lock scope (kovo-dispatch-red-main.mts), i.e. "main alone may
 * fail it, the main-alone probe decides". The probe checks main with NO diff, and the branch-side replay is gated on a
 * kernel-lane diff, so it used to report `green` for a replay it never ran: every kernel-lane bounce caused by main
 * was then repaired as the branch's own fault. Drives the real probe child (kovo-dispatch-main-alone-probe.mts) on a
 * scratch git repo whose main carries a loopback replay stub: a failing replay is `red`, a passing one `green`.
 *
 * pmr-dbfe1b9f1e20: a replay that named no verdict (the grandchild killed by a signal, e.g. the OOM killer) must be a
 * never-cached `fault`, not a `red` that main-health-verdict caches per main sha and that defers every auto-repair.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { wholeTreePreEnqueueReason } from '../scripts/lib/kovo-dispatch-red-main.mts'
import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'

const PROBE = resolve('scripts/lib/kovo-dispatch-main-alone-probe.mts')
const root = mkdtempSync(join(tmpdir(), 'kovo-red-main-pgt-'))
after(() => rmSync(root, { recursive: true, force: true }))

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

/** A repo whose `main` is tsc-clean (fake compiler) and whose replay stub exits `replayExit` ('kill' = SIGKILL). */
function mainRepo(
  name: string,
  replayExit: number | 'kill',
): { repo: string; env: NodeJS.ProcessEnv } {
  const repo = join(root, name)
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  write('tsconfig.json', '{}\n')
  write(
    TSC_BIN,
    "process.stdout.write('Files: 1\\nLines: 1000\\nMemory used: 1000K\\nTotal time: 1s\\n')\n",
  )
  write('node_modules/typescript/package.json', JSON.stringify({ version: '5.0.0' }))
  write(
    'scripts/kernel-manifest.json',
    JSON.stringify({ files: ['src/server/verify/confirm-member.ts'] }),
  )
  write(
    'scripts/proof-gt-replay.mts',
    replayExit === 'kill'
      ? "process.kill(process.pid, 'SIGKILL')\n"
      : `process.stdout.write('decoy app-a/case-1 CONFIRMED (fpP0=1)\\n'); process.exit(${replayExit})\n`,
  )
  // The recall ratchet's base graders (pre-enqueue-recall-ratchet.mts): passing loopback stubs.
  write('scripts/eval-tier2-judged-replay.mts', 'process.exit(0)\n')
  write('scripts/flash-gauntlet.mts', 'process.exit(0)\n')
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'add', '-A', '-f')
  git(repo, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'main')
  const cassettes = join(root, `${name}-cassettes`)
  mkdirSync(cassettes, { recursive: true })
  writeFileSync(join(cassettes, 'latest.jsonl.gz'), '')
  const env = {
    ...process.env,
    NODE_TEST_CONTEXT: '',
    KOVO_NO_TSC_CACHE: '1',
    KOVO_PROOF_GT_CASSETTES_DIR: cassettes,
  }
  return { repo, env }
}

function probe(name: string, replayExit: number | 'kill'): { kind: string; why?: string } {
  const { repo, env } = mainRepo(name, replayExit)
  const arg = JSON.stringify({ repoRoot: repo, warmBuildInfo: null })
  const r = spawnSync(process.execPath, [PROBE, '--main-alone-probe-child', arg], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as { kind: string; why?: string }
}

test('proof-gt-replay is a whole-tree reason: the main-alone probe decides it', () => {
  assert.equal(wholeTreePreEnqueueReason('proof-gt-replay'), true)
})

test('main alone failing the Proof-GT replay probes red (no diff gates the replay)', () => {
  const v = probe('red', 1)
  assert.equal(v.kind, 'red', JSON.stringify(v))
  assert.match(v.why ?? '', /^proof-gt-replay: PRE_ENQUEUE_PROOF_GT_REPLAY FAIL/)
})

test('clean twin: main alone passing the replay probes green', () => {
  assert.equal(probe('green', 0).kind, 'green')
})

test('a signal-killed replay probes a never-cached fault, not red', () => {
  const v = probe('killed', 'kill')
  assert.equal(v.kind, 'fault', JSON.stringify(v))
  assert.match(v.why ?? '', /^inconclusive crash: proof-gt-replay: killed by SIGKILL/)
})
