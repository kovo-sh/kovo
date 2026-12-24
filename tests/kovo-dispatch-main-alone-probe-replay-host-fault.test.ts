/**
 * QA bug hunt 76b419362 (P1): the main-alone probe read the Proof-GT replay's exit through an identity mapping, so an
 * exit 2 (then scripts/proof-gt-replay.mts's catch-all for a runtime throw, OOM) became a cacheable `red` main.
 * main-health-verdict.mts caches `red` per main sha: every member is held / bounced and an LLM repair runs against a
 * green tree until main moves. The replay's declared vocabulary (PROOF_GT_REPLAY_EXITS) now splits a host fault
 * (75) from a kernel throw (2, a verdict). Drives the real probe child on a scratch repo whose main carries a
 * loopback replay stub: the host-fault exit 75 probes a never-cached `fault`, exit 1 (the clean
 * twin of the verdict path) still probes `red`, exit 0 probes `green`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'
import { mainProbeBySha, type MainAloneVerdict } from '../scripts/lib/main-health-verdict.mts'

const PROBE = resolve('scripts/lib/kovo-dispatch-main-alone-probe.mts')
const root = mkdtempSync(join(tmpdir(), 'kovo-main-alone-replay-fault-'))
after(() => rmSync(root, { recursive: true, force: true }))

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

/** A tsc-clean main (fake compiler) whose Proof-GT replay stub exits `replayExit`; the recall graders pass. */
function probe(name: string, replayExit: number): MainAloneVerdict {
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
    `process.stderr.write('proof-gt-replay: ENOMEM reading cassette bundle\\n'); process.exit(${replayExit})\n`,
  )
  write('scripts/eval-tier2-judged-replay.mts', 'process.exit(0)\n')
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
  const arg = JSON.stringify({ repoRoot: repo, warmBuildInfo: null })
  const r = spawnSync(process.execPath, [PROBE, '--main-alone-probe-child', arg], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as MainAloneVerdict
}

test('a replay host-fault exit 75 (no verdict) probes a never-cached fault, not a cached red', async () => {
  const v = probe('replay-exit-75', 75)
  assert.equal(v.kind, 'fault', JSON.stringify(v))
  assert.match(v.kind === 'fault' ? v.why : '', /^inconclusive setup: proof-gt-replay: exit 75 /)
  // main-health-verdict re-probes a fault on the next ask: the host fault clears without main moving.
  const verdicts: MainAloneVerdict[] = [v, { kind: 'green', main: v.main }]
  let calls = 0
  const health = mainProbeBySha(
    () => v.main,
    async () => verdicts[calls++] ?? assert.fail('extra probe'),
  )
  assert.equal((await health()).kind, 'fault')
  assert.equal((await health()).kind, 'green')
  assert.equal(calls, 2)
})

test("the replay's verdict exit 1 still probes red (the verdict path is intact)", () => {
  const v = probe('replay-exit-1', 1)
  assert.equal(v.kind, 'red', JSON.stringify(v))
  assert.match(v.kind === 'red' ? v.why : '', /^proof-gt-replay: PRE_ENQUEUE_PROOF_GT_REPLAY FAIL/)
})

test('clean twin: a passing replay probes green', () => {
  assert.equal(probe('replay-pass', 0).kind, 'green')
})
