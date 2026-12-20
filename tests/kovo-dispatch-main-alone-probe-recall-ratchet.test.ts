/**
 * pmr-1349a18abe75: the main-alone probe's recall-ratchet step must never report main `red`. Its base graders (the
 * loopback gauntlet smoke, the Tier 2 replay) exit 1 on host faults too (a loopback, fd or disk flake), so a failure
 * is not a pure function of the tree; main-health-verdict.mts caches `red` per main sha, which would hold / bounce
 * members and trigger an LLM repair of a green tree until main moves. Drives the real probe child on a scratch repo
 * whose main carries loopback grader stubs: a failing ratchet is a never-cached `fault`, an exit-75 (no verdict)
 * ratchet is a `fault`, and passing graders probe `green`.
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
const root = mkdtempSync(join(tmpdir(), 'kovo-main-alone-ratchet-'))
after(() => rmSync(root, { recursive: true, force: true }))

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

/** A tsc-clean main (fake compiler) with a passing Proof-GT replay and a gauntlet smoke stub exiting `smokeExit`. */
function probe(name: string, smokeExit: number): MainAloneVerdict {
  const repo = join(root, name)
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  write('tsconfig.json', '{}\n')
  write(TSC_BIN, "process.stdout.write('Files: 1\\nMemory used: 1000K\\nTotal time: 1s\\n')\n")
  write('node_modules/typescript/package.json', JSON.stringify({ version: '5.0.0' }))
  write(
    'scripts/kernel-manifest.json',
    JSON.stringify({ files: ['src/server/verify/confirm-member.ts'] }),
  )
  write('scripts/proof-gt-replay.mts', 'process.exit(0)\n')
  write('scripts/eval-tier2-judged-replay.mts', 'process.exit(0)\n')
  write(
    'scripts/flash-gauntlet.mts',
    `process.stdout.write('twin_inconclusive case-1: listen EMFILE 127.0.0.1\\n'); process.exit(${smokeExit})\n`,
  )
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

test('a failing recall ratchet probes a never-cached fault, not a cached red', async () => {
  const v = probe('ratchet-fail', 1)
  assert.equal(v.kind, 'fault', JSON.stringify(v))
  assert.match(v.kind === 'fault' ? v.why : '', /^recall-ratchet .*PRE_ENQUEUE_RECALL_RATCHET FAIL/)
  // main-health-verdict re-probes it on the next ask: the flake clears without main moving.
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

test('a recall ratchet that named no verdict (exit 75) probes a fault', () => {
  const v = probe('ratchet-inconclusive', 75)
  assert.equal(v.kind, 'fault', JSON.stringify(v))
  assert.match(v.kind === 'fault' ? v.why : '', /^inconclusive /)
})

test('clean twin: passing recall graders probe green', () => {
  assert.equal(probe('ratchet-pass', 0).kind, 'green')
})
