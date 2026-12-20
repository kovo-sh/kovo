/**
 * Proof (P1 candidate 3, fail-open): a kernel-lane branch whose OWN kernel code throws while replaying a cassette makes
 * main's `scripts/proof-gt-replay.mts` hit its top-level catch (`process.exitCode = 2`). That exit is caused by the
 * candidate's `src` (the replay's subject), not by infra, so the pre-enqueue Proof-GT guard must refuse the branch with
 * `proof-gt-replay`. REPLAY_EXITS lists only 0 / 1, so exit 2 is graded `inconclusive` and the branch is deferred to
 * the merge gate, which never runs the cassette replay.
 *
 * Real path: a temp git repo whose base commit holds a replay stub shaped like the real one (`try { exitCode = await
 * main() } catch { exitCode = 2 }`) that imports the kernel from `src`; the candidate's working tree rewrites that
 * kernel module to throw. runBasePinnedGrader copies the candidate's `src` over the base grader tree and runs it.
 * The clean twin (the candidate kernel does not throw) must keep passing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { proofGtReplayFailure } from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'

const root = mkdtempSync(join(tmpdir(), 'kovo-pgt-kernel-throw-'))
after(() => rmSync(root, { recursive: true, force: true }))

const KERNEL_FILE = 'src/server/kernel/evaluate-snapshot.mts'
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

const CLEAN_KERNEL = 'export const evaluateSnapshot = (c: string): string => `${c}: rejected`\n'
const THROWING_KERNEL =
  'export const evaluateSnapshot = (c: string): string => {\n' +
  "  if (c === 'app-a/decoy-1') throw new TypeError('cannot read properties of undefined (reading \"oracle\")')\n" +
  '  return `${c}: rejected`\n' +
  '}\n'

/** Mirrors scripts/proof-gt-replay.mts: main() returns 0/1; any throw lands in the top-level catch as exit 2. */
const REPLAY_STUB = [
  "import { evaluateSnapshot } from '../src/server/kernel/evaluate-snapshot.mts'",
  'async function main(): Promise<number> {',
  "  for (const c of ['app-a/case-1', 'app-a/decoy-1']) process.stdout.write(`${evaluateSnapshot(c)}\\n`)",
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
function replay(name: string, candidateKernel: string) {
  const wt = join(root, name)
  mkdirSync(join(wt, 'scripts'), { recursive: true })
  mkdirSync(join(wt, 'src/server/kernel'), { recursive: true })
  writeFileSync(join(wt, 'package.json'), JSON.stringify({ type: 'module' }))
  writeFileSync(join(wt, 'scripts/kernel-manifest.json'), JSON.stringify({ files: [KERNEL_FILE] }))
  writeFileSync(join(wt, 'scripts/proof-gt-replay.mts'), REPLAY_STUB)
  writeFileSync(join(wt, KERNEL_FILE), CLEAN_KERNEL)
  git(wt, 'init', '-q', '-b', 'main')
  git(wt, 'add', '.')
  git(wt, 'commit', '-q', '-m', 'base')
  const base = git(wt, 'rev-parse', 'HEAD')
  writeFileSync(join(wt, KERNEL_FILE), candidateKernel)
  const cassettes = join(root, `${name}-cassettes`)
  mkdirSync(cassettes, { recursive: true })
  writeFileSync(join(cassettes, 'latest.jsonl.gz'), '')
  const lines: string[] = []
  const verdict = proofGtReplayFailure(
    wt,
    { main: base, changedFiles: [KERNEL_FILE] },
    { env: { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: cassettes }, log: l => lines.push(l) },
  )
  return { verdict, lines }
}

test('clean twin: a candidate kernel that replays every cassette passes the Proof-GT guard', () => {
  const r = replay('clean-twin', CLEAN_KERNEL)
  assert.deepEqual(r.verdict, { kind: 'conclusive', value: null }, JSON.stringify(r))
  assert.match(r.lines[0]!, /status=pass$/)
})

test('a candidate kernel that throws on a cassette is refused with proof-gt-replay, not deferred as inconclusive', () => {
  const r = replay('kernel-throws', THROWING_KERNEL)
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
