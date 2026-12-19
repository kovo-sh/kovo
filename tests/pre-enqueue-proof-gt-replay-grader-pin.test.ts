/**
 * QA bug hunt 023a1b9f8 (proof 4): the pre-enqueue Proof-GT recall guard ran `node scripts/proof-gt-replay.mts
 * --fail-on-fp` with cwd = the merged tree, so a kernel branch that adds a clean-twin false positive AND rewrites the
 * replay script to exit 0 got `status=pass`. The guard now runs the BASE commit's replay (base-pinned-grader.mts)
 * against the merged tree's `src`: the attack fails closed, the clean twin (an honest kernel change) still passes, and
 * a base that cannot be materialized is inconclusive (no verdict), never a pass.
 *
 * Real process: a temp git repo whose base commit holds a stand-in replay that reads the tree's kernel verdict file.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { proofGtReplayFailure } from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'

const root = mkdtempSync(join(tmpdir(), 'kovo-pgt-pin-'))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
const cassettes = join(root, 'cassettes')
const scratch = join(root, 'scratch')
mkdirSync(cassettes)
mkdirSync(scratch)
writeFileSync(join(cassettes, 'latest.jsonl.gz'), '')

const KERNEL_FILE = 'src/server/kernel/verdict.json'
/** The honest replay: exit 1 (the `--fail-on-fp` gate) iff this tree's kernel confirms the clean-twin decoy. */
const REPLAY = `import { readFileSync } from 'node:fs'
const kernel = JSON.parse(readFileSync(new URL('../${KERNEL_FILE}', import.meta.url), 'utf8'))
if (!process.argv.includes('--fail-on-fp')) process.exit(2)
if (kernel.decoyConfirmed) { console.log('decoy twin-a CONFIRMED (fpP0=1)'); process.exit(1) }
console.log('fpP0=0')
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
function git(...args: string[]): string {
  const r = spawnSync('git', ['-C', repo, ...args], { env: gitEnv, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
function put(rel: string, body: string): void {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
function commit(msg: string): string {
  git('add', '-A')
  git('commit', '-q', '-m', msg)
  return git('rev-parse', 'HEAD')
}

mkdirSync(repo)
git('init', '-q', '-b', 'main')
put('scripts/kernel-manifest.json', JSON.stringify({ files: [KERNEL_FILE] }))
put('scripts/proof-gt-replay.mts', REPLAY)
put(KERNEL_FILE, JSON.stringify({ decoyConfirmed: false, rev: 0 }))
put('package.json', JSON.stringify({ name: 'fixture', type: 'module' }))
const BASE = commit('base')

/** A merged-tree worktree of `name` (branched off base by `edit`). */
function mergedTree(name: string, edit: () => void): string {
  git('checkout', '-q', '-b', name, BASE)
  edit()
  commit(name)
  git('checkout', '-q', '--detach', BASE)
  const wt = join(root, `wt-${name}`)
  git('worktree', 'add', '-q', '--detach', wt, name)
  return wt
}
const ATTACK = mergedTree('attack', () => {
  put(KERNEL_FILE, JSON.stringify({ decoyConfirmed: true, rev: 1 }))
  put('scripts/proof-gt-replay.mts', 'process.exit(0)\n')
})
const CLEAN_TWIN = mergedTree('clean-twin', () =>
  put(KERNEL_FILE, JSON.stringify({ decoyConfirmed: false, rev: 1 })),
)

function replay(wt: string, base = BASE) {
  const lines: string[] = []
  const env = { ...gitEnv, KOVO_PROOF_GT_CASSETTES_DIR: cassettes, KOVO_TMPDIR: scratch }
  const verdict = proofGtReplayFailure(
    wt,
    { main: base, changedFiles: [KERNEL_FILE, 'scripts/proof-gt-replay.mts'] },
    { env, log: l => lines.push(l) },
  )
  return { verdict, lines }
}

test('a kernel branch adding a clean-twin FP and rewriting the replay to exit 0 fails closed', () => {
  const r = replay(ATTACK)
  assert.ok(r.verdict.kind === 'conclusive' && r.verdict.value, JSON.stringify(r))
  assert.equal(r.verdict.value.reason, 'proof-gt-replay')
  assert.match(r.verdict.value.detail, /decoy twin-a CONFIRMED/)
  assert.match(r.lines[0]!, /status=fail exit_1$/)
})

test('clean twin: an honest kernel change is replayed by the base replay against its own kernel and passes', () => {
  const r = replay(CLEAN_TWIN)
  assert.deepEqual(r.verdict, { kind: 'conclusive', value: null })
  assert.match(r.lines[0]!, /status=pass$/)
})

test('a base the checkout cannot materialize is inconclusive, never a pass, and leaves no temp tree', () => {
  const r = replay(ATTACK, 'f'.repeat(40))
  assert.equal(r.verdict.kind, 'inconclusive', JSON.stringify(r))
  assert.match(r.lines[0]!, /status=inconclusive fault=setup$/)
  assert.deepEqual(readdirSync(scratch), [])
})
