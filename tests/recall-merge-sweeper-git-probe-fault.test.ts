/**
 * scripts/recall-merge-sweeper.mjs `once`: a branch-ref probe whose git call FAILED (here a PATH-shim `git` that exits
 * 128 or is SIGKILLed) is an infra fault, never a verdict: the item stays `ready_to_merge` (re-probed next sweep, its
 * attempt budget untouched, the fault noted) and `once` exits 1. It used to collapse the failure to '' and persist a
 * conclusive `missing_branch`. Clean twin: real git answering "no such ref" is still `missing_branch`. Real CLI
 * process, real files. < 3s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const SWEEPER = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'recall-merge-sweeper.mjs',
)

type Item = Record<string, unknown>

/** One `once --json` sweep of a single ready item; `gitShim`: a fake `git` body placed first on PATH. */
async function sweep(t: TestContext, o: { gitShim?: string; realRepo?: boolean }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sweeper-git-probe-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const queue = join(dir, 'recall-queue.json')
  writeFileSync(queue, JSON.stringify([{ id: 'w1', stream: 'w1', status: 'ready_to_merge' }]))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = { ...process.env, GIT_CEILING_DIRECTORIES: dir }
  delete env.GIT_DIR
  delete env.GIT_WORK_TREE
  if (o.realRepo) execFileSync('git', ['init', '-q', '-b', 'main', repo], { env })
  if (o.gitShim) {
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    writeFileSync(join(bin, 'git'), `#!/bin/sh\n${o.gitShim}\n`)
    chmodSync(join(bin, 'git'), 0o755)
    env.PATH = `${bin}${delimiter}${env.PATH ?? ''}`
  }
  const args = [
    'once',
    '--json',
    '--queue',
    queue,
    '--state-dir',
    join(dir, 'state'),
    '--repo',
    repo,
  ]
  const { child } = spawnDisposable(t, process.execPath, [SWEEPER, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  let out = ''
  let err = ''
  child.stdout!.on('data', c => (out += c))
  child.stderr!.on('data', c => (err += c))
  const code = await new Promise<number | null>(res => child.once('exit', c => res(c)))
  const item = (JSON.parse(readFileSync(queue, 'utf8')) as Item[])[0] as Item
  return { code, item, out, err }
}

for (const [name, shim, fault] of [
  ['exits 128', 'echo "fatal: unable to read refs" >&2; exit 128', 'no_verdict'],
  ['is killed', 'kill -9 $$', 'crash'],
] as const) {
  test(`a git probe that ${name} leaves the item ready_to_merge, never missing_branch`, async t => {
    const r = await sweep(t, { gitShim: shim })
    assert.equal(r.code, 1, `a probe fault is surfaced: ${r.out} ${r.err}`)
    assert.equal(r.item.status, 'ready_to_merge', JSON.stringify(r.item))
    assert.equal(r.item.blockReason, undefined)
    assert.equal(r.item.lastSweepStatus, 'UNRESOLVED')
    assert.equal(r.item.sweepAttempts ?? 0, 0, 'no re-queue attempt spent')
    assert.equal(r.item.infraFaults ?? 0, 0, 'the probe gated no head: never charged')
    const s = JSON.parse(r.out)
    assert.deepEqual(s.updates, [{ branch: 'agents/w1', status: 'UNRESOLVED', fault }])
  })
}

test('clean twin: git answering "no such ref" is still a conclusive missing_branch', async t => {
  const r = await sweep(t, { realRepo: true })
  assert.equal(r.code, 0, r.err)
  assert.equal(r.item.status, 'merge_blocked')
  assert.equal(r.item.blockReason, 'missing_branch')
})
