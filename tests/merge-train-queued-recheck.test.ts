/**
 * Queued-ticket recheck after a landing (scripts/lib/merge-train-queued-recheck.mts, spawned for real): against
 * the new main tip a clean queued branch stays queued, a conflicting one and a clone collision with the landed
 * sibling settle `failed` (CONFLICT_DEFERRED / STATIC_COLLISION), a generated-JSON-registry-only conflict stays
 * queued, and an in-flight ticket is never touched. The fixture repo carries the real check-clones.ts +
 * check-oxfmt-changed.mjs (the merged tree's own copies run). The standing consumer's post-landing hook
 * (createPostLandingRecheck) drives the same CLI in the background.
 */
import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { createPostLandingRecheck } from '../scripts/lib/merge-train-standing-consumer.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queued-recheck.mts')
const COPIED = [
  'scripts/check-clones.ts',
  'scripts/lib/path-aliases.ts',
  'scripts/path-moves.json',
  'scripts/check-oxfmt-changed.mjs',
  '.oxfmtrc.json',
]
const helper = (name: string) =>
  [
    `export function ${name}(input: string): string {`,
    '  const trimmed = input.trim()',
    '  const lower = trimmed.toLowerCase()',
    "  const parts = lower.split(' ')",
    "  return parts.join('-')",
    '}',
    '',
  ].join('\n')

const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-queued-recheck-test-'))
const repo = join(dir, 'repo')
const queue = join(dir, 'state', 'queue.json')
const env: Record<string, string | undefined> = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_TMPDIR: join(dir, 'kovo-tmp'),
}
const shas: Record<string, string> = {}
let run = { status: -1 as number | null, stdout: '', stderr: '' }

function git(...args: string[]): string {
  const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function commit(files: Record<string, string>, msg: string): string {
  for (const [f, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', msg)
  return git('rev-parse', 'HEAD')
}

function branch(name: string, files: Record<string, string>): void {
  git('checkout', '-q', '-b', name, 'base')
  shas[name] = commit(files, name)
  git('checkout', '-q', 'main')
}

type Entry = { branch: string; state: string; status: string | null; reason?: string }
const ticket = (b: string): Entry => q.readQueue(queue).entries.find((e: Entry) => e.branch === b)

before(() => {
  mkdirSync(repo, { recursive: true })
  for (const f of COPIED) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    copyFileSync(join(ROOT, f), join(repo, f))
  }
  symlinkSync(realpathSync(join(ROOT, 'node_modules')), join(repo, 'node_modules'))
  git('init', '-q', '-b', 'main')
  const baseline = {
    version: 1,
    dir: 'src/server',
    minLines: 6,
    groups: [],
    ticketedSafetyPrimitiveDebt: [],
  }
  commit(
    {
      '.gitignore': '/node_modules\n',
      'scripts/clone-baseline.json': `${JSON.stringify(baseline, null, 2)}\n`,
      'scripts/kernel-manifest.json': '{"v":0}\n',
      'src/server/shared.ts': "export const shared = 'base'\n",
    },
    'base',
  )
  git('branch', 'base')
  branch('agents/clean', { 'src/server/clean.ts': 'export const clean = 2\n' })
  branch('agents/conflict', { 'src/server/shared.ts': "export const shared = 'branch'\n" })
  branch('agents/clone', { 'src/server/dup.ts': helper('slugLabel') })
  branch('agents/regen', { 'scripts/kernel-manifest.json': '{"v":"branch"}\n' })
  branch('agents/inflight', { 'src/server/shared.ts': "export const shared = 'inflight'\n" })
  // The sibling that landed: a new helper, plus edits both the conflicting branches touch.
  commit(
    {
      'src/server/helper.ts': helper('normalizeLabel'),
      'src/server/shared.ts': "export const shared = 'main'\n",
      'scripts/kernel-manifest.json': '{"v":"main"}\n',
    },
    'sibling landed',
  )
  for (const b of Object.keys(shas)) q.enqueueBranch({ branch: b, sha: shas[b] }, { file: queue })
  q.withQueue(queue, (data: { entries: Entry[] }) => {
    data.entries.find(e => e.branch === 'agents/inflight')!.state = 'in_flight'
  })
  const r = spawnSync(process.execPath, [CLI, '--repo', repo, '--base', 'main', '--queue', queue], {
    cwd: repo,
    encoding: 'utf8',
    env,
  })
  run = { status: r.status, stdout: r.stdout, stderr: r.stderr }
})

after(() => rmSync(dir, { recursive: true, force: true }))

test('recheck run exits 0, reports every queued ticket, and removes its scratch worktree', () => {
  assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`)
  assert.match(run.stdout, /queued=4 in_flight_skipped=1 clean=2 failed=2 skipped=0 error=0/)
  assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
})

test('clean branch: stays queued and untouched', () => {
  const t = ticket('agents/clean')
  assert.equal(t.state, 'queued')
  assert.equal(t.status, null)
  assert.match(run.stdout, /QUEUED_RECHECK CLEAN branch=agents\/clean /)
})

test('generated-JSON-registry-only conflict: left for the train to auto-resolve', () => {
  assert.equal(ticket('agents/regen').state, 'queued')
  assert.match(run.stdout, /QUEUED_RECHECK CLEAN branch=agents\/regen /)
})

test('conflicting branch: failed CONFLICT_DEFERRED naming the path, branch ref unchanged', () => {
  const t = ticket('agents/conflict')
  assert.equal(t.state, 'failed')
  assert.equal(t.status, 'CONFLICT_DEFERRED')
  assert.match(String(t.reason), /queued recheck .*src\/server\/shared\.ts/)
  assert.equal(git('rev-parse', 'agents/conflict'), shas['agents/conflict'])
})

test('clone collision with the landed sibling: failed STATIC_COLLISION with check-clones output', () => {
  const t = ticket('agents/clone')
  assert.equal(t.state, 'failed')
  assert.equal(t.status, 'STATIC_COLLISION')
  assert.match(String(t.reason), /new clone group .*src\/server\/dup\.ts/)
  assert.equal(git('rev-parse', 'agents/clone'), shas['agents/clone'])
})

test('in-flight ticket: skipped, never settled', () => {
  const t = ticket('agents/inflight')
  assert.equal(t.state, 'in_flight')
  assert.equal(t.status, null)
  assert.doesNotMatch(run.stdout, /agents\/inflight/)
})

test('post-landing hook: a landed cycle runs the recheck in the background; no landing runs nothing', async () => {
  const hookQueue = join(dir, 'state', 'hook-queue.json')
  q.enqueueBranch({ branch: 'agents/conflict', sha: shas['agents/conflict'] }, { file: hookQueue })
  const logs: string[] = []
  const hook = createPostLandingRecheck({
    repo,
    base: 'main',
    file: hookQueue,
    log: m => logs.push(m),
  })
  hook.afterCycle({ landings: 0 })
  await hook.idle()
  assert.equal(logs.length, 0)
  hook.afterCycle({ landings: 1 })
  hook.afterCycle({ landings: 1 }) // a landing during the run schedules exactly one more pass
  await hook.idle()
  assert.equal(logs.filter(l => l.startsWith('queued-recheck: ')).length, 2, logs.join('\n'))
  const t: Entry = q.readQueue(hookQueue).entries[0]
  assert.equal(t.state, 'failed')
  assert.equal(t.status, 'CONFLICT_DEFERRED')
})

test('queued-only settle: a ticket claimed between the read and the settle is never failed', () => {
  const opts = { file: queue, status: 'STATIC_COLLISION', reason: 'r', queuedOnly: true }
  assert.equal(q.markFailed('agents/inflight', shas['agents/inflight'], opts), false)
  assert.equal(ticket('agents/inflight').state, 'in_flight')
})
