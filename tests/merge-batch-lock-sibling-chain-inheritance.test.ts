/**
 * Merge-lock ownership is one acquisition's exact `{ pid, nonce }` lease token, never process ancestry: a
 * kovo-dispatch process runs many sibling DAG job chains, and a merge-batch.mjs child spawned by a chain that
 * does NOT hold the lock must wait (here: bounded wait 0 -> `{ acquired: false }`) instead of inheriting the
 * dispatcher-held lock and publishing concurrently. Real processes against a throwaway repo; < 5s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LOCK_LIB = pathToFileURL(join(ROOT, 'scripts', 'lib', 'kovo-dispatch-merge-lock.mjs')).href
const CACHE_LIB = pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-batch-build-cache.mts')).href
const MERGE_SPAWN_LIB = pathToFileURL(
  join(ROOT, 'scripts', 'lib', 'kovo-dispatch-merge-spawn.mts'),
).href

function repoWithLockDir(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'merge-lock-sibling-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const init = spawnSync('git', ['init', '-q', repo], { encoding: 'utf8' })
  assert.equal(init.status, 0, init.stderr)
  return { repo, lockDir: join(repo, '.git', 'kovo-dispatch-merge.lock') }
}

/** A merge-batch-shaped child: withBatchMergeLock with a zero bounded wait, printing its LockedResult. */
const childCode = (
  repo: string,
) => `const { withBatchMergeLock } = await import(${JSON.stringify(CACHE_LIB)})
  const r = await withBatchMergeLock(${JSON.stringify(repo)}, async () => 'published', () => {})
  console.log(JSON.stringify(r))`

function runNode(code: string, env: NodeJS.ProcessEnv = {}) {
  const base: NodeJS.ProcessEnv = { ...process.env, KOVO_MERGE_LOCK_WAIT_SEC: '0' }
  delete base.KOVO_MERGE_LOCK_TOKEN
  delete base.KOVO_MERGE_LOCK_DIR
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    encoding: 'utf8',
    timeout: 5000,
    env: { ...base, ...env },
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

test('a sibling chain of the lock-holding dispatcher does not inherit the merge lock', t => {
  const { repo, lockDir } = repoWithLockDir(t)
  const dispatcher = `const lock = await import(${JSON.stringify(LOCK_LIB)})
    const { spawnSync } = await import('node:child_process')
    const child = env => spawnSync(process.execPath, ['--input-type=module', '-e', ${JSON.stringify(childCode(repo))}],
      { encoding: 'utf8', env: { ...process.env, ...env } }).stdout.trim()
    let release
    const gate = new Promise(r => (release = r))
    let holderChild = null
    const held = new Promise(ready => {
      // Job chain A: holds the lock; its own merge-batch child gets the lease token explicitly.
      void lock.withMergeLock(${JSON.stringify(lockDir)}, async lease => {
        holderChild = child(lock.mergeLockTokenEnv?.(lease) ?? {})
        ready()
        await gate
      })
    })
    await held
    // Job chain B (sibling, same dispatcher pid, NOT holding the lock) spawns merge-batch.
    const siblingChild = child({})
    // A forged token for the real owner pid but another nonce is not ownership either.
    const owner = JSON.parse((await import('node:fs')).readFileSync(${JSON.stringify(join(lockDir, 'owner.json'))}, 'utf8'))
    const forged = JSON.stringify({ lockDir: ${JSON.stringify(lockDir)}, pid: owner.pid, nonce: 'not-' + owner.nonce })
    const forgedChild = child({ KOVO_MERGE_LOCK_TOKEN: forged })
    release()
    console.log(JSON.stringify({ holderChild: JSON.parse(holderChild), siblingChild: JSON.parse(siblingChild),
      forgedChild: JSON.parse(forgedChild) }))`
  const out = JSON.parse(runNode(dispatcher))
  assert.deepEqual(out.holderChild, { acquired: true, value: 'published' })
  assert.equal(out.siblingChild.acquired, false, 'sibling chain must wait, not inherit by ancestry')
  assert.match(out.siblingChild.reason, /still held/)
  assert.equal(out.forgedChild.acquired, false, 'pid match without the nonce is not ownership')
  assert.equal(existsSync(lockDir), false, 'holder released the lock')
})

test('a lease token whose owner pid died is stale: the child reclaims and releases the lock', t => {
  const { repo, lockDir } = repoWithLockDir(t)
  const dead = spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' })
  const pid = Number(dead.stdout.trim())
  mkdirSync(lockDir)
  const nonce = 'crashed-owner-nonce'
  const at = new Date().toISOString()
  writeFileSync(join(lockDir, 'owner.json'), JSON.stringify({ pid, host: hostname(), at, nonce }))
  const token = JSON.stringify({ lockDir: realpathSync(lockDir), pid, nonce })
  const out = JSON.parse(runNode(childCode(repo), { KOVO_MERGE_LOCK_TOKEN: token }))
  assert.deepEqual(out, { acquired: true, value: 'published' })
  assert.equal(existsSync(lockDir), false, 'reclaimed lock was owned (not inherited) and released')
})

test('runRepairMerge hands its merge-batch spawn the exact live lease token', async t => {
  const { repo, lockDir } = repoWithLockDir(t)
  const { runRepairMerge } = (await import(MERGE_SPAWN_LIB)) as {
    runRepairMerge: (b: string, d: Record<string, unknown>) => Promise<{ exit: number }>
  }
  const { holdsMergeLockToken } = (await import(LOCK_LIB)) as {
    holdsMergeLockToken: (lockDir: string, encoded: string | undefined) => boolean
  }
  type Owner = { pid: number; nonce: string }
  let seen: { token?: string; owner?: Owner; real?: string; holds?: boolean } = {}
  const spawn = (_cmd: string, _args: string[], o: { env: NodeJS.ProcessEnv }) => {
    const token = o.env.KOVO_MERGE_LOCK_TOKEN
    const owner = JSON.parse(readFileSync(join(lockDir, 'owner.json'), 'utf8')) as Owner
    seen = { token, owner, real: realpathSync(lockDir), holds: holdsMergeLockToken(lockDir, token) }
    const row = { branch: 'b1', status: 'MERGED', sha: 'a'.repeat(40) }
    return { status: 0, stdout: `${JSON.stringify({ results: [row] })}\n`, stderr: '' }
  }
  const env = { KOVO_TMPDIR: join(repo, 'kt') }
  const out = await runRepairMerge('b1', {
    repoRoot: repo,
    lockDir,
    env,
    spawn,
    exists: () => true,
    requireBatch: true,
  })
  assert.equal(out.exit, 0)
  assert.equal(seen.holds, true, 'the spawned merge-batch can prove it acts under this acquisition')
  assert.deepEqual(JSON.parse(seen.token!), {
    lockDir: seen.real,
    pid: process.pid,
    nonce: seen.owner!.nonce,
  })
  assert.equal(Object.hasOwn(env, 'KOVO_MERGE_LOCK_TOKEN'), false, "caller's env is not mutated")
  assert.equal(existsSync(lockDir), false)
})
