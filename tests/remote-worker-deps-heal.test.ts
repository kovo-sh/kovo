import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import { join } from 'node:path'
import { afterEach, test, type TestContext } from 'node:test'

import {
  buildRemoteWorkerDepsHealCmd,
  computeWorkerLockHash,
  needsWorkerDepsInstall,
} from '../scripts/lib/remote-worker-deps-heal.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const scratch: string[] = []
afterEach(() => {
  for (const dir of scratch.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

function makeRepo(name = 'repo'): string {
  const root = fs.mkdtempSync(join(os.tmpdir(), 'kovo-deps-heal-'))
  scratch.push(root)
  const repo = join(root, name)
  fs.mkdirSync(join(repo, 'worker'), { recursive: true })
  fs.writeFileSync(join(repo, 'worker/package-lock.json'), '{"lockfileVersion":3,"v":1}\n')
  return repo
}

function installDeps(repo: string, stamp: string | null): void {
  fs.mkdirSync(join(repo, 'worker/node_modules/just-bash'), { recursive: true })
  if (stamp !== null)
    fs.writeFileSync(join(repo, 'worker/node_modules/.kovo-lock-hash'), `${stamp}\n`)
}

/** `npm` shim: records each invocation, sleeps so concurrent heals overlap, then materializes `just-bash`. */
function makeNpmShim(repo: string): { binDir: string; logPath: string } {
  const binDir = join(repo, '..', 'bin')
  const logPath = join(repo, '..', 'npm-calls.log')
  fs.mkdirSync(binDir, { recursive: true })
  fs.writeFileSync(
    join(binDir, 'npm'),
    `#!/bin/sh\nprintf '%s\\n' "$*" >> '${logPath}'\nsleep 0.3\nmkdir -p worker/node_modules/just-bash\n`,
    { mode: 0o755 },
  )
  return { binDir, logPath }
}

function runSh(t: TestContext, cmd: string, binDir: string): Promise<number | null> {
  return new Promise((resolve, reject) => {
    const { child } = spawnDisposable(t, 'sh', ['-c', cmd], {
      env: { ...process.env, PATH: `${binDir}:${process.env.PATH ?? ''}` },
      stdio: 'ignore',
    })
    child.on('error', reject)
    child.on('close', resolve)
  })
}

function npmCalls(logPath: string): string[] {
  return fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8').trim().split('\n') : []
}

test('computeWorkerLockHash hashes package-lock.json, falls back to package.json, and fails closed', () => {
  const repo = makeRepo()
  const lock = fs.readFileSync(join(repo, 'worker/package-lock.json'))
  assert.equal(computeWorkerLockHash(repo), createHash('sha256').update(lock).digest('hex'))
  fs.rmSync(join(repo, 'worker/package-lock.json'))
  fs.writeFileSync(join(repo, 'worker/package.json'), '{"name":"worker"}\n')
  assert.equal(
    computeWorkerLockHash(repo),
    createHash('sha256').update('{"name":"worker"}\n').digest('hex'),
  )
  fs.rmSync(join(repo, 'worker/package.json'))
  assert.throws(
    () => computeWorkerLockHash(repo),
    /neither worker\/package-lock\.json nor worker\/package\.json/,
  )
})

test('matching hash with just-bash present is a no-op', () => {
  const repo = makeRepo()
  const hash = computeWorkerLockHash(repo)
  installDeps(repo, hash)
  assert.equal(needsWorkerDepsInstall({ repoDir: repo, expectedHash: hash }), false)
})

test('missing just-bash triggers install even when the stamp matches', () => {
  const repo = makeRepo()
  const hash = computeWorkerLockHash(repo)
  fs.mkdirSync(join(repo, 'worker/node_modules'), { recursive: true })
  fs.writeFileSync(join(repo, 'worker/node_modules/.kovo-lock-hash'), hash)
  assert.equal(needsWorkerDepsInstall({ repoDir: repo, expectedHash: hash }), true)
})

test('drifted lockfile hash or a missing stamp triggers install', () => {
  const repo = makeRepo()
  installDeps(repo, computeWorkerLockHash(repo))
  fs.writeFileSync(join(repo, 'worker/package-lock.json'), '{"lockfileVersion":3,"v":2}\n')
  assert.equal(
    needsWorkerDepsInstall({ repoDir: repo, expectedHash: computeWorkerLockHash(repo) }),
    true,
  )
  fs.rmSync(join(repo, 'worker/node_modules/.kovo-lock-hash'))
  assert.equal(
    needsWorkerDepsInstall({ repoDir: repo, expectedHash: computeWorkerLockHash(repo) }),
    true,
  )
  assert.throws(
    () => needsWorkerDepsInstall({ repoDir: repo, expectedHash: 'not-a-hash' }),
    /SHA-256/,
  )
})

test('remote heal command is single-line, quoted, and flock-guarded; rejects unsafe inputs', () => {
  const hash = 'a'.repeat(64)
  const cmd = buildRemoteWorkerDepsHealCmd({
    remoteRepoDir: "/srv/it's here/kovo",
    expectedHash: hash,
  })
  assert.doesNotMatch(cmd, /\n/)
  assert.ok(cmd.startsWith(`cd '/srv/it'\\''s here/kovo' && `), cmd)
  assert.match(cmd, / flock '\.kovo-worker-install\.lock' sh -c '/)
  assert.ok(
    cmd.indexOf('npm run worker:install') > cmd.indexOf('flock'),
    'install only runs under the lock',
  )
  assert.throws(
    () => buildRemoteWorkerDepsHealCmd({ remoteRepoDir: '/a\nb', expectedHash: hash }),
    /single-line/,
  )
  assert.throws(
    () => buildRemoteWorkerDepsHealCmd({ remoteRepoDir: '', expectedHash: hash }),
    /non-empty/,
  )
  assert.throws(
    () => buildRemoteWorkerDepsHealCmd({ remoteRepoDir: '/a', expectedHash: `${hash}'; rm -rf /` }),
    /SHA-256/,
  )
})

test('real sh: heal installs once on drift, stamps the hash, then no-ops; quoting survives odd paths', async t => {
  const repo = makeRepo("it's a repo $(x)")
  const { binDir, logPath } = makeNpmShim(repo)
  const hash = computeWorkerLockHash(repo)
  const cmd = buildRemoteWorkerDepsHealCmd({ remoteRepoDir: repo, expectedHash: hash })

  assert.equal(await runSh(t, cmd, binDir), 0)
  assert.deepEqual(npmCalls(logPath), ['run worker:install'])
  assert.equal(
    fs.readFileSync(join(repo, 'worker/node_modules/.kovo-lock-hash'), 'utf8'),
    `${hash}\n`,
  )
  assert.equal(needsWorkerDepsInstall({ repoDir: repo, expectedHash: hash }), false)

  assert.equal(await runSh(t, cmd, binDir), 0)
  assert.equal(npmCalls(logPath).length, 1, 'current deps are a no-op')

  fs.writeFileSync(join(repo, 'worker/package-lock.json'), '{"lockfileVersion":3,"v":2}\n')
  const drifted = computeWorkerLockHash(repo)
  assert.equal(
    await runSh(
      t,
      buildRemoteWorkerDepsHealCmd({ remoteRepoDir: repo, expectedHash: drifted }),
      binDir,
    ),
    0,
  )
  assert.equal(npmCalls(logPath).length, 2, 'drifted lockfile reinstalls')
  assert.equal(needsWorkerDepsInstall({ repoDir: repo, expectedHash: drifted }), false)
})

test('real sh: concurrent heals contend on flock and install exactly once', async t => {
  const repo = makeRepo()
  const { binDir, logPath } = makeNpmShim(repo)
  const cmd = buildRemoteWorkerDepsHealCmd({
    remoteRepoDir: repo,
    expectedHash: computeWorkerLockHash(repo),
  })
  const codes = await Promise.all([
    runSh(t, cmd, binDir),
    runSh(t, cmd, binDir),
    runSh(t, cmd, binDir),
  ])
  assert.deepEqual(codes, [0, 0, 0])
  assert.deepEqual(npmCalls(logPath), ['run worker:install'])
  assert.ok(fs.existsSync(join(repo, '.kovo-worker-install.lock')))
})

test('real sh: failed install exits non-zero and leaves no stamp', async t => {
  const repo = makeRepo()
  const binDir = join(repo, '..', 'bin')
  fs.mkdirSync(binDir)
  fs.writeFileSync(join(binDir, 'npm'), '#!/bin/sh\nexit 7\n', { mode: 0o755 })
  const hash = computeWorkerLockHash(repo)
  assert.equal(
    await runSh(
      t,
      buildRemoteWorkerDepsHealCmd({ remoteRepoDir: repo, expectedHash: hash }),
      binDir,
    ),
    7,
  )
  assert.equal(fs.existsSync(join(repo, 'worker/node_modules/.kovo-lock-hash')), false)
  assert.equal(needsWorkerDepsInstall({ repoDir: repo, expectedHash: hash }), true)
})
