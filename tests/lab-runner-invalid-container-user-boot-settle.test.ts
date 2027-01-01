/**
 * `LabRunner.startLabTarget` boot-claim settlement when the lab container user is invalid (hermetic, fake Docker):
 * an operator `KOVO_LAB_USER` that fails non-root uid:gid validation must reject the boot AND release the per-run
 * boot claim, so a retry is not refused as "already booting" and `stopLabTarget` / `stopAll` never hang on a
 * boot-settled promise that is never resolved.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { withEnv } from './helpers/with-env.ts'

const LAB_CONFIG = {
  enabled: true,
  image: 'node:24-bookworm-slim',
  startCommand: 'node /app/server.js',
  internalPort: 8080,
  healthPath: '/health',
}

function settlesWithin(promise: Promise<unknown>, ms: number): Promise<boolean> {
  return new Promise(resolve => {
    const timer = setTimeout(() => resolve(false), ms)
    promise.then(
      () => {
        clearTimeout(timer)
        resolve(true)
      },
      () => {
        clearTimeout(timer)
        resolve(true)
      },
    )
  })
}

test('an invalid KOVO_LAB_USER rejects the boot and releases the boot claim (retry allowed, stop settles)', async t => {
  const workspace = mkdtempSync(join(tmpdir(), 'kovo-lab-user-settle-'))
  const scratch = join(workspace, 'tmp')
  const repoDir = join(workspace, 'repo')
  mkdirSync(scratch)
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
  const ambient = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: scratch })
  t.after(() => {
    ambient[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  const docker: DockerRunner = async () => ''
  // A bare uid with no gid fails `assertValidNonRootNumericUser`.
  const runner = new LabRunner({
    docker,
    listSqliteFiles: noSqliteSearch,
    stateDir: join(workspace, 'state'),
    env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: scratch, KOVO_LAB_USER: '1000' },
  })
  const runId = 'run-invalid-lab-user'
  const start = () =>
    runner.startLabTarget({ runId, environment: 'local-lab', repoDir, labConfig: LAB_CONFIG })

  await assert.rejects(start(), /must be numeric uid:gid/)
  assert.equal(
    runner.supervisor.isBooting(runId),
    false,
    'boot claim released after the user-resolution throw',
  )
  await assert.rejects(
    start(),
    /must be numeric uid:gid/,
    'a retry re-validates instead of being refused as already booting',
  )
  assert.equal(
    await settlesWithin(runner.stopLabTarget(runId), 1000),
    true,
    'stopLabTarget settles',
  )
  assert.equal(await settlesWithin(runner.stopAll(), 1000), true, 'stopAll settles')
})
