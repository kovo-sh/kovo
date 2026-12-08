/**
 * `LabRunner.startLabTarget` lifecycle invariants (hermetic, fake Docker):
 * - a throw during staging / telemetry / network setup removes every staged scratch dir and always
 *   releases the per-run boot claim (`isBooting`), so recovery never treats the run as mid-boot forever;
 * - overlapping `startLabTarget(sameRunId)` calls are single-flight: the second is refused before it
 *   stages anything or touches Docker, so two stacks never boot for one run.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { LAB_PATHS, LabRunner } from '../src/server/lab-runner.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { withEnv } from './helpers/with-env.ts'

function labScratchEntries(dir: string): string[] {
  const prefixes = [LAB_PATHS.repoPrefix, LAB_PATHS.proxyPrefix, LAB_PATHS.telemetryPrefix]
  return readdirSync(dir).filter(name => prefixes.some(prefix => name.startsWith(prefix)))
}

function setup(t: { after(fn: () => void): void }) {
  const workspace = mkdtempSync(join(tmpdir(), 'kovo-lab-lifecycle-'))
  const scratch = join(workspace, 'tmp')
  const repoDir = join(workspace, 'repo')
  mkdirSync(scratch)
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: scratch })
  t.after(() => {
    env[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  return { workspace, scratch, repoDir, stateDir: join(workspace, 'state') }
}

const LAB_CONFIG = {
  enabled: true,
  image: 'node:24-bookworm-slim',
  startCommand: 'node /app/server.js',
  internalPort: 8080,
  healthPath: '/health',
}

test('a staging-window throw cleans the staged repo and releases the boot claim', async t => {
  const { workspace, scratch, repoDir, stateDir } = setup(t)
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push(args)
    return ''
  }
  const runner = new LabRunner({ docker, stateDir })
  const notADir = join(workspace, 'telemetry-is-a-file')
  writeFileSync(notADir, 'x')

  await assert.rejects(
    runner.startLabTarget({
      runId: 'run-lifecycle-stage-throw',
      environment: 'local-lab',
      repoDir,
      telemetryDir: notADir,
      labConfig: { ...LAB_CONFIG, iastEnabled: true },
    }),
  )
  assert.deepEqual(
    labScratchEntries(scratch),
    [],
    'staged repo copy removed after telemetry provisioning throws',
  )
  assert.equal(
    runner.supervisor.isBooting('run-lifecycle-stage-throw'),
    false,
    'boot claim released',
  )
  assert.equal(
    calls.some(args => args[0] === 'run'),
    false,
    'no container launched',
  )
})

test('a Docker network failure after staging cleans repo + proxy dirs and releases the boot claim', async t => {
  const { scratch, repoDir, stateDir } = setup(t)
  const docker: DockerRunner = async args => {
    if (args[0] === 'network' && args[1] === 'create')
      throw new Error('fake network create failure')
    return ''
  }
  const runner = new LabRunner({ docker, stateDir })
  await assert.rejects(
    runner.startLabTarget({
      runId: 'run-lifecycle-net-throw',
      environment: 'local-lab',
      repoDir,
      labConfig: LAB_CONFIG,
    }),
    /fake network create failure/,
  )
  assert.deepEqual(labScratchEntries(scratch), [], 'repo + proxy scratch dirs removed')
  assert.equal(runner.supervisor.isBooting('run-lifecycle-net-throw'), false, 'boot claim released')
})

test('overlapping startLabTarget(sameRunId) is single-flight: the second call is refused without booting', async t => {
  const { scratch, repoDir, stateDir } = setup(t)
  let networkCreates = 0
  let releaseFirst!: () => void
  const firstBlocked = new Promise<void>(res => {
    releaseFirst = res
  })
  const docker: DockerRunner = async args => {
    if (args[0] === 'network' && args[1] === 'create') {
      networkCreates += 1
      await firstBlocked
      throw new Error('fake network create failure')
    }
    return ''
  }
  const runner = new LabRunner({ docker, stateDir })
  const runId = 'run-lifecycle-overlap'
  const first = runner.startLabTarget({
    runId,
    environment: 'local-lab',
    repoDir,
    labConfig: LAB_CONFIG,
  })
  assert.equal(
    runner.supervisor.isBooting(runId),
    true,
    'boot claim taken synchronously, before any await',
  )
  await assert.rejects(
    runner.startLabTarget({ runId, environment: 'local-lab', repoDir, labConfig: LAB_CONFIG }),
    /already booting/,
  )
  releaseFirst()
  await assert.rejects(first, /fake network create failure/)
  assert.equal(networkCreates, 1, 'only one stack ever reached Docker')
  assert.equal(
    runner.supervisor.isBooting(runId),
    false,
    'claim released after the first boot settles',
  )
  assert.deepEqual(
    labScratchEntries(scratch),
    [],
    'refused call staged nothing; first call cleaned up',
  )
})
