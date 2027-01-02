/**
 * Write-ahead custody of a live container an `S_0` freeze pauses, and of an image it commits: every supervisor path
 * (claim, release, boot, stop, recovery) resumes the one, never removes it, and removes the other; a record keeps naming
 * what the engine would not let go. No engine: `lab-fork-opaque-quiesce.test.ts` drives the same paths on a real one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  ContainerSupervisor,
  labRunRecordPath,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { RunArtifact } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'

const RUN = 'run-paused-a'
const ID = 'ab'.repeat(32)
const IMAGE = `kovo-lab-s0:${'0f'.repeat(12)}`
const PAUSED: RunArtifact = { kind: 'paused_container', containerId: ID, scope: 'fork' }
const COMMITTED: RunArtifact = { kind: 'image', name: IMAGE, scope: 'fork' }
const SUPERVISOR = new URL('../src/server/runtime/sandbox/container-supervisor.ts', import.meta.url)
  .href

/** An engine holding one live container; `denied` refuses `unpause` as a filtering socket proxy does. */
function harness(t: TestContext, engine: { paused: boolean; gone?: boolean; denied?: boolean }) {
  t.mock.method(console, 'warn', () => undefined)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-paused-claim-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const calls: string[][] = []
  const docker = async (args: string[]): Promise<string> => {
    calls.push(args)
    if (args.at(-1) !== ID) return ''
    if (engine.gone) throw new Error(`Error response from daemon: No such container: ${ID}`)
    if (args[0] === 'inspect') return `${engine.paused}\n`
    if (args[0] !== 'unpause') return ''
    if (engine.denied) throw new Error('403 Forbidden')
    if (!engine.paused) throw new Error(`Container ${ID} is not paused`)
    engine.paused = false
    return `${ID}\n`
  }
  const supervisor = (ownerPid = process.pid) =>
    new ContainerSupervisor({ docker, stateDir, env: {}, ownerPid, isPidAlive: () => false })
  return { stateDir, calls, engine, supervisor, record: () => readLabRunRecord(stateDir, RUN) }
}

const removals = (calls: readonly string[][]): string[][] =>
  calls.filter(args => args.includes('rm') && args.includes(ID))

describe('paused container and committed image claims', () => {
  test('both are on disk before the engine is asked, and gone with their release', t => {
    const h = harness(t, { paused: false })
    const supervisor = h.supervisor()
    supervisor.claimArtifact(RUN, PAUSED)
    supervisor.claimArtifact(RUN, COMMITTED)
    assert.deepEqual(h.record()?.pausedContainers, [ID])
    assert.deepEqual(h.record()?.images, [IMAGE])
    supervisor.releaseArtifact(RUN, PAUSED, 'retained')
    assert.deepEqual(h.record()?.pausedContainers, [ID], 'one that may be paused stays named')
    supervisor.releaseArtifact(RUN, PAUSED, 'removed')
    assert.equal(h.record()?.pausedContainers?.length ?? 0, 0)
    supervisor.releaseArtifact(RUN, COMMITTED, 'removed')
    assert.equal(h.record(), null)
    assert.throws(() => supervisor.claimArtifact(RUN, { ...PAUSED, containerId: 'app-a-kv' }))
  })

  test('recovery resumes the live container before anything else, and never removes it', async t => {
    const h = harness(t, { paused: true })
    h.supervisor(4_001).claimArtifact(RUN, PAUSED)
    const [result] = await h.supervisor(4_002).recoverAll()
    assert.equal(h.engine.paused, false)
    assert.equal(result?.residual, null)
    assert.equal(h.record(), null)
    assert.deepEqual(removals(h.calls), [])
    const recovered = h.calls.findIndex(args => args.includes(`label=dev.kovo.run=${RUN}`))
    assert.ok(h.calls.findIndex(args => args[0] === 'unpause') < recovered)
  })

  test('one already running, or gone, settles the claim', async t => {
    for (const engine of [{ paused: false }, { paused: true, gone: true }]) {
      const h = harness(t, engine)
      h.supervisor(4_001).claimArtifact(RUN, PAUSED)
      const [result] = await h.supervisor(4_002).recoverAll()
      assert.equal(result?.residual, null)
      assert.equal(h.record(), null)
    }
  })

  test('one the engine will not resume keeps its record for the next pass, through a stray stop', async t => {
    const h = harness(t, { paused: true, denied: true })
    h.supervisor(4_001).claimArtifact(RUN, PAUSED)
    const [result] = await h.supervisor(4_002).recoverAll()
    assert.equal(result?.residual?.pausedContainers, 1)
    await h.supervisor(4_003).stopRun(RUN)
    assert.deepEqual(h.record()?.pausedContainers, [ID])
    h.engine.denied = false
    await h.supervisor(4_004).recoverAll()
    assert.equal(h.engine.paused, false)
    assert.equal(h.record(), null)
  })

  test('a record with a malformed paused entry is refused whole and left on disk', async t => {
    const h = harness(t, { paused: true })
    h.supervisor(4_001).claimArtifact(RUN, PAUSED)
    const path = labRunRecordPath(h.stateDir, RUN)
    const text = readFileSync(path, 'utf8').replace(ID, 'app-a-kv')
    writeFileSync(path, text, { mode: 0o600 })
    assert.throws(h.record, /cannot be read/)
    await h.supervisor(4_002).recoverAll()
    assert.equal(readFileSync(path, 'utf8'), text)
  })

  test('the exit pass of a real process resumes the container and removes the image', t => {
    const h = harness(t, { paused: true })
    const log = join(h.stateDir, 'engine.log')
    const shim = `#!/bin/sh\necho "$@" >> ${log}\nfor last; do :; done\necho "$last"\n`
    writeFileSync(join(h.stateDir, 'docker'), shim, { mode: 0o755 })
    const script = join(h.stateDir, 'server.mts')
    writeFileSync(
      script,
      `import { ContainerSupervisor } from ${JSON.stringify(SUPERVISOR)}
const supervisor = new ContainerSupervisor({ stateDir: ${JSON.stringify(h.stateDir)} })
for (const a of ${JSON.stringify([PAUSED, COMMITTED])}) supervisor.claimArtifact(${JSON.stringify(RUN)}, a)
`,
    )
    const env = {
      ...process.env,
      PATH: `${h.stateDir}:${process.env.PATH}`,
      DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    }
    const ended = spawnSync(process.execPath, [script], { env, encoding: 'utf8' })
    assert.equal(ended.status, 0, ended.stderr)
    const lines = readFileSync(log, 'utf8').trim().split('\n')
    assert.equal(lines[0], `unpause ${ID}`)
    assert.ok(lines.includes(`image rm --force ${IMAGE}`))
    assert.ok(!lines.some(line => line.includes(' rm ') && line.includes(ID)))
    assert.equal(h.record(), null)
  })
})
