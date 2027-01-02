/**
 * What a lab could not clean up stays named in the run's crash record (real folders, real record files, no engine):
 *   1. A stray stop deletes only a record it could read and that names nothing.
 *   2. A scratch folder (a copy of the customer's source, or a proxy's sockets) whose removal failed is counted as left
 *      over by every path that removes one, survives a relaunch, and is removed by the next recovery that can.
 *   3. Startup recovery reports a corrupt record by its file name.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import fs, {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import { LAB_PATHS } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import {
  ContainerSupervisor,
  labRunRecordPath,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { LabRunRecord } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { ATTACH_RUN, attachedStack } from './helpers/attach-fork-primary-engine.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { withEnv } from './helpers/with-env.ts'
import { clearBooting, markBooting, putUp, type PlainStack } from './helpers/lab-states.ts'

const RUN = 'run-leftovers-a'
const LAB = labRunIds.of(RUN)
const LAB_STATES = new URL('./helpers/lab-states.ts', import.meta.url).href
const SUPERVISOR = new URL('../src/server/runtime/sandbox/container-supervisor.ts', import.meta.url)
  .href
/** Root removes a folder whatever its mode. */
const skip = process.getuid?.() === 0 && 'needs a non-root user'

/** Makes the removal of `dir` fail with EACCES until the returned function is called. */
function lock(t: TestContext, dir: string): () => void {
  const held = join(dir, 'held')
  mkdirSync(held, { recursive: true })
  writeFileSync(join(held, 'source.ts'), 'export {}\n')
  chmodSync(held, 0o500)
  const unlock = () => {
    if (existsSync(held)) chmodSync(held, 0o700)
  }
  t.after(unlock)
  return unlock
}

function harness(t: TestContext, docker: DockerRunner = async () => '') {
  const warn = t.mock.method(console, 'warn', () => undefined)
  const root = mkdtempSync(join(tmpdir(), 'kovo-leftovers-'))
  const stateDir = join(root, 'state')
  const supervisor = new ContainerSupervisor({ docker, stateDir, env: {}, isPidAlive: () => false })
  // Registered after every `lock`: hooks run in order, and a locked folder cannot be removed.
  const cleanup = () => rmSync(root, { recursive: true, force: true })
  const path = labRunRecordPath(stateDir, RUN)
  return {
    root,
    stateDir,
    supervisor,
    cleanup,
    path,
    warned: () => warn.mock.calls.map(call => String(call.arguments[0])).join('\n'),
    /** The record file as it is on disk. */
    text: () => (existsSync(path) ? readFileSync(path, 'utf8') : ''),
    scratch: (kind: 'repoPrefix' | 'proxyPrefix', name: string) => {
      const dir = join(root, `${LAB_PATHS[kind]}${name}`)
      mkdirSync(dir)
      return dir
    },
    write: (over: Partial<LabRunRecord> = {}) =>
      writeLabRunRecord(stateDir, {
        ...{ version: 1, runId: RUN, networkName: '', containerNames: [], containerIds: [] },
        ...{ volumes: [], startedAt: 1, updatedAt: 1, pid: 0 },
        ...over,
      }),
  }
}

function liveState(sanitizedRepoDir: string, proxyDir: string): PlainStack {
  const forwarder = new EventEmitter() as unknown as Server
  Object.assign(forwarder, { close: (cb: () => void) => cb() })
  return {
    handle: {
      ...{ targetId: `${RUN}:app`, runId: RUN, networkName: 'net-a', containerName: 'app-1' },
      ...{ containerNames: ['app-1'], containerIp: '10.0.0.2', imageName: '', baseUrls: {} },
      ...{ origin: 'http://127.0.0.1:1', hostPort: 1, internalPort: 8080, healthPath: '/' },
      ...{ sanitizedRepoDir, seededPersonas: [], startedAt: 1, stop: async () => undefined },
    },
    ...{ labConfig: {}, primaryService: { name: 'app' }, builtImages: [], volumes: [] },
    ...{ containerNames: ['app-1'], containerIds: [], forwarder },
    ...{ proxyContainerName: 'proxy-1', proxyDir },
  }
}

describe('a stray stop of a run that is not active', () => {
  const broken: Record<string, (text: string) => string> = {
    'broken JSON': text => text.slice(0, -4),
    'another version': text => text.replace('"version": 1', '"version": 2'),
    'a malformed paused container': text =>
      text.replace('"startedAt"', '"pausedContainers": ["app-a-kv"], "startedAt"'),
  }
  for (const [what, damage] of Object.entries(broken))
    test(`keeps a record with ${what}`, async t => {
      const h = harness(t)
      t.after(h.cleanup)
      h.write()
      const text = damage(h.text())
      writeFileSync(h.path, text, { mode: 0o600 })
      await new LabRunner({ supervisor: h.supervisor }).stopLabTarget(RUN)
      assert.equal(h.text(), text)
    })

  test('deletes a readable record that names nothing, and is a no-op without one', async t => {
    const h = harness(t)
    t.after(h.cleanup)
    h.write()
    const runner = new LabRunner({ supervisor: h.supervisor })
    await runner.stopLabTarget(RUN)
    assert.equal(h.text(), '')
    await runner.stopLabTarget(RUN)
  })
})

test('a boot whose record became unreadable fails instead of overwriting it', async t => {
  const h = harness(t)
  t.after(h.cleanup)
  markBooting(h.supervisor, RUN)
  writeFileSync(h.path, '{', { mode: 0o600 })
  assert.throws(() => putUp(h.supervisor, RUN, liveState('', '')), /unreadable/)
  await clearBooting(h.supervisor, RUN)
  assert.ok(!h.supervisor.hasActiveRun(LAB) && !h.supervisor.isBooting(RUN))
  assert.equal(h.text(), '{')
})

describe('a scratch folder that could not be removed', { skip }, () => {
  test('is kept by the stop of its run, and removed by the next recovery', async t => {
    const h = harness(t)
    const repo = h.scratch('repoPrefix', 'a')
    const proxy = h.scratch('proxyPrefix', 'a')
    const unlock = lock(t, repo)
    t.after(h.cleanup)
    putUp(h.supervisor, RUN, liveState(repo, proxy))
    await h.supervisor.stopRun(RUN)
    assert.ok(!existsSync(proxy))
    assert.ok(h.text().includes(repo), 'the source copy is still named')
    assert.ok(!h.text().includes(proxy), 'the folder that went is not')

    await h.supervisor.stopRun(RUN)
    assert.ok(h.text().includes(repo), 'a stray stop keeps it')
    const [blocked] = await h.supervisor.recoverAll()
    assert.equal(blocked?.residual?.leftDirs, 1)
    unlock()
    const [done] = await h.supervisor.recoverAll()
    assert.deepEqual([done?.tempDirsRemoved, done?.residual], [1, null])
    assert.ok(!existsSync(repo))
    assert.equal(h.text(), '')
  })

  test('is kept by recovery; folders that can go, or are gone, settle the run', async t => {
    const h = harness(t)
    const repo = h.scratch('repoPrefix', 'a')
    const proxyDir = join(h.root, `${LAB_PATHS.proxyPrefix}gone`)
    const unlock = lock(t, repo)
    t.after(h.cleanup)
    h.write({ sanitizedRepoDir: repo, proxyDir })
    await h.supervisor.recoverAll()
    assert.ok(h.text().includes(repo))
    assert.ok(!h.text().includes(proxyDir))
    unlock()
    await h.supervisor.recoverAll()
    assert.ok(!existsSync(repo))
    assert.equal(h.text(), '')
  })

  test('a path that is no lab folder is never removed, and does not hold the record', async t => {
    const h = harness(t)
    t.after(h.cleanup)
    const other = join(h.root, 'not-a-lab-folder')
    mkdirSync(other)
    h.write({ sanitizedRepoDir: other })
    await h.supervisor.recoverAll()
    assert.ok(existsSync(other))
    assert.equal(h.text(), '')
  })

  test('outlives a relaunch of its run', async t => {
    const h = harness(t)
    const old = h.scratch('proxyPrefix', 'old')
    const proxy = h.scratch('proxyPrefix', 'new')
    const unlock = lock(t, old)
    t.after(h.cleanup)
    h.write({ proxyDir: old })
    markBooting(h.supervisor, RUN)
    h.supervisor.claimArtifact(RUN, { kind: 'proxy_dir', path: proxy, scope: 'base' })
    assert.ok(h.text().includes(old) && h.text().includes(proxy))
    putUp(h.supervisor, RUN, liveState('', proxy))
    await clearBooting(h.supervisor, RUN)
    assert.ok(h.text().includes(old), 'going live rewrites the record with it')
    unlock()
    await h.supervisor.stopRun(RUN)
    assert.ok(!existsSync(old) && !existsSync(proxy))
    assert.equal(h.text(), '')
  })

  test('is kept by the exit pass of a real process', t => {
    const h = harness(t)
    const repo = h.scratch('repoPrefix', 'a')
    const unlock = lock(t, repo)
    t.after(h.cleanup)
    const shim = '#!/bin/sh\nfor last; do :; done\necho "$last"\n'
    writeFileSync(join(h.root, 'docker'), shim, { mode: 0o755 })
    const script = join(h.root, 'server.mts')
    const { handle, ...rest } = liveState(repo, '')
    const state = JSON.stringify({ ...rest, handle, forwarder: {} })
    writeFileSync(
      script,
      `import { EventEmitter } from 'node:events'
import { ContainerSupervisor } from ${JSON.stringify(SUPERVISOR)}
import { putUp } from ${JSON.stringify(LAB_STATES)}
const crashed = new ContainerSupervisor({ stateDir: ${JSON.stringify(h.stateDir)} })
putUp(crashed, ${JSON.stringify(RUN)}, { ...${state}, forwarder: new EventEmitter() })
`,
    )
    const env = {
      ...process.env,
      PATH: `${h.root}:${process.env.PATH}`,
      DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    }
    const end = () => {
      const ended = spawnSync(process.execPath, [script], { env, encoding: 'utf8' })
      assert.equal(ended.status, 0, ended.stderr)
    }
    end()
    assert.ok(h.text().includes(repo))
    unlock()
    end()
    assert.ok(!existsSync(repo))
    assert.equal(h.text(), '')
  })

  for (const locked of [true, false])
    test(`a failed boot ${locked ? 'keeps' : 'forgets'} a proxy folder that ${locked ? 'stayed' : 'went'}`, async t => {
      let proxyDir = ''
      const docker: DockerRunner = async args => {
        if (args[0] !== 'network' || args[1] !== 'create') return ''
        proxyDir = String((JSON.parse(h.text()) as Partial<LabRunRecord>).proxyDir)
        if (locked) lock(t, proxyDir)
        throw new Error('engine refused the network')
      }
      const h = harness(t, docker)
      const repoDir = join(h.root, 'repo')
      mkdirSync(repoDir)
      writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
      const ambient = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
      t.after(() => ambient[Symbol.dispose]())
      const { supervisor } = h
      const runner = new LabRunner({ docker, supervisor, listSqliteFiles: noSqliteSearch })
      const labConfig = {
        ...{ enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node /app/server.js' },
        ...{ internalPort: 8080, healthPath: '/health' },
      }
      await assert.rejects(
        runner.startLabTarget({ runId: RUN, environment: 'local-lab', repoDir, labConfig }),
        /engine refused the network/,
      )
      t.after(() => {
        rmSync(proxyDir, { recursive: true, force: true })
        h.cleanup()
      })
      assert.equal(basename(proxyDir).startsWith(LAB_PATHS.proxyPrefix), true)
      assert.equal(existsSync(proxyDir), locked)
      assert.equal(h.text().includes(proxyDir), locked)
    })

  test('a failed boot keeps the name of a source copy that stayed', async t => {
    let copy = ''
    let unlock = () => {}
    const docker: DockerRunner = async args => {
      if (args[0] !== 'network' || args[1] !== 'create') return ''
      copy = String((JSON.parse(h.text()) as Partial<LabRunRecord>).leftDirs?.[0])
      unlock = lock(t, copy)
      throw new Error('engine refused the network')
    }
    const h = harness(t, docker)
    const repoDir = join(h.root, 'repo')
    mkdirSync(repoDir)
    const ambient = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_TMPDIR: h.root })
    t.after(() => ambient[Symbol.dispose]())
    const { supervisor } = h
    const runner = new LabRunner({ docker, supervisor, listSqliteFiles: noSqliteSearch })
    const labConfig = { enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node a.js' }
    await assert.rejects(
      runner.startLabTarget({ runId: RUN, environment: 'local-lab', repoDir, labConfig }),
      /engine refused the network/,
    )
    t.after(h.cleanup)
    assert.ok(basename(copy).startsWith(LAB_PATHS.repoPrefix))
    assert.ok(existsSync(copy) && h.text().includes(copy))
    unlock()
    await supervisor.recoverAll()
    assert.ok(!existsSync(copy))
    assert.equal(h.text(), '')
  })

  test('the fork proxy of an attached run gives up its slot, not the name of its folder', async t => {
    t.mock.method(console, 'warn', () => undefined)
    const stack = await attachedStack(t, { user: '1000:1000' })
    const path = labRunRecordPath(stack.stateDir, ATTACH_RUN)
    const dirOf = () => String((JSON.parse(readFileSync(path, 'utf8')) as LabRunRecord).proxyDir)
    const fork = async () => {
      const outcome = await stack.port.fork(AbortSignal.timeout(4_000), FRESH_STATE)
      assert.equal(outcome.kind, 'forked')
      return dirOf()
    }
    const left = await fork()
    const unlock = lock(t, left)
    t.after(() => rmSync(left, { recursive: true, force: true }))
    await stack.router.disposeRun(ATTACH_RUN)
    assert.ok(readFileSync(path, 'utf8').includes(left))
    const next = await fork()
    assert.notEqual(next, left)
    await stack.router.disposeRun(ATTACH_RUN)
    assert.ok(!existsSync(next))
    const text = readFileSync(path, 'utf8')
    assert.ok(text.includes(left) && !text.includes(next))
    unlock()
    await stack.supervisor.recover(ATTACH_RUN)
    assert.ok(!existsSync(left) && !existsSync(path))
  })
})

test('startup recovery names a corrupt record, leaves it, and recovers the others', async t => {
  const h = harness(t)
  t.after(h.cleanup)
  h.write()
  const corrupt = { 'run-b.json': '{"version":1,"runId":', 'run-c.json': 'null' }
  for (const [name, text] of Object.entries(corrupt))
    writeFileSync(join(h.stateDir, name), text, { mode: 0o600 })
  const results = await h.supervisor.recoverAll()
  assert.deepEqual(
    results.map(r => r.runId),
    [RUN],
  )
  for (const [name, text] of Object.entries(corrupt)) {
    assert.ok(h.warned().includes(name), h.warned())
    assert.equal(readFileSync(join(h.stateDir, name), 'utf8'), text)
  }
})

test('startup recovery removes a half-written record only when no live process writes it', async t => {
  const h = harness(t)
  t.after(h.cleanup)
  const NS = 'pid:[4026531836]'
  const [dead, live, recycled] = [4_001, 4_002, 4_003]
  // The real writer, killed before its rename: the name of each file is the one it gives.
  const names = new Map<string, string>()
  const halfWrite = (what: string, pid: number, pidNs: string) => {
    const before = new Set(existsSync(h.stateDir) ? readdirSync(h.stateDir) : [])
    mkdirSync(h.path, { recursive: true }) // the rename onto a folder fails
    const unlink = t.mock.method(fs, 'unlinkSync', () => {})
    syncBuiltinESMExports()
    assert.throws(() => h.write({ pid, pidNs, pidStartTime: '77' }))
    unlink.mock.restore()
    syncBuiltinESMExports()
    rmSync(h.path, { recursive: true })
    const [name = ''] = readdirSync(h.stateDir).filter(n => n.endsWith('.tmp') && !before.has(n))
    names.set(name, what)
    return join(h.stateDir, name)
  }
  halfWrite('dead', dead, NS)
  halfWrite('live', live, NS)
  halfWrite('recycled pid', recycled, NS)
  halfWrite('other namespace', dead, 'pid:[1]')
  const old = halfWrite('other namespace, old', dead, 'pid:[1]')
  const unnamed = ['new', 'old'].map(age => {
    const name = `.run-a-0123abcd.json.${age}.tmp`
    writeFileSync(join(h.stateDir, name), '{')
    names.set(name, `no writer, ${age}`)
    return join(h.stateDir, name)
  })
  for (const path of [old, unnamed[1]!]) utimesSync(path, 1, 1)
  await new ContainerSupervisor({
    ...{ docker: async () => '', stateDir: h.stateDir, env: {}, ownerPid: 4_004, ownerPidNs: NS },
    isPidAlive: pid => pid !== dead,
    readPidStartTime: pid => (pid === live ? '77' : '78'),
  }).recoverAll()
  assert.deepEqual(
    readdirSync(h.stateDir)
      .map(name => names.get(name))
      .sort(),
    ['live', 'no writer, new', 'other namespace'],
  )
})
