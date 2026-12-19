/**
 * c57 `kovo-ext` stateless-pipe sidecar + supervisor reaper tracking:
 * - the sidecar argv is hardened like the lab proxy (non-root `65534:65534`, all caps dropped, `no-new-privileges`,
 *   read-only rootfs, existing memory / pids defaults, zero published ports), carries the supervisor's owner labels and
 *   all five network aliases, and mounts a `<64B` search-only socket dir read-only;
 * - teardown detaches an operator network (`owned: false`) without ever removing it, removes the run's own network
 *   (`owned: true`) only after the sidecar is gone, and leaves zero containers / socket dirs / crash records;
 * - `recoverAll()` spares a live owner's sidecar and reaps a dead owner's (container + socket dir);
 * - the trusted pipe script really splices TCP onto the host AF_UNIX socket (real process, loopback only);
 * - `bindExternalOobRelaySocket` clears a dead `oob.sock`, never steals a live one.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  existsSync,
  linkSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'

import {
  LAB_EXTERNAL_SIDECAR_ALIASES,
  LAB_EXTERNAL_SIDECAR_SCRIPT,
  bindExternalOobRelaySocket,
} from '../src/server/runtime/lab/lab-external-sidecar.ts'
import type { LabExternalSidecarRecord } from '../src/server/runtime/lab/lab-external-sidecar.ts'
import { createLabSocketDir } from '../src/server/runtime/lab/lab-socket-dir.ts'
import {
  ContainerSupervisor,
  readLabRunRecord,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { SupervisedTargetState } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { listenDisposable as listenOnHost } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const LOCAL_NS = 'pid:[4026531836]'
const RUN_NET = 'kovo-lab-net-a'
const OPERATOR_NET = 'operator-compose-net'
const IMAGE = 'node:24-bookworm-slim'

/** Mirrors `LAB_SOCKET_DIR_MAX_BYTES` in lab-socket-dir.ts; the budget test below proves it via the real guard. */
const LAB_SOCKET_DIR_BUDGET_BYTES = 63

/**
 * Short base so `createLabSocketDir` (`<base>/kl-XXXXXX`) stays under its 63-byte dir budget. Gate runners
 * export long `TMPDIR`s (e.g. `~/.cache/kovo/tmp/kf-XXXXXX/t`), so fall back to `/tmp` whenever `tmpdir()`
 * would overflow; the dir is always removed in `t.after`.
 */
function shortBase(t: TestContext): string {
  const fits = (root: string) =>
    Buffer.byteLength(join(root, 'kx-XXXXXX', 'kl-XXXXXX')) <= LAB_SOCKET_DIR_BUDGET_BYTES
  const root = fits(tmpdir()) ? tmpdir() : '/tmp'
  const dir = mkdtempSync(join(root, 'kx-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function quietWarnings(t: TestContext): void {
  const original = console.warn
  console.warn = () => undefined
  t.after(() => {
    console.warn = original
  })
}

function fakeDocker(): { calls: string[][]; docker: (args: string[]) => Promise<string> } {
  const calls: string[][] = []
  return {
    calls,
    docker: async (args: string[]) => {
      calls.push(args)
      return ''
    },
  }
}

function supervisorWith(t: TestContext, docker: (args: string[]) => Promise<string>, pid = 4242) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-ext-state-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const supervisor = new ContainerSupervisor({
    docker,
    stateDir,
    env: {},
    ownerPid: pid,
    ownerPidNs: LOCAL_NS,
    ownerStartTime: '777',
    isPidAlive: p => p === 5151,
    readPidStartTime: () => '777',
  })
  return { supervisor, stateDir }
}

function registerRun(t: TestContext, supervisor: ContainerSupervisor, runId: string): void {
  // Never leave a run active: the process exit hook would reap it through the real `docker` CLI.
  t.after(() => supervisor.stopRun(runId))
  // Never-bound forwarder stand-in: teardown only closes it.
  const forwarder = new EventEmitter() as unknown as Server
  Object.assign(forwarder, { close: (cb: () => void) => cb() })
  supervisor.registerActiveRun(runId, {
    handle: { runId, networkName: RUN_NET, sanitizedRepoDir: '', startedAt: Date.now() },
    containerNames: [],
    containerIds: [],
    volumes: [],
    builtImages: [],
    forwarder,
    proxyContainerName: '',
    proxyDir: '',
  } as unknown as SupervisedTargetState)
}

const flagValues = (args: string[], flag: string): string[] =>
  args.flatMap((a, i) => (a === flag ? [args[i + 1] ?? ''] : []))

describe('lab sidecar test socket base', () => {
  test('shortBase stays under the socket dir budget when the gate runner exports a long TMPDIR', t => {
    const longTmp = `${tmpdir()}/kf-long-synthetic-gate-runner-tmpdir-prefix-0123456789/t`
    assert.ok(longTmp.length >= 50)
    const saved = process.env.TMPDIR
    process.env.TMPDIR = longTmp
    let base: string
    try {
      assert.equal(tmpdir(), longTmp)
      base = shortBase(t)
    } finally {
      if (saved === undefined) delete process.env.TMPDIR
      else process.env.TMPDIR = saved
    }
    assert.equal(existsSync(longTmp), false, 'shortBase never allocates under the overlong TMPDIR')
    assert.ok(Buffer.byteLength(join(base, 'kl-XXXXXX')) <= LAB_SOCKET_DIR_BUDGET_BYTES)
    const socketDir = createLabSocketDir({ baseDir: base, access: { kind: 'owner_only' } })
    t.after(() => socketDir.remove())
    assert.ok(socketDir.socketPath('relay.sock').startsWith(`${base}/`))
  })
})

describe('kovo-ext sidecar argv', () => {
  test('hardened like the lab proxy, owner-labelled, all aliases, zero published ports', async t => {
    const fake = fakeDocker()
    const { supervisor } = supervisorWith(t, fake.docker)
    registerRun(t, supervisor, 'run-args')
    const sidecar = await supervisor.startExternalSidecar('run-args', {
      network: { name: RUN_NET, owned: true },
      socketBaseDir: shortBase(t),
      image: IMAGE,
      signal: AbortSignal.timeout(5_000),
    })
    const run = fake.calls.find(c => c[0] === 'run')
    assert.ok(run, 'docker run issued')
    assert.deepEqual(flagValues(run, '--user'), ['65534:65534'])
    assert.deepEqual(flagValues(run, '--cap-drop'), ['ALL'])
    assert.deepEqual(flagValues(run, '--security-opt'), ['no-new-privileges:true'])
    assert.ok(run.includes('--read-only'))
    assert.deepEqual(flagValues(run, '--memory'), ['128m'])
    assert.deepEqual(flagValues(run, '--pids-limit'), ['64'])
    assert.ok(
      !run.some(a => a === '-p' || a === '--publish' || a === '-P' || a.startsWith('--publish')),
    )
    assert.deepEqual(flagValues(run, '--network'), [RUN_NET])
    assert.deepEqual(flagValues(run, '--network-alias'), [...LAB_EXTERNAL_SIDECAR_ALIASES])
    assert.deepEqual(flagValues(run, '--network-alias').sort(), [
      'kovo-ext',
      'mock-idp',
      'mock-smtp',
      'oob-relay',
      'oob-relay.internal',
    ])
    const labels = flagValues(run, '--label')
    for (const [key, value] of Object.entries(supervisor.ownerExtraLabels())) {
      assert.ok(labels.includes(`${key}=${value}`), `owner label ${key}`)
    }
    assert.ok(labels.includes('dev.kovo.run=run-args'))
    assert.deepEqual(flagValues(run, '--mount'), [
      `type=bind,source=${sidecar.socketDir},target=/kovo-ext,readonly`,
    ])
    assert.ok(Buffer.byteLength(sidecar.socketDir) < 64, 'DooD-safe short socket dir')
    assert.equal(statSync(sidecar.socketDir).mode & 0o777, 0o711, 'search-only for the sidecar uid')
    assert.deepEqual(run.slice(-6, -3), [IMAGE, 'node', '-e'])
    assert.equal(run.at(-2), '/kovo-ext')
    assert.deepEqual(JSON.parse(run.at(-1) ?? ''), [
      ['oidc.sock', 8080],
      ['http.sock', 8081],
      ['oob.sock', 8082],
      ['smtp.sock', 2525],
    ])
  })

  test('network ownership must match the run network; failed start leaves no socket dir', async t => {
    quietWarnings(t)
    const { supervisor } = supervisorWith(t, fakeDocker().docker)
    registerRun(t, supervisor, 'run-own')
    const base = shortBase(t)
    const input = { socketBaseDir: base, image: IMAGE, signal: AbortSignal.timeout(5_000) }
    await assert.rejects(
      supervisor.startExternalSidecar('run-own', {
        ...input,
        network: { name: OPERATOR_NET, owned: true },
      }),
      /must be the run's own lab network/,
    )
    await assert.rejects(
      supervisor.startExternalSidecar('run-own', {
        ...input,
        network: { name: RUN_NET, owned: false },
      }),
      /must be distinct from the run's own lab network/,
    )
    const failing = supervisorWith(t, async args => {
      if (args[0] === 'run') throw new Error('daemon refused')
      return ''
    }).supervisor
    registerRun(t, failing, 'run-fail')
    await assert.rejects(
      failing.startExternalSidecar('run-fail', {
        ...input,
        network: { name: RUN_NET, owned: true },
      }),
      /kovo-ext sidecar start failed: daemon refused/,
    )
    assert.deepEqual(readdirSync(base), [], 'no leaked socket dir')
  })
})

describe('kovo-ext sidecar teardown', () => {
  for (const owned of [false, true]) {
    test(`stopRun: ${owned ? 'owned lab network removed after the sidecar' : 'operator network detached, never removed'}`, async t => {
      const fake = fakeDocker()
      const { supervisor, stateDir } = supervisorWith(t, fake.docker)
      registerRun(t, supervisor, 'run-stop')
      const sidecar = await supervisor.startExternalSidecar('run-stop', {
        network: { name: owned ? RUN_NET : OPERATOR_NET, owned } as const,
        socketBaseDir: shortBase(t),
        image: IMAGE,
        signal: AbortSignal.timeout(5_000),
      })
      assert.deepEqual(readLabRunRecord(stateDir, 'run-stop')?.externalSidecar, sidecar)

      await supervisor.stopRun('run-stop')

      const joined = fake.calls.map(c => c.join(' '))
      const rmSidecar = joined.indexOf(`container rm --force --volumes ${sidecar.containerName}`)
      assert.ok(rmSidecar >= 0, 'sidecar container removed')
      assert.equal(
        joined.includes(`network disconnect --force ${OPERATOR_NET} ${sidecar.containerName}`),
        !owned,
      )
      assert.ok(!joined.includes(`network rm ${OPERATOR_NET}`), 'operator network never removed')
      const rmRunNet = joined.indexOf(`network rm ${RUN_NET}`)
      assert.ok(rmRunNet > rmSidecar, 'run network removed only after the sidecar is gone')
      assert.equal(existsSync(sidecar.socketDir), false, 'socket dir removed')
      assert.equal(readLabRunRecord(stateDir, 'run-stop'), null, 'crash record settled')
    })
  }
})

describe('kovo-ext sidecar exit-time sync reap', () => {
  test('reapSyncAll detaches the operator network, removes the sidecar and its socket dir', async t => {
    quietWarnings(t)
    const shim = mkdtempSync(join(tmpdir(), 'kovo-ext-shim-'))
    t.after(() => rmSync(shim, { recursive: true, force: true }))
    const log = join(shim, 'calls.log')
    writeFileSync(
      join(shim, 'docker'),
      [
        '#!/bin/sh',
        `echo "$*" >> '${log}'`,
        'case "$1 $2" in',
        '  "network rm") echo "$3" ;;',
        'esac',
        '',
      ].join('\n'),
      { mode: 0o755 },
    )
    const saved = { PATH: process.env.PATH, DOCKER_HOST: process.env.DOCKER_HOST }
    process.env.PATH = `${shim}:${saved.PATH ?? ''}`
    process.env.DOCKER_HOST = 'unix:///tmp/kovo-shim-docker.sock'
    t.after(() => {
      process.env.PATH = saved.PATH
      if (saved.DOCKER_HOST === undefined) delete process.env.DOCKER_HOST
      else process.env.DOCKER_HOST = saved.DOCKER_HOST
    })
    const { supervisor, stateDir } = supervisorWith(t, fakeDocker().docker)
    registerRun(t, supervisor, 'run-exit')
    const sidecar = await supervisor.startExternalSidecar('run-exit', {
      network: { name: OPERATOR_NET, owned: false },
      socketBaseDir: shortBase(t),
      image: IMAGE,
      signal: AbortSignal.timeout(5_000),
    })

    supervisor.reapSyncAll()

    const calls = readFileSync(log, 'utf8').trim().split('\n')
    const detach = calls.indexOf(
      `network disconnect --force ${OPERATOR_NET} ${sidecar.containerName}`,
    )
    assert.ok(
      detach >= 0 &&
        calls.indexOf(`container rm --force --volumes ${sidecar.containerName}`) > detach,
    )
    assert.ok(
      calls.indexOf(`network rm ${RUN_NET}`) > detach,
      'run network removed after the sidecar',
    )
    assert.ok(!calls.includes(`network rm ${OPERATOR_NET}`), 'operator network never removed')
    assert.equal(existsSync(sidecar.socketDir), false)
    assert.equal(readLabRunRecord(stateDir, 'run-exit'), null)
  })
})

describe('kovo-ext sidecar crash recovery', () => {
  test('recoverAll spares a live owner and reaps a dead owner sidecar + socket dir', async t => {
    quietWarnings(t)
    const base = shortBase(t)
    const fake = fakeDocker()
    const { supervisor, stateDir } = supervisorWith(t, fake.docker)
    const sidecars: Record<string, LabExternalSidecarRecord> = {}
    for (const [runId, pid] of [
      ['run-live', 5151],
      ['run-dead', 6161],
    ] as const) {
      const socketDir = mkdtempSync(join(base, 'kl-'))
      sidecars[runId] = {
        containerName: `kovo-lab-ext-${runId}`,
        socketDir,
        networkName: OPERATOR_NET,
        networkOwned: false,
      }
      writeLabRunRecord(stateDir, {
        version: 1,
        runId,
        networkName: `kovo-lab-${runId}`,
        containerNames: [],
        containerIds: [],
        volumes: [],
        externalSidecar: sidecars[runId],
        startedAt: Date.now(),
        updatedAt: Date.now(),
        pid,
        pidNs: LOCAL_NS,
        pidStartTime: '777',
      })
    }

    const results = await supervisor.recoverAll()

    assert.deepEqual(
      results.map(r => r.runId),
      ['run-dead'],
    )
    const joined = fake.calls.map(c => c.join(' '))
    const dead = sidecars['run-dead']!
    const live = sidecars['run-live']!
    assert.ok(joined.includes(`network disconnect --force ${OPERATOR_NET} ${dead.containerName}`))
    assert.ok(joined.includes(`container rm --force --volumes ${dead.containerName}`))
    assert.equal(existsSync(dead.socketDir), false, 'dead owner socket dir reaped')
    assert.equal(results[0]?.tempDirsRemoved, 1)
    assert.ok(!joined.some(c => c.includes(live.containerName)), 'live owner sidecar untouched')
    assert.ok(existsSync(live.socketDir), 'live owner socket dir kept')
    assert.ok(!joined.includes(`network rm ${OPERATOR_NET}`), 'operator network never removed')
    assert.equal(readLabRunRecord(stateDir, 'run-dead'), null)
    assert.deepEqual(readLabRunRecord(stateDir, 'run-live')?.externalSidecar, live)
  })
})

describe('kovo-ext pipe + OOB relay socket', () => {
  test('the trusted pipe script splices TCP onto the host AF_UNIX socket; a missing socket fails closed', async t => {
    const dir = shortBase(t)
    await listenOnHost(fromTest(t), (req, res) => res.end(`idp:${req.method} ${req.url}`), {
      socketPath: join(dir, 'oidc.sock'),
    })
    const freePort = async (): Promise<number> => {
      const probe = await listenDisposable(t, (_req, res) => res.end(), { host: '127.0.0.1' })
      await probe.close()
      return probe.port
    }
    const [idpPort, smtpPort] = [await freePort(), await freePort()]
    const pipes = JSON.stringify([
      ['oidc.sock', idpPort],
      ['smtp.sock', smtpPort],
    ])
    const { child } = spawnDisposable(
      t,
      process.execPath,
      ['-e', LAB_EXTERNAL_SIDECAR_SCRIPT, dir, pipes, '127.0.0.1'],
      { env: { PATH: process.env.PATH }, stdio: ['ignore', 'pipe', 'inherit'] },
    )
    await new Promise<void>((res, rej) => {
      child.stdout?.on('data', d => String(d).includes('kovo-ext-ready') && res())
      child.once('exit', code => rej(new Error(`pipe script exited ${code}`)))
    })
    const get = (port: number) =>
      new Promise<string>((res, rej) => {
        const req = request(
          { host: '127.0.0.1', port, path: '/.well-known/openid-configuration', agent: false },
          r => {
            let body = ''
            r.on('data', d => (body += String(d)))
            r.on('end', () => res(body))
          },
        )
        req.on('error', rej)
        req.end()
      })
    assert.equal(await get(idpPort), 'idp:GET /.well-known/openid-configuration')
    // No host listener on `smtp.sock`: the pipe drops the connection instead of answering.
    await assert.rejects(get(smtpPort), /socket hang up|ECONNRESET/)
  })

  test('bindExternalOobRelaySocket clears a dead oob.sock and never steals a live one', async t => {
    const dir = shortBase(t)
    const sidecar: LabExternalSidecarRecord = {
      containerName: 'kovo-lab-ext-x',
      socketDir: dir,
      networkName: RUN_NET,
      networkOwned: true,
    }
    const live = await listenOnHost(fromTest(t), (_req, res) => res.end(), {
      socketPath: join(dir, 'oob.sock'),
    })
    await assert.rejects(bindExternalOobRelaySocket(sidecar), /held by another live listener/)
    await live.close()
    // A crashed holder's socket inode: hard-link a bound socket, then close its listener (which unlinks only its own path).
    const dying = await listenOnHost(fromTest(t), (_req, res) => res.end(), {
      socketPath: join(dir, 'dying.sock'),
    })
    linkSync(dying.socketPath, join(dir, 'oob.sock'))
    await dying.close()
    assert.ok(lstatSync(join(dir, 'oob.sock')).isSocket(), 'stale socket inode left behind')
    const relay = await bindExternalOobRelaySocket(sidecar)
    assert.deepEqual(relay, {
      relaySocketPath: join(dir, 'oob.sock'),
      publicBaseUrl: 'http://oob-relay.internal:8082',
    })
    assert.equal(
      existsSync(relay.relaySocketPath),
      false,
      'dead leftover cleared for the broker bind',
    )
  })
})
