/**
 * Lab supervisor owner-liveness + exit-reap leak guards:
 * - a missing `pidNs` owner label (while ours is known) is a foreign-namespace verdict (TTL-gated), never a local probe;
 * - the supervisor predicate rides that shared verdict, and the container label scan reads `.Created` (an inspect
 *   field that exists) so foreign-owner TTLs can elapse;
 * - `reapSyncAll` keeps the crash record when `network rm` / `volume rm` is not confirmed (PATH-shimmed `docker`);
 * - `recoverAll` discovers network/volume-only runs by label once they are older than the foreign-owner TTL.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'

import { LAB_LABELS } from '../src/server/lab-proxy.ts'
import {
  ContainerSupervisor,
  readLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { SupervisedTargetState } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { classifyOwnerLiveness } from '../src/server/runtime/sandbox/worker-backend-owner.ts'

const LOCAL_NS = 'pid:[4026531836]'
const TTL_MS = 60_000

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function quietWarnings(t: TestContext): string[] {
  const warnings: string[] = []
  const original = console.warn
  console.warn = (...parts: unknown[]) => void warnings.push(parts.join(' '))
  t.after(() => {
    console.warn = original
  })
  return warnings
}

describe('lab owner liveness', () => {
  test('a missing pid-namespace label is foreign when our namespace is known', () => {
    const probes = { isPidAlive: () => false, readPidStartTime: () => null }
    assert.equal(
      classifyOwnerLiveness({ pid: 7, pidNs: null }, { currentPidNs: LOCAL_NS, ...probes }),
      'foreign_ns',
    )
    assert.equal(
      classifyOwnerLiveness({ pid: 7, pidNs: '' }, { currentPidNs: LOCAL_NS, ...probes }),
      'foreign_ns',
    )
    // Both unknown (no `/proc`): the local probe is the only evidence available.
    assert.equal(
      classifyOwnerLiveness({ pid: 7, pidNs: null }, { currentPidNs: null, ...probes }),
      'dead',
    )
    assert.equal(
      classifyOwnerLiveness({ pid: 7, pidNs: LOCAL_NS }, { currentPidNs: LOCAL_NS, ...probes }),
      'dead',
    )
  })

  test('label scan spares an unlabelled-namespace owner within the TTL and reaps it after', async t => {
    quietWarnings(t)
    const now = Date.now()
    const containers = new Map([
      ['kovo-lab-fresh', { runId: 'run-fresh', created: new Date(now - 1_000).toISOString() }],
      ['kovo-lab-stale', { runId: 'run-stale', created: new Date(now - 2 * TTL_MS).toISOString() }],
    ])
    const calls: string[][] = []
    const docker = async (args: string[]): Promise<string> => {
      calls.push(args)
      const runFilter = args.find(a => a.startsWith(`label=${LAB_LABELS.run}=`))?.split('=')[2]
      if (args[0] === 'ps') {
        return [...containers]
          .filter(([, c]) => !runFilter || c.runId === runFilter)
          .map(([n]) => n)
          .join('\n')
      }
      if (args[0] === 'inspect' && args[2] !== '{{.Id}}') {
        // Real `docker inspect` fails the whole batch on a field the JSON lacks (e.g. `.CreatedAt`).
        assert.match(args[2] ?? '', /\{\{\.Created\}\}$/)
        return args
          .slice(3)
          .map(n => `${containers.get(n)?.runId}\t999999\t\t\t${containers.get(n)?.created}`)
          .join('\n')
      }
      if (args[0] === 'container' && args[1] === 'rm')
        for (const n of args.slice(3)) containers.delete(n)
      return ''
    }
    const supervisor = new ContainerSupervisor({
      docker,
      stateDir: tempDir(t, 'kovo-owner-ns-'),
      env: {},
      ownerPidNs: LOCAL_NS,
      isPidAlive: () => false,
      foreignOwnerTtlMs: TTL_MS,
    })
    const results = await supervisor.recoverAll()
    assert.deepEqual(
      results.map(r => r.runId),
      ['run-stale'],
    )
    assert.deepEqual([...containers.keys()], ['kovo-lab-fresh'])
  })
})

describe('lab network/volume-only recovery', () => {
  test('aged labelled networks and volumes are adopted; fresh ones are spared', async t => {
    quietWarnings(t)
    const old = new Date(Date.now() - 2 * TTL_MS).toISOString()
    const fresh = new Date().toISOString()
    const networks = new Map([
      ['kovo-net-old', { runId: 'run-net-old', created: old }],
      ['kovo-net-fresh', { runId: 'run-net-fresh', created: fresh }],
    ])
    const volumes = new Map([['kovo-vol-old', { runId: 'run-vol-old', created: old }]])
    const docker = async (args: string[]): Promise<string> => {
      const [kind, verb] = args
      const store = kind === 'network' ? networks : kind === 'volume' ? volumes : null
      if (!store) return ''
      const runFilter = args.find(a => a.startsWith(`label=${LAB_LABELS.run}=`))?.split('=')[2]
      if (verb === 'ls')
        return [...store]
          .filter(([, o]) => !runFilter || o.runId === runFilter)
          .map(([n]) => n)
          .join('\n')
      if (verb === 'inspect')
        return args
          .slice(4)
          .map(n => `${store.get(n)?.runId}\t${store.get(n)?.created}`)
          .join('\n')
      if (verb === 'rm') for (const n of args.slice(2)) store.delete(n)
      return ''
    }
    const supervisor = new ContainerSupervisor({
      docker,
      stateDir: tempDir(t, 'kovo-net-only-'),
      env: {},
      ownerPidNs: LOCAL_NS,
      isPidAlive: () => false,
      foreignOwnerTtlMs: TTL_MS,
    })
    const results = await supervisor.recoverAll()
    assert.deepEqual(results.map(r => r.runId).sort(), ['run-net-old', 'run-vol-old'])
    assert.deepEqual([...networks.keys()], ['kovo-net-fresh'])
    assert.equal(volumes.size, 0)
  })
})

describe('lab exit-time sync reap', () => {
  function shimDocker(t: TestContext, failNetworkRm: boolean): string {
    const dir = tempDir(t, 'kovo-docker-shim-')
    const log = join(dir, 'calls.log')
    const script = join(dir, 'docker')
    writeFileSync(
      script,
      [
        '#!/bin/sh',
        `echo "$*" >> '${log}'`,
        'case "$1 $2" in',
        `  "network rm") ${failNetworkRm ? 'echo "Error response from daemon: active endpoints" >&2; exit 1' : 'echo "$3"'} ;;`,
        '  "volume rm") echo "$4" ;;',
        'esac',
        '',
      ].join('\n'),
    )
    chmodSync(script, 0o755)
    const saved = { PATH: process.env.PATH, DOCKER_HOST: process.env.DOCKER_HOST }
    process.env.PATH = `${dir}:${saved.PATH ?? ''}`
    process.env.DOCKER_HOST = 'unix:///tmp/kovo-shim-docker.sock'
    t.after(() => {
      process.env.PATH = saved.PATH
      if (saved.DOCKER_HOST === undefined) delete process.env.DOCKER_HOST
      else process.env.DOCKER_HOST = saved.DOCKER_HOST
    })
    return log
  }

  function registerRun(supervisor: ContainerSupervisor, runId: string): void {
    // Never-bound forwarder stand-in: the exit reaper only tracks its `connection` events.
    const forwarder = new EventEmitter() as unknown as Server
    supervisor.registerActiveRun(runId, {
      handle: {
        runId,
        networkName: `kovo-net-${runId}`,
        sanitizedRepoDir: '',
        startedAt: Date.now(),
      },
      containerNames: [],
      containerIds: [],
      volumes: [`kovo-vol-${runId}`],
      builtImages: [],
      forwarder,
      proxyContainerName: '',
      proxyDir: '',
    } as unknown as SupervisedTargetState)
  }

  for (const failNetworkRm of [true, false]) {
    test(`crash record is ${failNetworkRm ? 'kept when network rm fails' : 'removed once confirmed'}`, t => {
      const warnings = quietWarnings(t)
      const log = shimDocker(t, failNetworkRm)
      const stateDir = tempDir(t, 'kovo-exit-reap-')
      const supervisor = new ContainerSupervisor({ stateDir, env: {}, ownerPidNs: LOCAL_NS })
      const runId = `run-exit-${failNetworkRm ? 'fail' : 'ok'}`
      registerRun(supervisor, runId)
      assert.ok(readLabRunRecord(stateDir, runId))

      supervisor.reapSyncAll()

      assert.match(readFileSync(log, 'utf8'), new RegExp(`network rm kovo-net-${runId}`))
      assert.equal(
        readLabRunRecord(stateDir, runId)?.networkName ?? null,
        failNetworkRm ? `kovo-net-${runId}` : null,
      )
      assert.equal(
        warnings.some(w => w.includes('left network/volumes for recoverAll')),
        failNetworkRm,
      )
      assert.equal(supervisor.hasActiveRun(runId), false)
    })
  }
})
