/**
 * Lab proxy owner-identity labels: `buildLabProxyRunArgs` stamps the supervisor's `ownerExtraLabels()` so a sibling
 * process's `recoverAll()` label scan spares a proxy whose owner is still live, yet still reaps one whose owner died.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'

import { labHelperRunLabels } from '../src/server/runtime/lab/lab-labels.ts'
import { LAB_LABELS, buildLabProxyRunArgs } from '../src/server/lab-proxy.ts'
import type { LabProxyRunArgsInput } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const LOCAL_NS = 'pid:[4026531836]'
const LIVE_OWNER_PID = 4242
const DEAD_OWNER_PID = 5353
const SIBLING_PID = 6464
const OWNER_START_TICKS = '777'

function stateDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-proxy-owner-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function ownerSupervisor(t: TestContext, ownerPid: number): ContainerSupervisor {
  return new ContainerSupervisor({
    docker: async () => '',
    stateDir: stateDir(t),
    env: {},
    ownerPid,
    ownerPidNs: LOCAL_NS,
    ownerStartTime: OWNER_START_TICKS,
  })
}

function proxyInput(runId: string, ownerLabels: Record<string, string>): LabProxyRunArgsInput {
  return {
    portability: ROOTFUL_DOCKER_PLAN,
    containerName: `kovo-lab-proxy-${runId}`,
    networkName: `kovo-lab-net-${runId}`,
    runId,
    proxyDir: `/tmp/kovo-lab-proxy-${runId}`,
    user: '1000:1000',
    ingress: {
      kind: 'live_and_forks' as const,
      targetHost: `kovo-lab-app-${runId}`,
      targetPort: 8080,
    },
    ownerLabels,
  }
}

function labelsOf(args: readonly string[]): Map<string, string> {
  const labels = new Map<string, string>()
  args.forEach((arg, i) => {
    if (args[i - 1] !== '--label') return
    const eq = arg.indexOf('=')
    labels.set(arg.slice(0, eq), arg.slice(eq + 1))
  })
  return labels
}

/** Fake Docker daemon: `run` records the real argv labels; the label scan / inspect / rm read them back. */
function fakeDocker() {
  const containers = new Map<string, { labels: Map<string, string>; created: string }>()
  const docker = async (args: string[]): Promise<string> => {
    if (args[0] === 'run') {
      const name = args[args.indexOf('--name') + 1]
      containers.set(name, { labels: labelsOf(args), created: new Date().toISOString() })
      return ''
    }
    if (args[0] === 'ps') {
      const filters = args
        .filter((_, i) => args[i - 1] === '--filter')
        .map(f => f.slice('label='.length))
      return [...containers]
        .filter(([, c]) =>
          filters.every(
            f => c.labels.get(f.slice(0, f.indexOf('='))) === f.slice(f.indexOf('=') + 1),
          ),
        )
        .map(([name]) => name)
        .join('\n')
    }
    if (args[0] === 'inspect' && args[2]?.includes('{{.Created}}')) {
      return args
        .slice(3)
        .map(name => {
          const c = containers.get(name)
          const label = (key: string) => c?.labels.get(key) ?? '<no value>'
          return [
            label(LAB_LABELS.run),
            label(LAB_OWNER_PID_LABEL),
            label(LAB_OWNER_PID_NS_LABEL),
            label(LAB_OWNER_START_TIME_LABEL),
            c?.created,
            label(LAB_LABELS.role),
          ].join('\t')
        })
        .join('\n')
    }
    if (args[0] === 'container' && args[1] === 'rm') {
      for (const name of args.slice(3)) containers.delete(name)
      return ''
    }
    return ''
  }
  return { containers, docker }
}

describe('lab proxy owner labels', () => {
  test('buildLabProxyRunArgs stamps every ownerExtraLabels() entry', t => {
    const owner = ownerSupervisor(t, LIVE_OWNER_PID)
    const ownerLabels = owner.ownerExtraLabels()
    const labels = labelsOf(buildLabProxyRunArgs(proxyInput('run-a', ownerLabels)))
    assert.equal(labels.get(LAB_LABELS.role), 'proxy')
    assert.equal(labels.get(LAB_OWNER_PID_LABEL), String(LIVE_OWNER_PID))
    assert.equal(labels.get(LAB_OWNER_PID_NS_LABEL), LOCAL_NS)
    assert.equal(labels.get(LAB_OWNER_START_TIME_LABEL), OWNER_START_TICKS)
    assert.ok(labels.get(LAB_OWNER_SESSION_LABEL))
    for (const [key, value] of Object.entries(ownerLabels)) assert.equal(labels.get(key), value)
  })

  test('missing, foreign-namespace, reserved, or unsafe owner labels fail closed', () => {
    const cases: Array<[Record<string, string>, RegExp]> = [
      [{}, /owner labels are required/],
      [{ 'com.example.owner': '1' }, /owner label key/],
      [{ [LAB_LABELS.run]: 'other-run' }, /owner label key/],
      [{ [LAB_OWNER_PID_LABEL]: '1 --privileged' }, /owner label value/],
    ]
    for (const [ownerLabels, pattern] of cases) {
      assert.throws(() => buildLabProxyRunArgs(proxyInput('run-x', ownerLabels)), pattern)
    }
  })

  test('sibling recoverAll spares a live-owner proxy and reaps a dead-owner proxy', async t => {
    const { containers, docker } = fakeDocker()
    const live = ownerSupervisor(t, LIVE_OWNER_PID)
    const dead = ownerSupervisor(t, DEAD_OWNER_PID)
    await docker(buildLabProxyRunArgs(proxyInput('run-live', live.ownerExtraLabels())))
    await docker(buildLabProxyRunArgs(proxyInput('run-dead', dead.ownerExtraLabels())))

    const sibling = new ContainerSupervisor({
      docker,
      stateDir: stateDir(t),
      env: {},
      ownerPid: SIBLING_PID,
      ownerPidNs: LOCAL_NS,
      isPidAlive: pid => pid === LIVE_OWNER_PID,
      readPidStartTime: pid => (pid === LIVE_OWNER_PID ? OWNER_START_TICKS : null),
    })
    const results = await sibling.recoverAll()

    assert.deepEqual(
      results.map(r => r.runId),
      ['run-dead'],
    )
    assert.deepEqual([...containers.keys()], ['kovo-lab-proxy-run-live'])
  })

  test('sibling recoverAll takes no SQLite helper for an orphan, but reaps those of a dead run', async t => {
    const { containers, docker } = fakeDocker()
    const helper = (runId: string) =>
      docker(['run', '--name', `helper-${runId}`, ...labHelperRunLabels(runId, 'sqlite-helper')])
    const dead = ownerSupervisor(t, DEAD_OWNER_PID)
    await docker(buildLabProxyRunArgs(proxyInput('run-dead', dead.ownerExtraLabels())))
    // `run-attached` reads an attached stack: its helper is all it has on the engine.
    for (const runId of ['run-dead', 'run-attached']) await helper(runId)

    const input = { docker, env: {}, ownerPid: SIBLING_PID, ownerPidNs: LOCAL_NS }
    const sibling = new ContainerSupervisor({
      ...{ ...input, stateDir: stateDir(t) },
      ...{ isPidAlive: () => false, readPidStartTime: () => null },
    })
    const reaped = (await sibling.recoverAll()).map(r => r.runId)
    assert.deepEqual(reaped, ['run-dead'])
    assert.deepEqual([...containers.keys()], ['helper-run-attached'])
    await sibling.recoverAll(undefined, { includeLiveOwners: true })
    assert.deepEqual([...containers.keys()], [])
  })
})
