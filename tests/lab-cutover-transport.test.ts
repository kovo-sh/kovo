/**
 * Lab transport cutover (in-lease slice): service-container argv carries no host-injected `NODE_ENV` default, owner
 * labels (including the bracketed PID-namespace label) are stamped fail-closed through the one shared validator, and
 * the per-run bridge keeps `inhibit_ipv4=true`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  buildLabContainerRunArgs,
  buildLabNetworkCreateArgs,
  buildSyntheticEnvArgs,
  labOwnerLabelArgs,
} from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import type { LabContainerRunArgsInput } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { LAB_LABELS } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
} from '../src/server/runtime/sandbox/container-supervisor-contract.ts'

const OWNER_LABELS = { [LAB_OWNER_PID_LABEL]: '4242', [LAB_OWNER_PID_NS_LABEL]: 'pid:[4026531836]' }

function runInput(overrides: Partial<LabContainerRunArgsInput> = {}): LabContainerRunArgsInput {
  return {
    containerName: 'kovo-lab-app-1',
    networkName: 'kovo-lab-net-1',
    runId: 'run-1',
    serviceName: 'app',
    imageName: 'node:24-bookworm-slim',
    cmd: ['node', '/app/server.js'],
    internalPort: 3000,
    mountArgs: [],
    env: {},
    extraEnv: {},
    memoryLimit: '512m',
    cpus: '1',
    pidsLimit: 128,
    user: '65534:65534',
    extraLabels: OWNER_LABELS,
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
    networkIdentity: { kind: 'service_aliases' },
    ...overrides,
  }
}

function envPairs(args: readonly string[]): string[] {
  return args.flatMap((arg, i) => (args[i - 1] === '-e' ? [arg] : []))
}

function labelPairs(args: readonly string[]): string[] {
  return args.flatMap((arg, i) => (args[i - 1] === '--label' ? [arg] : []))
}

describe('lab transport cutover', () => {
  test('no default NODE_ENV is injected; an explicit app value passes through untouched', () => {
    const defaults = envPairs(buildSyntheticEnvArgs(3000, undefined))
    assert.ok(!defaults.some(pair => pair.startsWith('NODE_ENV=')))
    assert.deepEqual(defaults, ['PORT=3000', 'HOST=0.0.0.0', 'KOVO_LAB=1'])
    const explicit = envPairs(
      buildLabContainerRunArgs(runInput({ env: { NODE_ENV: 'production' } })),
    )
    assert.deepEqual(
      explicit.filter(pair => pair.startsWith('NODE_ENV=')),
      ['NODE_ENV=production'],
    )
  })

  test('service containers keep every owner label, including the bracketed PID-namespace label', () => {
    const labels = labelPairs(buildLabContainerRunArgs(runInput()))
    assert.ok(labels.includes(`${LAB_OWNER_PID_LABEL}=4242`))
    assert.ok(labels.includes(`${LAB_OWNER_PID_NS_LABEL}=pid:[4026531836]`))
    assert.ok(labels.includes(`${LAB_LABELS.service}=app`))
  })

  test('unsafe, reserved, foreign, or empty owner labels fail closed instead of being dropped', () => {
    const cases: Array<[Record<string, string>, RegExp]> = [
      [{}, /owner labels are required/],
      [{ 'com.example.owner': '1' }, /owner label key/],
      [{ [LAB_LABELS.run]: 'other-run' }, /owner label key/],
      [{ [LAB_OWNER_PID_LABEL]: '1 --privileged' }, /owner label value/],
    ]
    for (const [extraLabels, expected] of cases) {
      assert.throws(() => buildLabContainerRunArgs(runInput({ extraLabels })), expected)
      assert.throws(() => labOwnerLabelArgs(extraLabels), expected)
    }
  })

  test('the per-run bridge stays internal with IPv4 inhibited', () => {
    const args = buildLabNetworkCreateArgs('run-1', 'kovo-lab-net-1')
    assert.ok(args.includes('--internal'))
    assert.equal(args[args.indexOf('-o') + 1], 'com.docker.network.bridge.inhibit_ipv4=true')
  })
})
