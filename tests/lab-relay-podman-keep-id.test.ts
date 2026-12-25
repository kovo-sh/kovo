/**
 * Relay sidecars on rootless Podman: every `relay` container bind-mounts a host-owned 0700 / 0711 dir, so its uid must
 * be the invoking user's (`--userns keep-id`), which only the `podman` CLI accepts.
 *
 *  1. Every relay builder emits `keep-id` with exactly its `--user` ids (and the SELinux relabel) under a rootless
 *     Podman plan, neither under rootful Docker, and passes the SANDBOX-RULE grammar in every mode.
 *  2. Rootless Docker (no safe mapping) fails closed for owner-only dirs only.
 *  3. The real engine runner routes `relay` argv to `podman` or `docker` by the probed engine (PATH shims, one child
 *     process per engine: the plan is cached once per process).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { labExtRunArgs } from '../packages/cli/src/lab-ext.mjs'
import { buildLabProxyRunArgs } from '../src/server/lab-proxy.ts'
import { buildLabDbTapRunArgs } from '../src/server/runtime/lab/lab-db-tap-sidecar.ts'
import {
  buildLabNetSinkholeRunArgs,
  labNetSinkholeIp,
} from '../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { WorkerPortabilityPlan } from '../src/server/runtime/sandbox/container-runtime-profile.ts'
import { relayHostArgs } from '../src/server/runtime/sandbox/worker-backend-portability.ts'
import {
  ROOTFUL_DOCKER_PLAN,
  ROOTLESS_DOCKER_PLAN,
  ROOTLESS_PODMAN_PLAN,
  ROOTLESS_PODMAN_SELINUX_PLAN,
} from './helpers/relay-portability-plans.ts'

const USER = '1234:5678'
const DIR = '/tmp/kovo-lab-proxy-run-abc123'
const base = {
  containerName: 'kovo-lab-relay-abc',
  networkName: 'kovo-lab-run-abc',
  runId: 'run-1',
  image: 'node:24-bookworm-slim',
  user: USER,
  ownerLabels: { 'dev.kovo.owner-pid': '4242' },
}

const BUILDERS: Record<string, (portability: WorkerPortabilityPlan) => string[]> = {
  buildLabProxyRunArgs: portability =>
    buildLabProxyRunArgs({
      ...base,
      portability,
      proxyDir: DIR,
      ingress: { kind: 'forks_only' },
    }),
  buildLabNetSinkholeRunArgs: portability =>
    buildLabNetSinkholeRunArgs({
      ...base,
      portability,
      sensorDir: DIR,
      ip: labNetSinkholeIp('10.220.4.0/28'),
    }),
  buildLabDbTapRunArgs: portability =>
    buildLabDbTapRunArgs({
      ...base,
      portability,
      aliases: ['db'],
      sensorDir: DIR,
      socketFile: 't0.sock',
      port: 5432,
      upstreamContainer: 'kovo-lab-db-abc',
    }),
  labExtRunArgs: portability =>
    labExtRunArgs({
      image: base.image,
      name: base.containerName,
      network: base.networkName,
      dir: DIR,
      hostArgs: bind =>
        relayHostArgs(portability, { user: USER, bind, access: 'foreign_uid_peer' }),
      labels: base.ownerLabels,
    }),
}

const valuesOf = (argv: readonly string[], flag: string): string[] =>
  argv.filter((_, i) => argv[i - 1] === flag)

describe('relay builders', () => {
  for (const [name, build] of Object.entries(BUILDERS)) {
    test(`${name}: keep-id on rootless Podman, unchanged identity on rootful Docker`, () => {
      const docker = build(ROOTFUL_DOCKER_PLAN)
      const podman = build(ROOTLESS_PODMAN_PLAN)
      const selinux = build(ROOTLESS_PODMAN_SELINUX_PLAN)
      for (const argv of [docker, podman, selinux]) {
        assert.equal(assertSandboxRuleArgv(argv, 'relay'), 'run')
        assert.deepEqual(valuesOf(argv, '--user'), [USER])
        assert.equal(valuesOf(argv, '--mount').length, 1)
      }
      assert.ok(!docker.includes('--userns'))
      assert.deepEqual(valuesOf(podman, '--userns'), ['keep-id:uid=1234,gid=5678'])
      assert.deepEqual(valuesOf(selinux, '--userns'), ['keep-id:uid=1234,gid=5678'])
      const [bind = ''] = valuesOf(docker, '--mount')
      assert.ok(bind.startsWith(`type=bind,source=${DIR},target=`))
      assert.deepEqual(valuesOf(podman, '--mount'), [bind])
      assert.deepEqual(valuesOf(selinux, '--mount'), [`${bind},relabel=private`])
      // The remap is the only difference between the engines.
      const at = podman.indexOf('--userns')
      assert.deepEqual(podman.toSpliced(at, 2), docker)
    })
  }

  test('rootless Docker fails closed for owner-only dirs; a foreign-uid dir needs no mapping', () => {
    const { labExtRunArgs: ext, ...ownerOnly } = BUILDERS
    for (const build of Object.values(ownerOnly))
      assert.throws(() => build(ROOTLESS_DOCKER_PLAN), /ROOTLESS_DOCKER_MOUNT_IDENTITY/)
    assert.deepEqual(ext?.(ROOTLESS_DOCKER_PLAN), ext?.(ROOTFUL_DOCKER_PLAN))
  })

  test('keep-id refuses a user without both numeric ids', () => {
    for (const user of ['1000', '1000:', '1:2:3']) {
      const input = { user, bind: 'type=bind,source=/a,target=/b', access: 'owner_only' } as const
      assert.throws(() => relayHostArgs(ROOTLESS_PODMAN_PLAN, input), /numeric uid:gid/)
    }
  })
})

const RUNNER = fileURLToPath(
  new URL('../src/server/runtime/lab/container-engine-runner.ts', import.meta.url),
)

/** Run one relay argv through the real engine runner against shim CLIs that echo their own name. */
async function relayCli(
  t: TestContext,
  engine: { readonly component: string; readonly security: readonly string[] },
  argv: readonly string[],
): Promise<string> {
  const bin = mkdtempSync(join(tmpdir(), 'kovo-relay-cli-'))
  t.after(() => rmSync(bin, { recursive: true, force: true }))
  const info = JSON.stringify({ SecurityOptions: engine.security })
  const version = JSON.stringify({ Server: { Components: [{ Name: engine.component }] } })
  const shim = (name: string) => {
    const path = join(bin, name)
    writeFileSync(
      path,
      `#!/bin/sh\ncase "$1" in\ninfo) echo '${info}';;\nversion) echo '${version}';;\n` +
        `*) echo "${name} $1 host=$CONTAINER_HOST";;\nesac\n`,
    )
    chmodSync(path, 0o755)
  }
  shim('docker')
  shim('podman')
  const script =
    `const { runEngineArgv } = await import(${JSON.stringify(RUNNER)});` +
    "const env = { PATH: process.env.SHIM_BIN, DOCKER_HOST: 'unix:///run/user/1000/e.sock' };" +
    `const run = role => runEngineArgv(role === 'lab' ? ['ps'] : ${JSON.stringify(argv)}, undefined, role, env);` +
    "process.stdout.write(await run('relay') + await run('lab'))"
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ['--input-type=module', '-e', script],
    { env: { ...process.env, SHIM_BIN: bin } },
  )
  return stdout
}

describe('relay engine CLI routing', () => {
  test('rootless Podman: relay argv run on podman at the same socket; lab argv stay on docker', async t => {
    const argv = BUILDERS.buildLabProxyRunArgs?.(ROOTLESS_PODMAN_PLAN) ?? assert.fail()
    assert.equal(
      await relayCli(t, { component: 'Podman Engine', security: ['name=rootless'] }, argv),
      'podman run host=unix:///run/user/1000/e.sock\ndocker ps host=\n',
    )
  })

  test('rootful Docker: relay argv run on docker', async t => {
    const argv = BUILDERS.buildLabProxyRunArgs?.(ROOTFUL_DOCKER_PLAN) ?? assert.fail()
    assert.equal(
      await relayCli(t, { component: 'Engine', security: ['name=seccomp'] }, argv),
      'docker run host=\ndocker ps host=\n',
    )
  })
})
