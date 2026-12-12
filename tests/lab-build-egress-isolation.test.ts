/**
 * Lab image builds with phase-separated egress (`Secret ⟂ Egress`): builds default to `buildEgress: 'none'`, only
 * the explicit `--allow-build-egress` operator flag widens them to the host `PublicEgressProxy` (over a build-role
 * `LabStdioMuxBridge`), every build reads a sanitized staging tree, base images are pulled anonymously, and private
 * registries are refused statically (literals) and after DNS (every answer must be public).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { connect, createServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { labBootSpecSchema } from '../src/shared/agent-contract/lab-boot.ts'
import { LAB_BUILDKIT_SECCOMP_PROFILE_PATH } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  assertUnprivilegedBuildArgv,
  buildLabImageBuildArgs,
  planLabImageBuild,
  resolveLabBuildEgressGrant,
  stageLabBuildContext,
  validateLabDockerfileForAirgappedBuild,
} from '../src/server/runtime/lab/lab-build-executor.ts'
import type {
  LabBuildEgressGrant,
  LabImageBuildPlan,
} from '../src/server/runtime/lab/lab-build-executor.ts'
import { LabRelay } from '../src/server/runtime/lab/lab-relay-script.ts'
import type { LabRelayConfig } from '../src/server/runtime/lab/lab-relay-script.ts'
import { LabStdioMuxBridge } from '../src/server/runtime/lab/lab-stdio-mux.ts'
import { startPublicEgressProxy } from '../src/server/runtime/sandbox/public-egress-proxy.ts'
import type { PublicEgressEvent } from '../src/server/runtime/sandbox/public-egress-proxy.ts'

const IMAGES = { buildkit: 'moby/buildkit:rootless', relay: 'node:24-bookworm-slim' } as const
const NO_PROXY = { acceptStream: () => assert.fail('no stream expected') }
const publicDns = async (_host: string): Promise<string[]> => ['93.184.216.34']
/** Engine fake for the anonymous base pull + `.Config.OnBuild` inspect: every base declares no triggers. */
const noOnBuildEngine = async (argv: string[]): Promise<string> =>
  argv.includes('inspect') ? 'null\n' : ''

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A repo whose context holds secrets the build must never see (a `.dockerignore` even re-includes `.env`). */
function repoWithSecrets(t: TestContext, dockerfile: string): string {
  const repo = scratch(t, 'kovo-c58-build-repo-')
  writeFileSync(join(repo, 'Dockerfile'), dockerfile)
  writeFileSync(join(repo, '.dockerignore'), '!.env\n')
  writeFileSync(join(repo, '.env'), 'DB_PASSWORD=canary-env\n')
  writeFileSync(join(repo, '.env.production'), 'TOKEN=canary-prod\n')
  writeFileSync(join(repo, 'id_rsa'), '-----BEGIN OPENSSH PRIVATE KEY-----\n')
  mkdirSync(join(repo, '.git'))
  writeFileSync(join(repo, '.git', 'config'), '[remote "origin"]\n')
  mkdirSync(join(repo, 'app'))
  writeFileSync(join(repo, 'app', 'index.js'), 'console.log(1)\n')
  return repo
}

function staged(t: TestContext, repo: string): string {
  const stage = stageLabBuildContext(repo, scratch(t, 'kovo-c58-build-scratch-'))
  t.after(stage.dispose)
  return stage.dir
}

function flagValues(argv: readonly string[], flag: string): string[] {
  return argv.flatMap((word, i) => (argv[i - 1] === flag ? [word] : []))
}

async function plan(
  t: TestContext,
  dockerfile: string,
  egress: LabBuildEgressGrant,
  resolveHost = publicDns,
): Promise<LabImageBuildPlan> {
  const contextDir = staged(t, repoWithSecrets(t, dockerfile))
  return planLabImageBuild({
    build: {
      dockerfile: join(contextDir, 'Dockerfile'),
      imageName: 'kovo-lab-img-c58:local',
      contextDir,
      runId: 'run-c58-build',
    },
    egress,
    resolveHost,
    images: IMAGES,
    outDir: scratch(t, 'kovo-c58-build-out-'),
    docker: noOnBuildEngine,
    signal: AbortSignal.timeout(3_000),
  })
}

test('buildEgress defaults to none; egress_proxy needs the explicit --allow-build-egress flag', async t => {
  const spec = labBootSpecSchema.parse({
    schemaVersion: 'kovo.lab-boot/v1',
    mode: 'managed',
    build: { context: '.' },
    appPort: 3000,
    ready: { path: '/' },
  })
  assert.equal(spec.mode === 'managed' && spec.buildEgress, 'none')
  assert.deepEqual(resolveLabBuildEgressGrant('none', { allowBuildEgress: false }), {
    kind: 'none',
  })
  // The flag alone never widens a spec that did not ask for egress.
  assert.deepEqual(
    resolveLabBuildEgressGrant('none', { allowBuildEgress: true, proxy: NO_PROXY }),
    {
      kind: 'none',
    },
  )
  assert.throws(
    () => resolveLabBuildEgressGrant('egress_proxy', { allowBuildEgress: false }),
    /--allow-build-egress/,
  )
  const granted = resolveLabBuildEgressGrant('egress_proxy', {
    allowBuildEgress: true,
    proxy: NO_PROXY,
  })
  assert.equal(granted.kind === 'egress_proxy' && granted.optIn, 'allow_build_egress_flag')

  const airgapped = await plan(t, 'FROM node:24-slim\n', { kind: 'none' })
  assert.equal(airgapped.kind, 'none')
  if (airgapped.kind !== 'none') return
  assert.deepEqual(flagValues(airgapped.buildArgv, '--network'), ['none'])
})

test('builds read only a sanitized staging tree, never the raw repo or .dockerignore', t => {
  const repo = repoWithSecrets(t, 'FROM node:24-slim\nCOPY . /app\n')
  symlinkSync('/etc/passwd', join(repo, 'app', 'passwd'))
  const build = (contextDir: string) =>
    buildLabImageBuildArgs({
      dockerfile: join(contextDir, 'Dockerfile'),
      imageName: 'kovo-lab-img-c58:local',
      contextDir,
      runId: 'run-c58-build',
    })
  assert.throws(() => build(repo), /not a sanitized staging tree/)

  const contextDir = staged(t, repo)
  for (const secret of ['.env', '.env.production', 'id_rsa', '.git', 'app/passwd']) {
    assert.equal(existsSync(join(contextDir, secret)), false, `${secret} is stripped`)
  }
  assert.equal(readFileSync(join(contextDir, 'app', 'index.js'), 'utf8'), 'console.log(1)\n')
  const argv = build(contextDir)
  assert.equal(argv.at(-1), contextDir)
  // Dockerfiles outside the sanitized context are refused too.
  const outside = join(scratch(t, 'kovo-c58-outside-'), 'Dockerfile')
  writeFileSync(outside, 'FROM node:24-slim\n')
  assert.throws(
    () =>
      buildLabImageBuildArgs({
        dockerfile: outside,
        imageName: 'x:local',
        contextDir,
        runId: 'run-c58-build',
      }),
    /inside the sanitized build context/,
  )
})

test('base images are pulled anonymously in both modes', async t => {
  const airgapped = await plan(t, 'FROM node:24-slim\n', { kind: 'none' })
  assert.equal(airgapped.kind, 'none')
  if (airgapped.kind !== 'none') return
  const [configFlag, configDir = ''] = airgapped.buildArgv
  assert.equal(configFlag, '--config')
  assert.equal(readFileSync(join(configDir, 'config.json'), 'utf8'), '{"auths":{}}\n')

  const egress = await plan(t, 'FROM node:24-slim\n', {
    kind: 'egress_proxy',
    optIn: 'allow_build_egress_flag',
    proxy: NO_PROXY,
  })
  assert.equal(egress.kind, 'egress_proxy')
  if (egress.kind !== 'egress_proxy') return
  const mounts = flagValues(egress.buildkitRunArgv, '--mount')
  assert.ok(mounts.includes(`type=bind,source=${configDir},target=/kovo/docker-config,readonly`))
  assert.ok(
    flagValues(egress.buildkitRunArgv, '--env').includes('DOCKER_CONFIG=/kovo/docker-config'),
  )
  assert.ok(mounts.every(m => !m.includes('.docker/') && !m.includes('/.ssh')))
  assert.deepEqual(egress.imageLoadArgv.slice(0, 2), ['--config', configDir])
})

test('private registries are refused: literals statically, DNS names after resolution', async t => {
  const rules = (text: string) => validateLabDockerfileForAirgappedBuild(text).map(v => v.rule)
  for (const from of [
    'FROM 10.0.0.5:5000/base:1',
    'FROM localhost:5000/base',
    'FROM [fd00::1]:5000/base',
    'FROM 169.254.169.254/base',
    'FROM $UNSET/base',
    'ARG REG=192.168.1.10:5000\nFROM ${REG}/base',
  ]) {
    assert.deepEqual(rules(`${from}\n`), ['non_public_registry'], from)
  }
  for (const from of [
    'FROM node:24-slim',
    'FROM ghcr.io/acme/base:1',
    'ARG VERSION=24\nFROM node:${VERSION}-slim',
    'FROM node:24-slim AS builder\nFROM builder',
  ]) {
    assert.deepEqual(rules(`${from}\n`), [], from)
  }

  const dns: Record<string, string[]> = {
    'registry.internal.test': ['10.1.2.3'],
    'mixed.test': ['93.184.216.34', '192.168.0.9'],
    'empty.test': [],
  }
  const resolveHost = async (host: string) => dns[host] ?? ['93.184.216.34']
  for (const [host, message] of [
    ['registry.internal.test', /non-public address 10\.1\.2\.3/],
    ['mixed.test', /non-public address 192\.168\.0\.9/],
    ['empty.test', /did not resolve/],
  ] as const) {
    await assert.rejects(plan(t, `FROM ${host}/base\n`, { kind: 'none' }, resolveHost), message)
  }
  const asked: string[] = []
  const ok = await plan(t, 'FROM ghcr.io/acme/base:1\n', { kind: 'none' }, async host => {
    asked.push(host)
    return ['140.82.112.33']
  })
  assert.equal(ok.kind, 'none')
  assert.deepEqual(asked, ['ghcr.io'])
  // The registry boundary and Secret ⟂ Egress also hold for networked builds.
  const egress: LabBuildEgressGrant = {
    kind: 'egress_proxy',
    optIn: 'allow_build_egress_flag',
    proxy: NO_PROXY,
  }
  await assert.rejects(plan(t, 'FROM 10.0.0.5:5000/base\n', egress), /non_public_registry/)
  await assert.rejects(
    plan(t, 'FROM node:24-slim\nRUN --mount=type=secret,id=npm npm ci\n', egress),
    /credential_mount/,
  )
  // Remote fetches are allowed once they ride the public egress proxy.
  const fetching = await plan(t, 'FROM node:24-slim\nADD https://example.com/a.tgz /a\n', egress)
  assert.equal(fetching.kind, 'egress_proxy')
})

test('egress_proxy builds run rootless BuildKit on an --internal network, routed to PublicEgressProxy', async t => {
  const sockets = new Set<Socket>()
  const upstream = createServer(socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    socket.pipe(socket)
  }) as Server & { closeAllConnections(): void }
  upstream.closeAllConnections = () => sockets.forEach(socket => socket.destroy())
  t.after(async () => {
    upstream.closeAllConnections()
    await new Promise<void>(done => upstream.close(() => done()))
  })
  upstream.listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const upstreamPort = (upstream.address() as AddressInfo).port
  const events: PublicEgressEvent[] = []
  const proxy = await startPublicEgressProxy({
    listen: { kind: 'streams_only' },
    hostPolicy: { kind: 'any_public' },
    network: {
      kind: 'injected',
      resolveHost: publicDns,
      dial: () => connect({ host: '127.0.0.1', port: upstreamPort }),
      localAddresses: () => ['127.0.0.1'],
    },
    onEgress: event => void events.push(event),
  })
  t.after(() => proxy.close())

  const egress = resolveLabBuildEgressGrant('egress_proxy', { allowBuildEgress: true, proxy })
  const built = await plan(t, 'FROM node:24-slim\nRUN npm ci\n', egress)
  assert.equal(built.kind, 'egress_proxy')
  if (built.kind !== 'egress_proxy') return
  assert.ok(built.networkCreateArgv.includes('--internal'))
  const network = built.networkCreateArgv.at(-1) ?? ''
  const run = built.buildkitRunArgv
  assert.deepEqual(flagValues(run, '--network'), [network])
  assert.deepEqual(flagValues(run, '--user'), ['1000:1000'])
  assert.deepEqual(flagValues(run, '--cap-drop'), ['ALL'])
  assert.deepEqual(flagValues(run, '--security-opt'), [
    'no-new-privileges',
    `seccomp=${LAB_BUILDKIT_SECCOMP_PROFILE_PATH}`,
  ])
  assert.ok(flagValues(run, '--env').includes('HTTPS_PROXY=http://kovo-build-egress:3128'))
  assert.deepEqual(flagValues(built.relayRunArgv, '--network'), [network])
  assert.deepEqual(flagValues(built.relayRunArgv, '--network-alias'), ['kovo-build-egress'])
  assert.equal(built.relayBridgeSpec.egress, proxy)

  const profile = JSON.parse(readFileSync(LAB_BUILDKIT_SECCOMP_PROFILE_PATH, 'utf8')) as {
    defaultAction: string
    syscalls: Array<{ names: string[]; action: string }>
  }
  const allowed = profile.syscalls.filter(s => s.action === 'SCMP_ACT_ALLOW').flatMap(s => s.names)
  assert.equal(profile.defaultAction, 'SCMP_ACT_ERRNO')
  for (const name of ['unshare', 'mount', 'pivot_root']) assert.ok(allowed.includes(name), name)
  for (const name of ['bpf', 'ptrace', 'kexec_load', 'init_module']) {
    assert.ok(!allowed.includes(name), name)
  }
  for (const banned of [
    ['buildx', 'build', '.'],
    ['buildx', 'create', '--driver', 'docker-container'],
    ['run', '--privileged', 'img'],
    ['run', '--security-opt', 'seccomp=unconfined', 'img'],
    ['run', '--cap-add=SYS_ADMIN', 'img'],
  ]) {
    assert.throws(() => assertUnprivilegedBuildArgv(banned), /refused|buildx/, banned.join(' '))
  }

  // Live routing: the build relay (the planned build-role config, on loopback) -> stdio mux -> PublicEgressProxy.
  const planned = JSON.parse(built.relayRunArgv.at(-1) ?? '{}') as LabRelayConfig
  assert.deepEqual(planned.listeners, { role: 'build', egressPort: 3128 })
  const toRelay = new PassThrough()
  const toHost = new PassThrough()
  const relay = new LabRelay(
    { ...planned, listeners: { role: 'build', egressPort: 0 }, listenHost: '127.0.0.1' },
    { input: toRelay, output: toHost },
    async () => ({ ok: false, code: 'build_relay_never_dials' }),
  )
  const { egress: relayPort } = await relay.ready
  const bridge = new LabStdioMuxBridge({
    containerName: 'kovo-lab-build-relay-run-c58-build',
    spec: built.relayBridgeSpec,
    liveness: { heartbeatIntervalMs: 50, deadAfterMs: 4_000 },
  })
  t.after(async () => {
    await bridge.close()
    await relay.close()
  })
  const attached = await bridge.attach(
    { input: toHost, output: toRelay },
    AbortSignal.timeout(3_000),
  )
  assert.equal(attached.ok, true)

  const client: Socket = connect({ host: '127.0.0.1', port: relayPort ?? 0 })
  t.after(() => client.destroy())
  client.setEncoding('utf8')
  let received = ''
  client.on('data', (chunk: string) => (received += chunk))
  client.write(
    'CONNECT registry.example.test:443 HTTP/1.1\r\nHost: registry.example.test:443\r\n\r\n',
  )
  const deadline = Date.now() + 3_000
  const waitFor = async (needle: string) => {
    while (!received.includes(needle)) {
      if (Date.now() > deadline) assert.fail(`timed out waiting for ${JSON.stringify(needle)}`)
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }
  await waitFor('\r\n\r\n')
  assert.match(received, /^HTTP\/1\.1 200 /)
  client.write('ping-through-proxy')
  await waitFor('ping-through-proxy')
  assert.deepEqual(events, [
    {
      counter: 'lab.build.egress_allowed',
      mode: 'connect',
      host: 'registry.example.test',
      port: 443,
      pinnedAddress: '93.184.216.34',
    },
  ])
})
