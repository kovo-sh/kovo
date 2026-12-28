/**
 * Lab image builds outside and inside the seal: Kovo's own Docker client always runs with its managed config (so it
 * finds the buildx plugin Kovo installed), builder failures show Docker's real error, the engine pulls every base image
 * the Dockerfiles name before the sealed build (which reads them as named build contexts), `.kovo/lab.json`
 * `buildHosts` open hosts to the build only, and blocked hosts come back grouped by host with an outcome summary.
 * Fake engines and temp dirs only: no Docker, no network, never the real home dir.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { blockedLine, savedDigest, withEgressFakes } from './helpers/lab-egress-engine.ts'

const CLI = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = file => import(pathToFileURL(join(CLI, 'src', file)).href)
const linux = await load('runtime/linux.mjs')
const egress = await load('lab-egress.mjs')
const lab = await load('lab-boot.mjs')
const jobs = await load('setup-jobs.mjs')
const build = await load('lab-build.mjs')

const PROJECT_ID = '00000000-0000-4000-8000-0000000000b1'
const KOVO_ID = 'kovo0000b1b1'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const temp = (t, prefix) => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---- Kovo's own Docker client: one managed config on every call ----

test("linux runtime: Kovo's own docker CLI runs every command (plain docker, buildx, compose) with its managed DOCKER_CONFIG", async t => {
  const home = temp(t, 'kovo-linux-home-')
  const p = linux.linuxPaths(home)
  const config = `DOCKER_CONFIG=${p.root}`
  const calls = []
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: join(home, 'xdg') },
    log: () => {},
    sleep: async () => {},
    fs: {
      access: async path => {
        if (![p.docker, p.compose, p.buildx].includes(path))
          throw Object.assign(new Error('absent'), { code: 'ENOENT' })
      },
      readFile: async () => {
        throw Object.assign(new Error('absent'), { code: 'ENOENT' })
      },
      readdir: async () => {
        throw Object.assign(new Error('absent'), { code: 'ENOENT' })
      },
    },
    exec: async (cmd, args) => {
      calls.push([cmd, ...args])
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'dev\n')
      if (cmd === 'docker' || cmd === 'podman')
        return { code: 127, stdout: '', stderr: 'not found' }
      // Like the real CLI: Kovo's plugins live under its config dir, so `compose` exists only with that config.
      if (cmd === p.docker)
        return args[0] === 'info'
          ? ok('29.10.2\n')
          : {
              code: 1,
              stdout: '',
              stderr:
                "docker: unknown command: docker compose\n\nRun 'docker --help' for more information\n",
            }
      if (cmd === 'env' && args[0] === config && args[1] === p.docker) return ok('29.10.2\n')
      return { code: 1, stdout: '', stderr: `unexpected ${cmd}` }
    },
  }
  const found = await linux.detect(ctx)
  assert.equal(found.kind, 'ready', JSON.stringify(found))
  assert.equal(found.engine, 'kovo-rootless-docker')
  assert.deepEqual(found.dockerArgv(['buildx', 'create', '--name', 'b']), [
    'env',
    config,
    p.docker,
    'buildx',
    'create',
    '--name',
    'b',
  ])
  assert.deepEqual(found.dockerArgv(['network', 'ls']), ['env', config, p.docker, 'network', 'ls'])
  assert.deepEqual(found.composeArgv(['build', 'web']), [
    'env',
    config,
    p.docker,
    'compose',
    'build',
    'web',
  ])
  assert.deepEqual(
    calls.filter(c => c.includes(p.docker)).map(c => c.slice(0, 3)),
    calls.filter(c => c.includes(p.docker)).map(() => ['env', config, p.docker]),
    "every probe of Kovo's client ran with its config",
  )

  const vm = linux.kovoClientsReady(home, 'kovo-vm', 'unix:///run/kovo-vm.sock')
  assert.deepEqual(vm.dockerArgv(['buildx', 'version']), [
    'env',
    config,
    p.docker,
    'buildx',
    'version',
  ])
  assert.deepEqual(vm.composeArgv(['up']), ['env', config, p.docker, 'compose', 'up'])
})

// ---- Builder failures: the relevant Docker lines, and install advice only when buildx is missing ----

/** An engine that answers only what the build setup asks before the gate starts (`withEgressFakes` does the rest). */
const bareEngine = {
  kovoProject: 'kovo',
  docker: async args => assert.fail(`docker ${args.join(' ')}`),
  compose: async () => assert.fail('compose'),
}
const startBuild = engine =>
  build.startLabBuild({ now: () => 0, sleep: async () => {} }, engine, {
    project: 'kovo-lab-app-b1',
    externalServices: [],
    reach: { kind: 'locked', hosts: [] },
    fakedHosts: [],
    net: { subnet: '10.9.9.0/24', ipRange: '10.9.9.0/25', gateway: '10.9.9.1', gate: '10.9.9.254' },
    deadline: 0,
  })

test('lab build: a client without buildx is told so with the Docker lines that say it, never only "Run docker --help"', async () => {
  const calls = []
  const stderr =
    "docker: unknown command: docker buildx\n\nRun 'docker --help' for more information\n"
  const result = await startBuild(
    withEgressFakes(bareEngine, { calls, buildxVersion: { code: 1, stdout: '', stderr } }),
  )
  assert.equal(result.kind, 'failed')
  assert.match(
    result.reason,
    /no working buildx plugin \(`docker buildx version`: docker: unknown command: docker buildx\)/,
  )
  assert.match(result.reason, /install its buildx plugin/)
  assert.doesNotMatch(result.reason, /docker --help/)
  assert.deepEqual(result.logTail, ['docker: unknown command: docker buildx'])
  assert.deepEqual(
    calls.map(c => c.join(' ')),
    ['buildx version'],
    'nothing is created without buildx',
  )
})

test('lab build: a builder that fails to start with buildx installed shows every Docker line and never suggests installing buildx', async () => {
  const stderr =
    '#1 creating container buildx_buildkit_kovo-lab-app-b1-build0\nERROR: failed to bootstrap: network kovo-lab-app-b1_kovo-build not found\n'
  const result = await startBuild(
    withEgressFakes(bareEngine, { buildx: { code: 1, stdout: '', stderr } }),
  )
  assert.equal(result.kind, 'failed')
  assert.match(
    result.reason,
    /\(`docker buildx create`\): #1 creating container .* ERROR: failed to bootstrap: network .* not found\./,
  )
  assert.doesNotMatch(result.reason, /install/i)
  assert.equal(result.logTail.length, 2)
})

// ---- Base images: pulled by the engine, read by the sealed build as named contexts ----

/** A repo with a lab file, a Dockerfile, an optional `.kovo/lab.json` / `.kovo/.env`, and the normalized model. */
function fixture(t, { dockerfile, args = {}, manifest = null, env = null, contexts = undefined }) {
  const user = temp(t, 'kovo-lab-pull-')
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  writeFileSync(join(repo, 'Dockerfile'), dockerfile)
  if (manifest !== null) writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  if (env !== null) writeFileSync(join(repo, '.kovo', '.env'), env)
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: {
      web: {
        build: {
          context: repo,
          dockerfile: 'Dockerfile',
          args,
          ...(contexts ? { additional_contexts: contexts } : {}),
        },
        expose: ['3000'],
        networks: { default: null },
      },
    },
    networks: { default: { name: `${project}_default` } },
  }
  return { repo, home: join(user, '.kovo-home'), project, model }
}

/** A fake engine for a lab whose app answers 200; records every call and the stdin of each compose call. */
function engineFor(f, { build: buildResult = ok() } = {}) {
  const calls = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      calls.push({ args: ['compose', ...args], input: options?.input?.toString() ?? null })
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'build') return buildResult
      if (rest[0] === 'up') return ok()
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      if (rest[0] === 'logs') return ok('web log\n')
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async args => {
      calls.push({ args: ['docker', ...args], input: null })
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter')) return ok('')
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec', 'volume', 'info'].includes(args[0])) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine, calls }
}

const boot = (f, engine) =>
  lab.labBoot(
    {
      cwd: f.repo,
      now: () => 0,
      sleep: async () => {},
      runner: async () => assert.fail('a plain folder never runs git'),
    },
    {
      repo: f.repo,
      labSource: async () => ({ kind: 'host', path: f.repo }),
      composeFile: lab.LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      engine,
      rpc: async name =>
        name === 'createProject'
          ? { id: PROJECT_ID }
          : name === 'registerLabVendorRoutes'
            ? { hosts: [] }
            : name === 'workspaceData'
              ? { projects: [] }
              : assert.fail(name),
      home: f.home,
      enableLocalLab: async () => assert.fail('consent already given'),
      onProgress: () => {},
      knownProjectId: null,
    },
  )

const MULTI_STAGE = [
  '# syntax=docker/dockerfile:1',
  '# escape=\\',
  'ARG DOTNET=8.0',
  'ARG TOOLS_TAG',
  'FROM mcr.microsoft.com/dotnet/sdk:${DOTNET} AS build',
  'WORKDIR /src',
  '# a comment between instructions',
  'COPY --from=ghcr.io/example/tools:${TOOLS_TAG:-1.2} /bin/tool /usr/bin/tool',
  'RUN --mount=type=cache,target=/root/.nuget \\',
  '    --mount=type=bind,from=busybox:1.36,source=/bin,target=/bb \\',
  '    dotnet restore',
  'RUN <<EOF',
  'FROM attacker.example/never-pulled:1',
  'EOF',
  'FROM build AS publish',
  'RUN dotnet publish -o /app',
  'FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET}',
  'COPY --from=publish /app /app',
  'COPY --from=0 /src /src',
  'FROM scratch AS empty',
  'FROM library/ubuntu:latest',
  '',
].join('\n')

test('boot: the engine pulls every base image of a multi-stage Dockerfile (FROM, COPY --from, RUN --mount from) before the sealed build reads them as named contexts', async t => {
  const f = fixture(t, { dockerfile: MULTI_STAGE, args: { DOTNET: '9.0' } })
  const { engine, calls } = engineFor(f)
  const gateCalls = []
  const result = await boot(f, withEgressFakes(engine, { calls: gateCalls }))
  assert.equal(result.kind, 'ready', JSON.stringify(result))

  const pulls = gateCalls.filter(c => c[0] === 'pull').map(c => c[1])
  // Compose build.args win over ARG defaults; stage names, stage indexes, scratch and heredoc bodies pull nothing.
  assert.deepEqual(pulls, [
    'busybox:1.36',
    'ghcr.io/example/tools:1.2',
    'library/ubuntu:latest',
    'mcr.microsoft.com/dotnet/aspnet:9.0',
    'mcr.microsoft.com/dotnet/sdk:9.0',
  ])
  assert.deepEqual(result.baseImageRegistries, ['docker.io', 'ghcr.io', 'mcr.microsoft.com'])
  assert.deepEqual(
    jobs.labData({ ...result, hostPorts: { kind: 'ports', ports: [] } }).baseImageRegistries,
    result.baseImageRegistries,
  )
  const firstPull = gateCalls.findIndex(c => c[0] === 'pull')
  assert.ok(
    firstPull < gateCalls.findIndex(c => c[0] === 'buildx' && c[1] === 'create'),
    'pulled before the sealed builder exists',
  )

  const built = calls.find(c => c.args[0] === 'compose' && c.args.includes('build'))
  assert.deepEqual(
    built.args.slice(
      built.args.indexOf('-f', built.args.indexOf('-f') + 1),
      built.args.indexOf('build') + 1,
    ),
    ['-f', '-', 'build'],
  )
  const contexts = JSON.parse(built.input).services.web.build.additional_contexts
  const layout = (i, ref) => `oci-layout://lab-images/${f.project}/${i}@${savedDigest(ref)}`
  // Keyed as BuildKit looks named contexts up: the image's short name, `:latest` dropped.
  assert.deepEqual(contexts, {
    'busybox:1.36': layout(0, 'busybox:1.36'),
    'ghcr.io/example/tools:1.2': layout(1, 'ghcr.io/example/tools:1.2'),
    ubuntu: layout(2, 'library/ubuntu:latest'),
    'mcr.microsoft.com/dotnet/aspnet:9.0': layout(3, 'mcr.microsoft.com/dotnet/aspnet:9.0'),
    'mcr.microsoft.com/dotnet/sdk:9.0': layout(4, 'mcr.microsoft.com/dotnet/sdk:9.0'),
  })
  assert.ok(
    gateCalls.some(
      c =>
        c[0] === 'save' &&
        c[2] === join(f.home, 'lab-images', f.project, '0.tar') &&
        c[3] === 'busybox:1.36',
    ),
  )
  assert.equal(
    existsSync(join(f.home, 'lab-images', f.project)),
    false,
    'the layouts are removed after the builds',
  )
})

test('boot: a named context the lab file gives is not pulled, unless it names an image (docker-image://), which Kovo pulls and replaces', async t => {
  const dockerfile = 'FROM base AS one\nFROM deps\nCOPY --from=one / /\n'
  const f = fixture(t, {
    dockerfile,
    contexts: { base: 'docker-image://alpine:3.20', deps: 'DEPS' },
  })
  f.model.services.web.build.additional_contexts.deps = join(f.repo, 'deps')
  const { engine, calls } = engineFor(f)
  const gateCalls = []
  const result = await boot(f, withEgressFakes(engine, { calls: gateCalls }))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(
    gateCalls.filter(c => c[0] === 'pull').map(c => c[1]),
    ['alpine:3.20'],
  )
  const built = calls.find(c => c.args[0] === 'compose' && c.args.includes('build'))
  assert.deepEqual(Object.keys(JSON.parse(built.input).services.web.build.additional_contexts), [
    'base',
  ])
})

test('boot: a base image reference using a build arg whose value comes from .kovo/.env is refused before anything is pulled', async t => {
  const value = 'registry.internal.example/team/base:7'
  const f = fixture(t, {
    dockerfile: 'ARG BASE\nFROM ${BASE}\n',
    args: { BASE: value },
    env: `PRIVATE_BASE=${value}\n`,
  })
  const { engine, calls } = engineFor(f)
  const result = await boot(f, withEgressFakes(engine))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(
    result.hint,
    /web's Dockerfile line 2: the image reference uses the build arg BASE, whose value comes from \.kovo\/\.env/,
  )
  assert.doesNotMatch(
    result.hint,
    /registry\.internal\.example/,
    'the secret value never reaches the result',
  )
  assert.ok(!calls.some(c => ['pull', 'build'].includes(c.args[1])), 'nothing pulled or built')
})

test('boot: the same reference from a non-secret build arg or the Dockerfile text is pulled', async t => {
  const f = fixture(t, {
    dockerfile: 'ARG BASE=node:22-slim\nFROM ${BASE}\n',
    env: 'STRIPE_KEY=sk_test_1\n',
  })
  const gateCalls = []
  assert.equal(
    (await boot(f, withEgressFakes(engineFor(f).engine, { calls: gateCalls }))).kind,
    'ready',
  )
  assert.deepEqual(
    gateCalls.filter(c => c[0] === 'pull').map(c => c[1]),
    ['node:22-slim'],
  )
})

test('boot: a base image reference with no value is refused with its Dockerfile line, never guessed', async t => {
  const f = fixture(t, { dockerfile: 'FROM node:22\nFROM node:${NODE_VERSION}\n' })
  const { engine } = engineFor(f)
  const result = await boot(f, withEgressFakes(engine))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.match(
    result.hint,
    /web's Dockerfile line 2: the image reference node:\$\{NODE_VERSION\} uses NODE_VERSION, which has no value/,
  )
})

test('boot: a base image the engine cannot pull fails the build with the pull output, before any sealed build starts', async t => {
  const f = fixture(t, { dockerfile: 'FROM mcr.microsoft.com/dotnet/aspnet:404\n' })
  const { engine } = engineFor(f)
  const gateCalls = []
  const pull = () => ({
    code: 1,
    stdout: '',
    stderr: 'Error response from daemon: manifest unknown\n',
  })
  const result = await boot(f, withEgressFakes(engine, { calls: gateCalls, pull }))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'build')
  assert.match(
    result.hint,
    /could not pull the base image mcr\.microsoft\.com\/dotnet\/aspnet:404 .*manifest unknown/,
  )
  assert.deepEqual(result.services, [
    {
      name: 'base images',
      healthy: false,
      logTail: ['Error response from daemon: manifest unknown'],
    },
  ])
  assert.ok(!gateCalls.some(c => c[0] === 'buildx'), 'no builder')
})

test('build gate: registry hosts that only served base images are gone; package registries and Docker Hub (syntax frontends) stay', async t => {
  const f = fixture(t, { dockerfile: 'FROM node:22\n' })
  const gateCalls = []
  assert.equal(
    (await boot(f, withEgressFakes(engineFor(f).engine, { calls: gateCalls }))).kind,
    'ready',
  )
  const run = gateCalls.find(c => c[0] === 'run' && c.includes('-d'))
  const config = JSON.parse(run[run.indexOf('-e') + 1].replace(/^KOVO_EGRESS_GATE=/, ''))
  for (const gone of ['ghcr.io', 'pkg-containers.githubusercontent.com'])
    assert.ok(!config.allow.includes(gone), `build no longer allows ${gone}`)
  for (const kept of [
    'registry.npmjs.org',
    'pypi.org',
    'api.nuget.org',
    'repo1.maven.org',
    'proxy.golang.org',
    'deb.debian.org',
    'registry-1.docker.io',
  ])
    assert.ok(config.allow.includes(kept), `build allows ${kept}`)
})

// ---- buildHosts: the build only ----

test('boot: .kovo/lab.json buildHosts are allowed while images build and never at runtime', async t => {
  const f = fixture(t, {
    dockerfile: 'FROM node:22\n',
    manifest: { buildHosts: ['Downloads.Example.com'] },
  })
  const { engine, calls } = engineFor(f)
  const gateCalls = []
  const result = await boot(f, withEgressFakes(engine, { calls: gateCalls }))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  const run = gateCalls.find(c => c[0] === 'run' && c.includes('-d'))
  const buildConfig = JSON.parse(run[run.indexOf('-e') + 1].replace(/^KOVO_EGRESS_GATE=/, ''))
  assert.ok(buildConfig.allow.includes('downloads.example.com'))
  assert.ok(buildConfig.resolve.includes('downloads.example.com'))
  const up = calls.find(c => c.args.includes('up'))
  const runtime = JSON.parse(
    up.input.replaceAll('!reset []', '"RESET"').replace(/!override (\[[^\]]*\])/g, '$1'),
  )
  const runtimeConfig = JSON.parse(
    runtime.services['kovo-egress'].environment.KOVO_EGRESS_GATE.replaceAll('$$', '$'),
  )
  assert.equal(runtimeConfig.phase, 'runtime')
  assert.ok(!runtimeConfig.allow.includes('downloads.example.com'))
  assert.ok(!runtimeConfig.resolve.includes('downloads.example.com'))
  assert.deepEqual(result.externalServices, [], 'a build host is not an external service')
})

test('boot: a buildHosts entry that is not a bare host name is refused before anything runs', async t => {
  const f = fixture(t, {
    dockerfile: 'FROM node:22\n',
    manifest: { buildHosts: ['https://downloads.example.com/x'] },
  })
  const engine = {
    kovoProject: 'kovo',
    docker: async a => assert.fail(a.join(' ')),
    compose: async a => assert.fail(a.join(' ')),
  }
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed')
  assert.match(result.hint, /buildHosts\[0\] must be a bare host name/)
})

// ---- Blocked hosts: one entry per host, and what they mean for the boot ----

const attempts = [
  { host: 'cdn.tracker.example', phase: 'build', via: 'proxy' },
  { host: 'api.vendor.example', phase: 'build', via: 'dns' },
  { host: 'cdn.tracker.example', phase: 'build', via: 'proxy' },
  { host: 'api.vendor.example', phase: 'runtime', via: 'tls' },
  { host: 'files.example.org', phase: 'runtime', via: 'http' },
]

test('groupBlockedHosts: one entry per host with its count, phases and entrances; a ready boot lists them by name', () => {
  assert.deepEqual(egress.groupBlockedHosts(attempts, 'ready'), [
    { host: 'api.vendor.example', count: 2, phases: ['build', 'runtime'], via: ['dns', 'tls'] },
    { host: 'cdn.tracker.example', count: 2, phases: ['build'], via: ['proxy'] },
    { host: 'files.example.org', count: 1, phases: ['runtime'], via: ['http'] },
  ])
})

test('groupBlockedHosts: a failed boot lists hosts by their last attempt, latest first', () => {
  assert.deepEqual(
    egress.groupBlockedHosts(attempts, 'failed').map(h => h.host),
    ['files.example.org', 'api.vendor.example', 'cdn.tracker.example'],
  )
})

test('blockedHostsSummary: says the hosts did not stop a ready boot, says one may be why a failed one failed, and is null with none', () => {
  const hosts = egress.groupBlockedHosts(attempts, 'failed')
  const failed = egress.blockedHostsSummary(hosts, { kind: 'failed', stage: 'build' })
  assert.match(
    failed,
    /^The boot failed at its build stage, and Kovo's egress gate had blocked files\.example\.org, api\.vendor\.example, cdn\.tracker\.example \(latest attempt first\)\. One of them may be why/,
  )
  assert.match(failed, /`buildHosts`.*`externalServices`/)
  const ready = egress.blockedHostsSummary(egress.groupBlockedHosts(attempts, 'ready'), {
    kind: 'ready',
  })
  assert.match(
    ready,
    /^Kovo's egress gate blocked api\.vendor\.example, cdn\.tracker\.example, files\.example\.org without stopping the boot: the lab is ready\./,
  )
  assert.doesNotMatch(ready, /may be why/)
  assert.equal(egress.blockedHostsSummary([], { kind: 'ready' }), null)
})

test('boot: the ready envelope carries grouped blocked hosts of both phases and their summary', async t => {
  const f = fixture(t, { dockerfile: 'FROM node:22\n' })
  const result = await boot(
    f,
    withEgressFakes(engineFor(f).engine, {
      buildLog:
        blockedLine('build', 'telemetry.example') +
        blockedLine('build', 'telemetry.example', 'dns'),
      runtimeLog: blockedLine('runtime', 'telemetry.example', 'tls'),
    }),
  )
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  const data = jobs.labData({ ...result, hostPorts: { kind: 'ports', ports: [] } })
  assert.deepEqual(data.blockedHosts, [
    {
      host: 'telemetry.example',
      count: 3,
      phases: ['build', 'runtime'],
      via: ['dns', 'proxy', 'tls'],
    },
  ])
  assert.match(data.blockedSummary, /blocked telemetry\.example without stopping the boot/)
})
