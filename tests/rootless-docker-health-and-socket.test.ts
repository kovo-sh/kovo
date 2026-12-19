/**
 * Rootless Docker: the docker-proxy sidecar must mount the active engine socket (`KOVO_DOCKER_SOCK`, resolved by
 * `kovo up`), and a proxy that answers HTTP 503 (missing rootful socket) must surface as `degraded` server health
 * and a failing `kovo doctor`, never a false-healthy pass. Hermetic: a loopback HTTP server stands in for
 * docker-socket-proxy and the docker CLI is an injected runner.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { withEnv } from './helpers/with-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_DIR = join(ROOT, 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const { resolveDockerSocket } = await load('src/docker-socket.mjs')

const ROOTLESS_SOCK = '/run/user/1000/docker.sock'
const SOCK_MOUNT = '- ${KOVO_DOCKER_SOCK:-/var/run/docker.sock}:/var/run/docker.sock:ro'

type RunnerResult = { code: number; stdout?: string; stderr?: string }
type RunnerCall = { args: string[]; env: Record<string, string> | undefined }

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** docker CLI double: routes on the subcommand (after `compose <global flags>` for compose calls). */
function fakeDocker(route: (sub: string[]) => RunnerResult | undefined) {
  const calls: RunnerCall[] = []
  const runner = async (
    _command: string,
    args: string[],
    options: { env?: Record<string, string> } = {},
  ) => {
    calls.push({ args, env: options.env })
    let sub = args
    if (args[0] === 'compose') {
      const fileFlags = new Set(['--project-name', '--project-directory', '-f'])
      let i = 1
      while (fileFlags.has(args[i]!)) i += 2
      sub = args.slice(i)
    }
    return { stdout: '', stderr: '', ...(route(sub) ?? { code: 0 }) }
  }
  return { runner, calls }
}

const securityOptions = (rootless: boolean) =>
  JSON.stringify([
    'name=seccomp,profile=builtin',
    ...(rootless ? ['name=rootless'] : []),
    'name=cgroupns',
  ])

/** A healthy local engine for `kovo up` / `kovo doctor` preflights. */
function engineRoute(rootless: boolean) {
  return (sub: string[]): RunnerResult | undefined => {
    if (sub[0] === 'version')
      return {
        code: 0,
        stdout: JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }),
      }
    if (sub[0] === 'info' && sub.includes('{{json .SecurityOptions}}'))
      return { code: 0, stdout: securityOptions(rootless) }
    if (sub[0] === 'info') return { code: 0, stdout: '27.3.1\n' }
    if (sub[0] === 'compose' && sub[1] === 'version') return { code: 0, stdout: 'v2.30.0\n' }
    if (sub[0] === 'context') return { code: 1, stderr: 'no context' }
    if (sub[0] === 'image') return { code: 0, stdout: 'sha256:abc\n' }
    return undefined
  }
}

async function cli(argv: string[], overrides: Record<string, unknown>) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: {},
    homedir: join(tmpdir(), 'kovo-rootless-nonexistent-home'),
    readTextFile: (path: string) => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    sleep: async () => {},
    pollMs: 1,
    platform: 'linux',
    nodeVersion: '24.1.0',
    ...overrides,
    stdout: (s: string) => {
      stdout += s
    },
    stderr: (s: string) => {
      stderr += s
    },
  })
  return { code, stdout, stderr }
}

/** Loopback docker-socket-proxy double answering `/_ping` with `status`. */
async function mockProxy(t: TestContext, status: number) {
  const pings: string[] = []
  const proxy = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    pings.push(String(req.url))
    res
      .writeHead(status, { 'content-type': 'text/plain' })
      .end(status === 200 ? 'OK' : '<html>503 Service Unavailable</html>')
  })
  return { endpoint: `tcp://127.0.0.1:${proxy.port}`, pings, close: () => proxy.close() }
}

/** The real production local server (scripts/serve.ts) with `DOCKER_HOST` pointed at `dockerHost`. */
async function kovoServer(t: TestContext, dockerHost: string) {
  const directory = tempDir(t, 'kovo-rootless-serve-')
  const { local, origin } = await withEnv({ DOCKER_HOST: dockerHost }, () =>
    listenOnFreePort(port =>
      createKovoLocalServer({ app: { fetch: () => new Response('app') }, directory, port }),
    ),
  )
  t.after(async () => {
    local.server.closeAllConnections()
    await new Promise<void>(done => local.server.close(() => done()))
  })
  return origin
}

async function health(origin: string) {
  const res = await fetch(`${origin}/health`)
  return { status: res.status, body: (await res.json()) as any }
}

test('server /health is degraded (503) when docker-proxy answers 503, ok when it answers 200', async t => {
  const failing = await mockProxy(t, 503)
  const degraded = await health(await kovoServer(t, failing.endpoint))
  assert.equal(degraded.status, 503)
  assert.equal(degraded.body.status, 'degraded')
  assert.notEqual(degraded.body.status, 'ok')
  assert.deepEqual(degraded.body.checks.docker, {
    kind: 'http_error',
    endpoint: failing.endpoint,
    httpStatus: 503,
  })
  assert.deepEqual(failing.pings, ['/_ping'])

  const working = await mockProxy(t, 200)
  const ok = await health(await kovoServer(t, working.endpoint))
  assert.equal(ok.status, 200)
  assert.equal(ok.body.status, 'ok')
  assert.equal(ok.body.checks.docker.kind, 'reachable')
})

test('server /health is degraded when docker-proxy is unreachable', async t => {
  const gone = await mockProxy(t, 200)
  await gone.close()
  const res = await health(await kovoServer(t, gone.endpoint))
  assert.equal(res.status, 503)
  assert.equal(res.body.status, 'degraded')
  assert.equal(res.body.checks.docker.kind, 'unreachable')
})

test('kovo doctor FAILS against a degraded server with a rootless-socket diagnostic', async t => {
  const runtimeDir = tempDir(t, 'kovo-rootless-xdg-')
  const env = { XDG_RUNTIME_DIR: runtimeDir }
  const { runner } = fakeDocker(engineRoute(false))
  const dir = join(tempDir(t, 'kovo-rootless-home-'), 'stack')

  const failing = await mockProxy(t, 503)
  const bad = await cli(
    ['doctor', '--dir', dir, '--url', await kovoServer(t, failing.endpoint), '--json'],
    { env, runner },
  )
  assert.equal(bad.code, 1, bad.stdout)
  const report = JSON.parse(bad.stdout)
  assert.equal(report.ok, false)
  const row = report.checks.find((c: { id: string }) => c.id === 'health')
  assert.equal(row.status, 'FAIL')
  assert.equal(row.required, true)
  assert.match(row.detail, /503 degraded: docker engine tcp:\/\/127\.0\.0\.1:\d+ -> HTTP 503/)
  assert.match(row.hint, /rootless/)
  assert.match(row.hint, /DOCKER_HOST/)
  assert.match(row.hint, /KOVO_DOCKER_SOCK/)
  assert.match(row.hint, /docker-proxy mounts \/var\/run\/docker\.sock \(resolved from default/)

  // Negative control: the same doctor passes when the proxy answers.
  const working = await mockProxy(t, 200)
  const good = await cli(
    ['doctor', '--dir', dir, '--url', await kovoServer(t, working.endpoint), '--json'],
    { env, runner },
  )
  const goodReport = JSON.parse(good.stdout)
  assert.equal(goodReport.checks.find((c: { id: string }) => c.id === 'health').status, 'PASS')
})

test('kovo doctor treats a 200 response whose body says degraded as failing', async t => {
  const { runner } = fakeDocker(engineRoute(false))
  const request = async () => ({
    status: 200,
    headers: {},
    text: JSON.stringify({
      status: 'degraded',
      checks: {
        docker: { kind: 'unreachable', endpoint: 'tcp://docker-proxy:2375', error: 'ECONNREFUSED' },
      },
    }),
  })
  const dir = join(tempDir(t, 'kovo-rootless-home-'), 'stack')
  const r = await cli(['doctor', '--dir', dir, '--url', 'http://127.0.0.1:9', '--json'], {
    runner,
    request,
  })
  assert.equal(r.code, 1)
  const row = JSON.parse(r.stdout).checks.find((c: { id: string }) => c.id === 'health')
  assert.equal(row.status, 'FAIL')
  assert.match(row.detail, /unreachable \(ECONNREFUSED\)/)
})

test('resolveDockerSocket: DOCKER_HOST unix socket of a rootless engine', async () => {
  const { runner } = fakeDocker(engineRoute(true))
  const ctx = { env: { DOCKER_HOST: `unix://${ROOTLESS_SOCK}` }, runner }
  assert.deepEqual(await resolveDockerSocket(ctx, {}), {
    path: ROOTLESS_SOCK,
    source: 'docker-endpoint',
  })
})

test('resolveDockerSocket: docker context endpoint of a rootless engine', async () => {
  const { runner } = fakeDocker(sub => {
    if (sub[0] === 'context') return { code: 0, stdout: `unix://${ROOTLESS_SOCK}\n` }
    return engineRoute(true)(sub)
  })
  assert.deepEqual(await resolveDockerSocket({ env: {}, runner }, {}), {
    path: ROOTLESS_SOCK,
    source: 'docker-endpoint',
  })
})

test('resolveDockerSocket: a rootful engine behind a forwarded socket (Docker Desktop) keeps /var/run/docker.sock', async () => {
  const { runner } = fakeDocker(engineRoute(false))
  const ctx = { env: { DOCKER_HOST: 'unix:///home/u/.docker/desktop/docker.sock' }, runner }
  assert.deepEqual(await resolveDockerSocket(ctx, {}), {
    path: '/var/run/docker.sock',
    source: 'rootful-engine',
  })
})

test('resolveDockerSocket: $XDG_RUNTIME_DIR/docker.sock when no Unix engine endpoint resolves', async t => {
  const runtimeDir = tempDir(t, 'kovo-rootless-xdg-')
  writeFileSync(join(runtimeDir, 'docker.sock'), '')
  const { runner } = fakeDocker(engineRoute(true))
  const resolved = await resolveDockerSocket({ env: { XDG_RUNTIME_DIR: runtimeDir }, runner }, {})
  assert.deepEqual(resolved, { path: join(runtimeDir, 'docker.sock'), source: 'xdg-runtime-dir' })
})

test('resolveDockerSocket: explicit KOVO_DOCKER_SOCK (env, then stack .env) wins; invalid paths are refused', async () => {
  const { runner, calls } = fakeDocker(engineRoute(true))
  const env = { KOVO_DOCKER_SOCK: '/srv/docker.sock', DOCKER_HOST: `unix://${ROOTLESS_SOCK}` }
  assert.deepEqual(
    await resolveDockerSocket({ env, runner }, { KOVO_DOCKER_SOCK: '/other.sock' }),
    {
      path: '/srv/docker.sock',
      source: 'KOVO_DOCKER_SOCK',
    },
  )
  assert.deepEqual(
    await resolveDockerSocket(
      { env: { DOCKER_HOST: `unix://${ROOTLESS_SOCK}` }, runner },
      { KOVO_DOCKER_SOCK: '/other.sock' },
    ),
    {
      path: '/other.sock',
      source: 'KOVO_DOCKER_SOCK',
    },
  )
  assert.equal(calls.length, 0, 'an explicit socket never queries the engine')
  await assert.rejects(
    resolveDockerSocket({ env: { KOVO_DOCKER_SOCK: 'relative/docker.sock' }, runner }, {}),
    { name: 'CliError' },
  )
  await assert.rejects(resolveDockerSocket({ env: { KOVO_DOCKER_SOCK: '/a:/b' }, runner }, {}), {
    name: 'CliError',
  })
})

test('resolveDockerSocket: defaults to /var/run/docker.sock', async t => {
  const { runner } = fakeDocker(engineRoute(false))
  const resolved = await resolveDockerSocket(
    { env: { XDG_RUNTIME_DIR: tempDir(t, 'kovo-rootless-xdg-') }, runner },
    {},
  )
  assert.deepEqual(resolved, { path: '/var/run/docker.sock', source: 'default' })
  const tcp = await resolveDockerSocket(
    {
      env: {
        DOCKER_HOST: 'tcp://10.0.0.5:2375',
        XDG_RUNTIME_DIR: tempDir(t, 'kovo-rootless-xdg-'),
      },
      runner,
    },
    {},
  )
  assert.deepEqual(tcp, { path: '/var/run/docker.sock', source: 'default' })
})

test('kovo up exports the rootless socket to docker compose as KOVO_DOCKER_SOCK', async t => {
  const { runner, calls } = fakeDocker(engineRoute(true))
  const dir = join(tempDir(t, 'kovo-rootless-up-'), 'stack')
  const r = await cli(['up', '--dir', dir, '--no-wait'], {
    env: { DOCKER_HOST: `unix://${ROOTLESS_SOCK}` },
    runner,
  })
  assert.equal(r.code, 0, r.stderr)
  const upCall = calls.find(c => c.args[0] === 'compose' && c.args.includes('up'))
  assert.ok(upCall, 'docker compose up ran')
  assert.equal(upCall.env?.KOVO_DOCKER_SOCK, ROOTLESS_SOCK)
  assert.match(r.stderr, /docker-proxy socket \/run\/user\/1000\/docker\.sock via docker-endpoint/)
})

test('both compose files mount ${KOVO_DOCKER_SOCK:-/var/run/docker.sock} read-only on docker-proxy only', () => {
  for (const rel of ['docker-compose.yml', 'packages/cli/assets/docker-compose.yml']) {
    const compose = readFileSync(join(ROOT, rel), 'utf8')
    const lines = compose.split('\n').filter(l => !l.trimStart().startsWith('#'))
    assert.deepEqual(
      lines.filter(l => l.includes('docker.sock')).map(l => l.trim()),
      [SOCK_MOUNT],
      rel,
    )
    const proxyBlock = compose.slice(
      compose.indexOf('  docker-proxy:'),
      compose.indexOf('\n  kovo:'),
    )
    assert.ok(proxyBlock.includes(SOCK_MOUNT), `${rel}: the socket mount belongs to docker-proxy`)
  }
})

const DEGRADED_BODY = JSON.stringify({
  status: 'degraded',
  checks: { docker: { kind: 'http_error', endpoint: 'tcp://docker-proxy:2375', httpStatus: 503 } },
})

/** A running stack whose docker-proxy container mounted `mountedSock` (read back via injected `docker inspect`). */
function runningProxyRoute(mountedSock: string) {
  const engine = engineRoute(true)
  return (sub: string[]): RunnerResult | undefined => {
    if (sub[0] === 'version' && sub[1] === '--short') return { code: 0, stdout: 'v2.30.0\n' }
    if (sub[0] === 'ps') return { code: 0, stdout: 'c0ffee\n' }
    if (sub[0] === 'inspect')
      return {
        code: 0,
        stdout: JSON.stringify([
          { Mounts: [{ Source: mountedSock, Destination: '/var/run/docker.sock' }] },
        ]),
      }
    return engine(sub)
  }
}

function stackDir(t: TestContext): string {
  const dir = tempDir(t, 'kovo-rootless-stack-')
  writeFileSync(join(dir, 'docker-compose.yml'), 'services: {}\n')
  return dir
}

test('kovo doctor names BOTH the stale mounted socket and the detected live socket, with a copyable kovo command', async t => {
  const dir = stackDir(t)
  const env = { DOCKER_HOST: `unix://${ROOTLESS_SOCK}` }
  const request = async () => ({ status: 503, headers: {}, text: DEGRADED_BODY })
  const doctor = (mounted: string, json: boolean) =>
    cli(['doctor', '--dir', dir, '--url', 'http://127.0.0.1:9', ...(json ? ['--json'] : [])], {
      env,
      runner: fakeDocker(runningProxyRoute(mounted)).runner,
      request,
    })

  const stale = await doctor('/var/run/docker.sock', true)
  assert.equal(stale.code, 1)
  const row = JSON.parse(stale.stdout).checks.find((c: { id: string }) => c.id === 'health')
  assert.equal(row.status, 'FAIL')
  assert.match(
    row.hint,
    /Stale socket mount: the running docker-proxy mounts \/var\/run\/docker\.sock,/,
  )
  assert.match(
    row.hint,
    /detected live engine socket is \/run\/user\/1000\/docker\.sock \(resolved from docker-endpoint/,
  )
  assert.deepEqual(
    row.remediation.map((r: { command: string }) => r.command),
    [`kovo up --dir ${dir}`],
  )
  assert.ok(row.hint.endsWith(`Then run: kovo up --dir ${dir}`), row.hint)

  const text = await doctor('/var/run/docker.sock', false)
  assert.equal(text.code, 1)
  assert.ok(text.stdout.includes(`  run: kovo up --dir ${dir}\n`), text.stdout)

  // Negative control: a proxy already mounting the detected socket is not reported as stale.
  const current = await doctor(ROOTLESS_SOCK, true)
  const currentRow = JSON.parse(current.stdout).checks.find(
    (c: { id: string }) => c.id === 'health',
  )
  assert.equal(currentRow.status, 'FAIL')
  assert.doesNotMatch(currentRow.hint, /Stale/)
  assert.match(
    currentRow.hint,
    /running docker-proxy mounts \/run\/user\/1000\/docker\.sock .*matching the detected socket/,
  )
})

test('kovo doctor remediation command is plain `kovo up` without --dir and quotes unsafe --dir paths', async t => {
  const request = async () => ({ status: 503, headers: {}, text: DEGRADED_BODY })
  const { runner } = fakeDocker(engineRoute(false))
  const plain = await cli(['doctor', '--url', 'http://127.0.0.1:9', '--json'], { runner, request })
  const plainRow = JSON.parse(plain.stdout).checks.find((c: { id: string }) => c.id === 'health')
  assert.deepEqual(plainRow.remediation, [
    { title: 'Re-detect the Docker engine socket and recreate docker-proxy', command: 'kovo up' },
  ])

  const spaced = join(tempDir(t, 'kovo-rootless-home-'), "my stack's dir")
  const quoted = await cli(['doctor', '--dir', spaced, '--url', 'http://127.0.0.1:9', '--json'], {
    runner,
    request,
  })
  const quotedRow = JSON.parse(quoted.stdout).checks.find((c: { id: string }) => c.id === 'health')
  assert.equal(quotedRow.remediation[0].command, `kovo up --dir '${spaced.replace("'", "'\\''")}'`)
})

test('kovo up retries transient startup failures but exits 1 at the first definite degraded /health', async t => {
  const { runner, calls } = fakeDocker(engineRoute(true))
  const dir = join(tempDir(t, 'kovo-rootless-up-'), 'stack')
  const answers: Array<() => { status: number; headers: object; text: string }> = [
    () => {
      throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })
    },
    () => ({ status: 502, headers: {}, text: 'Bad Gateway' }),
    () => ({ status: 503, headers: {}, text: DEGRADED_BODY }),
    () => ({ status: 200, headers: {}, text: JSON.stringify({ status: 'ok' }) }),
  ]
  const healthUrls: string[] = []
  const request = async (url: string) => {
    assert.match(url, /\/health$/)
    healthUrls.push(url)
    return answers[healthUrls.length - 1]!()
  }
  const r = await cli(['up', '--dir', dir, '--timeout', '3600'], {
    env: { DOCKER_HOST: `unix://${ROOTLESS_SOCK}` },
    runner,
    request,
  })
  assert.equal(r.code, 1, r.stderr)
  assert.equal(healthUrls.length, 3, 'stops at the first degraded answer, not the timeout')
  assert.match(
    r.stderr,
    /Docker engine is unavailable \(503 degraded: docker engine tcp:\/\/docker-proxy:2375 -> HTTP 503\)/,
  )
  assert.match(
    r.stderr,
    /hint: .*rootless.*docker-proxy mounts \/run\/user\/1000\/docker\.sock \(resolved from docker-endpoint\)/,
  )
  assert.ok(r.stderr.includes(`Then run: kovo up --dir ${dir}`), r.stderr)
  assert.ok(
    !calls.some(c => c.args.includes('exec')),
    'no session/pairing attempt on a degraded stack',
  )
})
