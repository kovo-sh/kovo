/**
 * `@kovo-sh/cli` lab boot / down (hermetic): the host CLI validates, boots, connects, probes and registers the
 * agent-written lab against a fake sandbox engine and a fake RPC, so no Docker, WSL, server or network is touched.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_COLD_BOOT_DISCOVERY_MAX_MS,
  ORIGIN_RECOVERY_PROBE_BUDGETS,
  resolveOriginRestartGraceMs,
} from '../src/server/run-safety-budgets.ts'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_SRC = join(ROOT, 'packages', 'cli', 'src')
const lab: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot.mjs')).href)
const copy: any = await import(pathToFileURL(join(PKG_SRC, 'lab-repo-copy.mjs')).href)
const wire: any = await import(pathToFileURL(join(PKG_SRC, 'wire.mjs')).href)
const windows: any = await import(pathToFileURL(join(PKG_SRC, 'runtime', 'windows.mjs')).href)

const PROJECT_ID = '00000000-0000-4000-8000-000000000001'
const KOVO_ID = 'kovo0000c0ffee'
const DISTRO_ROOT = '/var/lib/kovo/apps/shop-0123abcd'

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const fail = (stderr: string): Res => ({ code: 1, stdout: '', stderr })

function fixture(t: test.TestContext) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-boot-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  const home = join(user, '.kovo')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(repo, 'src'))
  mkdirSync(join(repo, 'node_modules', 'dep'), { recursive: true })
  writeFileSync(
    join(repo, '.kovo', 'lab.compose.yml'),
    'services:\n  web:\n    build: ..\n    ports:\n      - "127.0.0.1:3000:3000"\n',
  )
  writeFileSync(join(repo, 'src', 'app.js'), 'console.log(1)\n')
  writeFileSync(join(repo, 'node_modules', 'dep', 'index.js'), 'module.exports = 1\n')
  return { user, repo, home, project: lab.labProjectName(repo) }
}

function labModel(root: string, project: string, web: Record<string, unknown> = {}) {
  return {
    name: project,
    services: {
      web: {
        build: { context: root, dockerfile: 'Dockerfile' },
        ports: [
          {
            mode: 'ingress',
            host_ip: '127.0.0.1',
            target: 3000,
            published: '3000',
            protocol: 'tcp',
          },
        ],
        networks: { default: null },
        ...web,
      },
      db: {
        image: 'postgres:16',
        networks: { default: null },
        volumes: [{ type: 'volume', source: 'pg', target: '/var/lib/postgresql/data' }],
      },
    },
    networks: { default: { name: `${project}_default` } },
    volumes: { pg: { name: `${project}_pg` } },
  }
}

type Handler = (args: string[], options?: { input?: Buffer; timeoutMs?: number }) => Res | undefined
/** Fake engine: `compose` handlers see args after `-p <project> -f <file>`; unhandled commands fail the test. */
function fakeEngine(
  project: string,
  overrides: { compose?: Handler; docker?: Handler } = {},
  model?: unknown,
) {
  const log: string[] = []
  const inputs: Buffer[] = []
  const composeFiles: string[] = []
  const engine = {
    kovoProject: 'kovo',
    compose: async (args: string[], options?: { input?: Buffer }) => {
      assert.deepEqual(args.slice(0, 2), ['-p', project])
      assert.equal(args[2], '-f')
      composeFiles.push(args[3])
      const rest = args.slice(4)
      log.push(`compose ${rest.join(' ')}`)
      const custom = overrides.compose?.(rest, options)
      if (custom) return custom
      switch (rest[0]) {
        case 'config':
          return ok(JSON.stringify(model))
        case 'build':
        case '-f': // `-f - up ...`: up with the alias override on stdin
          return ok()
        case 'ps':
          return ok(
            [
              { Service: 'db', Name: `${project}-db-1`, State: 'running', Health: '' },
              { Service: 'web', Name: `${project}-web-1`, State: 'running', Health: 'healthy' },
            ]
              .map(r => JSON.stringify(r))
              .join('\n'),
          )
        case 'logs':
          return ok(`${rest.at(-1)} log line\n`)
      }
      assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async (args: string[], options?: { input?: Buffer; timeoutMs?: number }) => {
      const line =
        args[0] === 'exec' && args[2] === 'node'
          ? `docker exec ${args[1]} node -e <probe> ${args.slice(5).join(' ')}`
          : `docker ${args.join(' ')}`
      log.push(line)
      if (options?.input) inputs.push(options.input)
      const custom = overrides.docker?.(args, options)
      if (custom) return custom
      const cmd = args.join(' ')
      if (
        cmd ===
        `ps -q --filter label=com.docker.compose.project=kovo --filter label=com.docker.compose.service=kovo`
      )
        return ok(`${KOVO_ID}\n`)
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["PATH=/usr/bin","KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{},"kovo_docker_socket_net":{}}\n')
      if (args[0] === 'network' && args[1] === 'connect') return ok()
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (cmd === `exec ${KOVO_ID} id -u` || cmd === `exec ${KOVO_ID} id -g`) return ok('10001\n')
      if (args[0] === 'exec' && (args[2] === 'rm' || args[2] === 'mkdir')) return ok()
      if (args[0] === 'cp') return ok()
      assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine, log, inputs, composeFiles }
}

function fakeRpc(handlers: Record<string, (data: any) => any>) {
  const calls: Array<{ name: string; data: any }> = []
  const rpc = async (name: string, data: any) => {
    calls.push({ name, data })
    const handler = handlers[name]
    if (!handler) throw new Error(`unexpected rpc ${name}`)
    return handler(data)
  }
  return { rpc, calls }
}

function labCtx(cwd: string, runner?: (command: string, args: string[]) => Promise<Res>) {
  let clock = 0
  return {
    cwd,
    now: () => clock,
    sleep: async (ms: number) => {
      clock += ms
    },
    runner:
      runner ?? (async (command: string) => assert.fail(`unexpected host process ${command}`)),
    advance: (ms: number) => {
      clock += ms
    },
  }
}

function input(
  f: ReturnType<typeof fixture>,
  engine: unknown,
  rpc: unknown,
  extra: Record<string, unknown> = {},
) {
  return {
    repo: f.repo,
    labRoot: f.repo,
    composeFile: lab.LAB_COMPOSE_FILE,
    service: null,
    port: null,
    engine,
    rpc,
    home: f.home,
    enableLocalLab: async () =>
      assert.fail('the fake server already carries the local-lab consent'),
    onProgress: () => {},
    knownProjectId: null,
    ...extra,
  }
}

/** Minimal tar reader for assertions: entry names, types and owners (PAX `path` records applied). */
function readTar(buf: Buffer) {
  const entries: Array<{
    name: string
    type: string
    uid: number
    gid: number
    mode: number
    body: string
  }> = []
  let offset = 0
  let paxPath: string | null = null
  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512)
    if (header.every(b => b === 0)) break
    const field = (start: number, len: number) =>
      header
        .subarray(start, start + len)
        .toString('latin1')
        .replace(/\0.*$/s, '')
    const size = parseInt(field(124, 12), 8)
    const type = field(156, 1)
    const body = buf.subarray(offset + 512, offset + 512 + size)
    let sum = 0
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : header[i]
    assert.equal(parseInt(field(148, 8), 8), sum, 'header checksum')
    if (type === 'x') {
      const record = body.toString('utf8')
      assert.equal(
        Number(record.split(' ')[0]),
        Buffer.byteLength(record),
        'pax record length counts itself',
      )
      paxPath = /path=(.*)\n$/.exec(record)?.[1] ?? null
    } else {
      entries.push({
        name: paxPath ?? field(0, 100),
        type,
        uid: parseInt(field(108, 8), 8),
        gid: parseInt(field(116, 8), 8),
        mode: parseInt(field(100, 8), 8),
        body: body.toString('utf8'),
      })
      paxPath = null
    }
    offset += 512 + Math.ceil(size / 512) * 512
  }
  return entries
}

test('labBoot ready: validate, build, up --wait, connect Kovo, probe, register, copy the code as the server user', async t => {
  const f = fixture(t)
  const { engine, log, inputs } = fakeEngine(f.project, {}, labModel(f.repo, f.project))
  const { rpc, calls } = fakeRpc({ createProject: () => ({ id: PROJECT_ID }) })
  const progress: Array<{ label: string; step: number; total: number | null }> = []
  const result = await lab.labBoot(
    labCtx(f.repo),
    input(f, engine, rpc, { onProgress: (p: (typeof progress)[0]) => progress.push(p) }),
  )
  const web = `http://${lab.labAlias(f.project, 'web')}:3000`

  assert.deepEqual(result, {
    kind: 'ready',
    origin: web,
    projectId: PROJECT_ID,
    services: [
      { name: 'db', healthy: true },
      { name: 'web', healthy: true },
    ],
    externalServices: [],
  })
  const dest = `/data/repos/${PROJECT_ID}`
  assert.deepEqual(log, [
    'compose config --format json',
    'compose build web',
    `compose -f - up -d --wait --wait-timeout ${lab.LAB_BOOT_WAIT_MS / 1000} --remove-orphans`,
    'docker ps -q --filter label=com.docker.compose.project=kovo --filter label=com.docker.compose.service=kovo',
    `docker inspect --format {{json .Config.Env}} ${KOVO_ID}`,
    `docker inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`,
    `docker network connect ${f.project}_default ${KOVO_ID}`,
    `docker exec ${KOVO_ID} node -e <probe> ${web} ${lab.LAB_PROBE_ATTEMPT_TIMEOUT_MS}`,
    `docker exec ${KOVO_ID} id -u`,
    `docker exec ${KOVO_ID} id -g`,
    `docker exec ${KOVO_ID} rm -rf ${dest}`,
    `docker exec ${KOVO_ID} mkdir -p ${dest}/local`,
    `docker cp -a - ${KOVO_ID}:${dest}/local`,
    'compose ps --all --format json',
  ])
  assert.deepEqual(
    calls.map(c => c.name),
    ['createProject'],
  )
  assert.deepEqual(
    { ...calls[0].data, requestId: undefined },
    {
      requestId: undefined,
      name: 'Lab · shop',
      seeds: [web],
      environment: 'local-lab',
    },
  )
  const entries = readTar(inputs[0])
  assert.deepEqual(
    entries.map(e => `${e.type}:${e.name}`),
    [
      '5:shop/',
      '5:shop/.kovo/',
      '5:shop/src/',
      '0:shop/.kovo/.gitignore',
      '0:shop/.kovo/lab.compose.yml',
      '0:shop/src/app.js',
    ],
  )
  assert.ok(
    entries.every(e => e.uid === 10001 && e.gid === 10001),
    'owned by the server user',
  )
  assert.equal(entries.find(e => e.name === 'shop/src/app.js')?.body, 'console.log(1)\n')
  const alias = lab.labAlias(f.project, 'web')
  const override = JSON.stringify({
    services: { web: { networks: { default: { aliases: [alias] } } } },
  })
  assert.deepEqual(JSON.parse(readFileSync(join(f.home, 'labs', `${f.project}.json`), 'utf8')), {
    projectId: PROJECT_ID,
    origin: web,
    restore: {
      args: ['-p', f.project, '-f', join(f.repo, '.kovo', 'lab.compose.yml')],
      override,
      service: 'web',
      network: `${f.project}_default`,
      alias,
    },
    hostPorts: [],
  })
  assert.deepEqual(
    progress.map(p => `${p.step}/${p.total ?? '?'} ${p.label}`),
    [
      '1/? validating the lab file',
      '2/6 building web',
      '3/6 starting the lab',
      '4/6 connecting Kovo to the lab',
      '5/6 waiting for the app to answer',
      '6/6 registering the lab with Kovo',
    ],
  )
})

test('the lab-unique alias goes on the app entry service via a stdin override, never on the Kovo container', async t => {
  const f = fixture(t)
  const upInputs: string[] = []
  const { engine, log } = fakeEngine(
    f.project,
    {
      compose: (args, options) => {
        if (args.includes('up')) {
          assert.deepEqual(args.slice(0, 2), ['-f', '-'], 'the override is read from stdin')
          upInputs.push(String(options?.input))
          return ok()
        }
        return undefined
      },
    },
    labModel(f.repo, f.project),
  )
  const { rpc } = fakeRpc({ createProject: () => ({ id: PROJECT_ID }) })
  assert.equal((await lab.labBoot(labCtx(f.repo), input(f, engine, rpc))).kind, 'ready')
  const alias = lab.labAlias(f.project, 'web')
  assert.deepEqual(JSON.parse(upInputs[0]), {
    services: { web: { networks: { default: { aliases: [alias] } } } },
  })
  const connects = log.filter(line => line.startsWith('docker network connect'))
  assert.deepEqual(connects, [`docker network connect ${f.project}_default ${KOVO_ID}`])
  assert.ok(
    !log.some(line => line.includes('--alias')),
    'Kovo joins the lab network without an alias',
  )
})

test('labBoot reuses the recorded project and only adds a changed origin as an approved first-party asset', async t => {
  const f = fixture(t)
  mkdirSync(join(f.home, 'labs'), { recursive: true })
  writeFileSync(
    join(f.home, 'labs', `${f.project}.json`),
    JSON.stringify({ projectId: PROJECT_ID }),
  )
  const { engine } = fakeEngine(
    f.project,
    {},
    labModel(f.repo, f.project, { ports: [], expose: ['8080'] }),
  )
  const { rpc, calls } = fakeRpc({
    workspaceData: () => ({ projects: [{ id: PROJECT_ID }] }),
    projectData: () => ({ assets: [{ origin: `http://${lab.labAlias(f.project, 'web')}:3000` }] }),
    addProjectAsset: () => ({ id: 'asset-2', approvedInDefaultScope: true }),
  })
  const result = await lab.labBoot(labCtx(f.repo), input(f, engine, rpc))
  assert.equal(result.kind, 'ready')
  assert.equal(result.origin, `http://${lab.labAlias(f.project, 'web')}:8080`)
  assert.deepEqual(
    calls.map(c => c.name),
    ['workspaceData', 'projectData', 'addProjectAsset'],
  )
  assert.deepEqual(
    { ...calls[2].data, requestId: undefined },
    {
      requestId: undefined,
      projectId: PROJECT_ID,
      origin: `http://${lab.labAlias(f.project, 'web')}:8080`,
      source: 'kovo lab boot',
      thirdParty: false,
    },
  )
})

test('labBoot refuses a policy violation before building anything and names the line to change', async t => {
  const f = fixture(t)
  writeFileSync(
    join(f.repo, '.kovo', 'lab.compose.yml'),
    'services:\n  web:\n    image: web\n    privileged: true\n',
  )
  const { engine, log } = fakeEngine(
    f.project,
    {},
    labModel(f.repo, f.project, { privileged: true }),
  )
  const result = await lab.labBoot(labCtx(f.repo), input(f, engine, fakeRpc({}).rpc))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(
    result.hint,
    /\.kovo\/lab\.compose\.yml line 4 \(services\.web\.privileged\) runs privileged\. Remove `privileged: true`\./,
  )
  assert.deepEqual(result.services, [
    { name: 'web', healthy: false, logTail: [result.services[0].logTail[0]] },
  ])
  assert.deepEqual(log, ['compose config --format json'])
})

test('labBoot reports a compose syntax error and a compose file outside .kovo as validate failures', async t => {
  const f = fixture(t)
  const { engine } = fakeEngine(f.project, {
    compose: () => fail('yaml: line 3: did not find expected key'),
  })
  const bad = await lab.labBoot(labCtx(f.repo), input(f, engine, fakeRpc({}).rpc))
  assert.equal(bad.stage, 'validate')
  assert.match(bad.hint, /did not find expected key/)
  writeFileSync(join(f.repo, 'compose.yml'), 'services: {}\n')
  for (const composeFile of ['compose.yml', '.kovo/../compose.yml', '.kovo/missing.yml']) {
    const result = await lab.labBoot(
      labCtx(f.repo),
      input(f, { compose: () => assert.fail('no engine call') }, null, { composeFile }),
    )
    assert.equal(result.stage, 'validate', composeFile)
  }
})

test('labBoot build failure returns that service with a bounded, redacted build log and never starts the lab', async t => {
  const f = fixture(t)
  const lines = Array.from({ length: 120 }, (_, i) => `step ${i}`)
  lines.push('Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789')
  const { engine, log } = fakeEngine(
    f.project,
    { compose: args => (args[0] === 'build' ? fail(lines.join('\n')) : undefined) },
    labModel(f.repo, f.project),
  )
  const result = await lab.labBoot(labCtx(f.repo), input(f, engine, fakeRpc({}).rpc))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'build')
  assert.equal(result.fixBy, 'compose_file')
  assert.equal(result.services[0].name, 'web')
  assert.equal(result.services[0].logTail.length, lab.LAB_BOOT_LOG_TAIL_LINES)
  assert.equal(result.services[0].logTail[0], 'step 81')
  assert.ok(
    !JSON.stringify(result).includes('abcdefghijklmnopqrstuvwxyz0123456789'),
    'bearer token redacted',
  )
  assert.ok(!log.some(l => l.includes(' up ')))
})

test('labBoot start failure reports every service with its state and log tail', async t => {
  const f = fixture(t)
  const { engine } = fakeEngine(
    f.project,
    {
      compose: args => {
        if (args[2] === 'up')
          return fail('dependency failed to start: container shop-db-1 exited (1)')
        if (args[0] === 'ps')
          return ok(
            JSON.stringify([
              { Service: 'db', State: 'exited', Health: '' },
              { Service: 'web', State: 'created', Health: '' },
            ]),
          )
        if (args[0] === 'logs' && args.at(-1) === 'db')
          return ok('FATAL: POSTGRES_PASSWORD is not set\n')
        return undefined
      },
    },
    labModel(f.repo, f.project),
  )
  const result = await lab.labBoot(labCtx(f.repo), input(f, engine, fakeRpc({}).rpc))
  assert.equal(result.stage, 'start')
  assert.deepEqual(result.services, [
    { name: 'db', healthy: false, logTail: ['FATAL: POSTGRES_PASSWORD is not set'] },
    { name: 'web', healthy: false, logTail: ['web log line'] },
  ])
})

test('labBoot asks which entry to test when several services publish ports', async t => {
  const f = fixture(t)
  const m = labModel(f.repo, f.project)
  ;(m.services.db as any).ports = [{ host_ip: '127.0.0.1', target: 5432, published: '5432' }]
  const { engine, log } = fakeEngine(f.project, {}, m)
  const result = await lab.labBoot(labCtx(f.repo), input(f, engine, fakeRpc({}).rpc))
  assert.equal(result.kind, 'needs_human')
  assert.deepEqual(result.candidates, [
    { service: 'db', port: 5432 },
    { service: 'web', port: 3000 },
  ])
  assert.deepEqual(log, ['compose config --format json'])
})

/** Docker handler for a probe that never answers plus the address facts `diagnoseReach` reads. */
function unreachable(
  ctx: ReturnType<typeof labCtx>,
  project: string,
  resolved: string[],
  appIp: string,
) {
  return (args: string[]) => {
    if (args[0] === 'exec' && args[2] === 'node' && args[4].includes('fetch(')) {
      ctx.advance(lab.LAB_PROBE_ATTEMPT_TIMEOUT_MS)
      return fail('\u001b[31mECONNREFUSED\u001b[0m')
    }
    if (args[0] === 'exec' && args[2] === 'node' && args[4].includes('lookup('))
      return ok(`${JSON.stringify(resolved)}\n`)
    const cmd = args.join(' ')
    if (
      cmd ===
      `ps -q --filter label=com.docker.compose.project=${project} --filter label=com.docker.compose.service=web`
    )
      return ok('app0000web\n')
    if (cmd === 'inspect --format {{json .NetworkSettings.Networks}} app0000web')
      return ok(JSON.stringify({ [`${project}_default`]: { IPAddress: appIp } }))
    return undefined
  }
}

test('labBoot health failure: the name resolves to the app container, so the listener is the lab file problem', async t => {
  const f = fixture(t)
  const ctx = labCtx(f.repo)
  const docker = unreachable(ctx, f.project, ['172.20.0.3'], '172.20.0.3')
  const { engine } = fakeEngine(f.project, { docker }, labModel(f.repo, f.project))
  const result = await lab.labBoot(ctx, input(f, engine, fakeRpc({}).rpc))
  assert.equal(result.stage, 'health')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(
    result.hint,
    /Kovo cannot reach http:\/\/shop-[0-9a-f]{8}-web:3000 .*ECONNREFUSED\)\. .* resolves to 172\.20\.0\.3, the web container.*0\.0\.0\.0:3000/,
  )
  assert.ok(!result.hint.includes('\u001b'), 'ANSI escapes are stripped')
  assert.deepEqual(result.services, [{ name: 'web', healthy: false, logTail: ['web log line'] }])
})

test('labBoot health failure: a name that resolves elsewhere is a Kovo problem with resolved vs expected IPs', async t => {
  const f = fixture(t)
  const ctx = labCtx(f.repo)
  // The round-2 bug: the alias resolved to Kovo itself (172.20.0.9), not to the app (172.20.0.3).
  const docker = unreachable(ctx, f.project, ['172.20.0.9'], '172.20.0.3')
  const { engine } = fakeEngine(f.project, { docker }, labModel(f.repo, f.project))
  const result = await lab.labBoot(ctx, input(f, engine, fakeRpc({}).rpc))
  assert.equal(result.stage, 'health')
  assert.equal(result.fixBy, 'kovo')
  assert.match(
    result.hint,
    /resolves to 172\.20\.0\.9 inside Kovo, but web is at 172\.20\.0\.3 on the lab network/,
  )
  assert.doesNotMatch(result.hint, /listen on 0\.0\.0\.0/, 'never the misleading listener hint')
})

test('boundedLogTail strips ANSI progress escapes and carriage-return redraws', () => {
  const text =
    '\u001b[1A\u001b[2K#5 [web 2/4] RUN npm ci\r#5 \u001b[32mDONE\u001b[0m 3.2s\n\u001b]0;title\u0007ok\n'
  assert.deepEqual(lab.boundedLogTail(text), ['#5 [web 2/4] RUN npm ci', '#5 DONE 3.2s', 'ok'])
})

test('labBoot register failures are Kovo-side: no server container, or the server refuses the project', async t => {
  const f = fixture(t)
  const noKovo = fakeEngine(
    f.project,
    { docker: args => (args[0] === 'ps' ? ok('') : undefined) },
    labModel(f.repo, f.project),
  )
  const missing = await lab.labBoot(labCtx(f.repo), input(f, noKovo.engine, fakeRpc({}).rpc))
  assert.deepEqual([missing.stage, missing.fixBy], ['register', 'kovo'])
  assert.match(missing.hint, /kovo setup --json/)

  const { engine } = fakeEngine(f.project, {}, labModel(f.repo, f.project))
  const { rpc } = fakeRpc({
    createProject: () => {
      throw new Error(
        'createProject: Local-lab http/port/IP origins are blocked unless KOVO_ALLOW_LOCAL_LAB=1.',
      )
    },
  })
  const refused = await lab.labBoot(labCtx(f.repo), input(f, engine, rpc))
  assert.deepEqual([refused.stage, refused.fixBy], ['register', 'kovo'])
  assert.match(
    refused.hint,
    /refused the lab project: createProject: Local-lab .* KOVO_ALLOW_LOCAL_LAB=1/,
  )
})

test('Windows: the lab boots from the repo copy inside the kovo distro', async t => {
  const f = fixture(t)
  const model = labModel(DISTRO_ROOT, f.project, {
    volumes: [{ type: 'bind', source: `${DISTRO_ROOT}/src`, target: '/app/src' }],
  })
  const { engine, composeFiles } = fakeEngine(f.project, {}, model)
  const { rpc } = fakeRpc({ createProject: () => ({ id: PROJECT_ID }) })
  const result = await lab.labBoot(labCtx(f.repo), input(f, engine, rpc, { labRoot: DISTRO_ROOT }))
  assert.equal(result.kind, 'ready')
  assert.ok(composeFiles.every(file => file === `${DISTRO_ROOT}/.kovo/lab.compose.yml`))

  // A bind of the Windows-side path is outside the distro copy the lab runs from.
  const outside = labModel(DISTRO_ROOT, f.project, {
    volumes: [{ type: 'bind', source: '/mnt/c/Users/dev/shop', target: '/app' }],
  })
  const refused = await lab.labBoot(
    labCtx(f.repo),
    input(f, fakeEngine(f.project, {}, outside).engine, rpc, { labRoot: DISTRO_ROOT }),
  )
  assert.equal(refused.stage, 'validate')

  // labEngine drives docker compose inside the distro through the runtime adapter.
  const argv: string[][] = []
  const ctx = {
    env: {},
    platform: 'win32',
    stackRuntime: {
      kind: 'ready',
      engine: 'wsl-kovo',
      composeArgv: windows.wslComposeArgv,
      dockerArgv: (a: string[]) => ['wsl', '-d', 'kovo', '--', 'docker', ...a],
    },
    runner: async (command: string, args: string[]) => {
      argv.push([command, ...args])
      return ok('[]')
    },
  }
  const bound = lab.labEngine(ctx, f.home)
  await bound.compose([
    '-p',
    f.project,
    '-f',
    `${DISTRO_ROOT}/.kovo/lab.compose.yml`,
    'config',
    '--format',
    'json',
  ])
  await bound.docker(['network', 'connect', `${f.project}_default`, KOVO_ID])
  assert.deepEqual(argv, [
    [
      'wsl',
      '-d',
      'kovo',
      '--',
      'docker',
      'compose',
      '-p',
      f.project,
      '-f',
      `${DISTRO_ROOT}/.kovo/lab.compose.yml`,
      'config',
      '--format',
      'json',
    ],
    ['wsl', '-d', 'kovo', '--', 'docker', 'network', 'connect', `${f.project}_default`, KOVO_ID],
  ])
})

test('labDown detaches Kovo and removes its port relays and the resources labelled with the lab project', async t => {
  const f = fixture(t)
  mkdirSync(join(f.home, 'labs'), { recursive: true })
  writeFileSync(
    join(f.home, 'labs', `${f.project}.json`),
    JSON.stringify({ projectId: PROJECT_ID }),
  )
  const filter = `label=com.docker.compose.project=${f.project}`
  const relays = `label=sh.kovo.lab-relay=${f.project}`
  const { engine, log } = fakeEngine(f.project, {
    docker: args => {
      const cmd = args.join(' ')
      if (args[0] === 'inspect') return ok(`{"kovo_default":{},"${f.project}_default":{}}`)
      if (cmd === `ps -aq --filter ${relays}`) return ok('r1\n')
      if (cmd === `ps -aq --filter ${filter}`) return ok('c1\nc2\n')
      if (cmd === `network ls -q --filter ${filter}`) return ok('n1\n')
      if (cmd === `volume ls -q --filter ${filter}`) return ok('v1\n')
      if (['network disconnect', 'rm -f', 'network rm', 'volume rm'].some(p => cmd.startsWith(p)))
        return ok()
      return undefined
    },
  })
  const result = await lab.labDown(engine, f.home, f.project)
  assert.deepEqual(result, {
    kind: 'down',
    project: f.project,
    removed: ['1 port relay(s)', '2 container(s)', '1 network(s)', '1 volume(s)'],
  })
  assert.deepEqual(log.slice(2), [
    `docker network disconnect ${f.project}_default ${KOVO_ID}`,
    `docker ps -aq --filter ${relays}`,
    'docker rm -f r1',
    `docker ps -aq --filter ${filter}`,
    'docker rm -f -v c1 c2',
    `docker network ls -q --filter ${filter}`,
    'docker network rm n1',
    `docker volume ls -q --filter ${filter}`,
    'docker volume rm -f v1',
  ])
  assert.ok(!existsSync(join(f.home, 'labs', `${f.project}.json`)))
  assert.equal(
    (await lab.labDown(engine, f.home, 'kovo')).kind,
    'failed',
    'never touches the Kovo stack project',
  )
})

test('labDownAll finds every kovo-lab-* project from engine labels, including one left with only a port relay', async t => {
  const f = fixture(t)
  const seen: string[] = []
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('labs go down without compose files'),
    docker: async (args: string[]) => {
      seen.push(args.join(' '))
      if (args.includes('label=sh.kovo.lab-relay')) return ok('kovo-lab-c-3\n')
      if (args.includes('--format'))
        return ok(args[0] === 'volume' ? 'kovo-lab-a-1\n' : 'kovo\nkovo-lab-b-2\nkovo-lab-a-1\n')
      if (args[0] === 'ps' && args[1] === '-q') return ok('')
      return ok('')
    },
  }
  const results = await lab.labDownAll(engine, f.home)
  assert.deepEqual(
    results.map((r: any) => [r.kind, r.project]),
    [
      ['down', 'kovo-lab-a-1'],
      ['down', 'kovo-lab-b-2'],
      ['down', 'kovo-lab-c-3'],
    ],
  )
  assert.ok(!seen.some(cmd => cmd.includes('project=kovo ') && cmd.startsWith('rm')))
})

test('listRepoFiles uses git so .gitignore drops dependencies and build output', async t => {
  const f = fixture(t)
  mkdirSync(join(f.repo, '.git'))
  const result = await copy.listRepoFiles(f.repo, async (args: string[]) => {
    assert.deepEqual(args, [
      '-C',
      f.repo,
      'ls-files',
      '-z',
      '--cached',
      '--others',
      '--exclude-standard',
    ])
    return ok('src/app.js\0.kovo/lab.compose.yml\0deleted-in-worktree.js\0')
  })
  assert.deepEqual(result, { kind: 'files', files: ['.kovo/lab.compose.yml', 'src/app.js'] })
  const broken = await copy.listRepoFiles(f.repo, async () => fail('fatal: not a git repository'))
  assert.equal(broken.kind, 'failed')
})

test('repoTar writes PAX records for long and non-ASCII paths', async t => {
  const f = fixture(t)
  const deep = `${'d'.repeat(60)}/${'e'.repeat(60)}`
  mkdirSync(join(f.repo, deep), { recursive: true })
  writeFileSync(join(f.repo, deep, 'café.js'), 'x')
  const names = readTar(
    copy.repoTar(f.repo, [`${deep}/café.js`], { prefix: 'shop', uid: 7, gid: 8 }),
  ).map(e => e.name)
  assert.ok(names.includes(`shop/${deep}/café.js`))
  assert.ok(names.includes(`shop/${deep}/`))
})

test('CLI mirrors stay pinned to the registered server budgets and RPCs', async () => {
  assert.equal(lab.LAB_BOOT_LOG_TAIL_LINES, LAB_BOOT_LOG_TAIL_LINES)
  assert.equal(lab.LAB_BOOT_WAIT_MS, LAB_COLD_BOOT_DISCOVERY_MAX_MS)
  assert.equal(lab.LAB_PROBE_ATTEMPT_TIMEOUT_MS, ORIGIN_RECOVERY_PROBE_BUDGETS.attemptTimeoutMs)
  assert.equal(lab.LAB_PROBE_PAUSE_MS, ORIGIN_RECOVERY_PROBE_BUDGETS.pollIntervalMs)
  const restore = await import(pathToFileURL(join(PKG_SRC, 'lab-restore.mjs')).href)
  assert.equal(restore.LAB_LIVENESS_GRACE_MS, resolveOriginRestartGraceMs({}))
  for (const name of ['createProject', 'addProjectAsset', 'workspaceData', 'projectData']) {
    assert.ok(Object.hasOwn(wire.SERVER_FNS, name), `${name} is reachable through rpcCall`)
  }
  for (const retired of ['startRunLabAction', 'checkRunLabHealthAction']) {
    assert.ok(
      !Object.hasOwn(wire.SERVER_FNS, retired),
      `${retired}: the CLI no longer drives the server lab runner`,
    )
  }
})

test('labBoot health wait stops as soon as the entry container is gone instead of polling to the deadline', async t => {
  const f = fixture(t)
  const ctx = labCtx(f.repo)
  let probes = 0
  const docker = (args: string[]) => {
    if (args[0] === 'exec' && args[2] === 'node' && args[4].includes('fetch(')) {
      probes++
      ctx.advance(lab.LAB_PROBE_ATTEMPT_TIMEOUT_MS)
      return fail('ECONNREFUSED')
    }
    // The app container exited after `up --wait`: no running web container any more.
    if (args.join(' ').startsWith(`ps -q --filter label=com.docker.compose.project=${f.project} `))
      return ok('')
    return undefined
  }
  const { engine } = fakeEngine(f.project, { docker }, labModel(f.repo, f.project))
  const started = ctx.now()
  const result = await lab.labBoot(ctx, input(f, engine, fakeRpc({}).rpc))
  assert.equal(result.stage, 'health')
  assert.equal(probes, 1, 'one probe, then the exited container ends the wait')
  assert.ok(ctx.now() - started < lab.LAB_BOOT_WAIT_MS / 10, 'nowhere near the boot wall clock')
  assert.match(result.hint, /the web container is no longer running/)
  assert.match(result.hint, /Check that web is running and listens on 0\.0\.0\.0:3000/)
})

test('labBoot reuses the project setup registered when the lab record is gone (after lab down)', async t => {
  const f = fixture(t)
  const { engine } = fakeEngine(f.project, {}, labModel(f.repo, f.project))
  const { rpc, calls } = fakeRpc({
    workspaceData: () => ({ projects: [{ id: PROJECT_ID }] }),
    projectData: () => ({ assets: [] }),
    addProjectAsset: () => ({ id: 'asset-1', approvedInDefaultScope: true }),
    createProject: () => assert.fail('a lost record must not register a second project'),
  })
  const result = await lab.labBoot(
    labCtx(f.repo),
    input(f, engine, rpc, { knownProjectId: PROJECT_ID }),
  )
  assert.equal(result.kind, 'ready')
  assert.equal(result.projectId, PROJECT_ID)
  assert.deepEqual(
    calls.map(c => c.name),
    ['workspaceData', 'projectData', 'addProjectAsset'],
  )
  const record = JSON.parse(readFileSync(join(f.home, 'labs', `${f.project}.json`), 'utf8'))
  assert.equal(record.projectId, PROJECT_ID, 'the record is written again, durably')
  assert.deepEqual(
    readdirSync(join(f.home, 'labs')).filter(n => n.endsWith('.tmp')),
    [],
    'no tmp file is left behind',
  )
})
