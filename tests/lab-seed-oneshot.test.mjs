/**
 * `kovo lab boot` and one-shot seed services (hermetic: fake engine, temp dirs, no Docker or network):
 *   - a seed the app depends on with `condition: service_completed_successfully` that exits 0 is done, not failed:
 *     when `compose up --wait` reports its exit, the boot waits for the long-running services alone (`--no-deps`,
 *     so the seed never runs twice) and returns `ready`
 *   - a seed that exits non-zero fails the boot with its log tail, and nothing is retried
 *   - an exited service nobody waits on to complete is never treated as a seed
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { startsBuildGate, withEgressFakes } from './helpers/lab-egress-engine.ts'

const SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const lab = await import(pathToFileURL(join(SRC, 'lab-boot.mjs')).href)
const oneshot = await import(pathToFileURL(join(SRC, 'lab-oneshot.mjs')).href)

const PROJECT_ID = '00000000-0000-4000-8000-0000000005e0'
const KOVO_ID = 'kovo00005e05'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const row = (Service, State, ExitCode = 0, Health = '') => ({ Service, State, ExitCode, Health })

function fixture(t) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-seed-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: {
      db: { image: 'postgres:16', networks: { default: null } },
      seed: {
        build: { context: repo },
        networks: { default: null },
        depends_on: { db: { condition: 'service_healthy', required: true } },
      },
      web: {
        build: { context: repo },
        networks: { default: null },
        depends_on: { seed: { condition: 'service_completed_successfully', required: true } },
        ports: [
          {
            mode: 'ingress',
            host_ip: '127.0.0.1',
            target: 3000,
            published: '3000',
            protocol: 'tcp',
          },
        ],
      },
    },
    networks: { default: { name: `${project}_default` } },
  }
  return { repo, home: join(user, '.kovo-home'), model }
}

/**
 * A fake engine whose first `compose up --wait` fails because the seed exited with `seedExit`; `ps` reports the seed
 * exited and the rest running. Records every compose subcommand after the `-f` / `--env-file` arguments.
 */
function seedEngine(f, seedExit) {
  const ups = []
  const logs = []
  const engine = {
    kovoProject: 'kovo',
    compose: async args => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'build') return ok()
      if (rest[0] === 'up') {
        ups.push(rest)
        return ups.length === 1
          ? { code: 1, stdout: '', stderr: `container app-a-seed-1 exited (${seedExit})\n` }
          : ok()
      }
      if (rest[0] === 'ps')
        return ok(
          [
            row('db', 'running', 0, 'healthy'),
            row('seed', 'exited', seedExit),
            row('web', 'running'),
          ]
            .map(r => JSON.stringify(r))
            .join('\n'),
        )
      if (rest[0] === 'logs') {
        logs.push(rest.at(-1))
        return ok(
          `${rest.at(-1)}: ${rest.at(-1) === 'seed' ? 'relation "users" does not exist' : 'up'}\n`,
        )
      }
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter')) return ok('')
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      // No service was started again by its restart policy.
      if (cmd.includes('{{.RestartCount}}')) return ok('')
      if (['network', 'cp', 'exec', 'volume', 'info'].includes(args[0])) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  return { engine: withEgressFakes(engine), ups, logs }
}

function boot(f, engine) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now: () => 0,
      sleep: async () => {},
      runner: async () => assert.fail('no git in a plain folder'),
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
}

test('a seed that exited 0 is done: the boot waits for the other services without rerunning the seed', async t => {
  const f = fixture(t)
  const { engine, ups } = seedEngine(f, 0)
  const result = await boot(f, engine)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(ups.length, 2)
  const retry = ups[1]
  assert.deepEqual(retry.slice(0, 4), ['up', '-d', '--no-build', '--wait'])
  const named = retry.slice(retry.indexOf('--no-deps') + 1)
  assert.deepEqual(named, ['db', 'web'], 'every long-running service, never the seed')
  assert.ok(Number(retry[retry.indexOf('--wait-timeout') + 1]) >= 1)
  assert.deepEqual(
    result.services.find(s => s.name === 'seed'),
    { name: 'seed', healthy: true },
  )
})

test('a seed that exits non-zero fails the boot with its log tail and is not retried', async t => {
  const f = fixture(t)
  const { engine, ups } = seedEngine(f, 1)
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.stage, 'start')
  assert.equal(result.fixBy, 'compose_file')
  assert.equal(ups.length, 1, 'a failed seed is never waited past')
  const seed = result.services.find(s => s.name === 'seed')
  assert.equal(seed.healthy, false)
  assert.ok(
    seed.logTail.some(line => line.includes('relation "users" does not exist')),
    JSON.stringify(seed),
  )
  assert.match(result.hint, /exited \(1\)/)
})

test('only services waited on to complete are one-shots, and any other stopped service still fails', () => {
  const states = rows =>
    rows.map(([service, state, exitCode, health = '']) => ({ service, state, exitCode, health }))
  const model = {
    services: {
      seed: {},
      migrate: {},
      web: {
        depends_on: {
          seed: { condition: 'service_completed_successfully' },
          migrate: { condition: 'service_started' },
        },
      },
    },
  }
  const oneShots = oneshot.oneShotServices(model)
  assert.ok(oneShots.has('seed'))
  assert.ok(!oneShots.has('migrate'), 'service_started is not a completion dependency')
  assert.ok(oneShots.has('kovo-trust'), "Kovo's own one-shot")

  assert.deepEqual(
    oneshot.oneShotOutcome(
      states([
        ['seed', 'exited', 0],
        ['web', 'created', null],
        ['web', 'running', null],
      ]),
      oneShots,
      new Set(),
    ),
    { kind: 'seeded', waitFor: ['web'] },
  )
  for (const [why, rows] of [
    [
      'the seed failed',
      [
        ['seed', 'exited', 2],
        ['web', 'running', null],
      ],
    ],
    [
      'a non-seed exited 0',
      [
        ['migrate', 'exited', 0],
        ['web', 'running', null],
      ],
    ],
    [
      'the app crashed',
      [
        ['seed', 'exited', 0],
        ['web', 'exited', 1],
      ],
    ],
    [
      'the app is unhealthy',
      [
        ['seed', 'exited', 0],
        ['web', 'running', null, 'unhealthy'],
      ],
    ],
    ['only seeds exist', [['seed', 'exited', 0]]],
  ])
    assert.deepEqual(
      oneshot.oneShotOutcome(states(rows), oneShots, new Set()),
      { kind: 'failed' },
      why,
    )
})

/**
 * A seed that signs accounts up through the running app: nobody waits on it, it waits for the app, and the lab file
 * marks it with the `sh.kovo.one-shot` label. `seedRows` is what `compose ps` reports for it on each call (the last
 * entry repeats); `upFails` makes the first `compose up --wait` fail on its exit, as Compose does.
 */
function labelledSeedEngine(f, { seedRows, upFails }) {
  const { seed, web } = f.model.services
  f.model.services.seed = {
    ...seed,
    labels: { [oneshot.ONE_SHOT_LABEL]: 'true' },
    depends_on: { web: { condition: 'service_healthy', required: true } },
  }
  f.model.services.web = {
    ...web,
    depends_on: { db: { condition: 'service_healthy', required: true } },
  }
  const base = seedEngine(f, 0)
  let ps = 0
  const compose = base.engine.compose
  base.engine.compose = async (args, options) => {
    if (startsBuildGate(args)) return compose(args, options)
    let rest = args.slice(args.lastIndexOf('-f') + 2)
    while (rest[0] === '--env-file') rest = rest.slice(2)
    // The gate alone starts no service of the lab file.
    if (rest[0] === 'up' && rest.at(-1) !== 'kovo-egress') {
      base.ups.push(rest)
      return upFails && base.ups.length === 1
        ? { code: 1, stdout: '', stderr: 'container app-a-seed-1 exited (0)\n' }
        : ok()
    }
    if (rest[0] === 'ps') {
      const [state, exitCode] = seedRows[Math.min(ps++, seedRows.length - 1)]
      return ok(
        [row('db', 'running', 0, 'healthy'), row('seed', state, exitCode), row('web', 'running')]
          .map(r => JSON.stringify(r))
          .join('\n'),
      )
    }
    return compose(args)
  }
  return { ...base, psCalls: () => ps }
}

test('a labelled seed nobody waits on that exits 0 during the wait is done, never restarted', async t => {
  const f = fixture(t)
  const { engine, ups } = labelledSeedEngine(f, { seedRows: [['exited', 0]], upFails: true })
  const result = await boot(f, engine)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(ups.length, 2)
  assert.deepEqual(
    ups[1].slice(ups[1].indexOf('--no-deps') + 1),
    ['db', 'web'],
    'the seed is never started again',
  )
  assert.deepEqual(
    result.services.find(s => s.name === 'seed'),
    { name: 'seed', healthy: true },
  )
})

test('a labelled seed still running once the app answers is waited for until it exits 0', async t => {
  const f = fixture(t)
  const rows = [
    ['running', null],
    ['running', null],
    ['running', null],
    ['exited', 0],
  ]
  const { engine, ups, psCalls } = labelledSeedEngine(f, { seedRows: rows, upFails: false })
  const result = await boot(f, engine)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(ups.length, 1)
  assert.ok(
    psCalls() > rows.length,
    'the boot polled the seed until it exited, then read the final states',
  )
  assert.deepEqual(
    result.services.find(s => s.name === 'seed'),
    { name: 'seed', healthy: true },
  )
})

test('a labelled seed that exits non-zero after the app answers fails the boot with its log tail', async t => {
  const f = fixture(t)
  const { engine } = labelledSeedEngine(f, {
    seedRows: [
      ['running', null],
      ['exited', 3],
    ],
    upFails: false,
  })
  const result = await boot(f, engine)
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.stage, 'start')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /^seed exited \(3\)/)
  assert.deepEqual(
    result.services.map(s => s.name),
    ['seed'],
  )
  assert.ok(
    result.services[0].logTail.some(line => line.includes('relation "users" does not exist')),
  )
})
