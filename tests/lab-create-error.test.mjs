/**
 * A failed `docker compose up` names what really failed. Docker refusing one container (a CPU limit the engine cannot
 * set) stops compose before anything runs, so the mail catcher is only "Created": the message names the refused
 * service and shows Docker's own error. A container counts as killed for memory only when it stopped during this boot.
 * The `up` outputs are what Docker Compose 5.6 prints. Fake engine and temp dirs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { refusedContainer } from '../packages/cli/src/lab-boot-diagnostics.mjs'
import { setupLogFile } from '../packages/cli/src/setup-log.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const NEVER = '0001-01-01T00:00:00Z'
const EARLIER = '2026-12-01T00:00:00.5Z'
const NOW = '2026-12-02T00:00:00.5Z'
const CPU_ERROR =
  'Error response from daemon: NanoCPUs can not be set, as your kernel does not support CPU CFS scheduler or the cgroup is not mounted'
const EXT_HINT = /^Kovo's mail catcher and sign-in provider did not start\. If its log tail names/
const SECRET = 'lab-only-password-41c7'

const row = (service, state, extra = {}) => ({
  ...{ service, state, health: '', exitCode: 0, oom: false, finishedAt: NEVER },
  ...extra,
})

/**
 * Boot a lab of `web` and `db` whose `compose up` prints `stderr(project)` and exits 1.
 * `before` / `after`: the lab's containers before and after it; `logs`: a service's log.
 */
async function failedUp(t, { stderr, before = [], after, logs = {} }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-create-error-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  writeFileSync(join(repo, '.kovo', '.env'), `DB_PASSWORD=${SECRET}\n`)
  const project = labProjectName(repo)
  const service = { image: 'app-a', networks: { default: null } }
  const model = {
    name: project,
    services: { web: { ...service, expose: ['3000'] }, db: service },
    networks: { default: { name: `${project}_default` } },
  }
  let containers = before
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) {
        containers = after
        return { code: 1, stdout: '', stderr: stderr(project) }
      }
      if (args.includes('ps'))
        return ok(
          containers
            .map(c =>
              JSON.stringify({
                Service: c.service,
                State: c.state,
                Health: c.health,
                ExitCode: c.exitCode,
              }),
            )
            .join('\n'),
        )
      return ok(logs[args.at(-1)] ?? '')
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd === `ps -aq --filter label=com.docker.compose.project=${project}`)
        return ok(containers.map(c => `id-${c.service}\n`).join(''))
      if (args[0] === 'inspect' && cmd.includes('OOMKilled'))
        return ok(
          containers
            .map(c => `id-${c.service} ${c.service} ${c.oom} ${c.exitCode} ${c.finishedAt}\n`)
            .join(''),
        )
      if (args[0] === 'info') return ok(`${4 * 1024 ** 3}\n`)
      return ok()
    },
  })
  const home = join(root, 'home')
  const result = await labBoot(
    {
      cwd: repo,
      now: () => 0,
      sleep: async () => {},
      runner: async () => ({ code: 128, stdout: '', stderr: 'not a git repository' }),
    },
    {
      repo,
      labSource: async () => ({ kind: 'host', path: repo }),
      composeFile: LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      engine,
      rpc: async name => assert.fail(name),
      home,
      enableLocalLab: async () => assert.fail('never reached'),
      onProgress: () => {},
      knownProjectId: null,
      learnBuildHosts: false,
      fetch: async () => assert.fail('no network'),
    },
  )
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  return { result, log: readFileSync(setupLogFile(home), 'utf8') }
}

const refusedCreate = (label, error) => project =>
  [
    ` Container ${project}-kovo-ext-1 Creating `,
    ` Container ${project}-kovo-ext-1 Created `,
    ` Container ${project}-web-1 Creating `,
    ` Container ${project}-db-1 Creating `,
    ` ${label(project)} ${error} `,
    error,
    '',
  ].join('\n')

test("a service Docker cannot create is named with Docker's own error, not the mail catcher", async t => {
  for (const label of [() => 'service:db:1', project => `Container ${project}-db-1`]) {
    const { result, log } = await failedUp(t, {
      stderr: refusedCreate(label, `${CPU_ERROR} ${SECRET}`),
      after: [row('kovo-ext', 'created')],
    })
    assert.equal(result.stage, 'start')
    assert.equal(result.fixBy, 'compose_file')
    assert.ok(result.hint.startsWith('Creating or starting the container of db failed (exit 1): '))
    assert.ok(result.hint.includes(CPU_ERROR), result.hint)
    assert.match(result.hint, /Fix db in \.kovo\/lab\.compose\.yml, then retry\./)
    assert.doesNotMatch(result.hint, /mail catcher/)
    assert.deepEqual(
      result.services.map(s => s.name),
      ['db'],
    )
    assert.match(log, /`docker compose up` failed \(exit 1\):/)
    assert.match(log, /kovo-ext-1 Creating/, 'the whole output, not only the error')
    assert.ok(log.includes(CPU_ERROR))
    assert.ok(!log.includes(SECRET) && !JSON.stringify(result).includes(SECRET))
  }
})

test('a service Docker cannot start is the one compose left at Starting', async t => {
  const error =
    'Error response from daemon: failed to create task for container: exec: "/no/such/bin": no such file or directory'
  const { result } = await failedUp(t, {
    stderr: project =>
      [
        ` Container ${project}-kovo-ext-1 Starting `,
        ` Container ${project}-kovo-ext-1 Started `,
        ` Container ${project}-kovo-ext-1 Waiting `,
        ` Container ${project}-kovo-ext-1 Healthy `,
        ` Container ${project}-web-1 Starting `,
        error,
      ].join('\n'),
    after: [row('kovo-ext', 'running', { health: 'healthy' }), row('web', 'created')],
  })
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /container of web failed .*"\/no\/such\/bin"/)
})

test("a mail catcher left stopped by an earlier boot is not blamed for this boot's error", async t => {
  const stopped = [row('kovo-ext', 'exited', { exitCode: 143, finishedAt: EARLIER })]
  const created = await failedUp(t, {
    stderr: refusedCreate(() => 'service:db:1', CPU_ERROR),
    before: stopped,
    after: stopped,
  })
  assert.match(created.result.hint, /container of db failed/)
  const pulled = await failedUp(t, {
    stderr: () => 'Error response from daemon: pull access denied for app-b',
    before: stopped,
    after: stopped,
  })
  assert.match(pulled.result.hint, /^The lab did not start: .*pull access denied for app-b/)
})

test("a container Kovo adds that Docker refuses is Kovo's problem", async t => {
  const { result } = await failedUp(t, {
    stderr: refusedCreate(() => 'service:kovo-ext:1', CPU_ERROR),
    after: [],
  })
  assert.equal(result.fixBy, 'kovo')
  assert.match(result.hint, /container of kovo-ext failed .*NanoCPUs/)
})

const EXT_FAILED = project =>
  ` Container ${project}-kovo-ext-1 Error dependency kovo-ext failed to start\n` +
  `dependency failed to start: container ${project}-kovo-ext-1 exited (1)\n`

test('a mail catcher that exited or is unhealthy keeps its own message and log', async t => {
  for (const ext of [
    row('kovo-ext', 'exited', { exitCode: 1, finishedAt: NOW }),
    row('kovo-ext', 'running', { health: 'unhealthy' }),
  ])
    for (const before of [[], [{ ...ext, finishedAt: EARLIER }]]) {
      const { result } = await failedUp(t, {
        stderr: EXT_FAILED,
        before,
        after: [ext, row('web', 'created')],
        logs: { 'kovo-ext': 'signIn.users[0].email is not an address\n' },
      })
      assert.match(result.hint, EXT_HINT)
      assert.deepEqual(result.services, [
        {
          name: 'kovo-ext',
          healthy: false,
          logTail: ['signIn.users[0].email is not an address'],
        },
      ])
    }
})

const WEB_EXITED = project =>
  `dependency failed to start: container ${project}-web-1 exited (1)\n`
const ext = row('kovo-ext', 'running', { health: 'healthy' })

test('a running container with an out-of-memory mark from before this boot does not hide the real error', async t => {
  const db = row('db', 'running', { oom: true, finishedAt: EARLIER })
  const { result } = await failedUp(t, {
    stderr: WEB_EXITED,
    before: [ext, db],
    after: [ext, db, row('web', 'exited', { exitCode: 1, finishedAt: NOW })],
  })
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /^The lab did not start: .*web-1 exited \(1\)/)
})

test('a container killed for memory during this boot is still reported as out of memory', async t => {
  const killed = row('web', 'exited', { oom: true, exitCode: 137, finishedAt: NOW })
  for (const before of [[ext], [ext, { ...killed, finishedAt: EARLIER }]]) {
    const { result } = await failedUp(t, { stderr: WEB_EXITED, before, after: [ext, killed] })
    assert.equal(result.fixBy, 'sandbox_memory')
    assert.match(
      result.hint,
      /^The lab ran out of memory .*killed web for running out of memory \(OOMKilled\)/,
    )
  }
})

test('a refused container is found by its container_name, and every unfinished one is named when compose names none', () => {
  const model = { services: { web: {}, db: { container_name: 'my-db' } } }
  const refused = lines => refusedContainer(lines.join('\n'), 'p', model)
  assert.deepEqual(refused([' Container my-db  Creating', CPU_ERROR]).services, ['db'])
  assert.deepEqual(
    refused([' Container p-web-1 Starting', ' Container my-db Starting', CPU_ERROR]).services,
    ['db', 'web'],
  )
  assert.deepEqual(refused([' Container p-web-1 Created', CPU_ERROR]), { kind: 'none' })
  assert.deepEqual(refused([' Container p-web-1 Starting', 'context deadline exceeded']), {
    kind: 'none',
  })
})
