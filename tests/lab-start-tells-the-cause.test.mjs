/**
 * What Kovo says when a lab does not start, or when its accounts look alike, names the cause and nothing else:
 *
 * - a database whose health check passes before it takes connections, and the app it refused;
 * - a Dockerfile that uses the platform variables the builder fills in, or has a stage this lab does not build;
 * - a log tail that holds only what this start logged;
 * - accounts whose role stands deep in the app's answer, and two ordinary users of an app without tenants;
 * - a blocked host, only when a container that failed asked for it.
 *
 * Fake engine and temp dirs only; `lab-start-tells-the-cause-docker.test.ts` runs the first on a real MySQL.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { startGate } from '../packages/cli/assets/lab-egress/gate.mjs'
import * as baseImages from '../packages/cli/src/lab-base-images.mjs'
import * as egress from '../packages/cli/src/lab-egress-report.mjs'
import { diagnoseFailedUp, diagnoseStoppedFake } from '../packages/cli/src/lab-up-failure.mjs'
import { appSaysReport } from '../packages/cli/src/persona-app-says.mjs'
import { labData } from '../packages/cli/src/setup-job-report.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const PROJECT = 'kovo-lab-app-a'
const SINCE = '2026-12-28T10:00:00.5Z'
const EARLIER = '2026-12-28T09:00:00.000Z'
const NOW = '2026-12-28T10:00:05.000Z'

const DB = {
  image: 'mysql:8.4',
  healthcheck: { test: ['CMD-SHELL', 'mysqladmin ping -h localhost'] },
}
const HEALTHY = { db: { condition: 'service_healthy' } }

/**
 * Diagnose a failed start. `logs`: per service, lines as `[time, text]`; `states`: per service, what differs from a database
 * that runs and is healthy and an app that exited; `started`: when each container last started; `checks`: per service, what Docker
 * keeps of its health check.
 */
async function failedStart(
  t,
  {
    services,
    logs,
    states = {},
    started = {},
    since = SINCE,
    checks = {},
    secrets = [],
    waitedMs = null,
  },
) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-start-cause-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const names = Object.keys(services)
  const rows = names.map((service, i) => ({
    ...{ Service: service, Name: `${PROJECT}-${service}-1`, ID: `id${i}`, State: 'exited' },
    ...{ Health: '', ExitCode: 2 },
    ...(service === 'web' ? {} : { State: 'running', Health: 'healthy', ExitCode: 0 }),
    ...states[service],
  }))
  const compose = async args => {
    // Compose gives no exit code of a container that waits for its next start.
    const listed = row => (row.State === 'restarting' ? { ...row, ExitCode: 0 } : row)
    if (args.includes('ps')) return ok(rows.map(row => JSON.stringify(listed(row))).join('\n'))
    assert.ok(args.includes('logs'), `unexpected compose ${args.join(' ')}`)
    const at = args.indexOf('--since')
    const from = at === -1 ? 0 : Date.parse(args[at + 1])
    const service = args.at(-1)
    const lines = (logs[service] ?? []).filter(([time]) => Date.parse(time) >= from)
    return ok(lines.map(([, text]) => `${service}-1  | ${text}\n`).join(''))
  }
  const docker = async args => {
    const cmd = args.join(' ')
    if (args[0] === 'ps') return ok(rows.map(row => row.ID).join('\n'))
    if (cmd.includes('.State.StartedAt'))
      return ok(
        rows
          .map(r => [r.Service, r.State, r.ExitCode, started[r.Service] ?? NOW, NOW].join(' '))
          .join('\n'),
      )
    if (cmd.includes('.State.Health'))
      return ok(JSON.stringify(checks[names[Number(args.at(-1).slice(2))]] ?? null))
    if (cmd.includes('.Config.ExposedPorts')) {
      const at = Number(args.at(-1).slice(2))
      const networks = { [`${PROJECT}_default`]: { IPAddress: `10.9.8.${at + 2}` } }
      return ok(JSON.stringify({ networks, ports: { '3306/tcp': {}, '33060/tcp': {} } }))
    }
    return ok()
  }
  const failure = {
    ...{ attempt: 'boot', home, repo: home, shown: '.kovo/lab.compose.yml', model: { services } },
    ...{
      override: '{"services":{}}',
      lab: compose,
      secrets: { lab: secrets, clerk: [], clerkFrom: '' },
    },
    up: {
      ...{ code: 1, stdout: '', refused: { kind: 'none', port: null } },
      stderr: `dependency failed to start: container ${PROJECT}-web-1 exited (2)\n`,
    },
    saved: null,
    waitedMs,
    boot: { project: PROJECT, before: { kind: 'known', rows: [] }, since },
    ...{ signIn: { kind: 'off' }, supabase: { kind: 'off' } },
  }
  const engine = { kovoProject: 'kovo', docker, compose }
  const ctx = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }
  const result = await diagnoseFailedUp(ctx, engine, failure)
  const tail = name => result.services.find(service => service.name === name)?.logTail
  return { result, tail, fake: () => diagnoseStoppedFake(ctx, engine, failure) }
}

const web = (more = {}) => ({ image: 'app-a', depends_on: HEALTHY, ...more })
const says = (...lines) => ({ web: lines.map(line => [NOW, line]) })

// ---- 0. A health check that fails beside an app that runs well ----

test('a failed health check says itself why, without a secret, a mail address or half a secret', async t => {
  const secret = 'made-up-value-0123456789'
  const answer = async (Output, ExitCode = 1) => {
    const { result } = await failedStart(t, {
      services: { web: web() },
      logs: says('ready on http://0.0.0.0:3000'),
      states: { web: { State: 'running', Health: 'unhealthy', ExitCode: 0 } },
      checks: {
        web: {
          Status: 'unhealthy',
          Log: [
            { ExitCode: 1, Output: 'older' },
            { ExitCode, Output },
          ],
        },
      },
      secrets: [{ name: 'APP_KEY', value: secret }],
    })
    const data = labData({ ...result, kind: 'failed', blockedHosts: [] })
    return { hint: result.hint, health: data.health, all: JSON.stringify(data) + result.hint }
  }
  const round = await answer('/bin/sh: hostname: command not found\n', 127)
  assert.deepEqual(round.health.services, [
    {
      name: 'web',
      healthy: false,
      check: { exitCode: 127, output: ['/bin/sh: hostname: command not found'] },
    },
  ])
  assert.match(
    round.hint,
    /The health check of web failed \(exit code 127\) and said "\/bin\/sh: hostname: command not found"\. Fix .* using that and the log tails/,
  )

  const told = await answer(`GET /health?k=${secret} for ada%40app-a.test and bob@app-b.test`)
  assert.match(
    told.hint,
    /\[APP_KEY from \.kovo\/\.env\] for \[mail address\] and \[mail address\]/,
  )
  assert.ok(!told.all.includes(secret) && !told.all.includes('app-a.test'), told.all)

  // Docker cuts the output inside the secret.
  const cut = await answer(`${'x '.repeat(2043)}${secret.slice(0, 10)}...`)
  assert.ok(!cut.all.includes(secret.slice(0, 10)), cut.all.slice(-300))
})

const STARTING = { State: 'running', Health: 'starting', ExitCode: 0 }
const answered = (ExitCode, Output = '') => ({ Status: 'starting', Log: [{ ExitCode, Output }] })

test('a check that has not passed yet is not quoted beside a service that ended, whichever comes first', async t => {
  for (const app of ['app', 'web'])
    for (const [state, sentence] of [
      [{ State: 'restarting', ExitCode: 3 }, `${app} keeps ending with exit code 3, and Docker`],
      [{ State: 'exited', ExitCode: 3 }, `${app} ended with exit code 3.`],
    ])
      for (const check of [answered(1), answered(127, 'sh: pg_isready: not found')]) {
        const { result } = await failedStart(t, {
          services: { db: DB, [app]: { image: 'app-a' } },
          logs: {},
          states: { db: STARTING, [app]: { Health: '', ...state } },
          checks: { db: check },
        })
        assert.ok(result.hint.includes(` ${sentence}`), result.hint)
        assert.match(result.hint, /Fix \.kovo\/lab\.compose\.yml using the log tails/)
        const { health } = labData({ ...result, kind: 'failed', blockedHosts: [] })
        assert.doesNotMatch(result.hint + JSON.stringify(health), /health check of|"check"/)
      }
})

test('a check that Docker has judged is quoted, also beside a service that ended', async t => {
  const { result } = await failedStart(t, {
    services: { db: DB, web: web() },
    logs: {},
    states: { db: { ...STARTING, Health: 'unhealthy' } },
    checks: { db: answered(1, 'access denied') },
  })
  assert.match(result.hint, / web ended with exit code 2\. The health check of db failed .*denied/)
})

test('a check that can never run is quoted while Docker still says "starting", also when the time is over', async t => {
  const exec = 'OCI runtime exec failed: exec failed: exec: "nosuch": executable file not found'
  const given = (check, waitedMs) => ({
    services: { web: web() },
    logs: {},
    states: { web: STARTING },
    checks: { web: check },
    waitedMs,
  })
  for (const waitedMs of [null, 300_000])
    for (const [code, said] of [
      [127, '/bin/sh: 1: nosuch: not found'],
      [126, '/bin/sh: 1: nosuch: Permission denied'],
      [-1, exec],
    ]) {
      const { result } = await failedStart(t, given(answered(code, said), waitedMs))
      assert.equal(result.fixBy, 'compose_file', result.hint)
      assert.ok(
        result.hint.includes(`health check of web failed (exit code ${code}) and said "${said}"`),
        result.hint,
      )
    }
  // Docker gives a check that took too long the same exit code as one it cannot run.
  for (const check of [answered(1), answered(-1, 'Health check exceeded timeout (1s)')]) {
    const { result } = await failedStart(t, given(check, 300_000))
    assert.equal(result.fixBy, 'kovo', result.hint)
    assert.match(result.hint, /web goes on starting/)
  }
})

// ---- 1. A database that is called ready too early ----

const EARLY =
  /^web stopped after db refused its connection \((.*?)\), although db was healthy by its own check/

test('an app refused by the database it waited for: the health check of the database is the cause', async t => {
  for (const [line, at] of [
    ['Error: connect ECONNREFUSED 10.9.8.2:3306', '10.9.8.2:3306'],
    ['dial tcp 10.9.8.3:41234->10.9.8.2:3306: connect: connection refused', '10.9.8.2:3306'],
    ["ERROR 2003 (HY000): Can't connect to MySQL server on 'db:3306' (111)", 'db:3306'],
    [
      "OperationalError: Can't connect to MySQL server on 'db' ([Errno 111] Connection refused)",
      'db',
    ],
    [
      'SQLSTATE[HY000] [2002] Connection refused (Connection: mysql, Host: db, Port: 3306)',
      'db:3306',
    ],
    ['Connection to db:3306 refused. Check that the hostname and port are correct', 'db:3306'],
  ]) {
    const { result } = await failedStart(t, {
      services: { db: DB, web: web() },
      logs: says('starting', line, '    at TCPConnectWrap.afterConnect'),
    })
    assert.equal(EARLY.exec(result.hint)?.[1], at, `${line}\n${result.hint}`)
    assert.equal(result.fixBy, 'compose_file')
    assert.match(result.hint, /`healthcheck` of db ask over the network address.*`-h 127\.0\.0\.1`/)
    assert.equal(result.known, true, 'no advice about old volumes beside it')
  }
})

test('so is one that waited through a migration, and one that its restart policy starts again', async t => {
  const migrate = { image: 'app-a', depends_on: HEALTHY }
  const depends_on = { migrate: { condition: 'service_completed_successfully' } }
  const { result } = await failedStart(t, {
    services: { db: DB, migrate, web: web({ depends_on }) },
    states: {
      migrate: { State: 'exited', Health: '', ExitCode: 0 },
      web: { State: 'restarting', ExitCode: 1 },
    },
    logs: says('connect ECONNREFUSED 10.9.8.2:3306'),
  })
  assert.match(result.hint, EARLY)
})

test('a refusal that says nothing of the health check leaves the hint as it was', async t => {
  const line = 'Error: connect ECONNREFUSED 10.9.8.2:3306'
  const services = { db: DB, web: web() }
  for (const [why, given] of [
    ['its own port', { services, logs: says('db pool: connect ECONNREFUSED 127.0.0.1:3306') }],
    [
      'its own name',
      { services, logs: says('Host: db failed, connection refused at localhost:3306') },
    ],
    ['another service', { services, logs: says('connect ECONNREFUSED 10.9.8.77:6379') }],
    ['no place named', { services, logs: says('connection refused') }],
    ['a port nobody serves', { services, logs: says('connect ECONNREFUSED 10.9.8.2:5432') }],
    ['another error', { services, logs: says("Unknown column 'x' in db:3306") }],
    [
      'an earlier start',
      {
        services,
        logs: {
          web: [
            [EARLIER, line],
            [NOW, 'no SECRET_KEY'],
          ],
        },
      },
    ],
    [
      'no wait for health',
      {
        services: { db: DB, web: web({ depends_on: { db: { condition: 'service_started' } } }) },
        logs: says(line),
      },
    ],
    [
      'a database that is down',
      {
        ...{ services, logs: says(line) },
        states: { db: { State: 'exited', Health: '', ExitCode: 1 } },
      },
    ],
  ]) {
    const { result } = await failedStart(t, given)
    assert.match(result.hint, /^The lab did not start: dependency failed to start/, why)
  }
})

// ---- 2. What the builder fills in, and the stages it does not build ----

const plan = (dockerfile, { platform = 'linux/amd64', build = {}, service = {} } = {}) =>
  baseImages.planBaseImages(
    { services: { web: { build: { dockerfile_inline: dockerfile, ...build }, ...service } } },
    { root: '/repo', hostRoot: '/repo', secrets: [{ name: 'TOKEN', value: 's3cret' }], platform },
  )
const refsOf = planned => {
  assert.equal(planned.kind, 'planned', JSON.stringify(planned))
  return planned.refs
}

test('the platform variables have the values the builder gives them, with and without an ARG', () => {
  const all = ['PLATFORM', 'OS', 'ARCH', 'VARIANT']
  const names = ['TARGET', 'BUILD'].flatMap(side => all.map(part => side + part))
  // A slash in the value becomes part of the image's name.
  const text = names.map(n => `FROM r.example/${n.toLowerCase()}/x\${${n}}x`).join('\n')
  const used = text + '\nFROM scratch\n' + names.map((_, i) => `COPY --from=${i} / /`).join('\n')
  assert.deepEqual(
    refsOf(plan(used, { platform: 'linux/arm64', service: { platform: 'linux/arm/v7' } })),
    [
      'r.example/buildarch/xarm64x',
      'r.example/buildos/xlinuxx',
      'r.example/buildplatform/xlinux/arm64x',
      'r.example/buildvariant/xx',
      'r.example/targetarch/xarmx',
      'r.example/targetos/xlinuxx',
      'r.example/targetplatform/xlinux/arm/v7x',
      'r.example/targetvariant/xv7x',
    ],
  )
  for (const declared of ['ARG TARGETARCH\n', 'ARG TARGETARCH\nARG BASE=app-$TARGETARCH\n'])
    assert.deepEqual(refsOf(plan(`${declared}FROM app-\${TARGETARCH}\n`)), ['app-amd64'])
  assert.deepEqual(refsOf(plan('ARG TARGETARCH\nFROM ${TARGETARCH:-none}/app\n')), ['amd64/app'])
  assert.deepEqual(
    refsOf(plan('FROM a AS x\nARG TARGETARCH\nCOPY --from=tools:$TARGETARCH / /\n')),
    ['a', 'tools:amd64'],
  )
})

test('a value the Dockerfile or the lab file gives one of them wins, as in the builder', () => {
  assert.deepEqual(refsOf(plan('ARG TARGETARCH=riscv64\nFROM app-$TARGETARCH\n')), ['app-riscv64'])
  const args = { TARGETARCH: 's390x' }
  assert.deepEqual(refsOf(plan('FROM app-$TARGETARCH\n', { build: { args } })), ['app-s390x'])
  const platforms = ['linux/amd64', 'linux/arm64']
  assert.deepEqual(refsOf(plan('FROM app-$TARGETARCH\n', { build: { platforms } })), [
    'app-amd64',
    'app-arm64',
  ])
})

test('a boot asks the engine for its platform only when a Dockerfile needs it', async () => {
  const ask = async (dockerfile, version = ok('linux/arm64\n')) => {
    const asked = []
    const docker = async args => {
      asked.push(args[0])
      return version
    }
    const model = { services: { web: { build: { dockerfile_inline: dockerfile } } } }
    const where = { root: '/repo', hostRoot: '/repo', secrets: [] }
    return { planned: await baseImages.planLabBaseImages({ docker }, model, where), asked }
  }
  const needed = await ask('FROM app-$TARGETARCH\n')
  assert.deepEqual([needed.planned.refs, needed.asked], [['app-arm64'], ['version']])
  const plain = await ask('FROM --platform=$BUILDPLATFORM node AS b\nARG TARGETARCH\nRUN x\n')
  assert.deepEqual([plain.planned.refs, plain.asked], [['node'], []])
  const silent = await ask('FROM app-$TARGETARCH\n', { code: 1, stdout: '', stderr: 'gone' })
  assert.match(silent.planned.reason, /TARGETARCH, which has no value/)
})

test('a stage this lab does not build stops nothing, whatever it names', () => {
  for (const unused of [
    'FROM $NOWHERE AS ci',
    'FROM --platform=a/b/c/d x AS ci',
    'FROM registry.example/$TOKEN AS ci',
    'FROM Not//Valid AS ci',
    'FROM node AS ci\nCOPY --from=$NOWHERE / /',
  ]) {
    const text = `ARG TOKEN\n${unused}\nFROM alpine AS deps\nFROM node:24 AS run\nCOPY --from=deps / /\n`
    const build = { args: { TOKEN: 's3cret' } }
    assert.deepEqual(refsOf(plan(text, { build })), ['alpine', 'node:24'], unused)
    assert.deepEqual(
      refsOf(plan(`${text}FROM $NOWHERE\n`, { build: { ...build, target: 'Run' } })),
      ['alpine', 'node:24'],
    )
  }
})

test('one that it does build still does, with the line to fix', () => {
  const text = 'FROM $NOWHERE AS deps\nFROM node:24\nCOPY --from=deps / /\n'
  assert.match(
    plan(text).reason,
    /line 1: the image reference \$NOWHERE uses NOWHERE, which has no value/,
  )
  assert.match(plan('FROM a\nFROM b-$NOWHERE\n').reason, /line 2/)
})

// ---- 3. The log of this start ----

test('the log of a failed start holds no line of an earlier one', async t => {
  const services = { db: DB, web: web() }
  const logs = {
    web: [
      [EARLIER, 'Error: no DATABASE_URL'],
      [NOW, 'Error: no SECRET_KEY'],
    ],
  }
  const { tail } = await failedStart(t, { services, logs })
  assert.deepEqual(tail('web'), ['web-1  | Error: no SECRET_KEY'])
})

test('memory that ran out in an earlier start is not blamed for this one', async t => {
  const heap = 'FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory'
  const { result, tail } = await failedStart(t, {
    services: { db: DB, web: web() },
    logs: {
      web: [
        [EARLIER, heap],
        [NOW, 'Error: no SECRET_KEY'],
      ],
    },
  })
  assert.equal(result.fixBy, 'compose_file')
  assert.deepEqual(tail('web'), ['web-1  | Error: no SECRET_KEY'])
})

test('a container that ran all along keeps the lines of its own run', async t => {
  const given = {
    services: { db: DB, web: web() },
    logs: { ...says('Error: no SECRET_KEY'), db: [[EARLIER, 'disk is nearly full']] },
    started: { db: '2026-12-28T08:00:00.123456789Z' },
  }
  assert.deepEqual((await failedStart(t, given)).tail('db'), ['db-1  | disk is nearly full'])
  // An engine that does not say its time: every line, as before.
  const old = {
    ...given,
    logs: {
      web: [
        [EARLIER, 'one'],
        [NOW, 'two'],
      ],
    },
    since: null,
  }
  assert.deepEqual((await failedStart(t, old)).tail('web'), ['web-1  | one', 'web-1  | two'])
})

// ---- 4. Accounts that look alike ----

const PAGE = 'GET http://app-a.test/api/me'
/** An account and what the app says of it: `[name, text]`, with `own` for what names the account. */
const answer = (handle, tenantRef, privilege, ...facts) => ({
  ...{
    persona: { handle, tenantRef, privilege },
    page: PAGE,
    duplicateOf: [],
    listsOthers: false,
    unclear: [],
  },
  facts: facts.map(([name, text, own = false]) => ({ name, text, own, digest: `#${text}` })),
})
const report = answers => appSaysReport(answers, 'p-1', { platform: 'linux' })
const SAME = /get the same answer about themselves/

/** One account of a publishing app: the role is a record of its own, far down in the answer. */
const author = (handle, privilege, id, role) =>
  answer(
    handle,
    null,
    privilege,
    ['users.id', `65f0c0ffee${id}`, true],
    ['users.slug', `${handle}-writes`, true],
    ['users.email', `${handle}@app-a.test`, true],
    ['users.profile_image', `https://app-a.test/content/images/${handle}.png`],
    ['users.accessibility', 'nightShift is off, editor is wide'],
    ['users.status', 'active'],
    ['users.roles.id', `role-${id}`],
    ['users.roles.name', role],
  )

test('a role that stands in a record of its own is a difference, and is shown first', () => {
  const { notes, lines, fixes } = report([
    author('ada', 'admin', 1, 'Administrator'),
    author('bob', 'member', 2, 'Editor'),
    author('cy', 'member', 3, 'Contributor'),
  ])
  assert.deepEqual([notes, fixes], [[], []])
  assert.match(
    lines.get('ada'),
    /^ada \(added as admin\): users\.roles\.id: role-1, users\.roles\.name: Administrator, /,
  )
  assert.match(lines.get('cy'), /users\.roles\.name: Contributor/)
})

test('so is one that has the label of an account as its value', () => {
  const as = (handle, privilege, role) =>
    answer(handle, 'org-a', privilege, ['email', handle, true], ['role', role])
  const { notes } = report([
    as('ada', 'admin', 'ADMIN'),
    as('bob', 'member', 'viewer'),
    as('cy', 'member', 'editor'),
  ])
  assert.deepEqual(notes, [])
})

/** An account of an app whose first page has everything about it in one text; `also`: other texts there, equal for all. */
const onPage = (handle, privilege, text, also = [], tenantRef = 'acme') => ({
  ...answer(handle, tenantRef, privilege, [null, text, true], ...also.map(more => [null, more])),
})

test('name, role and company in one text: each account shows its own label, so nothing is said', () => {
  for (const [admin, member] of [
    [
      ['admin-acme', 'admin-acme (admin, Acme)'],
      ['member-acme', 'member-acme (member, Acme)'],
    ],
    [
      ['ada', 'Ada Miller (Admin, Acme)'],
      ['bob', 'Bob Stone (Member, Acme)'],
    ],
    [
      ['admin', 'admin (admin)'],
      ['member', 'member (member)'],
    ],
    [
      ['ada', 'ada, admin'],
      ['bob', 'bob, member'],
    ],
  ]) {
    const { notes, fixes } = report([
      onPage(admin[0], 'admin', admin[1], ['Orders']),
      onPage(member[0], 'member', member[1], ['Orders']),
    ])
    assert.deepEqual([notes, fixes], [[], []], admin[1])
  }
  const tenants = [
    onPage('ada', 'member', 'ada (member, Acme)'),
    onPage('bob', 'member', 'bob (member, Globex)', [], 'globex'),
  ]
  assert.deepEqual(report(tenants).notes, [])
})

test('a text that does not show the label the account was added with is still warned about', () => {
  for (const [admin, member, also] of [
    // The test data made both members.
    ['admin-acme (member, Acme)', 'member-acme (member, Acme)'],
    // The label is in the name of the account only.
    ['Hi admin-acme', 'Hi member-acme'],
    // Swapped.
    ['admin-acme (member)', 'member-acme (admin)'],
    // A display name with the label in it, beside the role that both have.
    ['Acme Admin <admin-acme>', 'Acme Member <member-acme>', ['member']],
  ]) {
    const { notes } = report([
      onPage('admin-acme', 'admin', admin, also),
      onPage('member-acme', 'member', member, also),
    ])
    assert.match(notes[0] ?? '', SAME, admin)
  }
  // Only those that do not show it are named.
  const { notes } = report([
    onPage('ada', 'admin', 'ada (admin)'),
    onPage('bob', 'member', 'bob (member)'),
    onPage('cy', 'admin', 'cy (member)'),
  ])
  assert.match(
    notes[0],
    /^bob \(added as acme, member\) and cy \(added as acme, admin\) get the same/,
  )
})

test('two ordinary users of an app without tenants are no fault', () => {
  const as = (handle, tenant) =>
    answer(handle, tenant, 'member', ['id', `u-${handle}`, true], ['role', 'USER'])
  const { notes, fixes } = report([as('ada', 'ada-space'), as('bob', 'bob-space')])
  assert.equal(notes.length, 1)
  assert.match(
    notes[0],
    /an app without tenants that is how two ordinary users look: then nothing is wrong/,
  )
  assert.doesNotMatch(notes[0], /does not give them the role/)
  assert.deepEqual(fixes, [], 'nothing to run again')
})

test('a display name is still no difference, and one answer word for word is still a fault', () => {
  const as = (handle, tenant, privilege, name) =>
    answer(handle, tenant, privilege, ['email', handle, true], ['name', name], ['role', 'member'])
  const { notes, fixes } = report([
    as('ada', 'org-a', 'admin', 'Grace H'),
    as('bob', 'org-a', 'member', 'Alan T'),
    as('cy', 'org-b', 'member', 'Edsger D'),
  ])
  assert.match(notes[0], SAME)
  assert.match(notes[0], /does not give them the role and tenant/)
  assert.notDeepEqual(fixes, [])
  const whole = tenant => answer(tenant, tenant, 'member', ['login', 'root', true])
  assert.match(
    report([whole('org-a'), whole('org-b')]).notes[0],
    /does not give them the role and tenant/,
  )
})

// ---- 5. A blocked host is named as a cause only when what failed asked for it ----

const blockedBy = (...by) => ({
  ...{ host: 'telemetry.example', count: 1, phases: ['runtime'], via: ['dns'] },
  ...(by.length === 0 ? {} : { by }),
})
const summaryOf = (blockedHosts, stage = 'start') =>
  labData({
    ...{ kind: 'failed', stage, fixBy: 'compose_file', hint: '', fixes: [], blockedHosts },
    ...{ baseImageRegistries: [], credentialChecks: [], buildHosts: { kind: 'not_built' } },
    services: [
      { name: 'mail', healthy: true, logTail: [] },
      { name: 'web', healthy: false, logTail: ['Error: no SECRET_KEY'] },
    ],
  }).blockedSummary

test('a blocked host that no failed container asked for is not named as why', () => {
  for (const hosts of [[blockedBy('mail')], [blockedBy()]]) {
    const summary = summaryOf(hosts)
    assert.match(
      summary,
      /^Kovo's egress gate blocked telemetry\.example, but no container that failed/,
    )
    assert.doesNotMatch(summary, /may be why/)
  }
  const both = summaryOf([{ ...blockedBy('web'), host: 'api.example' }, blockedBy('mail')])
  assert.match(
    both,
    /blocked api\.example \(latest attempt first\), which web asked for\. It may be why/,
  )
  assert.match(both, /also blocked telemetry\.example, but no container that failed/)
})

test('one that the failed container asked for is, and so is one of a failed build', () => {
  assert.match(
    summaryOf([blockedBy('web')]),
    /which web asked for\. It may be why if the log shows a failed/,
  )
  assert.match(summaryOf([blockedBy()], 'build'), /One of them may be why/)
})

test('the services that asked come from the names Docker gives their containers', () => {
  const attempts = ['a.example', 'b.example'].map(host => ({ host, phase: 'runtime', via: 'dns' }))
  const askers = [
    { host: 'a.example', container: `${PROJECT}-web-1.${PROJECT}_default` },
    { host: 'b.example', container: `${PROJECT}-web-10.${PROJECT}_default` },
  ]
  const containers = [{ service: 'web', name: `${PROJECT}-web-1` }]
  const hosts = egress.withAskers(egress.groupBlockedHosts(attempts, 'ready'), askers, containers)
  assert.deepEqual(
    hosts.map(({ host, by }) => [host, by]),
    [
      ['a.example', ['web']],
      ['b.example', undefined],
    ],
  )
})

test('the gate of a running lab records who asked, and stays silent when Docker does not know', async t => {
  const lines = []
  const config = {
    ...{ phase: 'runtime', port: 0, allow: [], resolve: [], dns: [], tls: null, http: null },
    ...{ relays: [], fakes: [], beyond: { kind: 'refuse' } },
  }
  const known = new Map([['10.9.8.3', ['web-1.net']]])
  const namesOf = async address => known.get(address) ?? []
  const gate = await startGate(
    config,
    line => lines.push(JSON.parse(line)),
    undefined,
    undefined,
    namesOf,
  )
  t.after(() => gate.close())
  const ask = async remoteAddress => {
    const answered = Promise.withResolvers()
    const res = {
      ...{ destroyed: false, headersSent: false, writeHead: () => {}, on: () => {} },
      end: answered.resolve,
    }
    const req = {
      url: 'http://telemetry.example/',
      headers: {},
      method: 'GET',
      socket: { remoteAddress },
    }
    gate.proxy.emit('request', req, res)
    await answered.promise
    await new Promise(setImmediate)
    return lines.splice(0).filter(({ kovoEgress }) => kovoEgress !== 'listening')
  }
  const blocked = {
    kovoEgress: 'blocked',
    phase: 'runtime',
    host: 'telemetry.example',
    via: 'proxy',
  }
  const asked = { kovoEgress: 'asked', host: 'telemetry.example', by: 'web-1.net' }
  assert.deepEqual(await ask('::ffff:10.9.8.3'), [blocked, asked])
  assert.deepEqual(await ask('10.9.8.4'), [blocked])
  assert.deepEqual(await ask('127.0.0.1'), [blocked])
})
