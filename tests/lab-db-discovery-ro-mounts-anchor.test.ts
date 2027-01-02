/**
 * Lab DB anchor discovery (`lab-db-anchor.ts`), hermetic `< 5s` over a mocked container engine (SANDBOX-RULE admitted
 * `ps` / `inspect` / `exec`):
 *   - a `*_FILE` secret is read only under a read-only `/run/*` mount (`..` traversal, writable or non-`/run/*` mounts:
 *     `secret_file_refused`, no `cat`);
 *   - a DB container outside the compose project that the app env names by a shared-network DNS alias (bare host,
 *     DSN URL) is planted; an alias two outside containers answer is `alias_ambiguous` (neither is read); an alias a
 *     project container answers anchors nothing new;
 *   - typed `no_tables` / `no_engine_env` / `no_db_container` skips, and no password in any skip detail.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { admitSecretFile } from '../src/server/runtime/lab/lab-db-anchor.ts'
import {
  type LabDbPlantStartupOutcome,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { catalogAnswer } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRET = 'pg-s3cret-91d4c7'
const NET = 'net-lab-0001'

interface FakeCtr {
  readonly project: boolean
  readonly env: readonly string[]
  readonly mounts: readonly { readonly Destination: string; readonly RW: boolean }[]
  /** network id -> DNS names the engine answers there. */
  readonly networks: Readonly<Record<string, readonly string[]>>
  readonly files: Readonly<Record<string, string>>
  /** Catalog behaviour of the container's DB client. */
  readonly catalog: 'one_table' | 'empty' | 'echo_password_and_fail' | null
}

const ctr = (over: Partial<FakeCtr>): FakeCtr => ({
  project: false,
  env: [],
  mounts: [],
  networks: { [NET]: [] },
  files: {},
  catalog: null,
  ...over,
})

/** One-table catalog with no FK: a reached DB yields a report without any planting SQL. */
const oneTable = (arg: string): string =>
  catalogAnswer('postgres', arg.replace(/^--command=/, ''), {
    columns: [{ t: 'widgets', c: 'id', ty: 'int', cls: 'other', fill: 'engine_filled' }],
    primaryKeys: [{ t: 'widgets', c: 'id', seq: 1 }],
  }) ?? ''

function engine(ctrs: Readonly<Record<string, FakeCtr>>, log: string[][]): DbPlantExecutor {
  const endpoints = (c: FakeCtr) =>
    Object.fromEntries(
      Object.entries(c.networks).map(([id, names]) => [
        `name-${id}`,
        { NetworkID: id, Aliases: names.length === 0 ? null : names, DNSNames: null },
      ]),
    )
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      log.push([...argv])
      if (argv[0] === 'ps') {
        const filter = argv.at(-1)!
        const ids = Object.entries(ctrs).filter(([, c]) =>
          filter.startsWith('network=') ? filter.slice('network='.length) in c.networks : c.project,
        )
        return ids.map(([id]) => id).join('\n')
      }
      if (argv[0] === 'inspect') {
        const [, , , , format, ...ids] = argv
        if (format!.startsWith('[{{json .Id}}'))
          return ids.map(id => JSON.stringify([id, endpoints(ctrs[id]!)])).join('\n')
        const c = ctrs[ids[0]!]!
        return JSON.stringify([`/${ids[0]}`, c.env, '/', c.mounts, endpoints(c)])
      }
      assert.equal(argv[0], 'exec')
      let i = 1
      const env = new Map<string, string>()
      for (; argv[i] === '--env'; i += 2) {
        const kv = argv[i + 1]!
        env.set(kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1))
      }
      const c = ctrs[argv[i]!]!
      const [cmd, ...rest] = argv.slice(i + 1)
      if (cmd === 'cat') {
        const body = c.files[rest[1]!]
        if (body === undefined) throw new Error(`cat: ${rest[1]}: No such file or directory`)
        return body
      }
      if (cmd === 'psql') {
        if (c.catalog === 'echo_password_and_fail')
          throw new Error(`psql: login env PGPASSWORD=${env.get('PGPASSWORD')} rejected`)
        if (env.get('PGPASSWORD') !== SECRET) throw new Error('password authentication failed')
        return c.catalog === 'empty' ? '' : oneTable(argv.at(-1)!)
      }
      throw new Error(`Docker command failed (exec): ${cmd} not found`)
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

const plant = (ctrs: Readonly<Record<string, FakeCtr>>, log: string[][] = []) =>
  runLabDbPlantStartup({
    exec: engine(ctrs, log),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas: [{ handle: 'alice', tenant: null, identities: ['alice@lab.test'] }],
    signal: AbortSignal.timeout(4_000),
  })

const skipOf = (outcome: LabDbPlantStartupOutcome) => {
  assert.equal(outcome.kind, 'skipped', JSON.stringify(outcome))
  return outcome.kind === 'skipped' ? outcome : assert.fail('not skipped')
}

/** A separate DB container (another stack) answering `postgres` on the app's network, password via a secret file. */
const externalPg = (over: Partial<FakeCtr> = {}): FakeCtr =>
  ctr({
    env: [
      'POSTGRES_USER=app',
      'POSTGRES_DB=app',
      'POSTGRES_PASSWORD_FILE=/run/secrets/db_password',
    ],
    mounts: [{ Destination: '/run/secrets/db_password', RW: false }],
    networks: { [NET]: ['postgres', 'pg0123456789'] },
    files: { '/run/secrets/db_password': `${SECRET}\n` },
    catalog: 'one_table',
    ...over,
  })

const app = (env: readonly string[]): FakeCtr =>
  ctr({ project: true, env, networks: { [NET]: ['app'] } })

describe('admitSecretFile: only under a read-only /run/* mount', () => {
  const ro = (Destination: string) => ({ destination: Destination, writable: false })
  for (const [path, mounts] of [
    ['/run/secrets/db_password', [ro('/run/secrets/db_password')]],
    ['/run/secrets/db_password', [ro('/run/secrets')]],
    ['/run/app-config/pg/pass', [ro('/run/app-config/')]],
  ] as const)
    test(`admits ${path} under ${mounts[0].destination}`, () => {
      assert.deepEqual(admitSecretFile(path, mounts), { kind: 'admitted' })
    })

  for (const [path, mounts] of [
    ['/run/secrets/../../etc/shadow', [ro('/run/secrets')]],
    ['/run/secrets/./db_password', [ro('/run/secrets')]],
    ['/run/secrets/', [ro('/run/secrets')]],
    ['run/secrets/db_password', [ro('/run/secrets')]],
    ['/etc/passwd', [ro('/etc')]],
    ['/run/db_password', [ro('/run')]],
    ['/run/secrets-evil/db_password', [ro('/run/secrets')]],
    ['/run/secrets/db_password', [{ destination: '/run/secrets', writable: true }]],
    [
      '/run/secrets/rw/db_password',
      [ro('/run/secrets'), { destination: '/run/secrets/rw', writable: true }],
    ],
    ['/run/secrets/db_password', []],
  ] as const)
    test(`refuses ${path} (${mounts.map(m => `${m.destination}:${m.writable ? 'rw' : 'ro'}`).join(',')})`, () => {
      assert.equal(admitSecretFile(path, mounts).kind, 'refused')
    })
})

describe('shared-network DSN-alias discovery', () => {
  for (const env of [
    ['DB_HOST=postgres', 'DB_NAME=app', `DB_PASSWORD=${SECRET}`],
    [`DATABASE_URL=postgres://app:${SECRET}@postgres:5432/app`],
    ['JDBC_URL=jdbc:postgresql://postgres:5432/app'],
  ])
    test(`an outside DB container named by ${env[0]!.split('=')[0]} is planted (secret read once)`, async () => {
      const log: string[][] = []
      const outcome = await plant(
        {
          'app-1': app(env),
          'pg-ext': externalPg(),
          'cache-ext': ctr({ networks: { [NET]: ['cache'] } }),
        },
        log,
      )
      assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
      if (outcome.kind !== 'planted') return
      assert.deepEqual(
        outcome.databases.map(d => [d.engine, d.container, d.database]),
        [['postgres', 'pg-ext', 'app']],
      )
      const cats = log.filter(a => a[0] === 'exec' && a.includes('cat'))
      assert.deepEqual(cats, [['exec', 'pg-ext', 'cat', '--', '/run/secrets/db_password']])
      // The unnamed neighbour's env is never read (only its endpoints, by the batched inspect).
      const fullInspects = log.filter(a => a[0] === 'inspect' && !a[4]!.startsWith('[{{json .Id}}'))
      assert.deepEqual(
        fullInspects.map(a => a.at(-1)),
        ['app-1', 'pg-ext'],
      )
    })

  test('an alias two outside containers answer fails closed as alias_ambiguous; neither is read', async () => {
    const log: string[][] = []
    const skip = skipOf(
      await plant(
        {
          'app-1': app(['DB_HOST=postgres', `DB_PASSWORD=${SECRET}`]),
          'pg-a': externalPg(),
          'pg-b': externalPg(),
        },
        log,
      ),
    )
    assert.equal(skip.reason, 'alias_ambiguous')
    assert.match(
      skip.detail,
      /DB_HOST of app-1 names 2 outside containers on a shared network \(pg-a, pg-b\)/,
    )
    assert.ok(!skip.detail.includes(SECRET))
    assert.deepEqual(
      log.filter(a => a[0] === 'exec'),
      [],
      'no secret read, no client',
    )
  })

  for (const dsn of [
    `postgres://postgres:${SECRET}@db/app`,
    `mysql://app:${SECRET}@db:3306/postgres`,
    `jdbc:postgresql://db:5432/app?user=postgres`,
  ])
    test(`only the DSN host anchors: ${dsn.replace(SECRET, '<pw>')} never anchors an outside "postgres"`, async () => {
      const log: string[][] = []
      const outcome = await plant(
        {
          'app-1': app([`DATABASE_URL=${dsn}`]),
          'pg-unrelated': externalPg(),
        },
        log,
      )
      assert.notEqual(outcome.kind, 'planted', JSON.stringify(outcome))
      assert.ok(
        !log.some(a => a.includes('pg-unrelated') && !a[4]!.startsWith('[{{json .Id}}')),
        'pg-unrelated is never fully inspected or exec-ed',
      )
    })

  test('a multi-host URL authority anchors its listed host', async () => {
    const outcome = await plant({
      'app-1': app([`DATABASE_URL=postgresql://app:${SECRET}@replica:5432,postgres:5432/app`]),
      'pg-ext': externalPg(),
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
  })

  test('an alias a project container answers anchors nothing outside the project', async () => {
    const log: string[][] = []
    const outcome = await plant(
      {
        'app-1': app(['DB_HOST=postgres']),
        'pg-own': externalPg({ project: true }),
        'pg-other': externalPg(),
      },
      log,
    )
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    assert.deepEqual(
      outcome.databases.map(d => d.container),
      ['pg-own'],
    )
    assert.ok(
      !log.some(a => a.includes('pg-other') && a[0] !== 'inspect'),
      'never exec into pg-other',
    )
  })
})

describe('typed skip reasons', () => {
  test('a `..` traversal secret path on the anchored DB is secret_file_refused without a read', async () => {
    const log: string[][] = []
    const skip = skipOf(
      await plant(
        {
          'app-1': app(['DB_HOST=postgres']),
          'pg-ext': externalPg({
            env: ['POSTGRES_USER=app', 'POSTGRES_PASSWORD_FILE=/run/secrets/../../etc/shadow'],
          }),
        },
        log,
      ),
    )
    assert.equal(skip.reason, 'secret_file_refused')
    assert.match(skip.detail, /POSTGRES_PASSWORD_FILE is not a normalized absolute file path/)
    assert.deepEqual(
      log.filter(a => a[0] === 'exec'),
      [],
    )
  })

  test('a secret file under a writable /run mount is secret_file_refused', async () => {
    const skip = skipOf(
      await plant({
        'pg-1': externalPg({ project: true, mounts: [{ Destination: '/run/secrets', RW: true }] }),
      }),
    )
    assert.equal(skip.reason, 'secret_file_refused')
    assert.match(skip.detail, /is under a writable mount \(\/run\/secrets\)/)
  })

  test('a reached catalog with no table is no_tables', async () => {
    const skip = skipOf(await plant({ 'pg-1': externalPg({ project: true, catalog: 'empty' }) }))
    assert.equal(skip.reason, 'no_tables')
    assert.match(skip.detail, /postgres@pg-1: app has no table/)
  })

  test('containers naming no DB engine are no_engine_env; an empty project is no_db_container', async () => {
    const none = skipOf(
      await plant({ 'app-1': app(['REDIS_URL=redis://cache:6379', 'PATH=/usr/bin']) }),
    )
    assert.equal(none.reason, 'no_engine_env')
    const anchoredNone = skipOf(
      await plant({
        'app-1': app(['CACHE_HOST=cache']),
        'cache-ext': ctr({ networks: { [NET]: ['cache'] } }),
      }),
    )
    assert.equal(anchoredNone.reason, 'no_engine_env')
    assert.match(anchoredNone.detail, /dsn alias@cache-ext: names no DB engine/)
    assert.equal(skipOf(await plant({})).reason, 'no_db_container')
  })

  test('a client error echoing the password never leaks it into the skip detail', async () => {
    const skip = skipOf(
      await plant({
        'app-1': app([`DATABASE_URL=postgres://app:${SECRET}@postgres/app`]),
        'pg-ext': externalPg({ catalog: 'echo_password_and_fail' }),
      }),
    )
    assert.equal(skip.reason, 'db_unreachable')
    assert.ok(!skip.detail.includes(SECRET), skip.detail)
    assert.match(skip.detail, /PGPASSWORD=<redacted>/)
  })
})
