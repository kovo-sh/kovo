/**
 * Per-fork cloned PostgreSQL servers (`lab-fork-pg-server.ts`, hermetic, < 2s, scripted engine exec boundary):
 *
 * - `inspectPgServerSpec` reads the live server's image, `SHOW port` / `data_directory` / `unix_socket_directories`,
 *   the data directory owner (never root), the most specific mount covering the data directory and every attested
 *   name of the server and its fronts on the live network; an unattestable fact throws.
 * - `inspectPgServerSpec` also reads the live `pg_hba.conf` (refusing network-specific addresses, includes and `@file`
 *   lists) and whether the live identity reads `pg_authid`.
 * - `freezePgServerS0` dumps with role password hashes (or, without `pg_authid`, `--no-role-passwords` plus each
 *   attested identity's password) and restores into a labelled `S_0` volume inside a hardened `--rm --network none`
 *   init container (`initdb` as the live bootstrap role, local `trust` / host `scram-sha-256` offline only, the dump's
 *   one colliding `CREATE ROLE <bootstrap>` dropped) that installs the live `pg_hba.conf`; a failed restore reaps the
 *   init container and the volume, and the host staging files never outlive the call. A database in another encoding
 *   is dumped as UTF-8, so no byte of it is lost.
 * - `startForkIsolation` / `stopForkIsolation`: every container / volume is named write-ahead, the ledger records
 *   each resource, and stop reaps them all (newest first) on success AND after a partial start; a bridged peer that
 *   fails to detach keeps its bridge (no `network rm`) ledgered for a retry or recovery.
 * - `exposeFork`: the run's one proxy joins the fork bridge (once: an admitted peer already did) and dials the fork's
 *   attested bridge address; the target file and the forwarder go with the fork's lifetime.
 * - `startForkIsolation`'s bridge is `--internal` with `inhibit_ipv4` (no gateway address for host services).
 * - `hasSharedPgMount`: socket dirs and shared mount sources refuse, compared as the host stores them (symlinked
 *   bind paths, bind-driver volume devices, volume mountpoints; non-local drivers fail closed); unrelated app mounts
 *   pass.
 * - `admitIsolatedFork`: a writable mount the primary shares with ANY other running container (no `POSTGRES_*` env, on no
 *   live network) refuses as `fork_mounts_unattested`, as an engine that cannot attest every running container's mounts does;
 *   a mutually read-only share, the live primary itself and this run's own forks admit.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { exposeFork } from '../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import { fromTest } from './helpers/disposable.ts'
import { CANNED_OK, serveForkSocket } from './helpers/fork-ingress-engine.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { hasSharedPgMount } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { attestedShare } from './helpers/live-mount-share.ts'
import { admitIsolatedFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type {
  PgServerSpec,
  PgLiveConnection,
  PgServerS0,
} from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
  type ForkIo,
  type ForkLedger,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { releaseLabNetworkSubnet } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  pgJournalRoleFenceSql,
  pgStatementJournalArgs,
} from '../src/server/runtime/lab/lab-fork-pg-flags.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  PG_FORK_ENGINE_DATA_DIR,
  PG_FORK_ENGINE_DUMP,
  PG_FORK_ENGINE_HBA,
  PG_FORK_ENGINE_IMAGE,
  flagValues,
  idOf,
  pgForkEngine,
} from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost, PgForkEnginePrimary } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { closedSurvey } from './helpers/stack-survey.ts'
import { wholeInspect } from './helpers/whole-inspect.ts'
import type { ForkBridgePeer } from '../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import type { LiveNetworkId } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

/** The PostgreSQL adapter's inspect / freeze (the route calls the generic core with its registered adapter). */
const inspectPgServerSpec = (
  exec: DbPlantExecutor,
  input: {
    readonly live: PgLiveConnection
    readonly networkNames: readonly string[]
    readonly fronts: (serverNames: readonly string[]) => readonly string[]
    readonly signal: AbortSignal
  },
) => inspectClonedServerSpec(PG_ADAPTER, exec, input)
const freezePgServerS0 = async (
  io: ForkIo,
  input: {
    readonly runId: string
    readonly spec: PgServerSpec
    readonly identities: readonly PgLiveConnection[]
    readonly signal: AbortSignal
  },
) => clonedOrThrow(await freezeServerS0(PG_ADAPTER, io, input))

/** An isolated fork on the engine resolver (no run sinkhole: an attached stack). */
const ENGINE = { kind: 'engine_internal' } as const
const LIVE_NET = 'app-a_default'
const LIVE: PgLiveConnection = {
  engine: 'postgres',
  container: 'app-a-db-1',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pw' },
}
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

function harness(
  t: TestContext,
  opts: {
    readonly mounts?: readonly Record<string, unknown>[]
    readonly fail?: (argv: readonly string[]) => boolean
    readonly answer?: (argv: readonly string[]) => string | undefined
    readonly authid?: 't' | 'f'
    readonly major?: number
    readonly hba?: string
    readonly others?: readonly PgForkEngineHost[]
    readonly primary?: PgForkEnginePrimary
  } = {},
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfps-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const engine = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db', 'postgres'], mounts: opts.mounts }],
    fronts: [
      {
        ...{ container: 'kovo-lab-dbtap-0011', aliases: ['db', 'pg-primary'] },
        labels: { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-iso', 'dev.kovo.role': 'db-tap' },
      },
    ],
    authid: opts.authid,
    major: opts.major,
    hba: opts.hba,
    others: opts.others,
    primary: opts.primary,
  })
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push([...args])
    if (opts.fail?.(args)) throw new Error(`engine: ${args.slice(0, 2).join(' ')} failed`)
    return opts.answer?.(args) ?? engine.answer(args) ?? ''
  }
  const exec = {
    run: async (argv: readonly string[]) => {
      calls.push([...argv])
      return opts.answer?.(argv) ?? engine.answer(argv) ?? assert.fail(argv.join(' '))
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  return { io: hostForkIo({ docker, exec, supervisor }), engine, calls, stateDir }
}

const fronts = (names: readonly string[]): readonly string[] =>
  names.includes(LIVE.container) ? ['kovo-lab-dbtap-0011'] : []

test('inspectPgServerSpec attests the live server and folds its fronts into the aliases', async t => {
  const h = harness(t)
  const spec = await inspectPgServerSpec(h.io.live.exec, {
    live: LIVE,
    networkNames: [LIVE_NET],
    fronts,
    signal: signal(),
  })
  assert.equal(spec.image, PG_FORK_ENGINE_IMAGE)
  assert.equal(spec.port, 5432)
  assert.equal(spec.user, '999:999')
  assert.equal(spec.dataDirectory, PG_FORK_ENGINE_DATA_DIR)
  assert.equal(spec.dataMount, PG_FORK_ENGINE_DATA_DIR)
  assert.deepEqual(spec.socketDirs, ['/var/run/postgresql'])
  const [network, ...otherNetworks] = spec.networks
  assert.ok(network && otherNetworks.length === 0)
  assert.equal(network.networkName, LIVE_NET)
  const { aliases } = network
  for (const alias of ['db', 'postgres', 'pg-primary', LIVE.container, 'kovo-lab-dbtap-0011'])
    assert.ok(aliases.includes(alias), alias)
  assert.deepEqual(aliases, [...aliases].sort())
  assert.equal(spec.hba, PG_FORK_ENGINE_HBA)
  assert.deepEqual(spec.rolePasswords, { kind: 'dumped_hashes' })
  assert.equal(spec.bootstrapRole, 'postgres')
  // Every argv ran admitted, through the live server's own client identity.
  for (const argv of h.calls) assertSandboxRuleArgv(argv, 'lab')
  // The most specific covering mount wins (a data dir beneath the image's VOLUME, PostgreSQL 18 layout).
  const nested = harness(t, {
    mounts: [
      { Type: 'volume', Name: 'v-root', Destination: '/var/lib', RW: true },
      { Type: 'volume', Name: 'v-pg', Destination: '/var/lib/postgresql', RW: true },
    ],
  })
  const nestedSpec = await inspectPgServerSpec(nested.io.live.exec, {
    live: LIVE,
    networkNames: [LIVE_NET],
    fronts: () => [],
    signal: signal(),
  })
  assert.equal(nestedSpec.dataMount, '/var/lib/postgresql')
})

test('inspectPgServerSpec fails closed on a root data dir owner, a foreign network, or an unaliasable name', async t => {
  const root = harness(t)
  const rootExec = {
    run: async (argv: readonly string[]) =>
      argv.includes('%u:%g') ? '0:0\n' : (root.engine.answer(argv) ?? ''),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const input = { live: LIVE, networkNames: [LIVE_NET], fronts: () => [], signal: signal() }
  await assert.rejects(inspectPgServerSpec(rootExec, input), /non-root/)
  const h = harness(t)
  await assert.rejects(
    inspectPgServerSpec(h.io.live.exec, { ...input, networkNames: ['other_net'] }),
    /0 endpoints on other_net/,
  )
  const bad = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db:5432'] }],
  })
  const badExec = {
    run: async (argv: readonly string[]) => bad.answer(argv) ?? '',
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  await assert.rejects(inspectPgServerSpec(badExec, input), /no fork can alias/)
})

async function specOf(h: ReturnType<typeof harness>) {
  return inspectPgServerSpec(h.io.live.exec, {
    live: LIVE,
    networkNames: [LIVE_NET],
    fronts,
    signal: signal(),
  })
}

/** The init container's bind-mounted staging files, read while the (scripted) restore runs. */
function stagedFiles(argv: readonly string[]): { dump: string; hba: string } | undefined {
  if (argv[0] !== 'run' || !argv.some(a => a.startsWith('kovo-lab-pgs0init-'))) return undefined
  const source = (target: string): string => {
    const mount = flagValues(argv, '--mount').find(m => m.includes(`,target=${target},`))
    return readFileSync(/source=([^,]+)/.exec(mount ?? '')?.[1] ?? assert.fail(target), 'utf8')
  }
  return { dump: source('/kovo-pg-s0.sql'), hba: source('/kovo-pg-hba.conf') }
}

test('freezePgServerS0 keeps role password hashes, installs the live pg_hba.conf and never trusts host clients', async t => {
  let staged: { dump: string; hba: string } | undefined
  const h = harness(t, {
    answer: argv => {
      staged ??= stagedFiles(argv)
      return undefined
    },
  })
  const spec = await specOf(h)
  const s0 = await freezePgServerS0(h.io, {
    runId: 'run-s0',
    spec,
    identities: [LIVE],
    signal: signal(),
  })
  assert.match(s0.volume, /^kovo-lab-pgs0-[0-9a-f]{12}$/)
  const [dump] = h.engine.dumps
  assert.deepEqual(dump, [
    'exec',
    '--env',
    'PGCLIENTENCODING=UTF8',
    '--env',
    'PGPASSWORD=pw',
    LIVE.container,
    'pg_dumpall',
    '--no-password',
    '--username=app',
    '--database=app',
  ])
  const [init] = h.engine.s0Inits
  assert.ok(init)
  assertSandboxRuleArgv(init, 'lab')
  assert.deepEqual(flagValues(init, '--network'), ['none'])
  assert.deepEqual(flagValues(init, '--user'), ['999:999'])
  assert.ok(init.includes('--rm') && init.includes('--read-only') && init.includes('ALL'))
  assert.ok(init.includes('dev.kovo.run=run-s0') && init.includes('dev.kovo.role=pg-s0'))
  const mounts = flagValues(init, '--mount')
  assert.ok(mounts.includes(`type=volume,source=${s0.volume},target=${PG_FORK_ENGINE_DATA_DIR}`))
  const binds = mounts.filter(m => m.startsWith('type=bind,'))
  assert.equal(binds.length, 2)
  assert.match(binds[0] ?? '', /,target=\/kovo-pg-s0\.sql,readonly$/)
  assert.match(binds[1] ?? '', /,target=\/kovo-pg-hba\.conf,readonly$/)
  for (const bind of binds)
    assert.ok(bind.startsWith(`type=bind,source=${join(h.stateDir, 'pg-fork-s0-')}`), bind)
  assert.deepEqual(flagValues(init, '--env'), [
    `KOVO_PGDATA=${PG_FORK_ENGINE_DATA_DIR}`,
    'KOVO_PGPORT=5432',
    'KOVO_PGSU=postgres',
    "KOVO_PGOPTIONS='-c' 'default_transaction_read_only=off'",
  ])
  assert.equal(init[init.indexOf('--') + 1], PG_FORK_ENGINE_IMAGE)
  const script = init.at(-1) ?? ''
  assert.match(
    script,
    /initdb --username="\$KOVO_PGSU" --auth-local=trust --auth-host=scram-sha-256/,
  )
  assert.doesNotMatch(script, /--auth=trust|host all all all trust/)
  assert.match(script, /cp \/kovo-pg-hba\.conf "\$KOVO_PGDATA\/pg_hba\.conf"/)
  assert.ok(script.indexOf('cp /kovo-pg-hba.conf') < script.indexOf('--mode=fast stop'))
  assert.match(script, /--set=ON_ERROR_STOP=1/)
  assert.doesNotMatch(
    script,
    /reset/i,
    'S_0 stages no reset script: every fork is a clone of its own',
  )
  // The live pg_hba.conf verbatim; the dump keeps its own hashes (no attested password) minus the one roles-section
  // `CREATE ROLE postgres;` the clone's initdb already made (a same-text line past `\connect` is data: kept).
  assert.ok(staged)
  assert.equal(staged.hba, PG_FORK_ENGINE_HBA)
  const expected = PG_FORK_ENGINE_DUMP.replace('CREATE ROLE postgres;\n', '')
  // The statement journal's role-override fence runs right after the dump (`lab-fork-pg-flags.ts`).
  const fence = pgJournalRoleFenceSql()
  assert.equal(staged.dump, `${expected}\nSET standard_conforming_strings = on;\n${fence}\n`)
  assert.doesNotMatch(staged.dump, /PASSWORD 'pw'/)
  // The S_0 volume stays named for the run; the init container and the host staging files are gone.
  const record = readLabRunRecord(h.stateDir, 'run-s0')
  assert.deepEqual(record?.volumes, [s0.volume])
  assert.deepEqual(record?.containerNames, [])
  assert.deepEqual(
    readdirSync(h.stateDir).filter(f => f.startsWith('pg-fork-s0-')),
    [],
    'the host dump never outlives the freeze',
  )
})

/** `pg_dumpall` over one LATIN1 database: real bytes, in the database's encoding unless the client asks for UTF-8. */
const LATIN1_DUMPALL = `
const encoding = process.env.PGCLIENTENCODING === 'UTF8' ? 'UTF8' : 'LATIN1'
const dump = ['CREATE ROLE postgres;', '\\\\connect legacy', "SET client_encoding = '" + encoding + "';",
  "INSERT INTO t VALUES ('caf\\u00e9');", '']
process.stdout.write(Buffer.from(dump.join('\\n'), encoding === 'UTF8' ? 'utf8' : 'latin1'))
`

test('freezePgServerS0 loses no byte of a LATIN1 database', async t => {
  let staged: { dump: string; hba: string } | undefined
  const h = harness(t, {
    answer: argv => {
      staged ??= stagedFiles(argv)
      return undefined
    },
  })
  const spec = await specOf(h)
  const { exec } = h.io.live
  const run: DbPlantExecutor['run'] = async (argv, s) => {
    if (!argv.includes('pg_dumpall')) return exec.run(argv, s)
    const env = Object.fromEntries(flagValues(argv, '--env').map(pair => pair.split('=', 2)))
    // Decoded as the engine runner decodes every command's output.
    return (await promisify(execFile)(process.execPath, ['-e', LATIN1_DUMPALL], { env })).stdout
  }
  const io: ForkIo = { ...h.io, live: { ...h.io.live, exec: { ...exec, run } } }
  await freezePgServerS0(io, { runId: 'run-s0', spec, identities: [LIVE], signal: signal() })
  assert.ok(staged)
  assert.match(
    staged.dump,
    /^SET client_encoding = 'UTF8';\nINSERT INTO t VALUES \('caf\u00e9'\);$/m,
  )
})

test('freezePgServerS0 without pg_authid sets each attested identity password; ambiguity fails closed', async t => {
  let staged: { dump: string; hba: string } | undefined
  const h = harness(t, {
    authid: 'f',
    answer: argv => {
      staged ??= stagedFiles(argv)
      return undefined
    },
  })
  const spec = await specOf(h)
  assert.deepEqual(spec.rolePasswords, { kind: 'attested_identities' })
  const reader: PgLiveConnection = {
    ...LIVE,
    user: `o'brien "ro"`,
    auth: { kind: 'password_env', password: "it's" },
  }
  const local: PgLiveConnection = { ...LIVE, user: 'ops', auth: { kind: 'container_local' } }
  await freezePgServerS0(h.io, {
    runId: 'run-s0',
    spec,
    identities: [LIVE, reader, local],
    signal: signal(),
  })
  assert.ok(h.engine.dumps[0]?.includes('--no-role-passwords'))
  assert.ok(staged)
  assert.ok(
    staged.dump.endsWith(
      [
        '',
        'SET standard_conforming_strings = on;',
        pgJournalRoleFenceSql(),
        `ALTER ROLE "app" PASSWORD 'pw';`,
        `ALTER ROLE "o'brien ""ro""" PASSWORD 'it''s';`,
        '',
      ].join('\n'),
    ),
    staged.dump,
  )
  const conflicting = { ...LIVE, auth: { kind: 'password_env', password: 'other' } } as const
  await assert.rejects(
    freezePgServerS0(h.io, {
      runId: 'run-s0',
      spec,
      identities: [LIVE, conflicting],
      signal: signal(),
    }),
    /role app has no single attested password/,
  )
  assert.equal(h.engine.dumps.length, 1, 'an ambiguous identity set never dumps')
  // A dump that never creates the bootstrap role in its roles section is not one the restore understands.
  const odd = harness(t, {
    answer: argv =>
      argv.includes('pg_dumpall') ? '\\connect app\nCREATE ROLE postgres;\n' : undefined,
  })
  await assert.rejects(
    freezePgServerS0(odd.io, {
      runId: 'run-s0',
      spec: await specOf(odd),
      identities: [LIVE],
      signal: signal(),
    }),
    /never creates bootstrap role postgres/,
  )
  assert.deepEqual(odd.engine.volumes, [], 'nothing created')
  assert.ok(!readdirSync(h.stateDir).some(f => f.startsWith('pg-fork-s0-')))
})

test('inspectPgServerSpec refuses a pg_hba.conf the fork bridge would match differently', async t => {
  for (const [hba, why] of [
    ['host all all 172.18.0.0/16 reject\nhost all all all trust\n', /live-network address/],
    ['host all all 10.0.0.5 255.255.255.255 trust\n', /live-network address/],
    ['host all all app.example trust\n', /live-network address/],
    ['include /etc/pg/extra.conf\n', /not a reproducible record/],
    ['host all @admins all md5\n', /file the clone cannot attest/],
    ['# nothing\n', /admits no client/],
    ['host all "all trust\n', /unterminated quote/],
  ] as const) {
    const h = harness(t, { hba })
    await assert.rejects(specOf(h), why, hba)
  }
  for (const hba of [
    'local all all peer\nhost all all samenet md5\n',
    'hostssl all all 0.0.0.0/0 scram-sha-256 # every remote client\n',
    'host all all 127.0.0.1 255.255.255.255 trust\nhost all all ::0/0 md5\n',
    'host all all \\\n  all md5\n',
  ]) {
    const h = harness(t, { hba })
    assert.equal((await specOf(h)).hba, hba)
  }
})

test('freezePgServerS0 reaps the init container and the S_0 volume when the restore fails', async t => {
  const h = harness(t, {
    fail: argv => argv[0] === 'run' && argv.some(a => a.startsWith('kovo-lab-pgs0init-')),
  })
  const spec = await specOf(h)
  await assert.rejects(
    freezePgServerS0(h.io, { runId: 'run-s0', spec, identities: [LIVE], signal: signal() }),
    /engine: run --rm failed/,
  )
  const [created] = h.engine.volumes
  assert.ok(created)
  assert.deepEqual(h.engine.removedVolumes, [created])
  const init = h.calls.find(a => a[0] === 'run')?.find(a => a.startsWith('kovo-lab-pgs0init-'))
  assert.ok(init && h.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(init)))
  assert.equal(readLabRunRecord(h.stateDir, 'run-s0'), null, 'nothing stays named')
  assert.ok(!readdirSync(h.stateDir).some(f => f.startsWith('pg-fork-s0-')))
})

/** The journal settings only PostgreSQL 13 and later have: an older server refuses to start on their names. */
const PARAMETER_SETTINGS = ['log_parameter_max_length', 'log_parameter_max_length_on_error']

for (const major of [12, 13])
  test(`PostgreSQL ${major}: the clone starts with the journal settings its live server has`, async t => {
    const h = harness(t, { major })
    const s0 = await frozen(h)
    clonedOrThrow(
      await startForkIsolation(
        h.io,
        {
          ...{ runId: 'run-iso', servers: [s0], peers: [], resolver: ENGINE },
          ...{ ...noSiblings(LIVE_NET), readyTimeoutMs: 2_000, signal: signal() },
        },
        { runId: 'run-iso', created: [] },
      ),
    )
    const [clone = []] = h.engine.clones
    const settings = flagValues(clone, '-c')
    assert.ok(
      settings.includes('log_statement=all') && settings.includes('log_directory=kovo-journal'),
    )
    assert.deepEqual(
      settings.filter(s => s.startsWith('log_parameter_')),
      major < 13 ? [] : PARAMETER_SETTINGS.map(name => `${name}=-1`),
    )
  })

async function frozen(h: ReturnType<typeof harness>): Promise<PgServerS0> {
  const spec = await specOf(h)
  return freezePgServerS0(h.io, { runId: 'run-iso', spec, identities: [LIVE], signal: signal() })
}

test('startForkIsolation runs a hardened clone only on a fresh --internal bridge; stop reaps everything', async t => {
  const h = harness(t)
  const s0 = await frozen(h)
  const ledger: ForkLedger = { runId: 'run-iso', created: [] }
  const iso = clonedOrThrow(
    await startForkIsolation(
      h.io,
      {
        runId: 'run-iso',
        servers: [s0],
        peers: [],
        resolver: ENGINE,
        ...noSiblings(LIVE_NET),
        readyTimeoutMs: 2_000,
        signal: signal(),
      },
      ledger,
    ),
  )
  assert.match(iso.network, /^kovo-lab-forknet-[0-9a-f]{12}$/)
  const create = h.calls.find(a => a[0] === 'network' && a[1] === 'create')
  assert.ok(create)
  assertSandboxRuleArgv(create, 'lab')
  assert.ok(create.includes('--internal') && create.includes('dev.kovo.run=run-iso'))
  // The one lab-bridge path: IPv4 gateway inhibited and an allocator-pinned 10.220.0.0/18 block.
  assert.deepEqual(flagValues(create, '-o'), ['com.docker.network.bridge.inhibit_ipv4=true'])
  assert.match(flagValues(create, '--subnet')[0] ?? '', /^10\.220\.\d{1,3}\.\d{1,3}\/2[6-8]$/)
  assert.ok(flagValues(create, '--label').includes('dev.kovo.role=fork'))
  const [clone] = h.engine.clones
  assert.ok(clone)
  assertSandboxRuleArgv(clone, 'lab')
  assert.deepEqual(flagValues(clone, '--network'), [iso.network])
  assert.deepEqual(flagValues(clone, '--user'), ['999:999'])
  assert.ok(clone.includes('--read-only') && clone.includes('no-new-privileges:true'))
  assert.deepEqual(flagValues(clone, '--tmpfs'), ['/tmp', '/var/run/postgresql'])
  assert.deepEqual(flagValues(clone, '--network-alias'), s0.spec.networks[0]?.aliases)
  assert.deepEqual(clone.slice(clone.indexOf('--') + 1), [
    PG_FORK_ENGINE_IMAGE,
    ...pgStatementJournalArgs(PARAMETER_SETTINGS.join('\n')),
    '-D',
    PG_FORK_ENGINE_DATA_DIR,
    '-p',
    '5432',
    '-c',
    'listen_addresses=*',
  ])
  const cloneName = clone[clone.indexOf('--name') + 1]!
  const journal = {
    kind: 'postgres',
    container: cloneName,
    dataDirectory: PG_FORK_ENGINE_DATA_DIR,
    superuserRoles: ['postgres'],
  }
  assert.deepEqual(iso.clones, [{ live: LIVE, container: cloneName, journal }])
  // The clone volume is a copy of S_0 (an offline `cp -a` helper), mounted at the live data mount.
  const copy = h.calls.find(a => a[0] === 'run' && a.some(v => v.startsWith('kovo-lab-volclone-')))
  assert.ok(
    copy?.some(a => a.startsWith(`type=volume,source=${s0.volume},`) && a.endsWith(',readonly')),
  )
  assert.ok(h.calls.some(a => a[0] === 'exec' && a[1] === cloneName && a[2] === 'pg_isready'))
  assert.deepEqual(
    ledger.created.map(r => r.kind),
    ['network', 'volume', 'container'],
  )
  const record = readLabRunRecord(h.stateDir, 'run-iso')
  assert.ok(record?.containerNames.includes(cloneName))
  assert.equal(record?.volumes.length, 2, 'S_0 + the clone volume')

  await stopForkIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
  assert.deepEqual(h.engine.removedNetworks, [iso.network])
  assert.equal(releaseLabNetworkSubnet(iso.network), false, 'stop returned the bridge subnet block')
  assert.ok(h.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(cloneName)))
  assert.deepEqual(readLabRunRecord(h.stateDir, 'run-iso')?.volumes, [s0.volume])
  const rmCalls = h.calls.length
  await stopForkIsolation(h.io, ledger) // idempotent
  assert.equal(h.calls.length, rmCalls)
})

test('a partial start (clone run fails) leaves every created resource to stop, which reaps them all', async t => {
  const h = harness(t, {
    fail: argv => argv[0] === 'run' && argv.some(a => a.startsWith('kovo-lab-forkpg-')),
  })
  const s0 = await frozen(h)
  const ledger: ForkLedger = { runId: 'run-iso', created: [] }
  await assert.rejects(
    startForkIsolation(
      h.io,
      {
        runId: 'run-iso',
        servers: [s0],
        peers: [],
        resolver: ENGINE,
        ...noSiblings(LIVE_NET),
        readyTimeoutMs: 2_000,
        signal: signal(),
      },
      ledger,
    ),
    /engine: run -d failed/,
  )
  assert.deepEqual(
    ledger.created.map(r => r.kind),
    ['network', 'volume', 'container'],
    'the clone was named write-ahead before its run',
  )
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
  assert.equal(h.engine.removedNetworks.length, 1)
  const record = readLabRunRecord(h.stateDir, 'run-iso')
  assert.deepEqual(record?.containerNames, [])
  assert.deepEqual(record?.volumes, [s0.volume])
})

test('bridged peers: each attachment is ledgered before connect and detached before the bridge goes', async t => {
  const attestedBy = 'sensors_descriptor' as const
  const peer = (digit: string, name: string, aliases: readonly string[]): ForkBridgePeer => ({
    ...{ container: digit.repeat(64), name, aliases, attestedBy },
    // Its other network is none of the stack's, so the fork has no bridge for it.
    endpoints: [LIVE_NET, 'elsewhere'].map(network => ({
      ...{ network: network as LiveNetworkId, aliases },
    })),
  })
  const cache = peer('c', 'app-a-cache-1', ['cache'])
  const mail = peer('e', 'app-a-mail-1', ['mail', 'smtp'])
  // `mail`'s connect fails; whether it landed is read back from the engine, never assumed.
  let mailListed = false
  const h = harness(t, {
    fail: argv =>
      (argv[1] === 'connect' && argv.includes(mail.container)) ||
      (argv[1] === 'disconnect' && argv.includes(mail.container)),
    answer: argv =>
      argv[0] === 'network' && argv[1] === 'inspect' && argv.at(-1)?.startsWith('kovo-lab-forknet-')
        ? JSON.stringify(mailListed ? { [mail.container]: {} } : {})
        : undefined,
  })
  const s0 = await frozen(h)
  const isolate = {
    runId: 'run-iso',
    servers: [s0],
    peers: [cache, mail],
    resolver: ENGINE,
    ...noSiblings(LIVE_NET),
    readyTimeoutMs: 2_000,
    signal: signal(),
  }
  const ledger: ForkLedger = { runId: 'run-iso', created: [] }
  await assert.rejects(startForkIsolation(h.io, isolate, ledger), /network connect failed/)
  const network = h.engine.networks[0]!
  assert.deepEqual(h.engine.connects, [
    ['network', 'connect', '--alias', 'cache', network, cache.container],
  ])
  assert.deepEqual(
    ledger.created.filter(r => r.kind === 'attachment'),
    [cache, mail].map(p => ({ kind: 'attachment', network, container: p.container })),
    'both named before their connect',
  )
  for (const argv of h.calls.filter(a => a[0] === 'network')) assertSandboxRuleArgv(argv, 'lab')
  // A failed detach of a peer the engine still lists keeps it in the ledger and rejects; the bridge it is still on is
  // never removed (no `network rm` while a peer may stay dual-homed): it stays ledgered and in the run record.
  mailListed = true
  await assert.rejects(stopForkIsolation(h.io, ledger), (err: unknown) => {
    const text = err instanceof AggregateError ? err.errors.map(String).join('\n') : String(err)
    assert.match(text, /network disconnect failed/)
    assert.match(text, /network rm .* skipped: a bridged peer failed to detach/)
    return true
  })
  assert.deepEqual(ledger.created, [
    { kind: 'network', name: network },
    { kind: 'attachment', network, container: mail.container },
  ])
  assert.ok(
    !h.calls.some(a => a[0] === 'network' && a[1] === 'rm'),
    'no network rm after a failed detach',
  )
  // Once the engine no longer lists it, stop settles; `cache` was detached before the bridge `rm`.
  mailListed = false
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
  const detach = ['network', 'disconnect', '--force', network, cache.container].join(' ')
  const at = (line: string) => h.calls.findIndex(a => a.join(' ') === line)
  assert.ok(at(detach) >= 0 && at(detach) < at(`network rm ${network}`))
})

test('a clone that never accepts connections fails the start at the deadline (fail closed)', async t => {
  const h = harness(t, { fail: argv => argv[0] === 'exec' && argv.includes('pg_isready') })
  const s0 = await frozen(h)
  const ledger: ForkLedger = { runId: 'run-iso', created: [] }
  await assert.rejects(
    startForkIsolation(
      h.io,
      {
        runId: 'run-iso',
        servers: [s0],
        peers: [],
        resolver: ENGINE,
        ...noSiblings(LIVE_NET),
        readyTimeoutMs: 300,
        signal: signal(),
      },
      ledger,
    ),
    /not ready after 300ms/,
  )
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual(ledger.created, [])
})

/** A fork app on its own bridge, and what `exposeFork` opens it with (a booted run's `fork.sock`). */
async function exposable(t: TestContext, h: ReturnType<typeof harness>, forkNetwork: string) {
  const proxyDir = mkdtempSync(join(tmpdir(), 'kfxp-'))
  t.after(() => rmSync(proxyDir, { recursive: true, force: true }))
  const socket = await serveForkSocket(fromTest(t), proxyDir, CANNED_OK)
  const container = 'kovo-lab-fork-0011aabbccdd'
  await h.io.pod.docker(['run', '-d', '--name', container, '--network', forkNetwork], signal())
  const lifetime = openForkLifetime(labForkIds.of('kovo_fork_a'), async () => ({
    kind: 'gone',
    faults: [],
  }))
  t.after(() => lifetime.close())
  const proxyContainer = 'kovo-lab-proxy-0011aabb'
  const input = {
    ...{
      runId: 'run-iso',
      forkId: labForkIds.of('kovo_fork_a'),
      container,
      forkNetwork,
      port: 3000,
    },
    bridges: new Map([[LIVE_NET, forkNetwork]]),
    binding: { kind: 'booted_run_proxy', proxyDir, proxyContainer },
    originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
    signal: signal(),
  } as const
  const targetFile = join(proxyDir, 'fork-kovo_fork_a.target')
  return { input, lifetime, proxyContainer, targetFile, routed: socket.routed }
}

test('exposeFork joins the run proxy to the bridge, dials the fork address on it, and ends with the lifetime', async t => {
  const h = harness(t)
  const s0 = await frozen(h)
  const ledger: ForkLedger = { runId: 'run-iso', created: [] }
  const iso = clonedOrThrow(
    await startForkIsolation(
      h.io,
      {
        ...{ runId: 'run-iso', servers: [s0], peers: [], resolver: ENGINE },
        ...{ ...noSiblings(LIVE_NET), readyTimeoutMs: 2_000, signal: signal() },
      },
      ledger,
    ),
  )
  const x = await exposable(t, h, iso.network)
  const { origin } = await exposeFork(h.io, { ...x.input, peers: [] }, ledger, x.lifetime)
  assert.equal((await fetch(origin)).status, 200)
  assert.deepEqual(x.routed, ['FORK kovo_fork_a -> 10.89.0.10:3000'])
  assert.deepEqual(h.engine.connects, [['network', 'connect', iso.network, x.proxyContainer]])
  const attachment = { kind: 'attachment', network: iso.network, container: x.proxyContainer }
  assert.deepEqual(ledger.created.at(-1), attachment)
  await x.lifetime.close()
  assert.equal(existsSync(x.targetFile), false, 'no target names a fork that is ending')
  await assert.rejects(fetch(origin), 'the forwarder is closed')
  await stopForkIsolation(h.io, ledger)
  assert.deepEqual(h.engine.removedNetworks, [iso.network])
})

test('exposeFork never joins a proxy admission already bridged there, by its name or its id', async t => {
  const network = 'kovo-lab-forknet-0011aabbccdd'
  for (const peer of [
    { name: 'kovo-lab-proxy-0011aabb', container: 'f'.repeat(64) },
    { name: 'renamed', container: 'kovo-lab-proxy-0011aabb' },
  ]) {
    const h = harness(t)
    h.engine.networks.push(network)
    const x = await exposable(t, h, network)
    const ledger: ForkLedger = { runId: 'run-iso', created: [] }
    const on = (live: string) => {
      const aliases = ['kovo-egress']
      const endpoints = [{ network: live as LiveNetworkId, aliases }]
      return [{ ...peer, aliases, endpoints, attestedBy: 'run_egress_sink' as const }]
    }
    await exposeFork(h.io, { ...x.input, peers: on(LIVE_NET) }, ledger, x.lifetime)
    assert.deepEqual(h.engine.connects, [])
    assert.deepEqual(ledger.created, [], 'the peer endpoint is already in the isolation ledger')
    // On another bridge of the fork alone, it could not dial the app.
    const bridges = new Map([...x.input.bridges, ['net-backend', 'kovo-lab-forknet-bb']])
    const beside = { ...x.input, bridges, peers: on('net-backend') }
    await exposeFork(h.io, beside, ledger, x.lifetime)
    assert.deepEqual(h.engine.connects, [['network', 'connect', network, x.proxyContainer]])
  }
})

test('exposeFork refuses a fork without a private address on the bridge, before it joins or writes anything', async t => {
  const network = 'kovo-lab-forknet-aa'
  const h = harness(t, {
    answer: argv =>
      argv[4] === '{{json .NetworkSettings.Networks}}'
        ? JSON.stringify({ [network]: { IPAddress: '8.8.8.8' } })
        : undefined,
  })
  const x = await exposable(t, h, network)
  const ledger: ForkLedger = { runId: 'run-iso', created: [] }
  await assert.rejects(
    exposeFork(h.io, { ...x.input, peers: [] }, ledger, x.lifetime),
    /no private IPv4/,
  )
  assert.deepEqual([ledger.created, h.engine.connects], [[], []])
  assert.equal(existsSync(x.targetFile), false)
})

test('hasSharedPgMount refuses socket dirs and shared mount sources as the host stores them', async t => {
  const host = mkdtempSync(join(tmpdir(), 'kfps-mounts-'))
  t.after(() => rmSync(host, { recursive: true, force: true }))
  mkdirSync(join(host, 'pg', 'conf'), { recursive: true })
  mkdirSync(join(host, 'app'))
  symlinkSync(join(host, 'pg'), join(host, 'app', 'pg-link'))
  const volumes: Record<string, Record<string, unknown>> = {
    'bind-backed': {
      Driver: 'local',
      Mountpoint: '/var/lib/docker/volumes/bind-backed/_data',
      Options: { type: 'none', o: 'bind', device: `${host}/app/pg-link/conf` },
    },
    'bind-backed-app': {
      Driver: 'local',
      Mountpoint: '/var/lib/docker/volumes/bind-backed-app/_data',
      Options: { type: 'none', o: 'bind', device: join(host, 'app') },
    },
    nfs: {
      Driver: 'local',
      Mountpoint: '/var/lib/docker/volumes/nfs/_data',
      Options: { type: 'nfs', o: 'addr=10.0.0.1', device: ':/x' },
    },
    plugin: { Driver: 'rexray', Mountpoint: '/var/lib/rexray/plugin', Options: null },
  }
  const engine = pgForkEngine({ network: LIVE_NET, servers: [], volumes })
  const inspected: string[] = []
  const exec = {
    run: async (argv: readonly string[]) => {
      assertSandboxRuleArgv(argv, 'lab')
      inspected.push(argv.at(-1) ?? '')
      return engine.answer(argv) ?? assert.fail(argv.join(' '))
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const live: AttachMount[] = [
    { kind: 'volume', name: 'pgdata', target: '/var/lib/postgresql/data', readOnly: false },
    { kind: 'bind', source: join(host, 'pg', 'conf'), target: '/etc/postgresql', readOnly: true },
  ]
  const vol = (name: string, target: string): AttachMount => ({
    kind: 'volume',
    name,
    target,
    readOnly: false,
  })
  const bind = (source: string, target: string): AttachMount => ({
    kind: 'bind',
    source,
    target,
    readOnly: false,
  })
  const shared = (mount: AttachMount, liveMounts = live): Promise<boolean> =>
    attestedShare(
      hasSharedPgMount(exec, {
        primaryMounts: [mount],
        livePgMounts: liveMounts,
        otherMounts: [],
        mountCache: new LabForkMountCache(),
        unixSocketDirs: ['/srv/pgsock'],
        signal: signal(),
      }),
    )
  for (const mount of [
    vol('sock', '/var/run/postgresql'),
    vol('sock', '/run/postgresql'),
    vol('sock', '/run'),
    vol('sock', '/var/run/postgresql/inner'),
    vol('sock', '/var/run//postgresql/../postgresql'),
    vol('sock', '/srv/pgsock'),
    vol('pgdata', '/mnt/peek'),
    bind(join(host, 'pg'), '/mnt/conf'),
    bind(join(host, 'pg', 'conf', 'sub'), '/mnt/conf'),
    // Spellings of the live bind source: dot segments, duplicate slashes, a symlinked ancestor.
    bind(`${host}/app/../pg//conf`, '/mnt/conf'),
    bind(join(host, 'app', 'pg-link'), '/mnt/conf'),
    bind(join(host, 'app', 'pg-link', 'conf', 'missing'), '/mnt/conf'),
    // A bind-driver named volume whose device (through the symlink) is the live bind source.
    vol('bind-backed', '/srv/data'),
    // The live data volume's own mountpoint, bound by path.
    bind('/var/lib/docker/volumes/pgdata/_data', '/mnt/peek'),
    bind('/var/lib/docker/volumes', '/mnt/all'),
    // A device the host cannot attest, or a non-local driver: shared.
    vol('nfs', '/srv/nfs'),
    vol('plugin', '/srv/plugin'),
  ])
    assert.equal(await shared(mount), true, JSON.stringify(mount))
  // A live bind-driver volume sharing a primary's bind path (through a symlink) is caught from the live side too.
  const liveBindBacked = [vol('bind-backed-app', '/var/lib/postgresql/data')]
  assert.equal(await shared(bind(join(host, 'app'), '/srv/app'), liveBindBacked), true)
  assert.equal(await shared(bind(join(host, 'pg'), '/srv/pg'), liveBindBacked), false)
  for (const mount of [
    vol('uploads', '/app/uploads'),
    bind(join(host, 'app'), '/srv/app'),
    bind(`${host}/pgx`, '/mnt/x'),
    bind('/srv/checkout/app', '/srv/app'),
  ])
    assert.equal(await shared(mount), false, JSON.stringify(mount))
  assert.ok(inspected.includes('pgdata') && inspected.includes('uploads'), 'every volume inspected')
  assert.equal(
    await attestedShare(
      hasSharedPgMount(exec, {
        primaryMounts: [],
        livePgMounts: live,
        otherMounts: [],
        mountCache: new LabForkMountCache(),
        unixSocketDirs: [],
        signal: signal(),
      }),
    ),
    false,
  )
  // A volume the engine cannot inspect settles nothing (the caller refuses this checkout), never compares as unshared.
  const failing = {
    run: async (argv: readonly string[]) =>
      argv[0] === 'info' ? exec.run(argv) : assert.fail('volume inspect failed'),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const uninspected = await hasSharedPgMount(failing, {
    primaryMounts: [vol('uploads', '/app/uploads')],
    livePgMounts: live,
    otherMounts: [],
    mountCache: new LabForkMountCache(),
    unixSocketDirs: [],
    signal: signal(),
  })
  assert.deepEqual(uninspected, {
    kind: 'unattested',
    fault: 'fork_mounts_unattested',
    detail: 'volume inspect failed',
  })
})

test('hasSharedPgMount allows only mutually read-only shared mounts; a writable side or socket dir refuses', async t => {
  const host = mkdtempSync(join(tmpdir(), 'kfps-ro-mounts-'))
  t.after(() => rmSync(host, { recursive: true, force: true }))
  mkdirSync(join(host, 'certs', 'ca'), { recursive: true })
  const volumes: Record<string, Record<string, unknown>> = {
    plugin: { Driver: 'rexray', Mountpoint: '/var/lib/rexray/plugin', Options: null },
  }
  const engine = pgForkEngine({ network: LIVE_NET, servers: [], volumes })
  const exec = {
    run: async (argv: readonly string[]) => {
      assertSandboxRuleArgv(argv, 'lab')
      return engine.answer(argv) ?? assert.fail(argv.join(' '))
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const vol = (name: string, target: string, readOnly: boolean): AttachMount => ({
    kind: 'volume',
    name,
    target,
    readOnly,
  })
  const bind = (source: string, target: string, readOnly: boolean): AttachMount => ({
    kind: 'bind',
    source,
    target,
    readOnly,
  })
  const shared = (primary: AttachMount, live: AttachMount): Promise<boolean> =>
    attestedShare(
      hasSharedPgMount(exec, {
        primaryMounts: [primary],
        livePgMounts: [vol('pgdata', '/var/lib/postgresql/data', false), live],
        otherMounts: [],
        mountCache: new LabForkMountCache(),
        unixSocketDirs: ['/srv/pgsock'],
        signal: signal(),
      }),
    )
  const certs = join(host, 'certs')
  // Mutually read-only: a shared secrets volume, an overlapping bind path.
  for (const [primary, live] of [
    [vol('secrets', '/run/secrets', true), vol('secrets', '/run/secrets', true)],
    [bind(certs, '/etc/certs', true), bind(join(certs, 'ca'), '/etc/ssl/ca', true)],
    [bind(join(certs, 'ca'), '/etc/certs', true), bind(certs, '/etc/ssl', true)],
  ] as const)
    assert.equal(await shared(primary, live), false, JSON.stringify([primary, live]))
  // Either side writable on the same volume or an overlapping host path: shared (fail closed).
  for (const [primary, live] of [
    [vol('secrets', '/run/secrets', true), vol('secrets', '/run/secrets', false)],
    [vol('secrets', '/run/secrets', false), vol('secrets', '/run/secrets', true)],
    [bind(certs, '/etc/certs', true), bind(join(certs, 'ca'), '/etc/ssl/ca', false)],
    [bind(certs, '/etc/certs', false), bind(join(certs, 'ca'), '/etc/ssl/ca', true)],
    [vol('plugin', '/srv/plugin', true), bind(certs, '/etc/ssl', false)],
    [vol('plugin', '/srv/plugin', false), bind(certs, '/etc/ssl', true)],
    // An unattestable read-only primary still overlaps the live writable data volume.
    [vol('plugin', '/srv/plugin', true), vol('plugin', '/srv/plugin', true)],
  ] as const)
    assert.equal(await shared(primary, live), true, JSON.stringify([primary, live]))
  // A read-only primary mount at a packaged or attested socket dir still refuses.
  for (const target of ['/var/run/postgresql', '/run/postgresql', '/srv/pgsock', '/run'])
    assert.equal(
      await shared(vol('secrets', target, true), vol('secrets', '/run/secrets', true)),
      true,
      target,
    )
})

const ON_LIVE_NET = { NetworkSettings: { Networks: { [LIVE_NET]: {} } } }
/** The live app primary a fork clones. */
const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const SOCKETS: AttachMount = {
  kind: 'volume',
  name: 'app-a_sockets',
  target: '/sockets',
  readOnly: false,
}
/** A running container with no `POSTGRES_*` env on no live network, mounting `app-a_sockets` at `/sockets`. */
const sockSidecar = (rw: boolean, labels?: Record<string, string>): PgForkEngineHost => ({
  container: 'app-a-sockrelay-1',
  aliases: [],
  labels,
  mounts: [{ Type: 'volume', Name: 'app-a_sockets', Destination: '/sockets', RW: rw }],
})

async function admit(
  t: TestContext,
  primaryMounts: readonly AttachMount[],
  opts: Parameters<typeof harness>[1] = {},
) {
  const mountArgs = primaryMounts.flatMap(m => [
    '--mount',
    `type=${m.kind},source=${m.kind === 'volume' ? m.name : m.source},target=${m.target}${m.readOnly ? ',readonly' : ''}`,
  ])
  const h = harness(t, { primary: { ...PRIMARY, mountArgs }, ...opts })
  const servers = [await frozen(h)]
  const input = { runId: 'run-iso', primary: PRIMARY, primaryMounts }
  const admission = await admitIsolatedFork(h.io, {
    ...input,
    servers,
    ...{ hostOwnedMounts: [] },
    siblings: new Set<string>(),
    externalBridgePeerIds: new Set<string>(),
    mountCache: new LabForkMountCache(),
    signal: signal(),
  })
  for (const argv of h.calls) assertSandboxRuleArgv(argv, 'lab')
  return { admission, calls: h.calls }
}

const UNATTESTED = { kind: 'unavailable', reason: 'fork_mounts_unattested' } as const
/** A container the stack grew, or the engine did not settle: this `S_0` holds no copy of it. */
const UNHELD = { kind: 'unavailable', reason: 'fork_peers_unattested' } as const

test('admitIsolatedFork refuses a writable volume shared with ANY running container, env- and network-blind', async t => {
  const unrelated = {
    kind: 'volume',
    name: 'app-a_uploads',
    target: '/srv/uploads',
    readOnly: false,
  } as const
  const clean = await admit(t, [unrelated], { others: [sockSidecar(true)] })
  assert.deepEqual(clean.admission, { kind: 'admitted', peers: [] })
  // The sidecar was listed and inspected by engine id, whatever its network.
  assert.ok(clean.calls.some(a => a[0] === 'ps' && a.includes('--no-trunc')))
  assert.ok(clean.calls.some(a => a[0] === 'inspect' && a.includes(idOf('app-a-sockrelay-1'))))
  for (const rw of [true, false])
    assert.deepEqual(
      bareRefusal((await admit(t, [SOCKETS], { others: [sockSidecar(rw)] })).admission),
      UNHELD, // whatever its env or network, it is a sibling to freeze
      `sidecar RW=${rw}`,
    )
  // A read-only primary mount refuses too while the sidecar can write there.
  const readOnly = { ...SOCKETS, readOnly: true }
  assert.deepEqual(
    bareRefusal((await admit(t, [readOnly], { others: [sockSidecar(true)] })).admission),
    UNHELD,
  )
})

test("admitIsolatedFork admits a mutually read-only share, the live primary itself and Kovo's own readers", async t => {
  const readOnly = { ...SOCKETS, readOnly: true }
  assert.deepEqual((await admit(t, [readOnly], { others: [sockSidecar(false)] })).admission, {
    kind: 'admitted',
    peers: [],
  })
  // The live primary shares its mounts with nobody but itself.
  assert.deepEqual((await admit(t, [SOCKETS])).admission, { kind: 'admitted', peers: [] })
  const fork = (run: string, rw: boolean) =>
    sockSidecar(rw, { 'dev.kovo.lab': '1', 'dev.kovo.run': run, 'dev.kovo.role': 'fork' })
  for (const run of ['run-iso', 'run-other']) {
    // A helper that copies a live volume only reads it; a label excuses no writer, since any may be forged.
    assert.deepEqual((await admit(t, [SOCKETS], { others: [fork(run, false)] })).admission, {
      kind: 'admitted',
      peers: [],
    })
    assert.deepEqual(
      bareRefusal((await admit(t, [SOCKETS], { others: [fork(run, true)] })).admission),
      UNATTESTED,
    )
  }
  const ownProxy = sockSidecar(true, { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-iso' })
  assert.deepEqual(
    bareRefusal((await admit(t, [SOCKETS], { others: [ownProxy] })).admission),
    UNATTESTED,
  )
})

test("admitIsolatedFork fails closed when the engine cannot attest every running container's mounts", async t => {
  const unrelated = {
    kind: 'volume',
    name: 'app-a_uploads',
    target: '/srv/uploads',
    readOnly: false,
  } as const
  const fail = (verb: string) => (argv: readonly string[]) => {
    if (argv[0] === verb && (verb !== 'inspect' || !argv.includes('--format')))
      throw new Error(`engine: ${verb} failed`)
    return undefined
  }
  const others = [sockSidecar(true)]
  for (const verb of ['ps', 'inspect'])
    assert.deepEqual(
      bareRefusal((await admit(t, [unrelated], { others, answer: fail(verb) })).admission),
      UNHELD,
      verb,
    )
  const sidecar = idOf('app-a-sockrelay-1')
  const uploads = { Type: 'volume', Name: unrelated.name, Destination: unrelated.target, RW: true }
  /** Every listed container answered as `doc` of its id: only the sidecar's differs. */
  const inspected = (doc: (id: string) => Record<string, unknown>) => (argv: readonly string[]) =>
    argv[0] === 'inspect' && !argv.includes('--format')
      ? JSON.stringify(
          argv.slice(3).map(id => {
            const Name = id === PRIMARY.id ? PRIMARY.name : LIVE.container
            const known = {
              Id: id,
              Name,
              Mounts: id === PRIMARY.id ? [uploads] : [],
              ...ON_LIVE_NET,
            }
            return wholeInspect(id === sidecar ? { Name: 'sockrelay', ...doc(id) } : known)
          }),
        )
      : undefined
  type Answer = (argv: readonly string[]) => string | undefined
  const answers: readonly (readonly [RegExp, Answer, typeof UNHELD | typeof UNATTESTED])[] = [
    [
      /answered \d+ containers otherwise/,
      inspected(() => ({ Id: idOf('elsewhere'), Mounts: [] })),
      UNHELD,
    ],
    // A truncated `ps` id: the engine's inspect answers the full id, which is not the id listed.
    [
      /answered \d+ containers otherwise/,
      argv =>
        argv[0] === 'ps'
          ? `${sidecar.slice(0, 12)}\n`
          : argv[0] === 'inspect' && !argv.includes('--format')
            ? JSON.stringify([{ Id: sidecar, Mounts: [] }])
            : undefined,
      UNHELD,
    ],
    [
      /no attested source/,
      inspected(Id => ({ Id, Mounts: [{ Type: 'npipe', Destination: '/x' }] })),
      UNATTESTED,
    ],
    [
      /no attested source/,
      inspected(Id => ({ Id, Mounts: [{ Type: 'bind', Destination: '/x' }] })),
      UNATTESTED,
    ],
    [
      /answered \d+ containers otherwise/,
      argv => (argv[0] === 'inspect' && !argv.includes('--format') ? '[]' : undefined),
      UNHELD,
    ],
  ]
  for (const [detail, answer, refusal] of answers) {
    const warned: string[] = []
    t.mock.method(console, 'warn', (line: string) => warned.push(line))
    assert.deepEqual(
      bareRefusal((await admit(t, [unrelated], { others, answer })).admission),
      refusal,
      String(detail),
    )
    t.mock.restoreAll()
    assert.equal(warned.length, 1, String(detail))
    assert.match(warned[0] ?? '', detail)
  }
})

test('a host db-tap no clone wholly covers is never exempt, even an alias-free one of this run', async t => {
  const s0 = await frozen(harness(t))
  const own = (role: string) => ({
    ...{ 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-iso', 'dev.kovo.role': role },
  })
  const tap = (container: string, aliases: readonly string[]): PgForkEngineHost => ({
    ...{ container, aliases, labels: own('db-tap') },
  })
  const survey = async (peers: readonly PgForkEngineHost[]) => {
    const engine = pgForkEngine({
      network: LIVE_NET,
      servers: [{ container: LIVE.container, aliases: [] }],
      primary: { ...PRIMARY, mountArgs: [] },
      peers,
    })
    const exec = {
      run: async (argv: readonly string[]) => engine.answer(argv) ?? assert.fail(argv.join(' ')),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    // The run found its server: only then is it on the live network of the scripted engine.
    await exec.run(['inspect', '--type', 'container', '--format', '{{json .}}', LIVE.container])
    const input = { runId: 'run-iso', primary: PRIMARY, servers: [s0], signal: signal() }
    const { peers: carried, siblings, refused } = await closedSurvey(exec, input)
    assert.deepEqual([carried, siblings], [[], []])
    return refused
  }
  // Control: the cloned server's own front (every name a clone answers) and an alias-free relay of this run are exempt.
  const relay = { container: 'kovo-lab-attachproxy-0011', aliases: [], labels: own('attach-proxy') }
  assert.deepEqual(await survey([tap('kovo-lab-dbtap-0011', ['db', 'pg-primary']), relay]), [])
  // A tap fronting a server no adapter froze (mixed stack) refuses the fork, alias-free or not.
  for (const aliases of [[], ['mysql']])
    assert.deepEqual(await survey([tap('kovo-lab-dbtap-0022', aliases)]), ['kovo-lab-dbtap-0022'])
})
