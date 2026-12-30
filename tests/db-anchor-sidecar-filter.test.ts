/**
 * DSN-alias anchoring skips sidecars that are no database of the lab (hermetic, < 5s, no Docker; the engine CLI is the
 * wire boundary, answering `ps` / `inspect` from container documents by rendering the requested Go template):
 *
 *   - an operator-attested bridge sidecar (`KOVO_LAB_SENSORS_FILE` `bridgePeers`, by engine id), answering a non-DB
 *     env alias, anchors nothing and never counts towards `alias_ambiguous`;
 *   - a bare `dev.kovo.lab=1` label attests nothing (a target compose file can stamp it): such a container still
 *     anchors and still makes a shared DSN alias `alias_ambiguous` (pmr-906e3d8a3c3e);
 *   - a genuine outside DB container still anchors, and an unattested engine-less one still fails closed;
 *   - the attestation reaches the anchor from both producers: `LabRunner` attach forks and the `kovo seed` attach plant.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { createSeedLabPort } from '../src/server/app/cli/seed-cli-ports.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { dsnAliasAnchors } from '../src/server/runtime/lab/lab-db-anchor-peers.ts'
import {
  labDbConnections,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import {
  LAB_SENSORS_FILE_ENV,
  LabSensorsHandoffError,
} from '../src/server/runtime/lab/lab-sensors-handoff.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { sqliteFiles } from './helpers/sqlite-archives.ts'
import { inspectedMeta } from './helpers/inspected-meta.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const dir = mkdtempSync(join(tmpdir(), 'kovo-p33-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ORIGIN = 'http://127.0.0.1:18090'
const PROJECT = { 'com.docker.compose.project': 'app-a' }
const NET = 'net-app-a'
const APP = 'a'.repeat(64)
const RELAY = 'b'.repeat(64)
const RELAY_2 = 'c'.repeat(64)
const PG = 'd'.repeat(64)
const scope = { kind: 'compose_project', project: 'app-a', runtime: 'docker' } as const
const signal = (): AbortSignal => AbortSignal.timeout(4_000)

interface Ctr {
  readonly id: string
  readonly aliases: readonly string[]
  readonly env?: readonly string[]
  readonly labels?: Readonly<Record<string, string>>
  readonly published?: boolean
}

const app = (...env: string[]): Ctr => ({
  id: APP,
  aliases: ['web'],
  env,
  labels: PROJECT,
  published: true,
})
const relay = (id = RELAY, labels: Readonly<Record<string, string>> = {}): Ctr => ({
  id,
  aliases: ['mail-relay'],
  labels,
})
const KOVO = { 'dev.kovo.lab': '1' }
const pg: Ctr = {
  id: PG,
  aliases: ['db'],
  env: ['POSTGRES_USER=app', 'POSTGRES_PASSWORD=lab-pw', 'POSTGRES_DB=app'],
}

/** The engine's own container document. */
const documentOf = (c: Ctr): Record<string, unknown> => ({
  Id: c.id,
  Name: `/ctr-${c.id.slice(0, 4)}`,
  Image: `sha256:${'e'.repeat(64)}`,
  State: { Running: true, StartedAt: '2026-01-01T00:00:00Z' },
  Config: {
    Env: c.env ?? [],
    WorkingDir: '/srv',
    User: '1000:1000',
    Cmd: ['serve'],
    Labels: c.labels ?? null,
  },
  HostConfig: { NetworkMode: 'app-a_default', Tmpfs: null, IpcMode: 'private' },
  Mounts: [],
  NetworkSettings: {
    Networks: { 'app-a_default': { NetworkID: NET, Aliases: c.aliases, DNSNames: null } },
    Ports: c.published ? { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18090' }] } : {},
  },
})

/** `{{json .A.B}}` rendered over `doc`. */
const render = (format: string, doc: unknown): string =>
  format
    .split('{{json ')
    .map((part, i) => {
      if (i === 0) return part
      const end = part.indexOf('}}')
      let at = doc
      for (const key of part.slice(0, end).split('.'))
        if (key !== '') at = (at as Record<string, unknown>)[key]
      return JSON.stringify(at) + part.slice(end + 2)
    })
    .join('')

function engine(...ctrs: readonly Ctr[]): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const [verb] = argv
      if (verb === 'ps') {
        const filter = argv.includes('--filter') ? argv[argv.indexOf('--filter') + 1]! : ''
        const [kind, key, value] = filter.split('=')
        return ctrs
          .filter(c => {
            if (kind === 'label') return c.labels?.[key!] === value
            if (kind === 'publish') return c.published === true
            return kind !== 'network' || key === NET
          })
          .map(c => c.id)
          .join('\n')
      }
      if (verb === 'info') return JSON.stringify({ Name: hostname(), DockerRootDir: dir })
      if (verb === 'inspect' && !argv.includes('--format'))
        return JSON.stringify(
          argv.slice(3).map(id => {
            // What the engine holds of its mounts is unreadable in its listing.
            return { ...documentOf(ctrs.find(c => c.id === id)!), Mounts: 'unlisted' }
          }),
        )
      if (verb === 'inspect') {
        const at = argv.indexOf('--format')
        return argv
          .slice(at + 2)
          .map(id => render(argv[at + 1]!, documentOf(ctrs.find(c => c.id === id)!)))
          .join('\n')
      }
      throw new Error(`no such command: ${argv.join(' ')}`)
    },
    listSqliteFiles: sqliteFiles([]),
    readSession: HERMETIC_READS,
  }
}

async function anchorsOf(ctrs: readonly Ctr[], excluded?: ReadonlySet<string>) {
  const exec = engine(...ctrs)
  const project = [await inspectedMeta(exec, APP, signal())]
  const { anchored, gaps } = await dsnAliasAnchors(exec, project, signal(), excluded)
  return { anchored: anchored.map(m => m.id), gaps: gaps.map(g => g.reason) }
}

const mailApp = app('SMTP_HOST=mail-relay')
const fullApp = app('SMTP_HOST=mail-relay', 'DATABASE_URL=postgres://app:lab-pw@db:5432/app')
const attested: ReadonlySet<string> = new Set([RELAY])

describe('dsnAliasAnchors', () => {
  test('a bare dev.kovo.lab=1 label attests nothing: the labelled container still anchors', async () => {
    assert.deepEqual(await anchorsOf([mailApp, relay(RELAY, KOVO)]), {
      anchored: [RELAY],
      gaps: [],
    })
  })

  test('an attested sidecar anchors nothing, by its full or 12-char engine id', async () => {
    for (const ids of [attested, new Set([RELAY.slice(0, 12)])])
      assert.deepEqual(await anchorsOf([mailApp, relay()], ids), { anchored: [], gaps: [] })
  })

  test('an unattested sidecar, or another stamp value, still anchors', async () => {
    const other = new Set([RELAY_2])
    assert.deepEqual((await anchorsOf([mailApp, relay()], other)).anchored, [RELAY])
    const stamped = relay(RELAY, { 'dev.kovo.lab': '0' })
    assert.deepEqual((await anchorsOf([mailApp, stamped])).anchored, [RELAY])
  })

  test('a value whose query names another host or socket anchors nothing, and is a typed gap', async () => {
    for (const query of ['host=pg', 'Host=pg', 'socket=/run/mysqld/mysqld.sock', 'service=main']) {
      const dsn = app(`DATABASE_URL=postgres://mail-relay/app?${query}`)
      assert.deepEqual(
        await anchorsOf([dsn, relay()]),
        { anchored: [], gaps: ['dsn_unread'] },
        query,
      )
    }
    const plain = app('DATABASE_URL=postgres://mail-relay/app?sslmode=disable')
    assert.deepEqual(await anchorsOf([plain, relay()]), { anchored: [RELAY], gaps: [] })
  })

  test('an unread value is a gap only when it may dial an outside container', async () => {
    for (const value of [
      'host=mail-relay port=5432 dbname=app',
      'Server=mail-relay;Port=3306',
      '-Dspring.datasource.url=jdbc:postgresql://mail-relay/app',
      'http://localhost:1,http://mail-relay:2',
      // No form is exempt: a client may read any of these as an address.
      'app:pw@tcp(mail-relay:3306)/app',
      '/srv/mail-relay',
    ])
      assert.deepEqual(
        await anchorsOf([app(`X=${value}`), relay()]),
        { anchored: [], gaps: ['dsn_unread'] },
        value,
      )
    for (const value of [
      '/usr/local/bin:/usr/bin',
      '--max-old-space-size=4096',
      'https://a.example https://b.example',
    ])
      assert.deepEqual(
        await anchorsOf([app(`X=${value}`), relay()]),
        { anchored: [], gaps: [] },
        value,
      )
    const dsn = app('X=postgres://app/x?host=db')
    assert.deepEqual(await anchorsOf([dsn]), { anchored: [], gaps: [] }, 'no outside container')
    assert.deepEqual(await anchorsOf([dsn, relay()], attested), { anchored: [], gaps: [] })
  })

  test('attested sidecars never count towards alias_ambiguous; labelled or genuine holders do', async () => {
    const front: Ctr = { id: RELAY, aliases: ['db'], labels: KOVO }
    assert.deepEqual(await anchorsOf([fullApp, front, pg], attested), { anchored: [PG], gaps: [] })
    // A self-stamped label is no proof of origin: the engine DNS may answer either holder of `db`.
    assert.deepEqual(await anchorsOf([fullApp, front, pg]), {
      anchored: [],
      gaps: ['alias_ambiguous'],
    })
    assert.deepEqual(await anchorsOf([mailApp, relay(), relay(RELAY_2)]), {
      anchored: [],
      gaps: ['alias_ambiguous'],
    })
  })
})

describe('discovery and startup plant', () => {
  test('a genuine outside DB stays anchored beside attested sidecars', async () => {
    const exec = engine(fullApp, relay(), relay(RELAY_2, KOVO), pg)
    const both: ReadonlySet<string> = new Set([RELAY, RELAY_2.slice(0, 12)])
    const direct = await labDbConnections(exec, scope, signal(), both)
    assert.equal(direct.kind, 'connections')
    const { conns, gaps } = await discoverKovoLabDbConnections(exec, scope, signal(), both)
    assert.deepEqual(
      gaps.filter(g => g.reason === 'no_engine_env'),
      [],
    )
    assert.deepEqual(
      conns.map(c => [c.engine, c.container]),
      [['postgres', PG]],
    )
    assert.deepEqual(direct.kind === 'connections' && direct.conns, conns)
  })

  test('the attached stack resolves through its origin with the same exclusion', async () => {
    const exec = engine(mailApp, relay())
    const origin = { kind: 'attach_origin', origin: ORIGIN } as const
    const open = await discoverLabForkLiveDbs(exec, origin, signal())
    assert.equal(open.kind === 'gaps' && open.reason, 'db_discovery_incomplete')
    assert.match(open.kind === 'gaps' ? open.gaps.join() : '', /no_engine_env/)
    assert.deepEqual(await discoverLabForkLiveDbs(exec, origin, signal(), attested), {
      kind: 'discovered',
      conns: [],
    })
  })

  test('runLabDbPlantStartup never scans the attested sidecar', async () => {
    const input = { exec: engine(mailApp, relay()), scope, personas: [], signal: signal() }
    const open = await runLabDbPlantStartup(input)
    assert.match(open.kind === 'skipped' ? open.detail : '', /dsn alias@bbbbbbbbbbbb/)
    const skipped = await runLabDbPlantStartup(input, attested)
    assert.equal(skipped.kind, 'skipped')
    assert.doesNotMatch(skipped.kind === 'skipped' ? skipped.detail : '', /dsn alias/)
  })
})

describe('attestation producers', () => {
  async function unsettledOf(t: TestContext, peers: ReadonlySet<string>) {
    const exec = engine(mailApp, relay())
    const runner = new LabRunner({
      docker: (args, s) => exec.run([...args], s ?? signal()),
      listSqliteFiles: exec.listSqliteFiles,
      stateDir: mkdtempSync(join(dir, 'state-')),
    })
    t.after(() => runner.stopAll())
    runner.attestAttachBridgePeers('run-p33', peers)
    const port = runner.forkPortFor('run-p33', { kind: 'attach_origin', origin: ORIGIN })
    const reading = await port.forkability(signal())
    assert.ok(reading.kind === 'unsettled', JSON.stringify(reading))
    return reading
  }

  test('LabRunner attach fork: the attested sidecar is no discovery gap', async t => {
    const gap = await unsettledOf(t, new Set())
    assert.equal(gap.fault, 'db_discovery_incomplete')
    assert.match(gap.detail, /no_engine_env/)
    // This app has no database at all: the next gate attests its mounts, which this engine's listing garbles.
    const none = await unsettledOf(t, attested)
    assert.equal(none.fault, 'fork_mounts_unattested')
    assert.match(none.detail, /\.Mounts/)
  })

  function descriptor(origin: string): string {
    const path = join(mkdtempSync(join(dir, 'sensors-')), 'descriptor.json')
    writeFileSync(path, JSON.stringify({ origin, bridgePeers: [RELAY] }), { mode: 0o600 })
    chmodSync(path, 0o600)
    return path
  }

  async function seedPlantDetail(t: TestContext, env: NodeJS.ProcessEnv): Promise<string> {
    const exec = engine(mailApp, relay())
    const runner = new LabRunner({
      listSqliteFiles: noSqliteSearch,
      docker: async () => '',
      stateDir: mkdtempSync(join(dir, 'state-')),
    })
    t.after(() => runner.stopAll())
    const lab = createSeedLabPort({
      runner,
      docker: {
        output: (args, s) => exec.run([...args], s),
        listSqliteFiles: exec.listSqliteFiles,
        status: async () => 1,
      },
      env,
    })
    assert.equal(env[LAB_SENSORS_FILE_ENV], undefined, 'the env entry is consumed')
    const target = { repo: dir, composeFile: join(dir, 'compose.yml'), composeNetwork: null }
    const endpoint = { socketPath: join(dir, 'unused.sock'), loopback: null }
    const ext = { oidc: endpoint, smtp: endpoint, http: endpoint } // dialled only with a compose network
    const stack = await lab.attach({ target, origin: ORIGIN, ext, signal: signal() })
    t.after(() => stack.dispose())
    const plant = stack.dbPlant
    if (plant.kind !== 'available') return assert.fail(plant.reason)
    const outcome = await plant.plant([], signal())
    return outcome.kind === 'skipped' ? outcome.detail : assert.fail(outcome.kind)
  }

  test('kovo seed attach: the descriptor excludes its sidecars from the plant', async t => {
    assert.match(await seedPlantDetail(t, {}), /dsn alias@bbbbbbbbbbbb/)
    const env = { [LAB_SENSORS_FILE_ENV]: descriptor(ORIGIN) }
    assert.doesNotMatch(await seedPlantDetail(t, env), /dsn alias/)
  })

  test('kovo seed attach: a descriptor pinned to another origin fails closed', async t => {
    const env = { [LAB_SENSORS_FILE_ENV]: descriptor('http://127.0.0.1:1') }
    await assert.rejects(
      seedPlantDetail(t, env),
      (err: unknown) => err instanceof LabSensorsHandoffError && err.code === 'origin_mismatch',
    )
  })
})
