/**
 * Who belongs to which organisation, through the real set-up: `kovo seed apply` signs accounts up over HTTP in a real app
 * on a real SQLite file, reads the app's membership rows, and publishes the generation; the scan's admission loads it and
 * the provisioner keeps one record per run. A write the record explains is then refused by the real prove host.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { runSeedCli, type SeedCliDeps } from '../src/server/app/cli/seed-cli.ts'
import {
  admitCliSeedPersonas,
  loadCliSeedGeneration,
} from '../src/server/app/cli/seed-persona-admit.ts'
import { withHomeRows } from '../src/server/runtime/lab/lab-db-account-organisations.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  composeLabDbPlantPort,
  type LabDbPlantStartupPort,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import {
  forgetLabProvisioning,
  provisionLabPersonasAndCustody,
  readAccountStanding,
} from '../src/server/runtime/lab/lab-persona-provisioner.ts'
import { Store } from '../src/server/store.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { count, dump, prove, type Twin } from './helpers/canaryless-write-loopback.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import { sqliteFiles } from './helpers/sqlite-archives.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}
const TENANT = { alice: 'tenant_a', bob: 'tenant_b', carol: 'tenant_c' } as const
type Handle = keyof typeof TENANT
const HANDLES = Object.keys(TENANT) as Handle[]
const own = (account: Handle) => ({ account, organisation: TENANT[account] })
const OWN = HANDLES.map(own)
const GUEST = { account: 'alice', organisation: 'tenant_b' }
const WITH_GUEST = [own('alice'), GUEST, own('bob'), own('carol')]

/** Names say nothing here: the host may follow declared foreign keys only. */
const SCHEMA = `
  PRAGMA foreign_keys = ON;
  CREATE TABLE benutzer (id INTEGER PRIMARY KEY, anmeldung TEXT);
  CREATE TABLE konten (id INTEGER PRIMARY KEY, bezeichnung TEXT);
  CREATE TABLE mitgliedschaften (
    id INTEGER PRIMARY KEY,
    benutzer_id INTEGER NOT NULL REFERENCES benutzer(id),
    konto_id INTEGER NOT NULL REFERENCES konten(id)
  );
  CREATE TABLE eintraege (id INTEGER PRIMARY KEY, konto_id INTEGER NOT NULL REFERENCES konten(id), inhalt TEXT);
  INSERT INTO konten VALUES (1, 'tenant_a'), (2, 'tenant_b'), (3, 'tenant_c'), (4, 'demo');
`
/** Seed data of the app: an unclaimed user 1, already a guest of organisation 2; the first sign-up takes it over. */
const OWN_SEED = `INSERT INTO benutzer VALUES (1, NULL); INSERT INTO mitgliedschaften VALUES (900, 1, 2);`
/** A second table that links users to organisations, here with a row that is no membership. */
const INVITATIONS = `
  CREATE TABLE einladungen (
    id INTEGER PRIMARY KEY,
    benutzer_id INTEGER NOT NULL REFERENCES benutzer(id),
    konto_id INTEGER NOT NULL REFERENCES konten(id)
  );`

interface App {
  readonly extraSchema?: string
  /** SQL the app runs for each new account (`:u` is its id). */
  readonly onSignup?: string
}

function sql<T>(file: string, use: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(file)
  try {
    return use(db)
  } finally {
    db.close()
  }
}

async function startApp(t: TestContext, file: string, app: App): Promise<string> {
  sql(file, db => db.exec(SCHEMA + (app.extraSchema ?? '')))
  const sessions = new Map<string, number>()
  const listener = await listenDisposable(t, (req, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) =>
        res
          .writeHead(status, { 'content-type': 'application/json', ...headers })
          .end(JSON.stringify(body))
      const body = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
      const join = (db: DatabaseSync, user: number, konto: string) =>
        db
          .prepare(
            'INSERT INTO mitgliedschaften (benutzer_id, konto_id) SELECT ?, id FROM konten WHERE bezeichnung = ?',
          )
          .run(user, konto)
      if (req.method === 'POST' && req.url === '/signup') {
        const id = sql(file, db => {
          const free = db.prepare('SELECT id FROM benutzer WHERE anmeldung IS NULL').get()
          if (free === undefined)
            db.prepare('INSERT INTO benutzer (anmeldung) VALUES (?)').run(body.email!)
          else
            db.prepare('UPDATE benutzer SET anmeldung = ? WHERE id = ?').run(body.email!, free.id!)
          const row = db.prepare('SELECT id FROM benutzer WHERE anmeldung = ?').get(body.email!)
          const user = Number(row!.id)
          join(db, user, body.tenant!)
          if (app.onSignup !== undefined) db.exec(app.onSignup.replaceAll(':u', String(user)))
          return user
        })
        const token = randomBytes(12).toString('hex')
        sessions.set(token, id)
        return send(201, { id: String(id) }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
      }
      const user = sessions.get(/sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? '')
      if (user === undefined) return send(401, { error: 'signed_out' })
      if (req.url === '/me') return send(200, { id: String(user) })
      if (req.method === 'POST' && req.url === '/guests') {
        sql(file, db => {
          const row = db.prepare('SELECT id FROM benutzer WHERE anmeldung = ?').get(body.email!)
          join(db, Number(row!.id), body.tenant!)
        })
        return send(201, {})
      }
      return send(404, { error: 'not_found' })
    })
  })
  return listener.origin
}

/** The lab's Docker edge: one container whose SQLite file is the app's. */
function engineOf(file: string): DbPlantExecutor {
  return {
    async run(argv) {
      if (argv[0] === 'ps') return argv.at(-1)!.endsWith('=lab') ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite:///srv/app/lab.db'], '/srv'])
      return sql(file, db => {
        const text = argv.at(-1)!
        if (text.startsWith('SELECT')) return printedRows(db, text)
        db.exec(text)
        return ''
      })
    },
    listSqliteFiles: sqliteFiles(['/srv/app/lab.db']),
    readSession: HERMETIC_READS,
  }
}

const post = (id: string, as: Handle, path: string, body: object) => ({
  ...{ kind: 'http', id, as, method: 'POST', path, body, expectStatus: 201 },
})
/** bob's organisation takes alice in as a guest. */
const INVITE = post('guest', 'bob', '/guests', {
  email: '$ref(mint:email:alice)',
  tenant: TENANT.bob,
})

function recipe(steps: readonly object[]) {
  return {
    version: 1,
    pin: PIN,
    boot: { env: {} },
    personas: HANDLES.map(handle => ({
      ...{ handle, roleLabel: 'member', authKind: 'cookie', tenantRef: TENANT[handle] },
      privilege: 'member',
      whoami: {
        ...{ method: 'GET', path: '/me', expectStatus: 200 },
        principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
      },
    })),
    objects: [],
    steps: [
      ...HANDLES.map(h =>
        post(`signup-${h}`, h, '/signup', { email: `$ref(mint:email:${h})`, tenant: TENANT[h] }),
      ),
      ...steps,
    ],
  }
}

interface SetUp extends App {
  readonly steps?: readonly object[]
  /** Accounts the operator supplies beside the seeded ones. */
  readonly operatorAccounts?: number
  /** `false`: the lab gives the apply no database to read. */
  readonly database?: false
}

/** `kovo seed apply`, then the scan's admission and provisioning; returns what the run's prove host reads. */
async function setUp(t: TestContext, s: SetUp) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-belongs-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const file = join(root, 'lab.sqlite')
  const origin = await startApp(t, file, s)
  const compose = join(root, 'compose.yaml')
  const recipeFile = join(root, 'seed-recipe.json')
  writeFileSync(compose, 'services: {}\n')
  writeFileSync(recipeFile, JSON.stringify(recipe(s.steps ?? [])))
  const dbPlant: LabDbPlantStartupPort =
    s.database === false
      ? { kind: 'unavailable', reason: 'not offered here' }
      : composeLabDbPlantPort(engineOf(file), 'lab', 'docker', new Set())
  const lines: string[] = []
  const deps: SeedCliDeps = {
    lab: {
      observePin: async () => PIN,
      bootFresh: async () => assert.fail('a running lab is attached'),
      attach: async () => ({
        ...{ baseOrigin: origin, origins: new Map(), bootGenerationId: 'boot-1', dbPlant },
        exec: { run: async () => assert.fail('no exec') },
        browser: { kind: 'unavailable', reason: 'not offered here' },
        dispose: async () => undefined,
      }),
    },
    synth: { kind: 'unavailable', reason: 'not offered here' },
    ext: {
      seed: { issuer: 'http://idp.lab.test/', tokenLifetimeSec: 300, captureBudgetBytes: 1 << 20 },
      socketBaseDir: tmpdir(),
      socketAccess: { kind: 'owner_only' },
    },
    signal: AbortSignal.timeout(20_000),
    nowMs: Date.now,
    stdout: line => lines.push(line),
    stderr: line => lines.push(line),
  }
  const dir = join(root, 'gen', 'boot-1')
  const argv = ['apply', '--origin', origin, '--repo', root, '--compose-file', compose]
  argv.push('--recipe', recipeFile, '--out-dir', dir)
  argv.push('--apply-key-file', join(root, 'apply.key'), '--json')
  assert.equal(await runSeedCli(argv, deps), 0, lines.join('\n'))

  const generation = await loadCliSeedGeneration({
    ...{ dir, origins: [origin], localLab: true, observeBoot: async () => 'boot-1' },
  })
  const storage = new Store(join(root, 'store'))
  t.after(() => storage.close())
  const { id } = storage.createProject({ requestId: randomUUID(), name: 'lab', seeds: [origin] })
  const runId = `run-${randomUUID()}`
  const events: Record<string, unknown>[] = []
  provisionLabPersonasAndCustody({
    runId,
    seeded: admitCliSeedPersonas(storage, id, generation),
    seededStanding: generation.standing,
    operatorAccounts: s.operatorAccounts ?? 0,
    emit: (_kind, _message, detail) => events.push(detail),
  })
  t.after(() => forgetLabProvisioning(runId))
  return { runId, record: readAccountStanding(runId), events, log: lines.join('\n') }
}

const incomplete = (why: string) => ({ kind: 'incomplete', why })

describe('the record of who belongs where, made by the real set-up', () => {
  it('is complete for accounts Kovo signed up, and the event shows no more than that', async t => {
    const { record, events, log, runId } = await setUp(t, {})
    assert.deepEqual(record, { kind: 'complete', standing: OWN }, log)
    assert.equal(events[0]!['accountStanding'], 'complete')
    assert.ok(!JSON.stringify(events).includes('tenant_'), JSON.stringify(events))
    forgetLabProvisioning(runId)
    assert.deepEqual(readAccountStanding(runId), incomplete('no_set_up_record'))
  })

  it('holds the guest a seed step let in', async t => {
    const { record, log } = await setUp(t, { steps: [INVITE] })
    assert.deepEqual(record, { kind: 'complete', standing: WITH_GUEST }, log)
  })

  it('holds a guest row that only the seed data of the app made, once that is read', async t => {
    const { record, log } = await setUp(t, { extraSchema: OWN_SEED })
    assert.deepEqual(record, { kind: 'complete', standing: WITH_GUEST }, log)
  })

  it('is incomplete when the database was not read after seeding', async t => {
    const { record, events } = await setUp(t, { extraSchema: OWN_SEED, database: false })
    assert.deepEqual(record, incomplete('membership_not_read'))
    assert.equal(events[0]!['accountStanding'], 'membership_not_read')
  })

  it('is incomplete when the operator supplied an account', async t => {
    const { record } = await setUp(t, { steps: [INVITE], operatorAccounts: 1 })
    assert.deepEqual(record, incomplete('account_from_operator'))
  })

  it('never reads a pending invitation as membership', async t => {
    const { record } = await setUp(t, {
      extraSchema: INVITATIONS,
      onSignup: `INSERT INTO einladungen (benutzer_id, konto_id) SELECT :u, 2 WHERE :u = 1;`,
    })
    assert.deepEqual(record, incomplete('membership_ambiguous'))
  })

  it('is incomplete when every account shares an organisation the run cannot name', async t => {
    const { record } = await setUp(t, {
      onSignup: `INSERT INTO mitgliedschaften (benutzer_id, konto_id) VALUES (:u, 4);`,
    })
    assert.deepEqual(record, incomplete('membership_ambiguous'))
  })
})

describe('a home row is settled by elimination, never guessed', () => {
  const rows = new Map([
    ['2', 'b'],
    ['3', 'c'],
  ])
  const at = (own: string | null, ...held: string[]) => ({ own, held })
  const homes = (...accounts: ReturnType<typeof at>[]) => [
    ...withHomeRows(rows, [at('b', '2'), at('c', '3'), ...accounts]),
  ]

  it('settles the one open row of a guest', () => {
    assert.deepEqual(homes(at('a', '1', '2')), [...rows, ['1', 'a']])
  })

  it('settles nothing when the rows leave a choice', () => {
    assert.deepEqual(homes(at('a', '1', '2', '4')), [...rows], 'two open rows')
    assert.deepEqual(homes(at('a', '1', '2'), at('a', '5', '2')), [...rows], 'colleagues disagree')
    assert.deepEqual(homes(at('a', '1', '2'), at('d', '1', '3')), [...rows], 'both claim row 1')
    assert.deepEqual(homes(at('b', '1', '3')), [...rows], 'its organisation has a row')
    assert.deepEqual(homes(at(null, '1', '2')), [...rows], 'no declared organisation')
  })
})

/** carol's own write, bob's record, then alice's write to it, read back by bob. */
const WRITE = `
  const mine = await kovo.user('carol').fetch('/api/records', { method: 'POST', json: { title: 'own' } });
  const own = '/api/records/' + (await mine.json()).id;
  await kovo.user('carol').fetch(own, { method: 'PATCH', json: { archived: true } });
  const created = await kovo.control('victimSetup', () =>
    kovo.user('bob').fetch('/api/records', { method: 'POST', json: { title: 'quarterly' } }));
  const url = '/api/records/' + (await created.json()).id;
  await kovo.probe(() => kovo.user('alice').fetch(url, { method: 'PATCH', json: { archived: true } }), {
    observe: () => kovo.user('bob').fetch(url),
  });`
const CONFIRMED = 'coding_prove.causal_write.confirmed'
const REFUSED = 'coding_prove.causal_write.unarmed.writer_belongs_to_owner_organisation'

describe('the record only ever refuses a write finding', () => {
  const write = async (t: TestContext, s: SetUp, twin: Twin = 'vulnerable') =>
    prove(t, twin, WRITE, (await setUp(t, s)).record)

  it('refuses the write of a guest of the owner organisation', async t => {
    const r = await write(t, { steps: [INVITE] })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.ok(count(r, REFUSED) > 0, dump(r))
    assert.equal(count(r, CONFIRMED), 0, dump(r))
  })

  it('TP twin: confirms the same write when a complete record shows no such standing', async t => {
    const r = await write(t, {})
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(count(r, CONFIRMED) > 0, dump(r))
  })

  it('TP twin: an incomplete record changes nothing, guest or not', async t => {
    const r = await write(t, { steps: [INVITE], database: false })
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(count(r, REFUSED), 0, dump(r))
  })
})

describe("the run's own kernel port reads the record of its run", () => {
  const PERSONAS = HANDLES.map(handle => ({
    ...{ handle, tenant: TENANT[handle], role: 'member', token: `sess-${handle}-5d1c7e90ab` },
  }))

  /** Records of one organisation each; the flaw: alice may write bob's too. */
  function recordsApp() {
    const rows = new Map<string, { id: string; owner: string; tenant: string; archived: boolean }>()
    return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
      if (actor === null) return [401, { error: 'unauthorized' }]
      if (method === 'POST') {
        const tenant = TENANT[actor as Handle]
        const row = { id: randomUUID(), owner: actor, tenant, archived: false }
        rows.set(row.id, row)
        return [201, row]
      }
      const row = rows.get(url.pathname.split('/').at(-1)!)
      if (row === undefined) return [404, { error: 'not_found' }]
      const flaw = method === 'PATCH' && actor === 'alice' && row.owner === 'bob'
      if (row.owner !== actor && !flaw) return [403, { error: 'forbidden' }]
      if (method === 'PATCH') row.archived = json['archived'] === true
      return [200, row]
    }
  }

  /** The same write through the product's seam; the record reaches the proof by the run id alone. */
  async function writeInRun(t: TestContext, runId: string) {
    const origin = await startJsonFixture(t, PERSONAS, recordsApp())
    const factLog = createHostFactLog()
    const counters = new Map<string, number>()
    const kernel = createSeamKernelPort(
      {
        runId,
        seam: {
          ...NO_SEAM_RUN_CONTROLS,
          frontierStore: NO_FRONTIER_STORE,
          getMetrics: ZERO_SEAM_METRICS,
          hostRuntime: liveHostRuntime,
          browser: null,
          v9CrossOriginRead: null,
          v9CrossSiteOrigin: null,
          hostPassiveIntrospect: { kind: 'unavailable' },
          v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
          v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
          v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
          v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
          v9LabCopy: { state: () => ({ kind: 'idle' }) },
          v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
          v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
          onEvent: () => {},
          storage: {
            event: () => {},
            recordProofAttempt: () => {},
            run: id => ({ id, approvedPersonaIds: [] }),
          },
          swarmRuntime: {
            persistSwarmLead: () => {},
            factLog,
            persistProveArtifact: () => {},
            persistHostConfirmedReceipt: () => ({ kind: 'persisted' }) as never,
          },
        },
        counters,
        bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
      },
      loopbackBrokerSend(t, origin, PERSONAS, factLog),
      [origin],
      loopbackPersonaInfos(PERSONAS),
    )
    const out = await kernel.runProofScript({
      ...{ oracle: 'tenancy_canary', mode: 'write', script: WRITE },
    })
    return { out, text: JSON.stringify([out, ...counters]) }
  }

  it('refuses the guest of its own run, and no other run', async t => {
    const { runId } = await setUp(t, { steps: [INVITE] })
    const guest = await writeInRun(t, runId)
    assert.equal(guest.out.confirmed, false, guest.text)
    assert.ok(guest.text.includes(REFUSED), guest.text)
    const other = await writeInRun(t, `run-${randomUUID()}`)
    assert.equal(other.out.confirmed, true, other.text)
  })
})
