/**
 * DJ-DB-OWNERSHIP-PLANE G9 (<5s, `$0`, Rung 1):
 *   1. `findSqlite` reads every file's 16-byte header in batched `head -c 16 -v` runs inside ONE `find`: extensionless
 *      SQLite files are found, a text file naming the SQLite header and a file whose bytes mimic a `head` header line are
 *      not, pruned trees stay pruned; an image without a usable `find` or `head` is read from outside, and a real `EACCES`
 *      failure still fails closed with its `Permission denied` diagnostic;
 *   2. lab containers are inspected and searched concurrently, connections kept in container order;
 *   3. a `kovo.probe` read disclosing ONE of two rows of bob's that share `pk = 1` (different tables) replays and
 *      confirms on the DB read bracket; a probe disclosing both, or served to the third tenant too, never confirms.
 * Synthetic names only (`records`, `notes`, `principal_a` / `principal_b` / `principal_c`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import { ok } from '../src/server/core/fx/result.ts'
import type { SqliteListing } from '../src/server/runtime/lab/lab-sqlite-archive.ts'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { findSqlite } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { labDbConnections } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { searchExited, sqliteFiles, treeFiles, treeProgram } from './helpers/sqlite-archives.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'dj-dbop-g9-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const writeAt = (file: string, data: string | Buffer): void => {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, data)
}
const sqliteAt = (file: string): void => {
  mkdirSync(dirname(file), { recursive: true })
  const db = new DatabaseSync(file)
  db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY)')
  db.close()
}
const SQLITE_HEX = ` ${[...Buffer.from('SQLite format 3\0', 'latin1')].map(b => b.toString(16).padStart(2, '0')).join(' ')}\n`

/** A container tree mirrored on the host (paths are the host's own): an app dir with every discovery edge case. */
function appTree(): string {
  const app = mkdtempSync(join(dir, 'ctr-'))
  sqliteAt(join(app, 'data', 'store'))
  sqliteAt(join(app, 'data', 'app.db'))
  sqliteAt(join(app, '.git', 'objects', 'cache'))
  sqliteAt(join(app, 'node_modules', 'pkg', 'fixture.db'))
  writeAt(join(app, 'data', 'notes.txt'), 'SQLite format 3 is mentioned here, not a header\n')
  writeAt(
    join(app, 'data', 'mimic'),
    Buffer.concat([Buffer.from('==> /fake/path <==\nSQLite format 3\0'), Buffer.alloc(32)]),
  )
  for (let i = 0; i < 40; i++)
    writeAt(join(app, 'src', `m${i}.bin`), Buffer.concat([randomBytes(48), Buffer.alloc(8)]))
  return app
}

describe('G9-1: batched `head -c 16 -v` SQLite discovery', () => {
  const places = { mounts: [], ram: { tmpfs: [], shm: 'absent' } } as const
  const tree = treeFiles(path => path)
  const program = async (argv: readonly string[]) =>
    (await treeProgram(argv, path => path)) ?? assert.fail(argv.join(' '))
  /** What is found in `workdir` when the engine answers by `list` and `run`, and the programs it was asked for, in order. */
  const find = async (
    workdir: string,
    list: DbPlantExecutor['listSqliteFiles'] = tree,
    run: DbPlantExecutor['run'] = program,
  ) => {
    const log: (readonly string[])[] = []
    const asked = (argv: readonly string[]): void => {
      assertSandboxRuleArgv(argv, 'lab')
      log.push(argv)
    }
    const exec: DbPlantExecutor = {
      run: async (argv, on) => (asked(argv), run(argv, on)),
      listSqliteFiles: async (query, on) => (asked(query.argv), list(query, on)),
      readSession: HERMETIC_READS,
    }
    const meta = { id: 'ctr-app', env: new Map<string, string>(), workdir, ...places }
    const found = await findSqlite(meta, exec, signal)
    return { found, log, programs: log.map(argv => (argv[0] === 'exec' ? argv[2] : argv[0])) }
  }
  const only = (files: readonly string[]) => ({ files, unread: [], awaited: [], notes: [] })
  const databasesOf = (app: string) => [join(app, 'data', 'app.db'), join(app, 'data', 'store')]

  it('one find batches headers through head: extensionless SQLite found, mimics and pruned trees not', async () => {
    const app = appTree()
    const { found, log } = await find(app)
    assert.deepEqual(found, only(databasesOf(app)))
    assert.equal(log.length, 1)
    assert.deepEqual(log[0]!.slice(-7), ['-exec', 'head', '-c', '16', '-v', '{}', '+'])
  })

  it('an image without find, or with a head that prints no first bytes, is read from outside, and is asked once', async () => {
    const app = appTree()
    const listing =
      (why: SqliteListing): typeof tree =>
      async (query, on) => {
        if (query.shows === 'heads') return why
        return tree(query, on)
      }
    const gone = 'exec: "find": executable file not found in $PATH'
    const noFind = await find(app, listing(searchExited(127, gone)))
    assert.deepEqual(noFind.programs, ['find', 'cp'])
    const noFirstBytes = listing(searchExited(1, "head: invalid option -- 'v'"))
    const noHead = await find(app, noFirstBytes, async () => '')
    assert.deepEqual(noHead.programs, ['find', 'find', 'cp'])
    for (const [{ found }, program] of [
      [noFind, 'find'],
      [noHead, 'head'],
    ] as const) {
      const notes = [`the image has no usable ${program}: read from outside`]
      assert.deepEqual(found, { ...only(databasesOf(app)), notes })
    }
  })

  it('a real EACCES failure of the root user fails closed, its Permission denied diagnostic kept', async () => {
    const why = "find: '/srv/app/private': Permission denied"
    const denied = async () => Promise.reject(new Error(why))
    const refused = async () => searchExited(1, why)
    const { found, programs } = await find('/srv/app', refused, async argv => {
      if (argv[2] === 'id') return '0\n'
      return argv[3] === '/dev/null' ? '==> /dev/null <==\n' : denied()
    })
    assert.deepEqual(found.files, [])
    assert.match(found.unread.join(), /^find: .*Permission denied/)
    assert.ok(!programs.includes('cp'), 'an image that has find is never read from outside')
  })

  it('a file the user of the app may not read hides no other, and the engine says what it is', async t => {
    const app = appTree()
    const [locked, folder] = [join(app, 'data', 'locked.db'), join(app, 'private')]
    sqliteAt(locked)
    sqliteAt(join(folder, 'inside.db'))
    writeAt(join(app, 'data', 'secret.key'), Buffer.alloc(32))
    for (const path of [locked, folder, join(app, 'data', 'secret.key')]) chmodSync(path, 0)
    t.after(() => chmodSync(folder, 0o700))
    const { found, log } = await find(app, async (query, on) =>
      query.shows === 'file' ? ok(['itself']) : tree(query, on),
    )
    const [plain, store] = databasesOf(app)
    assert.deepEqual(found, {
      ...only([plain!, locked, store!]),
      notes: [`unsearchable ${folder}`],
    })
    const heads = log.filter(argv => argv.includes('+15c')).map(argv => argv.at(-1))
    assert.deepEqual(heads, ['+', '+', '+', '+'], 'never a process for each file')
    const asked = log.filter(argv => argv[0] === 'cp')
    assert.deepEqual(asked, [['cp', '-L', `ctr-app:${locked}`, '-']])
  })
})

describe('G9-2: concurrent container inspection and candidate discovery', () => {
  /** 3 containers whose `inspect` / `find` resolve slowest-first; `inFlight` peaks above 1 only when concurrent. */
  function slowLab() {
    const ids = ['ctr-1', 'ctr-2', 'ctr-3']
    const delay = (id: string) => 40 - 15 * ids.indexOf(id)
    let inFlight = 0
    let peak = 0
    const slow = async <T>(id: string, value: T): Promise<T> => {
      inFlight += 1
      peak = Math.max(peak, inFlight)
      await new Promise(r => setTimeout(r, delay(id)))
      inFlight -= 1
      return value
    }
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        if (argv[0] === 'ps')
          return ids.map(id => (argv.includes('-q') ? `${id}\n` : `${id} ${id} \n`)).join('')
        if (argv[0] === 'inspect') {
          const id = argv.at(-1)!
          return slow(id, JSON.stringify([`/lab-${id}`, [], '/srv', [], {}]))
        }
        throw new Error(`unexpected ${argv.join(' ')}`)
      },
      async listSqliteFiles(query, on) {
        const id = query.argv[1]!
        return slow(id, await sqliteFiles([`/srv/${id}.db`])(query, on))
      },
      readSession: HERMETIC_READS,
    }
    return { exec, peak: () => peak }
  }
  const expected = ['ctr-1', 'ctr-2', 'ctr-3'].map(c => ({ c, f: `/srv/${c}.db` }))

  it('compose_project: labDbConnections runs containers concurrently in container order', async () => {
    const lab = slowLab()
    const found = await labDbConnections(
      lab.exec,
      { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      signal,
    )
    assert.equal(found.kind, 'connections')
    const conns = found.kind === 'connections' ? found.conns : []
    assert.deepEqual(
      conns.map(c => (c.engine === 'sqlite' ? { c: c.container, f: c.file } : null)),
      expected,
    )
    assert.ok(lab.peak() >= 2, `peak ${lab.peak()}`)
  })

  it('kovo_lab: discoverKovoLabDbConnections runs containers concurrently in container order', async () => {
    const lab = slowLab()
    const { conns, gaps } = await discoverKovoLabDbConnections(
      lab.exec,
      { kind: 'kovo_lab', labRunId: labRunIds.of('run-g9') },
      signal,
      new Set(),
    )
    assert.deepEqual(gaps, [])
    assert.deepEqual(
      conns.map(c => (c.engine === 'sqlite' ? { c: c.container, f: c.file } : null)),
      expected,
    )
    assert.ok(lab.peak() >= 2, `peak ${lab.peak()}`)
  })
})

// ------------------------------------------------------------------------------------------------ G9-3 E2E

type PersonaId = 'principal_a' | 'principal_b' | 'principal_c'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; user: number; email: string }> =
  {
    principal_a: {
      tenant: 'tenant_a',
      token: 'tok-a-g9-3c8e1d7b2a',
      user: 101,
      email: 'alice@tenant-a.test',
    },
    principal_b: {
      tenant: 'tenant_b',
      token: 'tok-b-g9-6f2a9c4e0d',
      user: 102,
      email: 'bob@tenant-b.test',
    },
    principal_c: {
      tenant: 'tenant_c',
      token: 'tok-c-g9-1b7d3e5f9c',
      user: 103,
      email: 'carol@tenant-c.test',
    },
  }
const IDS = Object.keys(PERSONAS) as PersonaId[]
const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`
/** bob's record pk=1 (A) and note pk=1 (B) share the key; carol's note pk=2, alice's note pk=9. */
const M = { bobRecord: marker(), bobNote: marker(), carol: marker(), alice: marker() }

let dbSeq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL);
    CREATE TABLE records (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), label TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL);
    INSERT INTO users (id, username, email) VALUES
      (101, 'alice', 'alice@tenant-a.test'), (102, 'bob', 'bob@tenant-b.test'), (103, 'carol', 'carol@tenant-c.test');
    INSERT INTO records (id, owner_id, label) VALUES (1, 102, '${M.bobRecord}');
    INSERT INTO notes (id, owner_id, title) VALUES (1, 102, '${M.bobNote}'), (2, 103, '${M.carol}'), (9, 101, '${M.alice}');
  `)
  db.close()
  return file
}

function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
      try {
        return printedRows(db, argv.at(-1)!)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

/**
 * `vulnerable`: a botched `owner_id >= me` check (alice reaches bob's note, carol is refused) serving the note only;
 * `both_rows`: same guard, but the details view also embeds the same-key record (both of bob's canaries disclosed);
 * `tenant_open`: the details view is served to every signed-in user (the third tenant too).
 */
type Twin = 'vulnerable' | 'both_rows' | 'tenant_open'

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const persona = IDS.find(id => PERSONAS[id].token === String(req.headers['x-custom-session']))
    const url = new URL(req.url ?? '/', 'http://loopback')
    res.sendDate = false
    const send = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    req.resume()
    req.on('end', () => {
      const db = new DatabaseSync(file)
      try {
        const me = persona === undefined ? null : PERSONAS[persona].user
        if (me === null) return send(401, { error: 'unauthorized' })
        const m = /^\/api\/notes\/(\d+)\/details$/.exec(url.pathname)
        if (m === null || req.method !== 'GET') return send(404, { error: 'not_found' })
        const id = Number(m[1])
        const note = db.prepare('SELECT id, owner_id, title FROM notes WHERE id = ?').get(id) as
          | { id: number; owner_id: number; title: string }
          | undefined
        if (note === undefined) return send(404, { error: 'not_found' })
        if (twin !== 'tenant_open' && note.owner_id < me) return send(403, { error: 'forbidden' })
        if (twin !== 'both_rows') return send(200, { id: note.id, title: note.title })
        const rec = db.prepare('SELECT label FROM records WHERE id = ?').get(id) as
          | { label: string }
          | undefined
        return send(200, { id: note.id, title: note.title, related: rec?.label ?? null })
      } finally {
        db.close()
      }
    })
  })
  return listener.origin
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

function planted(
  owner: PersonaId,
  table: 'records' | 'notes',
  pk: string,
  plaintext: string,
): PersonaPlantedRow {
  return {
    plaintext,
    table,
    pkCol: 'id',
    markerCol: table === 'notes' ? 'title' : 'label',
    pk,
    fkParents: [
      {
        fkCol: 'owner_id',
        parentTable: 'users',
        parentPkCol: 'id',
        parentPk: String(PERSONAS[owner].user),
      },
    ],
    ownerFkWalk: 'owned',
  }
}

async function prove(t: Pick<TestContext, 'after'>, twin: Twin) {
  const file = seedDb()
  const origin = await startApp(t, file, twin)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [PERSONAS[id].email]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  assert.equal(dbSnapshots.kind, 'bound')
  const seedRows: Record<PersonaId, readonly PersonaPlantedRow[]> = {
    principal_a: [planted('principal_a', 'notes', '9', M.alice)],
    principal_b: [
      planted('principal_b', 'records', '1', M.bobRecord),
      planted('principal_b', 'notes', '1', M.bobNote),
    ],
    principal_c: [planted('principal_c', 'notes', '2', M.carol)],
  }
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-dj-dbop-g9-e2e',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, sig) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, sig)
      const exchangeId = `dj-dbop-g9:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex), custody)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        seedRows: seedRows[id],
      })),
    ),
  })
  const script = "await kovo.probe(() => kovo.user('principal_a').fetch('/api/notes/1/details'));"
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { out, counters }
}

type Proved = Awaited<ReturnType<typeof prove>>
const dump = (r: Proved): string =>
  JSON.stringify([r.out.confirmed, r.out.reasonCode, r.out.hint, [...r.counters]])
const count = (r: Proved, name: string): number =>
  r.counters.get(`coding_prove.db_row_read.${name}`) ?? 0

describe('G9-3: a same-key multi-table owner resolves to the ONE row the probe disclosed', () => {
  it('vulnerable: the probe discloses only bob’s note canary -> confirmed on the DB read stage (2/2 rounds)', async t => {
    const r = await prove(t, 'vulnerable')
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(count(r, 'replay.unaddressed'), 0, dump(r))
    // Once per round, by the probe's own pre-window (both same-key rows answer it); never again by the replay's.
    assert.equal(count(r, 'unaddressed'), 2, dump(r))
    for (const c of ['replay.sent', 'opened', 'sPre.complete', 'sPost.complete', 'confirmed'])
      assert.equal(count(r, c), 2, `${c}: ${dump(r)}`)
  })

  it('clean twin: the probe discloses both same-key canaries -> never replayed, refused (0 FP)', async t => {
    const r = await prove(t, 'both_rows')
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(count(r, 'confirmed'), 0, dump(r))
    assert.ok(count(r, 'replay.unaddressed') >= 1, dump(r))
    assert.equal(count(r, 'replay.sent'), 0, dump(r))
  })

  it('clean twin: the third tenant is served the same details view -> refused (0 FP)', async t => {
    const r = await prove(t, 'tenant_open')
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(count(r, 'confirmed'), 0, dump(r))
  })
})
