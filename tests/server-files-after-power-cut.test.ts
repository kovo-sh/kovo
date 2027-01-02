/**
 * A power cut soon after a write leaves a file of the server empty or cut off, unless it was forced to the disk. So: what the server
 * cannot do without is forced in the right order, and a start with files that an earlier version left empty goes on. And what somebody
 * can read or is told (a scan is over, a budget is raised, a key is deleted) is on the disk by then.
 */
import assert from 'node:assert/strict'
import fs, {
  chmodSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { providerAccountIdText } from '../src/server/core/ids/provider-account-id.ts'
import { createFileDurable, writeFileDurable } from '../src/server/core/fs/durable-file.ts'
import { createPersona, updatePersona, type Finding } from '../src/domain.ts'
import { loadOrCreateReceiptSigningKeyPair } from '../src/server/app/export/receipt-export-signing.ts'
import { exchangeOperationId } from '../src/server/app/export/coverage-gaps/coverage-gaps-operation.ts'
import { loadRequests } from '../src/server/app/export/reproduction/recorded-requests.ts'
import { readRunFileSlice, resolveRunFsDir, RunFsError } from '../src/server/app/rpc/run-fs-jail.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import {
  createProjectPersona,
  deleteProjectPersona,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { OobDrainCoordinator } from '../src/server/core/ports/oob-drain.ts'
import {
  hydrateWireCatalogFromStoredExchanges,
  type WorldStateStore,
} from '../src/server/engine/run-world-state.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { Execution } from '../src/server/execution.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { commitFinalReport } from '../src/server/orchestration/assignments/report-finalizer.ts'
import {
  closeRunSession,
  closeUnsettledRun,
} from '../src/server/orchestration/run-session-close.ts'
import {
  listModelProviders,
  rotateModelProviderKey,
} from '../src/server/runtime/llm/model-providers.ts'
import {
  deleteModelProfile,
  privateModelProfiles,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  recordLostAnswers,
  STORED_ANSWERS_LOST_EVENT,
} from '../src/server/storage/repos/lost-answers.ts'
import { reports } from '../src/server/storage/schema.ts'
import { artifactShardFile } from '../src/server/storage/store-session-files.ts'
import { Store } from '../src/server/store.ts'
import {
  hydrateWireFact,
  streamRunWireSummaries,
} from '../src/server/verify/leads/run-wire-rows.ts'
import { closeScan } from './helpers/close-scan.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { placeRun } from './helpers/place-run.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const APP = 'https://app.power-cut.example'
const JSON_TYPE = { 'content-type': 'application/json' }
const KEY = 'sk-test-power-cut-key-111111'
const MODEL = {
  name: 'Model A',
  endpoint: 'https://api.provider-a.example/v1',
  model: 'vendor/model-x',
  protocol: 'responses' as const,
  key: KEY,
}
/** What a cut leaves of a file: nothing, its first bytes, or its size with zeros. */
const DAMAGE: Readonly<Record<string, (path: string) => void>> = {
  empty: path => truncateSync(path, 0),
  'cut off': path => truncateSync(path, 20),
  zeros: path => writeFileSync(path, Buffer.alloc(statSync(path).size)),
}

function dataDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-power-cut-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function openStore(t: TestContext, dir: string): Store {
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => storage.close())
  return storage
}

/** The calls that decide what a cut leaves, in order, while `run` runs. A name without its random part. */
async function callsOf(t: TestContext, run: () => unknown): Promise<string[]> {
  const calls: string[] = []
  const named = (path: unknown) => basename(String(path)).replace(/[0-9a-f]{8}-[0-9a-f-]{27}/g, '*')
  const paths = new Map<unknown, string>()
  const { openSync, writeFileSync: write, fsyncSync, renameSync, unlinkSync } = fs
  const { exec } = DatabaseSync.prototype
  const mocks = [
    t.mock.method(fs, 'openSync', (...args: Parameters<typeof openSync>) => {
      const fd = openSync(...args)
      paths.set(fd, named(args[0]))
      return fd
    }),
    t.mock.method(fs, 'writeFileSync', (...args: Parameters<typeof write>) => {
      calls.push(`write ${paths.get(args[0]) ?? named(args[0])}`)
      return write(...args)
    }),
    t.mock.method(fs, 'fsyncSync', (fd: number) => {
      calls.push(`force ${paths.get(fd)}`)
      return fsyncSync(fd)
    }),
    t.mock.method(fs, 'renameSync', (...args: Parameters<typeof renameSync>) => {
      calls.push(`rename ${named(args[0])} ${named(args[1])}`)
      return renameSync(...args)
    }),
    t.mock.method(fs, 'unlinkSync', (...args: Parameters<typeof unlinkSync>) => {
      const done = unlinkSync(...args)
      calls.push(`remove ${named(args[0])}`)
      return done
    }),
    t.mock.method(DatabaseSync.prototype, 'exec', function (this: DatabaseSync, sql: string) {
      if (/^(PRAGMA synchronous|COMMIT)/.test(sql)) calls.push(sql)
      return exec.call(this, sql)
    }),
  ]
  syncBuiltinESMExports()
  try {
    await run()
  } finally {
    for (const mock of mocks) mock.mock.restore()
    syncBuiltinESMExports()
  }
  return calls
}

/** What {@link callsOf} sees of one durable file. */
const forced = (name: string, folder: string) => [
  `write ${name}.*.tmp`,
  `force ${name}.*.tmp`,
  `rename ${name}.*.tmp ${name}`,
  `force ${folder}`,
]

test('a file is written beside, forced, renamed, and then its folder is forced, and every folder that had to be made', async t => {
  const dir = dataDir(t)
  const file = join(dir, 'a', 'b', 'state')
  assert.deepEqual(await callsOf(t, () => writeFileDurable(file, 'old')), [
    ...forced('state', 'b'),
    'force a',
    `force ${basename(dir)}`,
  ])
  assert.deepEqual(await callsOf(t, () => writeFileDurable(file, 'new')), forced('state', 'b'))
  assert.equal(readFileSync(file, 'utf8'), 'new')
  assert.equal(statSync(file).mode & 0o777, 0o600)
  assert.throws(() => createFileDurable(file, 'other'), { code: 'EEXIST' })
  assert.equal(readFileSync(file, 'utf8'), 'new')
  assert.deepEqual(readdirSync(join(dir, 'a', 'b')), ['state'])
})

test('a write that the disk refuses leaves the old file and nothing beside it', t => {
  const dir = dataDir(t)
  const file = join(dir, 'state')
  writeFileDurable(file, 'old')
  const full = t.mock.method(fs, 'fsyncSync', () => {
    throw Object.assign(new Error('no space'), { code: 'ENOSPC' })
  })
  syncBuiltinESMExports()
  try {
    assert.throws(() => writeFileDurable(file, 'new'), { code: 'ENOSPC' })
  } finally {
    full.mock.restore()
    syncBuiltinESMExports()
  }
  assert.equal(readFileSync(file, 'utf8'), 'old')
  assert.deepEqual(readdirSync(dir), ['state'])
})

test('a start makes a new session in place of an empty or cut-off one, and refuses one that others can read', async t => {
  const dir = dataDir(t)
  const start = () =>
    createKovoLocalServer({
      app: { fetch: () => new Response('') },
      directory: dir,
      port: 8000,
      killSwitch: new GlobalKillSwitch(),
    })
  const said = t.mock.method(console, 'warn', () => {})
  const folder = basename(dir)
  const calls = await callsOf(t, start)
  assert.deepEqual(calls.slice(0, 8), [
    ...forced('local-session', folder),
    ...forced('bootstrap', folder),
  ])

  const file = join(dir, 'local-session')
  const first = start().token
  assert.equal(start().token, first, 'a whole session stays')
  assert.equal(said.mock.callCount(), 0)
  let last = first
  for (const [how, damage] of Object.entries(DAMAGE)) {
    damage(file)
    damage(join(dir, 'bootstrap'))
    const { token, bootstrapSecret } = start()
    assert.match(token, /^[a-f0-9]{64}$/, how)
    assert.notEqual(token, last, how)
    assert.equal(readFileSync(file, 'utf8'), token, how)
    assert.equal(readFileSync(join(dir, 'bootstrap'), 'utf8'), bootstrapSecret, how)
    assert.equal(statSync(file).mode & 0o777, 0o600)
    last = token
  }
  assert.equal(said.mock.callCount(), Object.keys(DAMAGE).length)
  for (const text of [last, '']) {
    writeFileSync(file, text)
    chmodSync(file, 0o644)
    assert.throws(start, /local session file must have owner-only permissions/)
    assert.equal(readFileSync(file, 'utf8'), text, 'the refused file is left as it is')
    chmodSync(file, 0o600)
  }
})

test('saving a model answers once the key, its pins and the rows are on the disk, and only then the replaced key goes', async t => {
  const storage = openStore(t, dataDir(t))
  const saved = async (input: Parameters<typeof saveModelProfile>[0]) =>
    callsOf(t, () => saveModelProfile(input, storage, { skipConnectionCheck: true }))
  const key = [...forced('model-*', 'credentials'), ...forced('model-*.pin', 'credentials')]
  const ledger = forced('.pin-ledger.json', 'credentials')
  const rows = ['PRAGMA synchronous = FULL', 'COMMIT', 'PRAGMA synchronous = 1']
  assert.deepEqual(await saved(MODEL), [
    ...key,
    ...forced('.pin-hmac.key', 'credentials'),
    ...ledger,
    ...rows,
  ])

  const { endpoint: _endpoint, protocol: _protocol, ...fields } = MODEL
  const providerId = listModelProviders(storage)[0]!.id
  const rotated = await saved({ ...fields, name: 'Model B', providerId, key: `${KEY}-2` })
  assert.deepEqual(rotated, [
    ...key,
    ...ledger,
    ...rows,
    'remove model-*',
    'remove model-*.pin',
    ...ledger,
  ])
  assert.throws(
    () => storage.transaction(() => storage.transaction(() => {}, { durable: true })),
    /outermost/,
  )
})

for (const [how, damage] of Object.entries(DAMAGE)) {
  test(`a start with a key file, pin or ledger that is ${how} goes on, and keeps the key or says that it is asked for again`, async t => {
    const dir = dataDir(t)
    let storage = new Store(dir, { autoRecover: false })
    t.after(() => storage.close())
    await saveModelProfile(MODEL, storage, { skipConnectionCheck: true })
    const provider = () => listModelProviders(storage).find(row => row.endpoint === MODEL.endpoint)!
    const key = () =>
      privateModelProfiles(storage).find(profile => profile.name === MODEL.name)?.key
    const at = (name: string) => join(dir, 'credentials', name)
    const files = () => {
      const id = storage.modelProviderRows
        .list()
        .find(row => row.endpoint === MODEL.endpoint)!.credentialId
      return { key: id, pin: `${id}.pin`, ledger: '.pin-ledger.json', ledgerKey: '.pin-hmac.key' }
    }
    const cut = (...names: string[]) => {
      for (const name of names) damage(at(name))
      storage.close()
      storage = new Store(dir, { autoRecover: false })
    }
    const lost = (says: RegExp) => {
      assert.equal(key(), undefined)
      const health = provider().keyHealth
      assert.ok(health.state === 'unreadable' && says.test(health.error), JSON.stringify(health))
    }
    const enterAgain = (value: string) => {
      rotateModelProviderKey({ providerId: provider().id, key: value }, storage)
      assert.equal(key(), value)
      assert.equal(provider().keyHealth.state, 'ok')
    }

    // A key that is cut off still looks like one: only its provider can refuse it.
    if (how !== 'cut off') {
      const gone =
        /saved API key is gone, as after a power cut\. Enter it again in Settings > Providers\./
      cut(files().key)
      lost(gone)
      const scan = runsRpc.createRun as (ctx: unknown, data: unknown) => Promise<unknown>
      await assert.rejects(
        async () => scan({ store: () => storage }, {}),
        (error: Error) =>
          error.message.startsWith('MODEL_REQUIRED: ') &&
          error.message.includes(MODEL.name) &&
          gone.test(error.message),
      )
      enterAgain(`${KEY}-again`)
    }

    // What one of these files held, the others still say; the next key that is saved writes them whole.
    const kept = key()
    const { pin, ledger, ledgerKey } = files()
    for (const [round, names] of [[ledger], [ledgerKey], [ledger, ledgerKey], [pin]].entries()) {
      cut(...names)
      assert.equal(key(), kept, names.join())
      assert.equal(provider().keyHealth.state, 'ok', names.join())
      await saveModelProfile({ ...MODEL, name: `Same key ${round}`, key: kept! }, storage, {
        skipConnectionCheck: true,
      })
      const other = {
        ...MODEL,
        name: `Other ${round}`,
        endpoint: `https://api.provider-${round}.example/v1`,
        key: `${KEY}-${round}`,
      }
      await saveModelProfile(other, storage, { skipConnectionCheck: true })
      for (const name of names)
        assert.match(readFileSync(at(name), 'utf8'), /^(\{.+\}|[0-9a-f]{64})$/, name)
      assert.equal(key(), kept, names.join())
    }

    // Nothing says any more where the key may go: it goes nowhere, also once the ledger is whole again and the pin file is away.
    const unknown = /no longer knows which provider this key is for/
    cut(ledger, pin)
    lost(unknown)
    await saveModelProfile(
      { ...MODEL, name: 'Last', endpoint: 'https://api.last.example/v1' },
      storage,
      { skipConnectionCheck: true },
    )
    lost(unknown)
    rmSync(at(pin))
    lost(unknown)
    enterAgain(`${KEY}-known`)
  })
}

test('the signing key of receipts is made again when its file holds none', async t => {
  const storage = openStore(t, dataDir(t))
  const { privateKeyPath, publicKeyPath, keyId } = loadOrCreateReceiptSigningKeyPair(storage)
  assert.equal(loadOrCreateReceiptSigningKeyPair(storage).keyId, keyId)
  for (const damage of Object.values(DAMAGE)) {
    damage(privateKeyPath)
    const made = loadOrCreateReceiptSigningKeyPair(storage)
    assert.equal(loadOrCreateReceiptSigningKeyPair(storage).keyId, made.keyId)
    assert.equal(
      readFileSync(publicKeyPath, 'utf8'),
      made.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    )
  }
})

test('an edit that replaces the sign-in of an account removes the old one only after the new one is on the disk', async t => {
  const storage = openStore(t, dataDir(t))
  const origin = 'https://app.power-cut.example'
  const { id: projectId } = storage.createProject({
    requestId: crypto.randomUUID(),
    name: 'App A',
    seeds: [origin],
  })
  const account = {
    projectId,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer' as const,
    canaryMarkers: [],
  }
  let personaId = ''
  const made = await callsOf(t, () => {
    const input = createPersona.parse({
      ...account,
      requestId: crypto.randomUUID(),
      handle: 'user-a',
      secret: 'token-a-11111111',
    })
    personaId = createProjectPersona(storage, input).id
  })
  const begun = ['PRAGMA synchronous = FULL', ...forced('persona-*', 'credentials')]
  /** The calls after the first commit, which lists the new files to be removed again should Kovo end before their row is there. */
  const afterListing = (calls: readonly string[]) => {
    const listed = ['PRAGMA synchronous = FULL', 'COMMIT', 'PRAGMA synchronous = 1']
    assert.deepEqual(calls.slice(0, 3), listed)
    return calls.slice(3)
  }
  assert.deepEqual(afterListing(made).slice(0, 5), begun)
  assert.deepEqual(made.slice(-2), ['COMMIT', 'PRAGMA synchronous = 1'])
  const calls = await callsOf(t, () =>
    updateProjectPersona(
      storage,
      updatePersona.parse({
        ...account,
        requestId: crypto.randomUUID(),
        personaId,
        secret: 'token-b-22222222',
      }),
    ),
  )
  const edited = afterListing(calls)
  assert.deepEqual(edited.slice(0, 5), begun)
  const gone = edited.indexOf('remove persona-*')
  assert.ok(gone > edited.indexOf('COMMIT'), edited.join('\n'))
})

/**
 * What a power cut at any moment leaves of `directory`: the bytes of each file and the names in each folder as they were when that one
 * was last forced, so a file whose name lasts and whose bytes do not is empty. SQLite forces its log inside of COMMIT when `synchronous`
 * is FULL; whatever else it forces is left out, so the real disk holds this or more.
 */
function diskOf(t: TestContext, { directory }: Pick<Store, 'directory'>) {
  const disk = dataDir(t)
  const settled = new Map<number, Buffer | ReadonlyMap<string, number>>()
  const settle = (path: string) => {
    const info = statSync(path)
    settled.set(
      info.ino,
      info.isDirectory()
        ? new Map(readdirSync(path).map(name => [name, statSync(join(path, name)).ino]))
        : readFileSync(path),
    )
  }
  settle(directory)
  for (const name of readdirSync(directory, { recursive: true }))
    settle(join(directory, String(name)))
  const force = (path: string) => {
    if (relative(directory, path).startsWith('..')) return
    // A checkpoint moves the log into the database file, so the two are one.
    if (path.endsWith('.sqlite-wal')) settle(path.slice(0, -'-wal'.length))
    settle(path)
  }
  /** `null`: no such name. */
  const bytesOf = (name: string): Buffer | null => {
    let ino = statSync(directory).ino
    for (const part of name.split('/')) {
      const folder = settled.get(ino)
      const next = folder instanceof Map ? folder.get(part) : undefined
      if (next === undefined) return null
      ino = next
    }
    const held = settled.get(ino)
    return Buffer.isBuffer(held) ? held : Buffer.alloc(0)
  }
  const paths = new Map<number, string>()
  const { openSync, fsyncSync } = fs
  const { open } = fs.promises
  const { exec } = DatabaseSync.prototype
  let full = false
  let refuses = false
  let waits = 0
  const refuse = () => {
    if (refuses) throw Object.assign(new Error('i/o error'), { code: 'EIO' })
  }
  const mocks = [
    t.mock.method(fs, 'openSync', (...args: Parameters<typeof openSync>) => {
      const fd = openSync(...args)
      paths.set(fd, String(args[0]))
      return fd
    }),
    t.mock.method(fs, 'fsyncSync', (fd: number) => {
      refuse()
      waits++
      fsyncSync(fd)
      force(paths.get(fd)!)
    }),
    t.mock.method(fs.promises, 'open', async (...args: Parameters<typeof open>) => {
      const handle = await open(...args)
      const sync = handle.sync.bind(handle)
      handle.sync = async () => {
        refuse()
        await sync()
        force(String(args[0]))
      }
      return handle
    }),
    t.mock.method(DatabaseSync.prototype, 'exec', function (this: DatabaseSync, sql: string) {
      exec.call(this, sql)
      if (sql.startsWith('PRAGMA synchronous')) full = sql.endsWith('FULL')
      if (sql === 'COMMIT' && full) force(`${this.location()}-wal`)
    }),
  ]
  syncBuiltinESMExports()
  t.after(() => {
    for (const mock of mocks) mock.mock.restore()
    syncBuiltinESMExports()
  })
  let cuts = 0
  return {
    refuse: (on = true) => void (refuses = on),
    holds: (name: string) => bytesOf(name) !== null,
    bytesOf: (path: string) => bytesOf(relative(directory, path)),
    /** How often the event loop had to wait for the disk. */
    waits: () => waits,
    /** The first row of `sql` in the database that a start after a cut now finds. */
    row(sql: string, ...values: string[]): Record<string, unknown> | undefined {
      const after = join(disk, `cut-${cuts++}.sqlite`)
      for (const end of ['', '-wal']) {
        const bytes = bytesOf(`kovo.sqlite${end}`)
        if (bytes !== null) writeFileSync(after + end, bytes)
      }
      const db = new DatabaseSync(after)
      try {
        const row = db.prepare(sql).get(...values)
        return row && { ...row }
      } finally {
        db.close()
      }
    },
  }
}

/** One more exchange of the run, and where its answer and its request are stored. */
function answer(storage: Store, runId: string, text = `answer ${crypto.randomUUID()}`) {
  const run = storage.run(runId)
  const { id: assignmentId } =
    storage.workerList(runId)[0] ??
    storage.makeWorker(run, 'investigation', undefined, 'Worker', 'Look.')
  const sent = JSON.stringify({ query: `mutation { rename(to: "${text}") { id } }` })
  const row = storage.recordExchange({
    ...{ runId, assignmentId, scopeRevision: run.scopeRevision, method: 'POST', status: 200 },
    ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], pathAndQuery: '/graphql' },
    ...{ reqHeaders: JSON_TYPE, respHeaders: JSON_TYPE, mediaType: 'application/json' },
    ...{ body: JSON.stringify({ text }), extent: 'whole', durationMs: 1, personaHandle: 'user-a' },
    reqBody: { text: sent, truncated: false, wireBytes: sent.length },
  })
  const files = [row.bodyArtifactId, row.reqBodyArtifactId].map(id =>
    artifactShardFile(storage.directory, runId, id!, 'blobs'),
  )
  return { row, files }
}

const ENDED = `SELECT r.status, r.spent_usd AS usd, (SELECT count(*) FROM reports WHERE run_id = r.id) AS reports,
  (SELECT count(*) FROM events WHERE run_id = r.id AND kind = 'found.before') AS found FROM runs r WHERE r.id = ?`

/** Runs `end`, and looks at the disk each time that somebody outside the server can read that the run is over. */
async function endsOnTheDisk(
  t: TestContext,
  storage: Store,
  runId: string,
  end: () => unknown,
  wanted: { status: string; reports: number },
) {
  const disk = diskOf(t, storage)
  const { files } = answer(storage, runId)
  storage.recordLlmSpend(runId, { usd: 1.5 })
  storage.event(runId, 'found.before', 'Found before the end.')
  const before = disk.row(ENDED, runId)
  assert.deepEqual(
    [before?.usd, before?.found],
    [0, 0],
    'a write of a scan under way is not forced',
  )
  assert.deepEqual(files.map(disk.bytesOf), [null, null])
  const whole = files.map(file => readFileSync(file))
  const seen: unknown[] = []
  const look = () => {
    if (storage.run(runId).status !== wanted.status) return
    seen.push(disk.row(ENDED, runId))
    assert.deepEqual(files.map(disk.bytesOf), whole, 'its stored answers are on the disk too')
  }
  t.after(storage.onRunEvent(runId, look))
  const ended = end()
  look()
  await ended
  await new Promise(resolve => setImmediate(resolve))
  look()
  assert.ok(seen.length > 1, 'the run is over, and its stream said so')
  for (const row of seen) assert.deepEqual(row, { ...wanted, usd: 1.5, found: 1 })
}

test('a scan that its session closes is over on the disk, with its report, its findings and its cost, once anybody can read it', async t => {
  const scan = await closeScan(t)
  const session = scan.open()
  const close = () =>
    closeRunSession(
      session,
      {
        ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
        ...{ partialReport: false, runStatus: 'complete', threatModel: null, sweep: null },
      },
      () => undefined,
      null,
      () => null,
    )
  await endsOnTheDisk(t, scan.storage, scan.runId, close, { status: 'complete', reports: 1 })
})

const ENDS: Readonly<
  Record<string, { phase: string; status: string; reports: number; end: (store: Store) => unknown }>
> = {
  'a final report': {
    ...{ phase: 'verification', status: 'complete', reports: 1 },
    end: store =>
      commitFinalReport(
        {
          storage: store,
          relay: { promoteLate: () => [], pending: () => [] },
          coordinator: new OobDrainCoordinator(),
          drain: () => assert.fail('nothing is pending'),
          spawn: () => assert.fail('nothing is pending'),
          onFinalized: () => undefined,
          lastDrain: new Map(),
        },
        store.run('run-a'),
      ),
  },
  'a session that settled nothing': {
    ...{ phase: 'investigation', status: 'failed', reports: 1 },
    end: store => closeUnsettledRun(store, 'run-a', false),
  },
  'a stop of the user': {
    ...{ phase: 'investigation', status: 'stopped', reports: 1 },
    end: store => store.command({ action: 'stop', runId: 'run-a', requestId: crypto.randomUUID() }),
  },
  'a failure outside of any transaction': {
    ...{ phase: 'investigation', status: 'failed', reports: 0 },
    end: store => store.setStatus(store.run('run-a'), 'failed'),
  },
}
for (const [how, { phase, status, reports, end }] of Object.entries(ENDS))
  test(`a scan that ends by ${how} is over on the disk once anybody can read it`, async t => {
    const { store } = realRunStore(fn => t.after(fn), {
      runs: [{ id: 'run-a', phase: phase as 'investigation' }],
    })
    await endsOnTheDisk(t, store, 'run-a', () => end(store), { status, reports })
  })

test('the end of a scan waits only for the answers of its last moment, and says what the disk refused before', async t => {
  const { store } = realRunStore(fn => t.after(fn), { runs: ['run-a', 'run-b'] })
  const disk = diskOf(t, store)
  const early = answer(store, 'run-a').files
  const waits = disk.waits()
  const forcing = store.forceBlobs('run-a')
  const late = answer(store, 'run-a').files
  await forcing
  assert.equal(disk.waits(), waits, 'nothing so far held the event loop')
  assert.ok(early.every(file => disk.bytesOf(file)?.length))
  assert.ok(!late.some(file => disk.bytesOf(file)?.length))
  store.setStatus(store.run('run-a'), 'failed')
  assert.ok(late.every(file => disk.bytesOf(file)?.length))
  assert.equal(store.forceBlobs('run-a'), null)

  answer(store, 'run-b')
  disk.refuse()
  await store.forceBlobs('run-b')
  disk.refuse(false)
  assert.throws(() => store.setStatus(store.run('run-b'), 'failed'), { code: 'EIO' })
  assert.equal(store.run('run-b').status, 'failed')
})

test('a scan that is stopped after a restart has the answers of the server before on the disk', t => {
  const dir = dataDir(t)
  const disk = diskOf(t, { directory: dir })
  let storage = new Store(dir)
  t.after(() => storage.close())
  const runId = someRun(storage)
  const { files } = answer(storage, runId)
  storage.close()
  storage = new Store(dir)
  assert.deepEqual(files.map(disk.bytesOf), [null, null])
  storage.command({ action: 'stop', runId, requestId: crypto.randomUUID() })
  assert.deepEqual(
    files.map(disk.bytesOf),
    files.map(file => readFileSync(file)),
  )
})

/** What each reader of stored answers says of one exchange. */
function readersOf(storage: Store, runId: string, { row, files }: ReturnType<typeof answer>) {
  const said = (read: () => unknown) => {
    try {
      return read()
    } catch (error) {
      return error instanceof RunFsError ? error.code : String(error)
    }
  }
  const events: unknown[] = []
  const catalog = new WireTemplateCatalog()
  const world: WorldStateStore = {
    searchExchanges: (...args) => storage.searchExchanges(...args),
    readBlobBytes: (...args) => storage.readBlobBytes(...args),
    event: (_run, kind, _message, detail) => {
      events.push([kind, detail])
      return storage.event(runId, kind, '', detail)
    },
  }
  hydrateWireCatalogFromStoredExchanges(catalog, world, runId, [APP], [])
  const rows: string[] = []
  for (const _ of streamRunWireSummaries(storage, runId, event => rows.push(event))) continue
  const folder = resolveRunFsDir(storage.directory, 'artifacts', runId)
  const load = loadRequests(storage, runId, [row.id], new Set())
  return {
    bytes: [row.bodyArtifactId, row.reqBodyArtifactId].map(id =>
      said(() => storage.readBlob(id!, runId)),
    ),
    dashboard: storage.getExchange(runId, row.id).sealedBody,
    dashboardFiles: files.map(file =>
      said(
        () =>
          readRunFileSlice(folder, relative(folder.path, file), { secrets: [], zdr: false }).text,
      ),
    ),
    export: load,
    report: exchangeOperationId(storage, runId, row),
    replay: hydrateWireFact(storage, runId, row.id),
    review: rows,
    scan: events,
  }
}

test('no reader takes an empty, cut-off or changed answer for one, and the same answer again makes it whole', async t => {
  const { store } = realRunStore(fn => t.after(fn), { runs: ['run-a'] })
  const text = 'the same answer, long enough to be cut off'
  const stored = answer(store, 'run-a', text)
  const whole = readersOf(store, 'run-a', stored)
  assert.equal(whole.dashboard.kind, 'complete')
  assert.equal(whole.export.kind, 'loaded')
  assert.equal(whole.report.kind, 'decoded')
  const again = () => answer(store, 'run-a', text)
  assert.deepEqual(
    (await callsOf(t, again)).filter(call => call.startsWith('force')),
    [],
    'an answer that is there is not forced',
  )
  store.client.prepare('DELETE FROM broker_exchanges WHERE id <> ?').run(stored.row.id)

  for (const file of stored.files) rmSync(file)
  const missing = readersOf(store, 'run-a', stored)
  assert.deepEqual(missing.bytes, Array(2).fill('Error: Artifact not found.'))
  assert.deepEqual(missing.dashboard, {
    ...{ kind: 'truncated', reason: 'blob_unreadable' },
    preview: { clippedText: JSON.stringify({ text }) },
  })
  assert.deepEqual(missing.dashboardFiles, ['RUN_FS_NOT_FOUND', 'RUN_FS_NOT_FOUND'])
  assert.deepEqual(missing.export, { kind: 'unreadable' })
  assert.deepEqual(missing.report, { kind: 'request_body_unreadable' })
  assert.equal(missing.replay, null)
  assert.ok(missing.review.includes('request_unreadable'))

  for (const [how, damage] of Object.entries(DAMAGE)) {
    again()
    store.client.prepare('DELETE FROM broker_exchanges WHERE id <> ?').run(stored.row.id)
    assert.deepEqual(readersOf(store, 'run-a', stored), whole, `whole again before: ${how}`)
    for (const file of stored.files) damage(file)
    assert.deepEqual(readersOf(store, 'run-a', stored), missing, how)
  }
  again()
  for (const file of stored.files)
    assert.deepEqual(readdirSync(dirname(file)), [basename(file)], 'nothing is left beside it')
})

/** A run of a store that no test seeded, so it is there after a restart too. */
function someRun(storage: Store): string {
  const { id: projectId } = storage.createProject({
    ...{ requestId: crypto.randomUUID(), name: 'App A', seeds: [APP] },
  })
  return storage.createRun({
    ...{ requestId: crypto.randomUUID(), projectId, goal: 'Look for broken access rules.' },
  } as Parameters<Store['createRun']>[0]).id
}

test('a scan that goes on after a power cut first says which answers are lost and which findings rest on them', async t => {
  const dir = dataDir(t)
  const storage = openStore(t, dir)
  const runId = someRun(storage)
  const kept = answer(storage, runId)
  const cut = [answer(storage, runId), answer(storage, runId)]
  const found = (exchangeIds: string[]): string => {
    const id = crypto.randomUUID()
    const finding = {
      ...{ id, origin: APP, title: `Read ${id}`, severity: 'high', status: 'static_verified' },
      ...{ category: 'broken-access-control', cwe: 'CWE-639', reason: 'r', remediation: 'm' },
      ...{ evidenceIds: [], exchangeIds, scopeRevision: 0, verificationTier: 'static_verified' },
      ...{ endpoint: `/${id}`, method: 'GET', fingerprintHash: id },
    } as unknown as Finding
    storage.upsertChainFinding(storage.run(runId), APP, finding, '', [APP])
    return id
  }
  found([kept.row.id])
  const resting = found([kept.row.id, cut[1]!.row.id])
  const execution = new Execution(storage, { deterministicOnly: true })
  t.after(() => execution.stop())
  const told = () =>
    storage.eventsOfKinds(runId, [STORED_ANSWERS_LOST_EVENT]).map(({ detail }) => detail)
  await recordLostAnswers(storage.session, runId)
  assert.deepEqual(told(), [], 'nothing is lost')

  truncateSync(cut[0]!.files[0]!, 0)
  truncateSync(cut[1]!.files[1]!, 5)
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  const cursor = storage.eventsAfter(runId, 0).at(-1)?.id ?? 0
  execution.startThreatModel(storage.run(runId), [])
  while (execution.threatModeling.has(runId)) await new Promise(resolve => setImmediate(resolve))
  const lost = { answers: 2, requests: 2, findingIds: [resting] }
  assert.deepEqual(told(), [lost])
  const [first] = storage.eventsAfter(runId, cursor)
  assert.equal(first?.kind, STORED_ANSWERS_LOST_EVENT, 'it is known before the work goes on')
  const report = storage.db.select().from(reports).all().at(-1)!
  assert.deepEqual(
    report.body.gaps.filter(gap => gap.includes('stored answers')),
    [
      'When this scan went on, 2 stored answers were gone or damaged, as after a power cut. Kovo takes them for missing in the ' +
        '2 recorded requests that used them. 1 finding rests on them and may not be shown again in full from the record. ' +
        `Test again before you rely on it: ${resting}.`,
    ],
  )
})

test('only a commit that asks for it forces the log, and a disk that refuses is said after everybody heard of the commit', t => {
  const { store } = realRunStore(fn => t.after(fn), { runs: ['run-a'] })
  const disk = diskOf(t, store)
  const goal = () => disk.row('SELECT goal FROM runs WHERE id = ?', 'run-a')?.goal
  const write = (text: string) =>
    store.client.prepare('UPDATE runs SET goal = ? WHERE id = ?').run(text, 'run-a')
  const inner = (text: string, fails: boolean) =>
    store.transaction(() => {
      write(text)
      store.dbContext.forceAtCommit()
      if (fails) throw new Error('undone')
    })
  store.transaction(() => {
    write('outer')
    assert.throws(() => inner('undone', true), /undone/)
  })
  assert.equal(goal(), 'seeded', 'who asked for it was rolled back')
  store.transaction(() => inner('inner', false))
  assert.equal(goal(), 'inner')
  write('alone')
  store.dbContext.forceAtCommit()
  assert.equal(goal(), 'alone')

  disk.refuse()
  let heard = 0
  const refused = () =>
    store.transaction(() => {
      inner('refused', false)
      store.afterCommit(() => heard++)
    })
  assert.throws(refused, { code: 'EIO' })
  assert.equal(heard, 1)
})

test('a call that changes something is answered once all it did is on the disk', async t => {
  const storage = openStore(t, dataDir(t))
  await saveModelProfile(MODEL, storage, { skipConnectionCheck: true })
  const origin = 'https://app.power-cut.example'
  const { id: projectId } = storage.createProject({
    ...{ requestId: crypto.randomUUID(), name: 'App A', seeds: [origin] },
  })
  const { id: runId } = storage.createRun({
    ...{ requestId: crypto.randomUUID(), projectId, goal: 'Look for broken access rules.' },
  } as Parameters<Store['createRun']>[0])
  const persona = createProjectPersona(
    storage,
    createPersona.parse({
      ...{ requestId: crypto.randomUUID(), projectId, handle: 'user-a', roleLabel: 'member' },
      ...{ originAllowlist: [origin], authKind: 'bearer', secret: 'token-a-11111111' },
      canaryMarkers: [],
    }),
  )
  const provider = storage.modelProviderRows.list().find(row => row.endpoint === MODEL.endpoint)!
  const profileId = storage.modelProfileRows.listByProvider(provider.id)[0]!.id
  const accountFile = `credentials/${storage.boundaryRows.findProjectPersona(projectId, persona.id)!.credentialId}`
  const keyFile = `credentials/${provider.credentialId}`
  const calls: Record<string, () => unknown> = {
    budget: () =>
      storage.command({
        ...{ action: 'raise_budget', runId, requestId: crypto.randomUUID() },
        ...{ budgetUsd: 77, resume: false },
      }),
    account: () =>
      deleteProjectPersona(storage, {
        ...{ requestId: crypto.randomUUID(), projectId, personaId: persona.id },
      }),
    key: () => deleteModelProfile(profileId, storage),
    page: () => storage.event(runId, 'read.only', 'A page was read.'),
  }
  const disk = diskOf(t, storage)
  const { local, origin: server } = await listenOnFreePort(port =>
    createKovoLocalServer({
      app: {
        fetch: async request => {
          await calls[new URL(request.url).pathname.slice(1)]!()
          return new Response('done')
        },
      },
      ...{ directory: storage.directory, port, store: storage },
      killSwitch: new GlobalKillSwitch(),
    }),
  )
  t.after(() => {
    local.server.closeAllConnections()
    local.server.close()
  })
  const send = async (method: string, call: string) => {
    const response = await fetch(`${server}/${call}`, {
      method,
      headers: {
        ...{ cookie: `kovo_local=${local.token}`, origin: server },
        'sec-fetch-site': 'same-origin',
      },
    })
    return [response.status, await response.text()] as const
  }
  const count = (table: string, id: string) =>
    disk.row(`SELECT count(*) AS n FROM ${table} WHERE id = ?`, id)?.n

  assert.deepEqual(await send('POST', 'budget'), [200, 'done'])
  assert.deepEqual(disk.row('SELECT budget_usd AS usd FROM runs WHERE id = ?', runId), { usd: 77 })

  assert.deepEqual([count('personas', persona.id), disk.holds(accountFile)], [1, true])
  assert.deepEqual(await send('POST', 'account'), [200, 'done'])
  assert.deepEqual([count('personas', persona.id), disk.holds(accountFile)], [0, false])

  assert.deepEqual(
    [count('model_providers', providerAccountIdText(provider.id)), disk.holds(keyFile)],
    [1, true],
  )
  assert.deepEqual(await send('POST', 'key'), [200, 'done'])
  assert.deepEqual(
    [count('model_providers', providerAccountIdText(provider.id)), disk.holds(keyFile)],
    [0, false],
  )

  const reads = () => disk.row("SELECT count(*) AS n FROM events WHERE kind = 'read.only'")?.n
  assert.deepEqual(await send('GET', 'page'), [200, 'done'])
  assert.equal(reads(), 0, 'a read waits for no disk')

  const said = t.mock.method(console, 'error', () => {})
  disk.refuse()
  const [status, text] = await send('POST', 'page')
  assert.equal(status, 500)
  assert.match(text, /did not confirm this change/)
  assert.equal(said.mock.callCount(), 1)
})
