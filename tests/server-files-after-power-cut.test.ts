/**
 * A power cut soon after a write leaves a file of the server empty or cut off, unless it was forced to the disk. So: what the server
 * cannot do without is forced in the right order, and a start with files that an earlier version left empty goes on. And what somebody
 * can read or is told (a scan is over, a budget is raised, a key is deleted) is on the disk by then.
 */
import assert from 'node:assert/strict'
import fs, {
  chmodSync,
  cpSync,
  existsSync,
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
import { basename, join, relative } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { createFileDurable, writeFileDurable } from '../src/server/core/fs/durable-file.ts'
import { createPersona, updatePersona } from '../src/domain.ts'
import { createActionContext, type ActionContext } from '../src/server/app/action-context.ts'
import { loadOrCreateReceiptSigningKeyPair } from '../src/server/app/export/receipt-export-signing.ts'
import { personasRpc } from '../src/server/app/rpc/personas.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { createProjectPersona, updateProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { OobDrainCoordinator } from '../src/server/core/ports/oob-drain.ts'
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
import { Store } from '../src/server/store.ts'
import { closeScan } from './helpers/close-scan.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { realRunStore } from './helpers/real-run-store.ts'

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
    environment: 'public',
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
  assert.deepEqual(made.slice(0, 5), begun)
  assert.deepEqual(made.slice(-2), ['COMMIT', 'PRAGMA synchronous = 1'])
  const edited = await callsOf(t, () =>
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
  assert.deepEqual(edited.slice(0, 5), begun)
  const gone = edited.indexOf('remove persona-*')
  assert.ok(gone > edited.indexOf('COMMIT'), edited.join('\n'))
})

/**
 * What a power cut at any moment leaves of the folder of `store`: each file and folder as it was when it was last forced. SQLite forces
 * its log inside of COMMIT when `synchronous` is FULL; whatever else it forces is left out, so the real disk holds this or more.
 */
function diskOf(t: TestContext, { directory }: Store) {
  const disk = dataDir(t)
  const settled = join(disk, 'settled')
  cpSync(directory, settled, { recursive: true })
  const force = (path: string) => {
    const name = relative(directory, path)
    if (name.startsWith('..')) return
    const copy = (file: string) => {
      rmSync(join(settled, file), { recursive: true, force: true })
      cpSync(join(directory, file), join(settled, file), { recursive: true })
    }
    // A checkpoint moves the log into the database file, so the two are one.
    if (name.endsWith('.sqlite-wal')) copy(name.slice(0, -'-wal'.length))
    copy(name)
  }
  const paths = new Map<number, string>()
  const { openSync, fsyncSync } = fs
  const { open } = fs.promises
  const { exec } = DatabaseSync.prototype
  let full = false
  let refuses = false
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
    refuse: () => void (refuses = true),
    holds: (name: string) => existsSync(join(settled, name)),
    /** The first row of `sql` in the database that a start after a cut now finds. */
    row(sql: string, ...values: string[]): Record<string, unknown> | undefined {
      const after = join(disk, `cut-${cuts++}.sqlite`)
      for (const end of ['', '-wal'])
        if (existsSync(join(settled, `kovo.sqlite${end}`)))
          cpSync(join(settled, `kovo.sqlite${end}`), after + end)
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
  storage.recordLlmSpend(runId, { usd: 1.5 })
  storage.event(runId, 'found.before', 'Found before the end.')
  const before = disk.row(ENDED, runId)
  assert.deepEqual(
    [before?.usd, before?.found],
    [0, 0],
    'a write of a scan under way is not forced',
  )
  const seen: unknown[] = []
  const look = () => {
    if (storage.run(runId).status === wanted.status) seen.push(disk.row(ENDED, runId))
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
    ...{ requestId: crypto.randomUUID(), name: 'App A', seeds: [origin], environment: 'public' },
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
  const ctx = createActionContext({
    store: () => storage,
    execution: () => ({ wake: () => {} }) as ReturnType<ActionContext['execution']>,
  })
  const calls: Record<string, () => unknown> = {
    budget: () =>
      runsRpc.commandRun(ctx, {
        ...{ action: 'raise_budget', runId, requestId: crypto.randomUUID() },
        ...{ budgetUsd: 77, resume: false },
      }),
    account: () =>
      personasRpc.removePersona(ctx, {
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

  assert.deepEqual([count('model_providers', provider.id), disk.holds(keyFile)], [1, true])
  assert.deepEqual(await send('POST', 'key'), [200, 'done'])
  assert.deepEqual([count('model_providers', provider.id), disk.holds(keyFile)], [0, false])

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
