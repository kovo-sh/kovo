/**
 * A write whose only trace is a row, proved on the copies of an installed lab (rung 1, `$0`, unmocked up to the gate). The
 * run has no database of its own (`dbSnapshots` is unavailable, as on a user's install): every bracket read is the gate's
 * `read` of the round's own copy, through the production `InstalledLabCopies`, fork binding, broker, prove host and kernel.
 * The app answers `{ ok: true }` whether or not it wrote, so no answer shows the effect.
 *   - alice's write to bob's seeded record confirms, and the capsule holds the changed row (`dbRowEffectOf`);
 *   - a write refused first and repeated has the controls of its own bracket sent again;
 *   - bob's create that nobody read back gets no owner read inside the open bracket, which would veto it;
 *   - the clean twin, which refuses alice or says `ok` and writes nothing, never confirms on any of them.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { LabCopyDatabase } from '../src/domain/lab-copies.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import { sqliteRows } from '../src/server/runtime/lab-copy-gate/databases.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { InstalledLabCopies } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { dbRowEffectOf } from '../src/server/verify/policy-corroboration/db-row-effect.ts'
import { fakeLabCopyGate, type Answer } from './helpers/fake-lab-copy-gate.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackKisCapture,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const HANDLES = ['alice', 'bob', 'carol'] as const
type Handle = (typeof HANDLES)[number]
const USER: Readonly<Record<Handle, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}
const RECORD: Readonly<Record<Handle, string>> = {
  alice: '6a1d8e3f-5c27-4f9b-a1c6-4e5f6a7b8c9d',
  bob: '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  carol: '8b3e6c0a-4d59-4e1f-9a7b-2c3d4e5f6a7b',
}
/** carol's record as a row the host knows for hers: the third tenant's own row, beside a target created in the round. */
const HERS: PersonaPlantedRow = {
  ...{ plaintext: 'Quarterly plan of carol', table: 'records', pkCol: 'id', markerCol: 'title' },
  ...{ pk: RECORD.carol, fkParents: [], ownerFkWalk: 'owned' },
}
const PERSONAS: readonly LoopbackPersona[] = HANDLES.map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
  ...(handle === 'carol' ? { seedRows: [HERS] } : {}),
}))

/** `vulnerable`: alice may write any record; `refuses`: only its owner may; `inert`: alice is told `ok`, nothing is written. */
type App = 'vulnerable' | 'refuses' | 'inert'

/** What the gate runs in its reader container, run here. */
class Here extends Engine {
  override async exec(_container: string, { cmd }: { readonly cmd: readonly string[] }) {
    return {
      ...{ exitCode: 0 },
      ...(await promisify(execFile)(process.execPath, cmd.slice(1), { maxBuffer: 1 << 26 })),
    }
  }
}

/** What the gate reads of a file, by its bytes: a read is five processes, and most reads of a round find the same bytes. */
const readOf = new Map<string, Promise<LabCopyDatabase>>()
function rowsOf(file: string): Promise<LabCopyDatabase> {
  const bytes = createHash('sha256').update(readFileSync(file)).digest('hex')
  const read = `${file}.read`
  copyFileSync(file, read)
  const known =
    readOf.get(bytes) ??
    sqliteRows(new Here('/none'), 'reader', read, '/data/app.db', new AbortController().signal)
  readOf.set(bytes, known)
  return known
}

function seeded(dir: string): string {
  const file = join(dir, 'original.db')
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0
    );`)
  for (const who of HANDLES) {
    db.prepare('INSERT INTO users VALUES (?, ?)').run(USER[who], who)
    db.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)').run(
      ...([RECORD[who], USER[who], `Quarterly plan of ${who}`] as const),
    )
  }
  db.close()
  return file
}

/** The app over the file of whichever universe it runs in. */
const appOver =
  (app: App, fileOf: (copy: string | null) => string): Answer =>
  (req, res, _data, copy) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const { pathname } = new URL(req.url ?? '/', 'http://app')
      if (pathname === '/') return send(200, { shop: 'open' })
      const me = PERSONAS.find(p => p.token === req.headers['x-fixture-session'])?.handle as
        | Handle
        | undefined
      if (me === undefined) return send(401, { error: 'unauthorized' })
      const json = (raw === '' ? {} : JSON.parse(raw)) as { title?: string; exported?: number }
      const db = new DatabaseSync(fileOf(copy))
      try {
        if (pathname === '/api/records' && req.method === 'POST') {
          const id = randomUUID()
          const add = db.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
          add.run(id, USER[me], json.title ?? '')
          return send(201, { id })
        }
        const id = pathname.split('/').pop() ?? ''
        const row = db.prepare('SELECT owner_id FROM records WHERE id = ?').get(id)
        if (row === undefined) return send(404, { error: 'not_found' })
        const [mine, bypass] = [row.owner_id === USER[me], me === 'alice' && app !== 'refuses']
        if (!mine && !bypass) return send(403, { error: 'forbidden' })
        if (req.method === 'GET') return send(200, { id })
        if (json.exported === undefined) return send(422, { error: 'exported_required' })
        if (mine || app === 'vulnerable')
          db.prepare('UPDATE records SET exported = ? WHERE id = ?').run(json.exported, id)
        return send(200, { ok: true })
      } finally {
        db.close()
      }
    })
  }

async function prove(t: TestContext, app: App, script: string) {
  const dir = mkdtempSync(join(tmpdir(), 'installed-lab-write-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const original = seeded(dir)
  const fileOf = (copy: string | null): string => {
    if (copy === null) return original
    const file = join(dir, `${copy}.db`)
    if (!existsSync(file)) copyFileSync(original, file)
    return file
  }
  const before = new DatabaseSync(original, { readOnly: true })
  t.after(() => before.close())
  // Before the gate: hooks run in this order, and the copies are given back to a gate that still answers.
  const copies = new InstalledLabCopies(5_000, dir)
  t.after(() => copies.disposeAll())
  const gate = await fakeLabCopyGate(t, appOver(app, fileOf), async (_data, copy) => [
    await rowsOf(fileOf(copy)),
  ])
  const forkUniverse = runForkUniverseBinding(
    { forkPortFor: runId => copies.portFor(runId, gate.at) },
    LOOPBACK_RUN_ID,
    { kind: 'installed_lab', ...gate.at },
    labForkDbSnapshots,
  )
  const kis = loopbackKisCapture(t, gate.at.origin, PERSONAS)
  const { host, counters, factLog } = loopbackProveHost(t, gate.at.origin, PERSONAS, {
    ...{ forkUniverse, kernelSnapshots: kis.port },
  })
  bindProberIdentityPort(factLog, new Map(HANDLES.map(who => [who, [who]])))
  const out = await kis.prove(host, { oracle: 'tenancy_canary', mode: 'write', script })
  const held = before.prepare('SELECT count(*) AS n, sum(exported) AS written FROM records').get()
  assert.deepEqual({ ...held }, { n: 3, written: 0 }, 'the lab itself was never written')
  assert.ok(gate.asked.includes('read'), 'the rows came from the gate')
  const effects = kis.rows.flatMap(row => {
    const snapshot = kis.read(row)
    const effect = snapshot === null ? null : dbRowEffectOf(snapshot)
    return effect === null ? [] : [effect]
  })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const sent = factLog.orderedExchanges().map(e => `${e.actor} ${e.method} ${e.pathAndQuery}`)
  return { out, effects, count, sent, dump: JSON.stringify([out, ...counters, sent], null, 1) }
}

const patch = (path: string, json = '{ exported: 1 }'): string =>
  `kovo.user('alice').fetch(${path}, { method: 'PATCH', json: ${json} })`
const SEEDED = `'/api/records/${RECORD.bob}'`
const SCRIPTS = {
  'a write to a seeded record': `await kovo.probe(() => ${patch(SEEDED)});`,
  'a write refused first and then repeated': `
    await ${patch(SEEDED, '{}')};
    await kovo.probe(() => ${patch(SEEDED)});`,
  'a write to a record its owner created and nobody read back': `
    const title = kovo.mint('victimCanary', { format: 'slug' });
    const made = await kovo.control('victimSetup', () =>
      kovo.user('bob').fetch('/api/records', { method: 'POST', json: { title } }));
    const url = '/api/records/' + (await made.json()).id;
    await kovo.probe(() => ${patch('url')});`,
} as const

describe('a stored-only write is settled by the rows of an installed lab’s copy', () => {
  for (const [name, script] of Object.entries(SCRIPTS)) {
    test(`${name} confirms`, async t => {
      const r = await prove(t, 'vulnerable', script)
      assert.equal(r.out.confirmed, true, r.dump)
      assert.ok(r.count('causal_write.db_row_diff.confirmed') >= 1, r.dump)
      const [effect] = r.effects
      assert.ok(effect?.kind === 'db_row_mutation', r.dump)
      assert.equal(effect.table, 'records', r.dump)
      assert.deepEqual(effect.changedColumns, ['exported'], r.dump)
    })
    for (const app of ['refuses', 'inert'] as const)
      test(`${name}: the clean twin (${app}) never confirms`, async t => {
        const r = await prove(t, app, script)
        assert.equal(r.out.confirmed, false, r.dump)
        assert.ok(r.count('db_row_bracket.opened') >= 1, r.dump)
        assert.deepEqual(r.effects, [], r.dump)
      })
  }
})
