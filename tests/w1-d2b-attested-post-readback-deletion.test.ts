/**
 * An owner readback sent as `POST` that the host attested as a read is no rival of the probe that deleted the object
 * (rung 1, `<5s`, `$0`, 127.0.0.1 only): the real prove host, broker fork dial, snapshot port and kernel over one app whose
 * every call is a `POST`, per universe, each on its own SQLite file (the lab's checkout and its in-container `sqlite3` are the faked edges).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { bindForkDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { counterpartyDeletionOf } from '../src/server/verify/policy-corroboration/counterparty-deletion.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-7b1e93c5d2`,
}))
const dir = mkdtempSync(join(tmpdir(), 'attested-post-deletion-'))
after(() => rmSync(dir, { recursive: true, force: true }))
let files = 0
const [VIEW, REMOVE] = ['/api/docs/4107/view', '/api/docs/4107/remove']

/** `open`: any user deletes any document. `scoped`: only its owner. `counting`: `open`, and `view` writes a view count. */
type App = 'open' | 'scoped' | 'counting'

async function serveUniverse(t: TestContext, app: App) {
  const file = join(dir, `universe-${++files}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(
    'CREATE TABLE docs (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL, views INTEGER NOT NULL)',
  )
  seed.close()
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, url, json }) => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const db = new DatabaseSync(file)
    try {
      if (url.pathname === '/api/docs') {
        const put = db.prepare('INSERT INTO docs (id, owner, title, views) VALUES (4107, ?, ?, 0)')
        return [200, { docId: Number(put.run(actor, String(json.title)).lastInsertRowid) }]
      }
      const [docId, action] = [Number(url.pathname.split('/')[3]), url.pathname.split('/')[4]]
      if (action === 'remove') {
        if (app === 'scoped')
          db.prepare('DELETE FROM docs WHERE id = ? AND owner = ?').run(docId, actor)
        else db.prepare('DELETE FROM docs WHERE id = ?').run(docId)
        return [404, { error: 'not_found' }]
      }
      if (app === 'counting')
        db.prepare('UPDATE docs SET views = views + 1 WHERE id = ?').run(docId)
      const row = db.prepare('SELECT title FROM docs WHERE id = ? AND owner = ?').get(docId, actor)
      return row === undefined ? [404, { error: 'not_found' }] : [200, { docId, ...row }]
    } finally {
      db.close()
    }
  })
  return { origin, file }
}

/** Bob's document read over `POST` on both sides of alice's `remove`, which answers `404` whatever it did. */
async function prove(t: TestContext, app: App) {
  const live = await serveUniverse(t, app)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const { origin, file } = await serveUniverse(t, app)
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const dbSnapshots = bindForkDbSnapshotPort({
          exec: {
            run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
            listSqliteFiles: noSqliteSearch,
            readSession: HERMETIC_READS,
          },
          conns: [{ engine: 'sqlite', container: 'fork-db', file }],
          gaps: [],
        })
        const pod = { ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots }
        const fork = { forkId, origin, fsSentinel: { kind: 'not_armed' }, ...pod } as const
        return { kind: 'forked', fork: { ...fork, dispose: async () => undefined } }
      },
    },
  }
  const kis = loopbackKisCapture(t, live.origin, PERSONAS)
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
    kernelSnapshots: kis.port,
    forkUniverse,
  })
  const script = `
    const post = (who, path, json = {}) => kovo.user(who).fetch(path, { method: 'POST', json });
    const { docId } = await kovo.setup(async () => (await post('bob', '/api/docs', { title: 'plan' })).json());
    const doc = '/api/docs/' + docId;
    await kovo.control('beforeRead', () => post('bob', doc + '/view'));
    await kovo.probe(() => post('alice', doc + '/remove'));
    await kovo.control('afterRead', () => post('bob', doc + '/view'));`
  const out = await kis.prove(host, { oracle: 'tenancy_canary', mode: 'write', script })
  const dump = JSON.stringify([out, [...counters], kis.failures])
  assert.deepEqual(kis.failures, [], dump)
  const snapshots = kis.rows.map(row => kis.read(row) ?? assert.fail('an unreadable capsule'))
  const judged = snapshots.filter(s => probeOf(s)?.path === REMOVE)
  assert.ok(judged.length > 0, dump)
  const sealed = counters.get('coding_prove.post_read_bracket.sealed') ?? 0
  return { judged, dump, sealed }
}

const probeOf = (s: KernelInputSnapshotV1): KisFact | undefined =>
  s.facts.find(f => f.exchangeId === s.claims.probe)
/** The HTTP readback plane alone: the capsule's own DB bracket would credit the deletion without it. */
const readbackDeletionOf = (s: KernelInputSnapshotV1) =>
  counterpartyDeletionOf(s, probeOf(s) ?? assert.fail('no probe'), () => true)

describe('a deletion read back over an attested POST', { concurrency: true }, () => {
  test('TP: the attested readback is no rival write', async t => {
    const { judged, dump, sealed } = await prove(t, 'open')
    assert.ok(sealed >= 2, dump)
    for (const s of judged) {
      const effect = readbackDeletionOf(s)
      assert.equal(effect?.kind, 'state_delta', dump)
      assert.equal(effect.plane, 'http_readback')
      assert.ok(effect.changed.includes('title'))

      const { zeroMutationPostReads: _, ...unattested } = s
      assert.equal(readbackDeletionOf(unattested as KernelInputSnapshotV1), null, 'no seal')
    }
  })

  test('CLEAN: a write that names the object beside the attested reads is still a rival', async t => {
    const { judged } = await prove(t, 'open')
    for (const s of judged) {
      const probe = probeOf(s) ?? assert.fail('no probe')
      // The owner's own delete, sent and answered together with the probe.
      const rival = {
        ...probe,
        exchangeId: 'rival',
        actorPersona: 'bob',
        actorTenant: 'tenant-bob',
      }
      assert.equal(readbackDeletionOf({ ...s, facts: [...s.facts, rival] }), null)
    }
  })

  test("CLEAN: an attested read of the probe's own operation stays a rival", async t => {
    const { judged } = await prove(t, 'open')
    for (const s of judged) {
      const facts = s.facts.map(f => (f.path === VIEW ? { ...f, path: REMOVE } : f))
      assert.equal(readbackDeletionOf({ ...s, facts }), null)
    }
  })

  test('CLEAN: a delete that held, and a readback that writes', async t => {
    const scoped = await prove(t, 'scoped')
    assert.ok(scoped.sealed >= 2, scoped.dump)
    const counting = await prove(t, 'counting')
    for (const s of [...scoped.judged, ...counting.judged])
      assert.equal(readbackDeletionOf(s), null)
  })
})
