/**
 * QA-P1 regression: an idle persistent `psql` read session on the live database must not block the Postgres
 * template freeze (`CREATE DATABASE <s0> WITH TEMPLATE <live>` refuses a template other sessions are connected to).
 * `freeze()` on a distinct fork executor reaps every persistent read child on `(container, live)` first; the
 * snapshot executor's next read respawns fresh, and sessions on another database stay untouched. The "engine" maps
 * the persistent argv onto a host frame-protocol emulator (`node -e`). Synthetic names only.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable, type DisposableChild } from '../src/server/runtime/disposable-handles.ts'
import type { DbReadSessionSpawner } from '../src/server/runtime/lab/db-plant-read-session.ts'
import {
  sqlRunner,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { createPostgresTemplateForker } from '../src/server/runtime/lab/db-plant-template-fork.ts'

/** A statement ends at a lone `;` line; `\echo S` prints `S`; `ECHO <text>` prints text. */
const EMULATOR = String.raw`
let buf = '', stmt = []
process.stdin.on('data', d => {
  buf += d
  let i
  while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); handle(line) }
})
function handle(line) {
  if (line === ';') { const s = stmt.join('\n'); stmt = []; if (s.startsWith('ECHO ')) process.stdout.write(s.slice(5) + '\n'); return }
  const m = stmt.length === 0 && /^\\echo (.*)$/.exec(line)
  if (m) return void process.stdout.write(m[1] + '\n')
  stmt.push(line)
}
`

interface Snapshot {
  readonly executor: DbPlantExecutor
  readonly spawned: DisposableChild[]
}

/** A snapshot executor whose persistent children are host emulators; each reaped child logs `reaped:<db>`. */
function snapshotExecutor(events: string[]): Snapshot {
  const lifetime = new AbortController()
  after(() => lifetime.abort(new Error('test over')))
  const spawned: DisposableChild[] = []
  const readSession: DbReadSessionSpawner = {
    lifetimeSignal: lifetime.signal,
    spawn(host: TeardownHost, argv: readonly string[]) {
      const db = argv.find(a => a.startsWith('--dbname='))?.slice('--dbname='.length)
      const dc = spawnDisposable(host, process.execPath, ['-e', EMULATOR], {
        stdio: ['pipe', 'pipe', 'pipe'],
      })
      const wrapped: DisposableChild = {
        child: dc.child,
        killGroup: async signal => {
          await dc.killGroup(signal)
          events.push(`reaped:${db}`)
        },
      }
      spawned.push(wrapped)
      return wrapped
    },
  }
  return { executor: { run: async () => '', readSession }, spawned }
}

const live: DbConnection & { engine: 'postgres' } = {
  engine: 'postgres',
  container: 'app-a-db',
  user: 'app',
  database: 'app_a',
  auth: { kind: 'password_env', password: 'pw' },
}
const other: DbConnection = { ...live, database: 'app_a_other' }
const signal = (): AbortSignal => new AbortController().signal

describe('persistent read sessions vs Postgres template freeze', () => {
  it('reaps the live database read child before CREATE DATABASE ... WITH TEMPLATE, then respawns', async () => {
    const events: string[] = []
    const snap = snapshotExecutor(events)
    const otherSnap = snapshotExecutor(events)
    const read = sqlRunner(live, snap.executor)
    const readOther = sqlRunner(other, otherSnap.executor)
    assert.equal(await read('ECHO before', 'read', signal()), 'before\n')
    assert.equal(await readOther('ECHO kept', 'read', signal()), 'kept\n')
    assert.equal(snap.spawned.length, 1)

    const statements: string[] = []
    const forkExec: DbPlantExecutor = {
      run: async argv => {
        const sql = argv.find(a => a.startsWith('--command='))?.slice('--command='.length) ?? ''
        statements.push(sql)
        if (sql.startsWith('CREATE DATABASE')) {
          events.push('create_from_template')
          const first = snap.spawned[0]!.child
          assert.ok(first.exitCode !== null || first.signalCode !== null || first.killed)
        }
        return ''
      },
    }
    const forker = createPostgresTemplateForker({
      kind: 'postgres_template',
      conn: live,
      exec: forkExec,
    })
    await forker.freeze(signal())
    assert.ok(statements[0]!.includes(`WITH TEMPLATE "${live.database}"`))
    assert.deepEqual(events, [`reaped:${live.database}`, 'create_from_template'])

    assert.equal(await read('ECHO after', 'read', signal()), 'after\n')
    assert.equal(snap.spawned.length, 2)
    assert.equal(await readOther('ECHO still', 'read', signal()), 'still\n')
    assert.equal(otherSnap.spawned.length, 1)
  })

  it('waits for an in-flight read to finish before reaping', async () => {
    const events: string[] = []
    const snap = snapshotExecutor(events)
    const conn = { ...live, database: 'app_a_busy' }
    const read = sqlRunner(conn, snap.executor)
    const inFlight = read('ECHO busy', 'read', signal())
    const forker = createPostgresTemplateForker({
      kind: 'postgres_template',
      conn,
      exec: {
        run: async () => {
          events.push('create_from_template')
          return ''
        },
      },
    })
    const freeze = forker.freeze(signal())
    assert.equal(await inFlight, 'busy\n')
    await freeze
    assert.deepEqual(events.slice(0, 2), ['reaped:app_a_busy', 'create_from_template'])
  })
})
