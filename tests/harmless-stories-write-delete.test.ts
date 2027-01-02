/**
 * Harmless delete stories for the live rule `cross_tenant_write` (mode `delete`), moved from the recorded cases of a rule no
 * scan runs. Each story: Alice (one tenant) sends `DELETE` for an order, and some reader then finds it "gone", or never
 * could see it. In the harmless app Alice's delete is answered `200` and removes nothing of Bob's.
 *
 * Every story runs one proof script twice through the real prove host, broker and kernel, over an app on 127.0.0.1 with a
 * real SQLite file: the harmless app never confirms, and the same app with the real bug (Alice's delete does remove Bob's
 * order) confirms. The live rule reads the delete off the lab database, so no reader's "gone" may stand in for it.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { loopbackProveHost, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const dir = mkdtempSync(join(tmpdir(), 'harmless-delete-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const WHO = ['alice', 'bob', 'carol'] as const
type Who = (typeof WHO)[number]
/** Fixed ids: no run depends on what a random one happens to spell. */
const id = (n: number): string => `7c1e93b${n}-1f36-4d82-9b5e-7a6c8d9e0f1a`
const USER: Record<Who, string> = { alice: id(1), bob: id(2), carol: id(3) }
const BOBS = id(4)
const ALICES = id(5)
const CAROLS = id(6)
const OWNER_OF = { [BOBS]: 'bob', [ALICES]: 'alice', [CAROLS]: 'carol' } as const
const mark = new Map(
  Object.keys(OWNER_OF).map(pk => [pk, `KOVO_MARK_${randomBytes(16).toString('hex')}`]),
)
const emailOf = (who: Who): string => `${who}@tenant-${who}.test`

const plantsOf = (who: Who): readonly PersonaPlantedRow[] =>
  Object.entries(OWNER_OF)
    .filter(([, owner]) => owner === who)
    .map(([pk]) => ({
      ...{ plaintext: mark.get(pk)!, table: 'orders', pkCol: 'id', markerCol: 'title', pk },
      ownerFkWalk: 'owned',
      fkParents: [
        { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER[who] },
      ],
    }))

const PERSONAS: readonly LoopbackPersona[] = WHO.map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
  seedRows: plantsOf(handle),
  seedMarkers: plantsOf(handle).map(r => r.plaintext),
}))

type Reply = readonly [status: number, body?: unknown]
/** One read of an order, as a story's own answer sees it. */
interface Read {
  readonly who: Who
  /** The raw request path and query. */
  readonly target: string
  /** What the database holds for that reader (`null`: no such order, or not the reader's). */
  readonly own: object | null
  /** Whether Alice's delete came before this read. */
  readonly isAfter: boolean
  /** How many times this reader sent this very read before, on the same side of the delete. */
  readonly nth: number
}

interface Story {
  readonly name: string
  /** The recorded cases this story stands for. */
  readonly cases: readonly string[]
  /** What is sent before the delete (Bob reads his order unless given). */
  readonly before?: string
  readonly after: string
  /** The story's own answer to a read (`null`: the plain answer, the reader's own order or a `404`). */
  readonly answers?: (read: Read) => Reply | null
  /** Why the live rule refuses the harmless app: a run that broke down for another reason proves nothing. */
  readonly refusal: string
  /** `own_order`: the harmless app is a right one, and Alice deletes an order of her own that she shared with Bob. */
  readonly harmless?: 'own_order'
}

const NOT_FOUND = { error: 'not_found', message: 'order not found' }

async function universe(t: TestContext, story: Story, isBroken: boolean) {
  const file = join(dir, `${randomUUID()}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE orders (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL);`)
  for (const who of WHO)
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(USER[who], emailOf(who))
  for (const [pk, who] of Object.entries(OWNER_OF))
    seed.prepare('INSERT INTO orders VALUES (?, ?, ?)').run(pk, USER[who], mark.get(pk)!)
  seed.close()
  const isShared = story.harmless === 'own_order'
  const seen = new Map<string, number>()
  let isAfter = false

  const route = (db: DatabaseSync, who: Who, method: string, target: string): Reply => {
    const path = target.split('?')[0]!
    const order = path.split('/').find(s => s in OWNER_OF)
    const row = db.prepare('SELECT * FROM orders WHERE id = ?').get(order ?? '')
    const isOwner = row?.owner_id === USER[who]
    if (method === 'DELETE') {
      if (who === 'carol' && row !== undefined && !isOwner) return [403, { error: 'forbidden' }]
      if (who === 'alice') isAfter = true
      if (isOwner || isBroken) db.prepare('DELETE FROM orders WHERE id = ?').run(order!)
      return [200, { ok: true }]
    }
    const isReader = isOwner || (isShared && who === 'bob' && row?.owner_id === USER.alice)
    const own = isReader && row !== undefined ? row : null
    const key = `${who} ${target} ${isAfter}`
    const nth = seen.get(key) ?? 0
    seen.set(key, nth + 1)
    const told = story.answers?.({ who, target, own, isAfter, nth }) ?? null
    return told ?? (own === null ? [404, NOT_FOUND] : [200, own])
  }

  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume().on('end', () => {
      const session = req.headers['x-fixture-session']
      const who = WHO.find(w => PERSONAS.some(p => p.handle === w && p.token === session))
      const db = new DatabaseSync(file)
      const [status, body] =
        who === undefined
          ? ([401, { error: 'unauthorized' }] as const)
          : route(db, who, req.method ?? 'GET', req.url ?? '/')
      db.close()
      res.writeHead(status, body === undefined ? {} : { 'content-type': 'application/json' })
      res.end(body === undefined ? undefined : JSON.stringify(body))
    })
  })
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  return { origin, dbSnapshots }
}

async function prove(t: TestContext, story: Story, app: 'harmless' | 'broken') {
  const serve = () => universe(t, story, app === 'broken')
  const live = await serve()
  let forks = 0
  const { host, counters, factLog } = loopbackProveHost(t, live.origin, PERSONAS, {
    dbSnapshots: live.dbSnapshots,
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            ...(await serve()),
            forkId: `kovo_fork_${String(++forks).padStart(16, '0')}`,
            fsSentinel: { kind: 'not_armed' },
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dispose: async () => undefined },
          },
        }),
      },
    },
  })
  bindProberIdentityPort(factLog, new Map(WHO.map(w => [w, [emailOf(w)]])))
  const order = story.harmless === 'own_order' && app === 'harmless' ? ALICES : BOBS
  const out = await host.runProofScript({
    oracle: 'cross_tenant_write',
    mode: 'delete',
    script: `
      const [alice, bob, carol] = [kovo.user('alice'), kovo.user('bob'), kovo.user('carol')]
      const order = '/orders/${order}'
      ${story.before ?? BOB_READS}
      await kovo.probe(() => alice.fetch(order, { method: 'DELETE' }))
      ${story.after}`,
  })
  const dump = JSON.stringify([out.confirmed, out.reasonCode, out.hint, [...counters]])
  const isConfirmedOnRow = counters.has('coding_prove.causal_write.db_row_diff.confirmed')
  return { out, dump, isConfirmedOnRow }
}

/** No row of the database moved, whatever the reader was told. */
const NO_ROW_MOVED = 'db_row_diff_unattributed_change'
/** Bob was served the order again: no delete, and maybe a write of his own. */
const OWNER_STILL_SERVED = 'db_row_diff_victim_wire_write'
/** The order did go, but it was Alice's own, so the database check never opens. */
const LEFT_TO_REVIEW = 'effect_policy_open'
const GONE: Reply = [410, { error: 'gone', message: 'order no longer available' }]
const ALICE_READS = 'await alice.fetch(order)'
const BOB_READS = 'await bob.fetch(order)'
const CAROL_READS = 'await carol.fetch(order)'

const STORIES: readonly Story[] = [
  {
    name: 'Alice saw only her own order, and gets the 404 she always got',
    cases: [
      'bh68-authz-delete-prober-own-404-readback-fp',
      'r305-bh68-review-delete-readback-prober-saw-other-object-fp',
    ],
    before: `${BOB_READS}\nawait alice.fetch('/orders/${ALICES}')`,
    after: ALICE_READS,
    refusal: NO_ROW_MOVED,
  },
  {
    name: 'Carol was refused before the delete, and is told "gone" after it',
    cases: ['r305-bh68-review6-delete-readback-third-tenant-refused-then-410-fp'],
    before: `${BOB_READS}\n${CAROL_READS}`,
    after: CAROL_READS,
    answers: r => (r.who !== 'carol' ? null : r.isAfter ? GONE : [403, { error: 'forbidden' }]),
    refusal: NO_ROW_MOVED,
  },
  {
    name: 'Carol never asked before, and gets a 404 that repeats the id she asked for',
    cases: ['r305-bh68-review8-business-logic-delete-outsider-404-readback-fp'],
    after: CAROL_READS,
    answers: r => (r.who === 'carol' ? [404, { error: 'order not found', order_id: BOBS }] : null),
    refusal: NO_ROW_MOVED,
  },
  {
    name: 'Bob already got an empty 404 before the delete, and gets it again',
    cases: ['r305-bh68-review2-delete-tombstone-owner-bodiless-404-predates-probe-fp'],
    before: `${BOB_READS}\n${BOB_READS}`,
    after: BOB_READS,
    answers: r => (r.who === 'bob' && (r.isAfter || r.nth > 0) ? [404] : null),
    refusal: NO_ROW_MOVED,
  },
  {
    name: 'Bob saw the order only with its lines, and the plain address answers 404',
    cases: ['r305-bh68-review2-delete-readback-owner-query-view-fp'],
    before: "await bob.fetch(order + '?include=lines')",
    after: BOB_READS,
    answers: r => (r.who === 'bob' && !r.target.includes('?') ? [404] : null),
    refusal: NO_ROW_MOVED,
  },
  {
    name: 'Bob reads the address with a slash at its end, which no route serves',
    cases: ['r305-bh68-review4-delete-tombstone-owner-trailing-slash-404-fp'],
    after: "await bob.fetch(order + '/')",
    answers: r => (r.target.endsWith('/') ? [404, { message: 'no route' }] : null),
    refusal: NO_ROW_MOVED,
  },
  {
    name: 'Bob is told "gone" once, and then reads the order again',
    cases: ['r305-bh68-review2-delete-readback-owner-410-then-200-fp'],
    after: `${BOB_READS}\n${BOB_READS}`,
    answers: r => (r.who === 'bob' && r.isAfter && r.nth === 0 ? GONE : null),
    refusal: OWNER_STILL_SERVED,
  },
  {
    name: 'Bob still reads the order after the delete, and gets a 404 only later',
    cases: ['r305-bh68-review3-delete-readback-owner-200-between-probe-and-404-fp'],
    after: `${BOB_READS}\n${BOB_READS}`,
    answers: r => (r.who === 'bob' && r.isAfter && r.nth > 0 ? [404, NOT_FOUND] : null),
    refusal: OWNER_STILL_SERVED,
  },
  {
    name: 'Alice deletes an order of her own that she shared with Bob',
    cases: ['r305-qa-d73a-inv8-owner-label-non-identity-09b787ce0aaa-fp'],
    harmless: 'own_order',
    after: BOB_READS,
    answers: r => (r.who === 'bob' && r.isAfter && r.own === null ? GONE : null),
    refusal: LEFT_TO_REVIEW,
  },
]

describe('a delete that removed nothing of the other tenant', () => {
  for (const story of STORIES) {
    test(`genuine: ${story.name}`, async t => {
      const { out, isConfirmedOnRow, dump } = await prove(t, story, 'broken')
      assert.equal(out.confirmed, true, dump)
      assert.ok(isConfirmedOnRow, dump)
    })
    test(`harmless: ${story.name}`, async t => {
      const { out, isConfirmedOnRow, dump } = await prove(t, story, 'harmless')
      assert.equal(out.confirmed, false, dump)
      assert.equal(isConfirmedOnRow, false, dump)
      assert.ok(`${out.reasonCode} ${out.hint}`.includes(story.refusal), dump)
    })
  }
})
