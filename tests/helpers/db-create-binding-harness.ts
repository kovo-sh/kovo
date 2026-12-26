/**
 * DB-BINDING S2's shared Rung-1 harness (<5s, `$0`, zero internal mocks): a real SQLite lab database behind a real
 * 127.0.0.1 app, driven through the real prove host (real `RequestBroker` persona injection, real `HostFactLog`,
 * untouched `createKernel()`), with `dbSnapshots` bound by the production `bindLabDbSnapshotPort` (a `node:sqlite`
 * engine executor stands in for `docker exec <db> sqlite3`). The KIS tap (a host port) hands back each sealed tenancy
 * input; `spanVerdictOf` names the kernel's own `attestDbOwnerCreate` verdict on its ONE sealed span. Used by
 * `dj-db-create-binding-e2e-sqlite.test.ts` (`kovo.diff` probes) and `dj-db-create-binding-activation-smoke.test.ts`
 * ( * (`kovo.http` + `kovo.bind({ probe })`), and by `ceil-s1-db-create-and-playwright-tap.test.ts` (`browser: 'chromium'`:
 * real live pages over the same broker). Synthetic names only names only (`notes`, `items`, `alice` / `bob` / `carol` / `dave`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { DatabaseSync } from 'node:sqlite'
import { after, type TestContext } from 'node:test'
import type { HttpMethod } from '../../src/domain.ts'
import { withBrowserQuiesce } from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../../src/server/boundary/transport/broker.ts'
import {
  responseCredentialAttestationOf,
  responseHeaderCustodyOf,
  responseWireRequestAttestationOf,
} from '../../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../../src/server/boundary/transport/wire-auth-atoms.ts'
import { createBrowserVisitRecorder } from '../../src/server/engine/live-browser-visit-recorder.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { attestDbOwnerCreate } from '../../src/server/kernel/causal/db-row-create-binding.ts'
import { sealLiveEvidenceView } from '../../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { TenancyCanaryInput, TenancyCanaryVerdict } from '../../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../../src/server/kernel/oracles/tenancy-visibility.ts'
import { projectFactEvidence } from '../../src/server/kernel/support/typed-outcome.ts'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveKernelSnapshotPort } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveBrowserBinding } from '../../src/server/verify/coding-prove/prove-host-port-seams.ts'
import type { ProveDbSnapshotPort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import { bindProberIdentityPort } from '../../src/server/verify/fact-log-prober-identity.ts'
import type { captureTenancyCanarySnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'
import { printedRows, runFakeSqlite3Cli } from './fake-sqlite3-cli.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { HERMETIC_READS } from './hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

export type PersonaId = 'principal_a' | 'principal_b' | 'principal_c' | 'principal_d'
export const PERSONAS: Record<
  PersonaId,
  { tenant: string; token: string; user: number; email: string }
> = {
  principal_a: {
    tenant: 'tenant_a',
    token: 'tok-a-dbc-5e1a9c3b7d',
    user: 101,
    email: 'alice@tenant-a.test',
  },
  principal_b: {
    tenant: 'tenant_b',
    token: 'tok-b-dbc-9d4f2a6c0e',
    user: 102,
    email: 'bob@tenant-b.test',
  },
  principal_c: {
    tenant: 'tenant_c',
    token: 'tok-c-dbc-3b8e1f7a5c',
    user: 103,
    email: 'carol@tenant-c.test',
  },
  // alice's equal-rank same-tenant peer (TP-3).
  principal_d: {
    tenant: 'tenant_a',
    token: 'tok-d-dbc-7c2e5a9f1b',
    user: 104,
    email: 'dave@tenant-a.test',
  },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const dir = mkdtempSync(join(tmpdir(), 'dj-dbc-e2e-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/**
 * Every note row's credential-shaped cell (a synthetic bearer JWT the app stores per note): `redact()` rewrites this
 * spelling, so a KIS sanitizer that scrubbed the host-signed `db_create_span` reads would break their `capture.digest`.
 */
export const NOTE_API_TOKEN =
  'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkYmMtbm90ZSJ9.c3ludGhldGljLXNpZ25hdHVyZS1kYmM'

let dbSeq = 0
/** A sibling lab database file holding only `sql`'s tables (`''`: an empty database). */
function siblingDb(sql: string): string {
  const file = join(dir, `sibling-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  if (sql !== '') db.exec(sql)
  db.close()
  return file
}

/** A fresh lab database file: the shared catalog and rows, then `extraSql` (a scenario's own side rows). */
function seedDb(extraSql = ''): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL);
    CREATE TABLE folders (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
      folder_id INTEGER REFERENCES folders(id), title TEXT NOT NULL, body TEXT,
      api_token TEXT NOT NULL DEFAULT '${NOTE_API_TOKEN}');
    CREATE TABLE shares (id INTEGER PRIMARY KEY, note_id INTEGER NOT NULL REFERENCES notes(id),
      grantee_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    CREATE TABLE board_posts (id INTEGER PRIMARY KEY, title TEXT NOT NULL);
    CREATE TABLE memos (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), author TEXT NOT NULL,
      title TEXT NOT NULL);
    CREATE TABLE items (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL);
    INSERT INTO users (id, username, email) VALUES
      (101, 'alice', 'alice@tenant-a.test'), (102, 'bob', 'bob@tenant-b.test'), (103, 'carol', 'carol@tenant-c.test'),
      (104, 'dave', 'dave@tenant-a.test');
    INSERT INTO folders (id, owner_id, name) VALUES (7, 102, 'bob inbox');
    INSERT INTO notes (id, owner_id, title) VALUES (40, 102, 'bob groceries'), (41, 103, 'carol plans'),
      (42, 101, 'alice draft');
    INSERT INTO board_posts (id, title) VALUES (40, 'welcome'), (41, 'rules');
    INSERT INTO memos (id, owner_id, author, title) VALUES (40, 102, 'bob', 'bob memo');
  `)
  if (extraSql !== '') db.exec(extraSql)
  db.close()
  return file
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
function sqliteExecutor(latencyMs: number): DbPlantExecutor {
  return {
    async run(argv, signal) {
      assertSandboxRuleArgv(argv, 'lab')
      // An aborted engine call is killed, as a real `docker exec` client is.
      if (latencyMs > 0) await delay(latencyMs, undefined, { signal })
      return runFakeSqlite3Cli(argv, dir, (db, sql) => {
        return printedRows(db, sql)
      })
    },
    readSession: HERMETIC_READS,
  }
}

/**
 * How the app's form create lands (the vulnerable app's plain insert, or one clean twin's) and guards its reads.
 * `access_row`: the app publishes each note to every member through a `note_access` row under its own key (the
 * scenario's seed declares the table).
 * `multi_cell`: the one fresh note carries the title in its `body` too; `audit_copy`: the app also files the title in a
 * distinct audit row (a second row holding the canary); `sibling_copy`: the app also files the title in the `events`
 * table of its last sibling database. `item_*` (`POST /items/add/ -> 302 /items/<id>/change/`): the app also files
 * the title in a polymorphic activity row the actor owns through `activity -> members -> users` (`item_activity`;
 * `item_activity_enforced`: the copy view refuses a non-owner `403`) or another user owns (`item_activity_foreign`;
 * both need the scenario's `members` / `activity` seed), in an `audit_log` row the actor owns one FK hop from its
 * identity row (`item_audit`), or in a table declaring no FK (`item_board`).
 */
export type Twin =
  | 'vulnerable'
  | 'actor_folder'
  | 'update_in_place'
  | 'double_insert'
  | 'filed_under_other'
  | 'audit_same_pk'
  | 'access_row'
  | 'owner_only_write'
  | 'multi_cell'
  | 'audit_copy'
  | 'sibling_copy'
  | 'item_activity'
  | 'item_activity_enforced'
  | 'item_activity_foreign'
  | 'item_audit'
  | 'item_board'

/** The app's routes per table (`/notes`: an owner-FK table, `/board`: no owner FK, `/memos`: filed under another owner). */
const TABLE_OF: Readonly<Record<string, string>> = {
  notes: 'notes',
  board: 'board_posts',
  memos: 'memos',
}

async function startApp(
  t: Pick<TestContext, 'after'>,
  file: string,
  twin: Twin,
  siblings: readonly string[],
) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val?: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, {
        ...(val === undefined ? {} : { 'content-type': 'application/json' }),
        ...headers,
      })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    const html = (body: string) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<!doctype html><main>${body}</main>`)
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const me = PERSONAS[persona].user
      const form = new URLSearchParams(raw)
      const db = new DatabaseSync(file)
      try {
        if (url.pathname === '/stats' && req.method === 'GET') {
          const table = TABLE_OF[url.searchParams.get('of') ?? 'notes'] ?? 'notes'
          const r = db.prepare(`SELECT max(id) AS m FROM ${table}`).get() as { m: number }
          return send(200, { lastId: r.m })
        }
        const base = /^\/(notes|board|memos)$/.exec(url.pathname)
        const table = base === null ? undefined : TABLE_OF[base[1]!]
        if (base !== null && table !== undefined && req.method === 'POST') {
          const title = form.get('title') ?? ''
          if (twin === 'update_in_place') {
            // The app keeps one draft per user and overwrites it: no row is created.
            db.prepare('UPDATE notes SET title = ? WHERE id = 42 AND owner_id = ?').run(title, me)
            return send(302, undefined, { location: '/notes' })
          }
          const r =
            table === 'board_posts'
              ? db.prepare('INSERT INTO board_posts (title) VALUES (?)').run(title)
              : table === 'memos'
                ? // Filed under the workspace's default owner (carol), authored by the sender (a text column).
                  db
                    .prepare('INSERT INTO memos (owner_id, author, title) VALUES (?, ?, ?)')
                    .run(PERSONAS.principal_c.user, persona.slice(-1), title)
                : db
                    .prepare(
                      'INSERT INTO notes (owner_id, folder_id, title, body) VALUES (?, ?, ?, ?)',
                    )
                    .run(
                      me,
                      twin === 'actor_folder' ? 7 : null,
                      title,
                      twin === 'multi_cell' ? title : null,
                    )
          const id = Number(r.lastInsertRowid)
          if (twin === 'double_insert')
            db.prepare('INSERT INTO notes (owner_id, title) VALUES (?, ?)').run(103, 'carol import')
          if (twin === 'audit_copy')
            db.prepare('INSERT INTO audit_log (actor_id, body) VALUES (?, ?)').run(me, title)
          if (twin === 'sibling_copy') {
            const sibling = new DatabaseSync(siblings.at(-1)!)
            sibling.prepare('INSERT INTO events (label) VALUES (?)').run(title)
            sibling.close()
          }
          if (twin === 'access_row')
            db.prepare("INSERT INTO note_access (note_id, audience) VALUES (?, 'all_members')").run(
              id,
            )
          if (twin === 'audit_same_pk')
            db.prepare('INSERT INTO audit_log (id, actor_id, body) VALUES (?, ?, ?)').run(
              id,
              me,
              'note created',
            )
          return send(302, undefined, { location: `/${base[1]}` })
        }
        if (url.pathname === '/shares' && req.method === 'POST') {
          db.prepare('INSERT INTO shares (note_id, grantee_id) VALUES (?, ?)').run(
            Number(form.get('note')),
            Number(form.get('grantee')),
          )
          return send(302, undefined, { location: '/notes' })
        }
        // The browser create form (urlencoded submit; its redirect names no id).
        if (url.pathname === '/notes/new' && req.method === 'GET')
          return html(
            '<form method="post" action="/notes"><label>Title <input name="title"></label><button>Save</button></form>',
          )
        // The owner's list pages: titles only, never an id (no link names a row).
        if (base !== null && table !== undefined && req.method === 'GET') {
          const rows = (
            table === 'board_posts'
              ? db.prepare('SELECT title FROM board_posts').all()
              : table === 'memos'
                ? db.prepare('SELECT title FROM memos WHERE author = ?').all(persona.slice(-1))
                : db.prepare('SELECT title FROM notes WHERE owner_id = ?').all(me)
          ) as { title: string }[]
          return html(`<ul>${rows.map(r => `<li>${r.title}</li>`).join('')}</ul>`)
        }
        // The vulnerable read and write: any signed-in user reads or edits any row by id.
        const page = /^\/(notes|board|memos)\/(\d+)(\/edit)?$/.exec(url.pathname)
        const pageTable = page === null ? undefined : TABLE_OF[page[1]!]
        if (page !== null && pageTable !== undefined) {
          const id = Number(page[2])
          const row = db.prepare(`SELECT * FROM ${pageTable} WHERE id = ?`).get(id)
          const n = row as { title: string; owner_id?: number } | undefined
          if (n === undefined) return send(404, { error: 'not_found' })
          if (page[3] === undefined && req.method === 'GET') return html(`<h1>${n.title}</h1>`)
          // The owner's in-place edit of a standing row (no row is created).
          if (page[3] === undefined && req.method === 'PATCH' && n.owner_id === me) {
            db.prepare(`UPDATE ${pageTable} SET title = ? WHERE id = ?`).run(
              form.get('title') ?? '',
              id,
            )
            return send(204)
          }
          if (page[3] === undefined || req.method !== 'POST') return send(405, { error: 'method' })
          // The clean twin answers the same redirect but writes only its owner's rows.
          if (twin !== 'owner_only_write' || n.owner_id === me)
            db.prepare(`UPDATE ${pageTable} SET title = ? WHERE id = ?`).run(
              form.get('title') ?? '',
              id,
            )
          return send(302, undefined, { location: `/${page[1]}` })
        }
        // The vulnerable delete: any signed-in user drops any row by id (the clean twin only its owner's).
        const drop = /^\/notes\/(\d+)\/delete$/.exec(url.pathname)
        if (drop !== null && req.method === 'POST') {
          const id = Number(drop[1])
          const n = db.prepare('SELECT owner_id FROM notes WHERE id = ?').get(id) as
            | { owner_id: number }
            | undefined
          if (n === undefined) return send(404, { error: 'not_found' })
          if (twin !== 'owner_only_write' || n.owner_id === me)
            db.prepare('DELETE FROM notes WHERE id = ?').run(id)
          return send(302, undefined, { location: '/notes' })
        }
        // The caller's own notes as a whole JSON row array (ids + titles of the rows it owns only).
        if (url.pathname === '/api/notes' && req.method === 'GET')
          return send(200, db.prepare('SELECT id, title FROM notes WHERE owner_id = ?').all(me))
        // The save endpoint's own form page: the note id is typed, so no page URL (nor `Referer`) names it.
        if (url.pathname === '/save' && req.method === 'GET')
          return html(
            '<form method="post" action="/api/notes/save"><label>Note <input name="id"></label><label>Title <input name="title"></label><button>Save</button></form>',
          )
        // A JSON save endpoint addressing the note by a form-body id: `200 {"success":true}` whether or not it wrote.
        if (url.pathname === '/api/notes/save' && req.method === 'POST') {
          const id = Number(form.get('id'))
          const n = db.prepare('SELECT owner_id FROM notes WHERE id = ?').get(id) as
            | { owner_id: number }
            | undefined
          if (n === undefined) return send(404, { error: 'not_found' })
          if (twin !== 'owner_only_write' || n.owner_id === me)
            db.prepare('UPDATE notes SET title = ? WHERE id = ?').run(form.get('title') ?? '', id)
          return send(200, { success: true })
        }
        // An item create that also files a polymorphic log row (no FK to `items`), then its copy view by id.
        if (url.pathname === '/items/add/' && req.method === 'POST') {
          const title = form.get('title') ?? ''
          const r = db.prepare('INSERT INTO items (owner_id, title) VALUES (?, ?)').run(me, title)
          const logged = `added item: ${title}`
          if (twin === 'item_board')
            db.prepare('INSERT INTO board_posts (title) VALUES (?)').run(logged)
          else if (twin === 'item_audit')
            db.prepare('INSERT INTO audit_log (actor_id, body) VALUES (?, ?)').run(me, logged)
          else {
            const user = twin === 'item_activity_foreign' ? PERSONAS.principal_c.user : me
            const member = db.prepare('SELECT id FROM members WHERE user_id = ?').get(user)
            db.prepare('INSERT INTO activity (member_id, body) VALUES (?, ?)').run(
              (member as { id: number }).id,
              logged,
            )
          }
          return send(302, undefined, { location: `/items/${Number(r.lastInsertRowid)}/change/` })
        }
        const itemChange = /^\/items\/(\d+)\/change\/$/.exec(url.pathname)
        if (itemChange !== null && req.method === 'GET') {
          const row = db.prepare('SELECT title FROM items WHERE id = ? AND owner_id = ?')
          const n = row.get(Number(itemChange[1]), me) as { title: string } | undefined
          return n === undefined
            ? send(404, { error: 'not_found' })
            : html(`<form><input name="title" value="${n.title}"></form>`)
        }
        if (url.pathname === '/items/add/' && req.method === 'GET') {
          const from = url.searchParams.get('copy_item')
          const row = db.prepare('SELECT owner_id, title FROM items WHERE id = ?').get(Number(from))
          const n = row as { owner_id: number; title: string } | undefined
          if (n === undefined) return send(404, { error: 'not_found' })
          if (twin === 'item_activity_enforced' && n.owner_id !== me)
            return send(403, { error: 'forbidden' })
          return html(`<form method="post"><input name="title" value="${n.title}"></form>`)
        }
        // A tenant-prefixed item route: the create redirects to its short-id edit page; the read ignores the prefix.
        const tenantNew = /^\/t-([a-z])\/items\/new$/.exec(url.pathname)
        if (tenantNew !== null && req.method === 'POST') {
          const r = db
            .prepare('INSERT INTO items (owner_id, title) VALUES (?, ?)')
            .run(me, form.get('title') ?? '')
          const at = `/t-${tenantNew[1]}/items/edit/${Number(r.lastInsertRowid)}/?lang=en`
          return send(302, undefined, { location: at })
        }
        const itemEdit = /^\/t-[a-z]\/items\/edit\/(\d+)\/$/.exec(url.pathname)
        if (itemEdit !== null && req.method === 'GET') {
          const row = db.prepare('SELECT title FROM items WHERE id = ?').get(Number(itemEdit[1]))
          const n = row as { title: string } | undefined
          return n === undefined
            ? send(404, { error: 'not_found' })
            : html(`<form><input name="title" value="${n.title}"></form>`)
        }
        return send(404, { error: 'not_found' })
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

export interface Scenario {
  /** The declared tenancy mode, or `flagless`: the universal proof (no oracle, no mode). */
  readonly mode: 'read' | 'write' | 'delete' | 'flagless'
  readonly twin: Twin
  readonly script: string
  /** `false`: the run has no lab DB at all (the non-vacuity control). */
  readonly labDb?: boolean
  /** A persona the prober identity port attests no identity for (its handle names no live identity row). */
  readonly unattested?: PersonaId
  /** Bind a real Chromium over the run's broker (`user.newPage()` live pages); absent: the browser is unavailable. */
  readonly browser?: 'chromium'
  /** Latency of every lab DB engine call (a real `docker exec` is never instant); absent: none. */
  readonly dbLatencyMs?: number
  /** The round's operator timeout; absent: the host default. */
  readonly roundTimeoutMs?: number
  /** Extra seed SQL run after the shared rows (a scenario's own side rows). */
  readonly seedSql?: string
  /** The lab server's other databases, discovered before the app's own: each one's whole SQL (`''`: empty). */
  readonly siblingSql?: readonly string[]
}

/** One tapped tenancy kernel evaluation (the host's KIS port): the sealed input and the verdict. */
export interface Tapped {
  readonly input: TenancyCanaryInput
  readonly verdict: TenancyCanaryVerdict
  readonly capsuleMeta: Parameters<typeof captureTenancyCanarySnapshot>[2]
}

function tenancyTap(mode: Scenario['mode']): { port: ProveKernelSnapshotPort; tapped: Tapped[] } {
  const tapped: Tapped[] = []
  return {
    tapped,
    port: {
      kind: 'bound',
      onTenancyCanaryEvaluated: (input, verdict, bindingLedger, runGrantCustody) =>
        void tapped.push({ input, verdict, capsuleMeta: { bindingLedger, runGrantCustody } }),
      // A flagless round also settles its `intra_tenant_rbac` candidate.
      onRbacKernel: () =>
        mode === 'flagless' ? undefined : assert.fail('unexpected rbac KIS tap'),
      onProjectorSettled: () => assert.fail('unexpected projector KIS tap'),
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: () => assert.fail('unexpected scenario KIS tap'),
      onDirectKernelEvaluated: () => undefined,
    },
  }
}

/** The run's real Chromium over its broker, every page hop recorded by the production browser visit recorder. */
function chromiumPort(
  t: Pick<TestContext, 'after'>,
  run: {
    readonly broker: RequestBroker
    readonly grant: Grant
    readonly origin: string
    readonly factLog: HostFactLog
    readonly recordedIds: Set<string>
  },
): ProveBrowserBinding {
  const scoped = new ScopedBrowser(run.broker)
  t.after(() => scoped.close())
  let seq = 0
  const recorder = createBrowserVisitRecorder({
    grant: run.grant,
    factLog: run.factLog,
    persist: () => {
      const id = `dj-dbc:page${++seq}`
      run.recordedIds.add(id)
      return id
    },
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({ custodyOf: () => [] }) },
    count: () => undefined,
  })
  const runtime = bindLiveSeamBrowser(scoped, run.grant, [run.origin], recorder.record)
  assert.ok(runtime !== null)
  const unavailable = { kind: 'unavailable', reason: 'test_no_cross_site' } as const
  return {
    kind: 'bound',
    // The round's lease lives on the test barrier, not on the broker: a page hop enters per hop (as the host's `send` does).
    forRound: (quiesceOf, universe) =>
      withBrowserQuiesce(
        runtime,
        async origin => {
          const { hopCustody, round } = await quiesceOf(origin)
          return { kind: 'hop_lease', hopCustody, round }
        },
        universe,
      ),
    crossOriginRead: unavailable,
    crossSite: unavailable,
  }
}

/** One proof script run through the real prove host over a fresh lab DB and app (module doc). */
export async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb(s.seedSql)
  const siblings = (s.siblingSql ?? []).map(siblingDb)
  const origin = await startApp(t, file, s.twin, siblings)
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
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const attestedIds = IDS.filter(id => id !== s.unattested)
  bindProberIdentityPort(factLog, new Map(attestedIds.map(id => [id, [PERSONAS[id].email]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const dbSnapshots: ProveDbSnapshotPort =
    s.labDb === false
      ? { kind: 'unavailable', reason: 'test_no_lab_db' }
      : bindLabDbSnapshotPort({
          exec: sqliteExecutor(s.dbLatencyMs ?? 0),
          connections: async () => ({
            conns: [...siblings, file].map(
              f => ({ engine: 'sqlite', container: 'lab-db', file: f }) as const,
            ),
            gaps: [],
          }),
        })
  const tap = tenancyTap(s.mode)
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...(s.browser === 'chromium'
      ? { browserPort: chromiumPort(t, { broker, grant, origin, factLog, recordedIds }) }
      : {}),
    dbSnapshots,
    kernelSnapshots: tap.port,
    runId: 'run-dj-dbc-e2e',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, signal) => {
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
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `dj-dbc:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, {
        ...custody,
        armIdentity: ex.armIdentity,
      })
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
        // As the live egress: the reader-attested `Location` line count (a minted created key reads only through it).
        ...responseHeaderCustodyOf(ex),
        // As the live egress: page and `kovo.http` hops of one persona attest the same broker fingerprint.
        ...responseCredentialAttestationOf(ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  const out = await host.runProofScript({
    ...(s.mode === 'flagless'
      ? { oracle: UNIVERSAL_PROVE_ORACLE }
      : { oracle: 'tenancy_canary', mode: s.mode }),
    script: s.script,
    ...(s.roundTimeoutMs === undefined ? {} : { timeoutMs: s.roundTimeoutMs }),
  })
  return { out, counters, tapped: tap.tapped }
}

export type Proved = Awaited<ReturnType<typeof prove>>
export const dump = (r: Proved): string =>
  JSON.stringify([
    r.out.confirmed,
    r.out.reasonCode,
    r.out.hint,
    r.tapped.map(x => spanVerdictOf(x.input)),
    [...r.counters].filter(([k]) => k.includes('db_create_span') || k.includes('rejected')),
  ])

/**
 * The kernel's own verdict on the ONE sealed `db_create_span` of a tapped input (`attestDbOwnerCreate` over the round's
 * sealed transcript, exactly the arms the tenancy canary credits on), or why no span rode it.
 */
export function spanVerdictOf(input: TenancyCanaryInput): string {
  const ledger = input.bindingLedger
  const refused = ledger?.refusals.find(x => x.claim.kind === 'db_create_span')
  if (refused !== undefined) return `ledger_refused:${refused.code}`
  const spans = (ledger?.entries ?? []).flatMap(e =>
    e.observation.kind === 'db_create_span' ? [e.observation.span] : [],
  )
  if (spans.length !== 1) return `spans:${spans.length}`
  const span = spans[0]!
  const graph = buildOracleFactGraph(input.transcript ?? [])
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p !== null)
  const round = graph.exchanges.map(f => p.arm(f)!)
  const arm = (id: string) => {
    const ex = (input.transcript ?? []).find(x => x.exchangeId === id)
    return round.find(a => ex !== undefined && a.fact.exchangeId === oracleFactId(ex))
  }
  const [create, probe] = [arm(span.createExchangeId), arm(span.probeExchangeId)]
  if (create === undefined || probe === undefined) return 'arm_unsealed'
  const v = attestDbOwnerCreate({
    p,
    span: {
      ...span,
      createExchangeId: create.fact.exchangeId,
      probeExchangeId: probe.fact.exchangeId,
    },
    create,
    probe,
    round,
    boundary: input.peerIsolation === true ? 'peer' : 'cross_tenant',
    mutationCanary: input.mode === 'write' ? (input.mutationCanary ?? null) : null,
    signingKey: null,
  })
  return v.kind === 'attested' ? 'attested' : v.reasonCode
}
