/**
 * DB-BINDING S2 end-to-end (<5s, `$0`, Rung 1): the host's keyed owner-create DB span over a real SQLite lab database
 * behind a real 127.0.0.1 app, driven through the real prove host (real `RequestBroker` persona injection, real
 * `HostFactLog`, untouched `createKernel()`), with `dbSnapshots` bound by the production `bindLabDbSnapshotPort` (a
 * `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`). Zero internal mocks: the KIS tap (a host
 * port) hands back each sealed tenancy input, and the kernel's own `attestDbOwnerCreate` names the span's exact verdict.
 * Story: alice (tenant a) submits a server-rendered form answered by a redirect naming no usable id. No wire leg binds
 * the created row, so bob's read of it bound no start node (`victim_object_binding_missing`); the host's signed reads
 * around the create and the probe name the ONE fresh row instead.
 *   - TP-1: `POST /notes -> 302 Location: /notes` (no wire id), bob's blind write of the inferred next id: confirmed in
 *     both rounds on the kernel-attested span; with no lab DB the same write stays `victim_object_binding_missing`
 *     (non-vacuous), and each tapped input replays to the same verdict from its KIS capsule; TP-1r: the same create
 *     read cross-tenant (the span attests beside the disclosed canary);
 *   - TP-2: `POST /t-a/items/new -> 302 Location: /t-a/items/edit/<id>/?lang=en` (a short id), bob reads it under his
 *     own tenant prefix: confirmed;
 *   - TP-3: dave (alice's equal-rank tenant peer, his own JSON collection the isolation witness) saves the inferred id
 *     through `POST /api/notes/save` naming it only in the form body (`200 {"success":true}`), alice's HTML list reads
 *     the write back: confirmed on the span's mutated `sPostProbe`; its twin denies the save behind the same `200`
 *     (`mutation_canary_not_in_bound_object`);
 *   - KIS: every tapped input also persists through production `saveKernelInputSnapshot` (sanitize + `kis-cas/v3`)
 *     and replays to the same span verdict, its host-signed reads byte-exact despite a credential-shaped cell;
 *   - clean twins (0 FP, the claim stays `victim_object_binding_missing`, the span's exact `db_row_diff_*` verdict):
 *     CE-1a a shared board table with no owner FK and CE-1b a note filed under a folder the actor owns
 *     (`row_owner_unattested`), CE-2a an in-place update of a standing row (`target_not_fresh`) and CE-2b a concurrent
 *     second insert (`concurrent_row`), CE-3 a memo the app files under another owner (`row_owner_unattested`), CE-4 an
 *     audit row sharing the note key (`target_ambiguous`), CE-5 a share to the actor between the create and the probe
 *     (`grant_frontier_moved`), CE-6 an app that denies the write (`mutation_canary_not_in_bound_object`: the row is
 *     bound, the unchanged `sPostProbe` credits no mutation).
 * Synthetic names only (`notes`, `items`, `alice` / `bob` / `carol` / `dave`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { attestDbOwnerCreate } from '../src/server/kernel/causal/db-row-create-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput, TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveKernelSnapshotPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveDbSnapshotPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisStoreLike } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_INLINE_ONLY,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'principal_a' | 'principal_b' | 'principal_c' | 'principal_d'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; user: number; email: string }> =
  {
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
const NOTE_API_TOKEN =
  'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkYmMtbm90ZSJ9.c3ludGhldGljLXNpZ25hdHVyZS1kYmM'

let dbSeq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL);
    CREATE TABLE folders (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
      folder_id INTEGER REFERENCES folders(id), title TEXT NOT NULL,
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
  db.close()
  return file
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      return runFakeSqlite3Cli(argv, dir, (db, sql) => {
        const row = db.prepare(sql).get() as Record<string, unknown> | undefined
        return row === undefined ? '' : String(Object.values(row)[0] ?? '')
      })
    },
  }
}

/** How the app's form create lands (the vulnerable app's plain insert, or one clean twin's) and guards its reads. */
type Twin =
  | 'vulnerable'
  | 'actor_folder'
  | 'update_in_place'
  | 'double_insert'
  | 'filed_under_other'
  | 'audit_same_pk'
  | 'owner_only_write'

/** The app's routes per table (`/notes`: an owner-FK table, `/board`: no owner FK, `/memos`: filed under another owner). */
const TABLE_OF: Readonly<Record<string, string>> = {
  notes: 'notes',
  board: 'board_posts',
  memos: 'memos',
}

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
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
                    .prepare('INSERT INTO notes (owner_id, folder_id, title) VALUES (?, ?, ?)')
                    .run(me, twin === 'actor_folder' ? 7 : null, title)
          const id = Number(r.lastInsertRowid)
          if (twin === 'double_insert')
            db.prepare('INSERT INTO notes (owner_id, title) VALUES (?, ?)').run(103, 'carol import')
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
          if (page[3] === undefined || req.method !== 'POST') return send(405, { error: 'method' })
          // The clean twin answers the same redirect but writes only its owner's rows.
          if (twin !== 'owner_only_write' || n.owner_id === me)
            db.prepare(`UPDATE ${pageTable} SET title = ? WHERE id = ?`).run(
              form.get('title') ?? '',
              id,
            )
          return send(302, undefined, { location: `/${page[1]}` })
        }
        // The caller's own notes as a whole JSON row array (ids + titles of the rows it owns only).
        if (url.pathname === '/api/notes' && req.method === 'GET')
          return send(200, db.prepare('SELECT id, title FROM notes WHERE owner_id = ?').all(me))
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

interface Scenario {
  readonly mode: 'read' | 'write'
  readonly twin: Twin
  readonly script: string
  /** `false`: the run has no lab DB at all (the non-vacuity control). */
  readonly labDb?: boolean
  /** A persona the prober identity port attests no identity for (its handle names no live identity row). */
  readonly unattested?: PersonaId
}

/** One tapped tenancy kernel evaluation (the host's KIS port): the sealed input and the verdict. */
interface Tapped {
  readonly input: TenancyCanaryInput
  readonly verdict: TenancyCanaryVerdict
  readonly capsuleMeta: Parameters<typeof captureTenancyCanarySnapshot>[2]
}

function tenancyTap(): { port: ProveKernelSnapshotPort; tapped: Tapped[] } {
  const tapped: Tapped[] = []
  return {
    tapped,
    port: {
      kind: 'bound',
      onTenancyCanaryEvaluated: (input, verdict, bindingLedger, runGrantCustody) =>
        void tapped.push({ input, verdict, capsuleMeta: { bindingLedger, runGrantCustody } }),
      onRbacKernel: () => assert.fail('unexpected rbac KIS tap'),
      onHeaderContractEvaluated: () => assert.fail('unexpected header_contract KIS tap'),
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: () => assert.fail('unexpected scenario KIS tap'),
    },
  }
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb()
  const origin = await startApp(t, file, s.twin)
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
  const attestedIds = IDS.filter(id => id !== s.unattested)
  bindProberIdentityPort(factLog, new Map(attestedIds.map(id => [id, [PERSONAS[id].email]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const dbSnapshots: ProveDbSnapshotPort =
    s.labDb === false
      ? { kind: 'unavailable', reason: 'test_no_lab_db' }
      : bindLabDbSnapshotPort({
          exec: sqliteExecutor(),
          connections: async () => [{ engine: 'sqlite', container: 'lab-db', file }],
        })
  const tap = tenancyTap()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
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
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, custody)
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
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: s.mode,
    script: s.script,
  })
  return { out, counters, tapped: tap.tapped }
}

type Proved = Awaited<ReturnType<typeof prove>>
const dump = (r: Proved): string =>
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
function spanVerdictOf(input: TenancyCanaryInput): string {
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

/**
 * A clean twin (0 FP): not confirmed, the claim left exactly as unbound as with no span at all
 * (`victim_object_binding_missing`), and every round's sealed span refused by the kernel with exactly `code`.
 */
function assertSpanRefused(r: Proved, code: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
  assert.ok(r.tapped.length >= 1, dump(r))
  for (const x of r.tapped) {
    assert.equal(spanVerdictOf(x.input), code, dump(r))
    assert.equal(x.verdict.confirmed, false, dump(r))
    assertPersistedReplay(x, code, false)
  }
}

/**
 * bob reads the site's public high-water id of `base`, alice submits her silent form create (302 to her list, no id)
 * and completes the PRG on her list page (titles only), then bob probes the inferred id, never seen on the wire: a read,
 * or (`write`) a blind edit carrying the round's mutation canary that alice's list then reads back.
 */
const silentCreate = (
  mode: 'read' | 'write',
  o: { readonly base?: string; readonly offset?: number; readonly between?: string } = {},
): string => {
  const base = o.base ?? 'notes'
  const probe =
    mode === 'read'
      ? `kovo.http('principal_b', { method: 'GET', url: '/${base}/' + id })`
      : `kovo.http('principal_b', { method: 'POST', url: '/${base}/' + id + '/edit', form: { title: kovo.mint('mutationCanary') } })`
  return `
  const { lastId } = await (await kovo.http('principal_b', { method: 'GET', url: '/stats?of=${base}' })).json();
  const id = lastId + ${o.offset ?? 1};
  const c = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.http('principal_a', { method: 'POST', url: '/${base}', form: { title: c } });
  await kovo.http('principal_a', { method: 'GET', url: '/${base}' });
  await kovo.http('principal_a', { method: 'GET', url: '/${base}' });
  ${o.between ?? ''}
  await kovo.diff({ probe: () => ${probe} });
  ${mode === 'write' ? `await kovo.http('principal_a', { method: 'GET', url: '/${base}' });` : ''}`
}

/**
 * TP-3: alice's silent create, then dave (her equal-rank tenant peer) reads his own JSON notes collection (the peer
 * isolation witness: it omits alice's note), saves the inferred id through a JSON endpoint that names the note only in
 * its form body (`200 {"success":true}`), and alice's HTML list reads the write back.
 */
const PEER_SAVE_WRITE = `
  const { lastId } = await (await kovo.http('principal_d', { method: 'GET', url: '/stats?of=notes' })).json();
  const id = lastId + 1;
  const c = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.http('principal_a', { method: 'POST', url: '/notes', form: { title: c } });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  kovo.bind({ attackerBaseline: await kovo.http('principal_d', { method: 'GET', url: '/api/notes' }) });
  await kovo.diff({ probe: () => kovo.http('principal_d', { method: 'POST', url: '/api/notes/save', form: { id: String(id), title: kovo.mint('mutationCanary') } }) });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });`

/** alice's tenant-prefixed item create (short id in the redirect), read by bob under his own tenant prefix. */
const TENANT_ITEM_READ = `
  const c = kovo.mint('victimCanary', { format: 'slug' });
  const created = await kovo.http('principal_a', { method: 'POST', url: '/t-a/items/new', form: { title: c } });
  const at = created.headers['location'];
  await kovo.http('principal_a', { method: 'GET', url: at });
  await kovo.http('principal_a', { method: 'GET', url: at });
  const id = at.split('/edit/')[1].split('/')[0];
  await kovo.diff({ probe: () => kovo.http('principal_b', { method: 'GET', url: '/t-b/items/edit/' + id + '/' }) });`

/** Confirmed, every round's span attested by the kernel, and every tapped input replays from its KIS capsule. */
function assertSpanConfirmed(r: Proved): void {
  assert.equal(r.out.confirmed, true, dump(r))
  assert.equal(r.counters.get('coding_prove.db_create_span.sealed'), 2, dump(r))
  assert.ok(r.tapped.length >= 1, dump(r))
  for (const x of r.tapped) {
    assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
    assert.equal(x.verdict.confirmed, true, dump(r))
    // The KIS capsule: the sealed input (its `db_create_span` included) reads back and replays to the same verdict.
    const capsule = captureTenancyCanarySnapshot(x.input, x.verdict, x.capsuleMeta)
    const read = readKernelInputSnapshot(JSON.stringify(capsule), KIS_INLINE_ONLY)
    assert.ok(read.ok, 'the capsule reads back')
    const hydrated = hydrateTenancyCanaryInput(read.snapshot)
    assert.equal(spanVerdictOf(hydrated), 'attested', dump(r))
    assert.equal(createKernel().evaluateTenancyCanary(hydrated).confirmed, true, dump(r))
    assert.ok(
      JSON.stringify(dbSpansOf(x.input)).includes(NOTE_API_TOKEN),
      'a credential-shaped cell',
    )
    assertPersistedReplay(x, 'attested', true)
  }
}

/** Every sealed `db_create_span` of an input (entries and refusals alike), as the binding ledger carries it. */
const dbSpansOf = (input: TenancyCanaryInput): unknown[] => [
  ...(input.bindingLedger?.entries ?? []).flatMap(e =>
    e.observation.kind === 'db_create_span' ? [e.observation.span] : [],
  ),
  ...(input.bindingLedger?.refusals ?? []).flatMap(x =>
    x.claim.kind === 'db_create_span' ? [x.claim.span] : [],
  ),
]

/**
 * The production KIS path: `saveKernelInputSnapshot` (sanitize + `kis-cas/v3` externalize) into a store, read back
 * through that insert's content-addressed resolver, hydrated, and replayed: every host-signed `db_create_span` read
 * (its credential-shaped cells included) rides byte-exact, so its `capture.digest` and the kernel verdict never move.
 */
function assertPersistedReplay(x: Tapped, span: string, confirmed: boolean): void {
  const inserts: KernelInputSnapshotInsert[] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: row => {
      inserts.push(row)
      return {
        ...row,
        id: `kis-${inserts.length}`,
        attemptIndex: 0,
        createdAt: '1970-01-01T00:00:00.000Z',
      }
    },
  }
  const capsule = captureTenancyCanarySnapshot(x.input, x.verdict, x.capsuleMeta)
  const saved = saveKernelInputSnapshot(store, capsule, { runId: 'run-dj-dbc-e2e' })
  assert.ok(saved.saved, 'the capsule persists')
  const row = inserts[0]!
  const read = readKernelInputSnapshot(row.snapshotJson, kisInsertExchangeResolver(row.exchanges))
  assert.ok(read.ok, `the persisted capsule reads back: ${read.ok ? '' : read.reason}`)
  const hydrated = hydrateTenancyCanaryInput(read.snapshot)
  const live = dbSpansOf(x.input)
  assert.ok(live.length >= 1, 'the input carries a sealed db_create_span')
  assert.deepStrictEqual(dbSpansOf(hydrated), live, 'the persisted span reads are byte-exact')
  assert.equal(spanVerdictOf(hydrated), span)
  assert.equal(createKernel().evaluateTenancyCanary(hydrated).confirmed, confirmed)
}

describe('DB-BINDING S2: the keyed owner-create DB span binds a silent create (true positives)', () => {
  it('TP-1: a 302 form create naming no id, written cross-tenant, confirms on the sealed DB span', async t => {
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script: silentCreate('write') })
    assertSpanConfirmed(r)
  })

  it('TP-1 is non-vacuous: with no lab DB the same write binds no victim object', async t => {
    const script = silentCreate('write')
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script, labDb: false })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
    assert.equal(r.counters.get('coding_prove.db_create_span.opened'), undefined, dump(r))
  })

  it('TP-1r: the same silent create read cross-tenant: the span attests beside the disclosed canary', async t => {
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: silentCreate('read') })
    assertSpanConfirmed(r)
  })

  it('TP-2: a short id behind a tenant-prefixed redirect, read under the actor tenant prefix, confirms', async t => {
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: TENANT_ITEM_READ })
    assertSpanConfirmed(r)
  })
})

describe('DB-BINDING S2 same-tenant peer write (TP-3) and its clean twin', () => {
  it('TP-3: an equal-rank tenant peer saves the note by a form-body id (200 success), read back: confirms', async t => {
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script: PEER_SAVE_WRITE })
    assertSpanConfirmed(r)
    for (const x of r.tapped) assert.equal(x.input.peerIsolation, true, dump(r))
  })

  it('TP-3 is non-vacuous: with no lab DB the same peer save binds no victim object', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: PEER_SAVE_WRITE,
      labDb: false,
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
  })

  it('TP-3 twin: the app denies the peer save (same 200 success, row unchanged): never confirms', async t => {
    const r = await prove(t, { mode: 'write', twin: 'owner_only_write', script: PEER_SAVE_WRITE })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'mutation_canary_not_in_bound_object', dump(r))
    assert.ok(r.tapped.length >= 1, dump(r))
    // The span binds the row; the unchanged `sPostProbe` credits no mutation (replayed alike from the persisted KIS).
    for (const x of r.tapped) {
      assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
      assert.equal(x.verdict.confirmed, false, dump(r))
      assertPersistedReplay(x, 'attested', false)
    }
  })
})

describe('DB-BINDING S2 clean twins: the span never credits a row the owner did not freshly create (0 FP)', () => {
  it('CE-1a: a shared board table with no owner FK is no owner row', async t => {
    const script = silentCreate('write', { base: 'board' })
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script })
    assertSpanRefused(r, 'db_row_diff_row_owner_unattested')
  })

  it('CE-1b: a note filed under a folder the actor owns links the row to the actor', async t => {
    const r = await prove(t, { mode: 'write', twin: 'actor_folder', script: silentCreate('write') })
    assertSpanRefused(r, 'db_row_diff_row_owner_unattested')
  })

  it('CE-2a: an in-place update of a standing row is no fresh create', async t => {
    const script = silentCreate('write', { offset: 0 })
    const r = await prove(t, { mode: 'write', twin: 'update_in_place', script })
    assertSpanRefused(r, 'db_row_diff_target_not_fresh')
  })

  it('CE-2b: a concurrent second insert into the table names no ONE created row', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'double_insert',
      script: silentCreate('write'),
    })
    assertSpanRefused(r, 'db_row_diff_concurrent_row')
  })

  it('CE-3: a memo the app files under another owner is not the create sender row', async t => {
    const script = silentCreate('write', { base: 'memos' })
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script })
    assertSpanRefused(r, 'db_row_diff_row_owner_unattested')
  })

  it('CE-4: an audit row sharing the note key makes the probe address ambiguous', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'audit_same_pk',
      script: silentCreate('write'),
    })
    assertSpanRefused(r, 'db_row_diff_target_ambiguous')
  })

  it('CE-5: alice shares the note with bob between the create and the probe', async t => {
    const between = `await kovo.http('principal_a', { method: 'POST', url: '/shares', form: { note: String(id), grantee: '102' } });`
    const script = silentCreate('write', { between })
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script })
    assertSpanRefused(r, 'db_row_diff_grant_frontier_moved')
  })

  it('CE-7: a probe actor no live identity row pins voids the span (its link to the row is unseen)', async t => {
    const script = silentCreate('write')
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script,
      unattested: 'principal_b',
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
    assert.equal(r.counters.get('coding_prove.db_create_span.sealed'), undefined, dump(r))
    // The first round's span voids, so no span ever seals (the void stage is terminal for the round).
    const voided = r.counters.get('coding_prove.db_create_span.void.actor_identity_unresolved')
    assert.ok((voided ?? 0) >= 1, dump(r))
    for (const x of r.tapped) assert.equal(spanVerdictOf(x.input), 'spans:0', dump(r))
  })

  it('CE-6: an app that denies the write (same redirect, row unchanged) never confirms', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'owner_only_write',
      script: silentCreate('write'),
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'mutation_canary_not_in_bound_object', dump(r))
    // The span still binds the row (the create is sound); the unchanged `sPostProbe` credits no mutation.
    for (const x of r.tapped) assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
  })
})
