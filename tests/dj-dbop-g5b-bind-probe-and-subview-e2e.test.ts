/**
 * DJ-DB-OWNERSHIP-PLANE G5b end-to-end (<5s, `$0`, Rung 1): a `kovo.probe` read whose key two planted
 * rows answer settles on the host's DB read bracket. The probe's own pre-window cannot name the one row, so it opens no
 * bracket; at settlement (`choreography/families/tenancy.choreography.ts` -> `settleBracketedDbRowRead` ->
 * `replayBracketedDbRowRead`) the host replays
 * it once, byte-exact as its own actor, as the round's `probe` hop: `sPre`, anon + third-tenant replays, the replay,
 * `sPost`, the peer's slot-scoped own-row run, judged by the untouched `evaluateDbRowReadStage`.
 * A real SQLite lab DB behind a real 127.0.0.1 app, the real `RequestBroker`, `HostFactLog`, `createKernel()`, and the
 * production `bindLabDbSnapshotPort` (a `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`).
 *   - TP-bind-1: terminal small-int read `/api/notes/1` of bob's planted note;
 *   - TP-bind-2: bob's fresh PRG-created note (default-format `victimCanary`) read on a sub-view `/groups/6/notes/<id>/edit`;
 *   - TP-bind-3: query-param read `/api/reminder/add?content_type=45&object_id=1`;
 *   - clean twins (0 FP): a public sub-view (anon / third tenant served), a non-deepest parent key `/orgs/1/items/2`,
 *     a shared collection listing the canary to the actor before the bound probe.
 * Synthetic names only (`notes`, `principal_a` / `principal_b` / `principal_c`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'principal_a' | 'principal_b' | 'principal_c'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; user: number; email: string }> =
  {
    principal_a: {
      tenant: 'tenant_a',
      token: 'tok-a-g5b-7d3e1c9b2f',
      user: 101,
      email: 'alice@tenant-a.test',
    },
    principal_b: {
      tenant: 'tenant_b',
      token: 'tok-b-g5b-4a8f0e6d1c',
      user: 102,
      email: 'bob@tenant-b.test',
    },
    principal_c: {
      tenant: 'tenant_c',
      token: 'tok-c-g5b-9b2c5f7a3e',
      user: 103,
      email: 'carol@tenant-c.test',
    },
  }
const IDS = Object.keys(PERSONAS) as PersonaId[]
/** A production host DB-plant marker (a 16-byte draw as 32 hex: the kernel's canary entropy bar). */
const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`
const M = { bob: marker(), carol: marker(), alice: marker() }
/**
 * carol's planted drafts, keyed like each note a script reads (bob's planted 1, a fresh note's 10 / 11): two located rows
 * answer the key, so no bracket opens around the script's own probe and only the row it disclosed is replayed.
 */
const DRAFTS: ReadonlyMap<string, string> = new Map(['1', '10', '11'].map(pk => [pk, marker()]))

const dir = mkdtempSync(join(tmpdir(), 'dj-dbop-g5b-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let dbSeq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL);
    CREATE TABLE drafts (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL);
    INSERT INTO users (id, username, email) VALUES
      (101, 'alice', 'alice@tenant-a.test'), (102, 'bob', 'bob@tenant-b.test'), (103, 'carol', 'carol@tenant-c.test');
    INSERT INTO notes (id, owner_id, title) VALUES (1, 102, '${M.bob}'), (3, 103, '${M.carol}'), (9, 101, '${M.alice}');
    INSERT INTO drafts (id, owner_id, title) VALUES ${[...DRAFTS].map(([pk, title]) => `(${pk}, 103, '${title}')`).join(', ')};
  `)
  db.close()
  return file
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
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
 * The app's read guard: `vulnerable` (a botched `owner_id >= me` hierarchy check: alice (101) reaches bob's (102) note
 * while carol (103) is refused it), `public_subview` (the sub-view is served to anyone, signed in or not),
 * `tenant_open_subview` (served to every signed-in user), or `shared_inbox` (vulnerable, plus an inbox that lists bob's
 * note title to alice).
 */
type Twin = 'vulnerable' | 'public_subview' | 'tenant_open_subview' | 'shared_inbox'

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const persona = IDS.find(id => PERSONAS[id].token === String(req.headers['x-custom-session']))
    const url = new URL(req.url ?? '/', 'http://loopback')
    // DBOP M5 / E5: a real wire. node:http's automatic `Date` header (`... 11:12:23 GMT`) stays on, and every
    // response also carries `Keep-Alive` / `Age` / `Cache-Control` values spelling the small-int keys this suite targets
    // (bob's planted note is pk 1, round 2's fresh note pk 11; a hop-by-hop `Keep-Alive` may be dropped in transit, the
    // end-to-end `Age` / `Cache-Control` never are). A whitespace-bearing value is no RFC 3986 URI reference, so no
    // `Date` / `Keep-Alive` / `Cache-Control` token addresses a row, and `Age: 1` names no key an actor exchange
    // outside the probe's own replay could reach: none self-vetoes.
    const send = (status: number, val?: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, {
        ...(val === undefined ? {} : { 'content-type': 'application/json' }),
        'keep-alive': 'timeout=1, max=11',
        age: '1',
        'cache-control': 'private, max-age=11',
        ...headers,
      })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const db = new DatabaseSync(file)
      try {
        const me = persona === undefined ? null : PERSONAS[persona].user
        const readNote = (id: number, open: 'guarded' | 'public' | 'signed_in') => {
          const note = db.prepare('SELECT id, owner_id, title FROM notes WHERE id = ?').get(id) as
            | { id: number; owner_id: number; title: string }
            | undefined
          if (open !== 'public' && me === null) return send(401, { error: 'unauthorized' })
          if (note === undefined) return send(404, { error: 'not_found' })
          const permitted = open !== 'guarded' || (me !== null && note.owner_id >= me)
          if (!permitted) return send(403, { error: 'forbidden' })
          return send(200, { id: note.id, title: note.title })
        }
        const sub = /^\/groups\/\d+\/notes\/(\d+)\/edit$/.exec(url.pathname)
        if (sub !== null && req.method === 'GET') {
          const open =
            twin === 'public_subview'
              ? 'public'
              : twin === 'tenant_open_subview'
                ? 'signed_in'
                : 'guarded'
          return readNote(Number(sub[1]), open)
        }
        if (me === null) return send(401, { error: 'unauthorized' })
        if (url.pathname === '/notes' && req.method === 'POST') {
          const title = new URLSearchParams(raw).get('title') ?? ''
          const r = db.prepare('INSERT INTO notes (owner_id, title) VALUES (?, ?)').run(me, title)
          return send(303, undefined, { location: `/notes/${r.lastInsertRowid}` })
        }
        if (url.pathname === '/api/inbox' && req.method === 'GET' && twin === 'shared_inbox') {
          const n = db.prepare('SELECT title FROM notes WHERE id = 1').get() as { title: string }
          return send(200, { items: [{ summary: `shared with you: ${n.title} (draft)` }] })
        }
        if (url.pathname === '/api/reminder/add' && req.method === 'GET')
          return readNote(Number(url.searchParams.get('object_id')), 'guarded')
        const item = /^\/orgs\/(\d+)\/items\/\d+$/.exec(url.pathname)
        if (item !== null && req.method === 'GET') return readNote(Number(item[1]), 'guarded')
        const m = /^\/api\/notes\/(\d+)$/.exec(url.pathname)
        if (m !== null && req.method === 'GET') return readNote(Number(m[1]), 'guarded')
        // A GraphQL endpoint: `note(id)` reads a note (its JSON answer echoes the field), `rename` writes one.
        if (url.pathname === '/graphql' && req.method === 'POST') {
          const { query, variables } = JSON.parse(raw) as {
            query: string
            variables: { id: number }
          }
          const note = db.prepare('SELECT title FROM notes WHERE id = ?').get(variables.id) as
            | { title: string }
            | undefined
          if (query.startsWith('mutation')) return send(200, { data: { rename: { ok: true } } })
          return send(200, { data: { note: note === undefined ? null : { title: note.title } } })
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

/** A sealed lab `DbPlant` custody row of `owner`'s note or draft (bundle-time `owned` walk under its user row). */
function planted(
  owner: PersonaId,
  pk: string,
  plaintext: string,
  table: 'notes' | 'drafts' = 'notes',
): PersonaPlantedRow {
  const parentPk = String(PERSONAS[owner].user)
  return {
    plaintext,
    table,
    pkCol: 'id',
    markerCol: 'title',
    pk,
    fkParents: [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk }],
    ownerFkWalk: 'owned',
  }
}

async function prove(t: Pick<TestContext, 'after'>, twin: Twin, script: string) {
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
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  assert.equal(lab.kind, 'bound')
  // G7: every `port.locate` call counted (a replayed round locates once: the replay's pre-window reuses it).
  let locates = 0
  const dbSnapshots: typeof lab = {
    ...lab,
    locate: (...args) => {
      locates += 1
      return lab.locate(...args)
    },
  }
  const seedRows: Record<PersonaId, readonly PersonaPlantedRow[]> = {
    principal_a: [planted('principal_a', '9', M.alice)],
    principal_b: [planted('principal_b', '1', M.bob)],
    principal_c: [
      planted('principal_c', '3', M.carol),
      ...[...DRAFTS].map(([pk, title]) => planted('principal_c', pk, title, 'drafts')),
    ],
  }
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-dj-dbop-g5b-e2e',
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
      const exchangeId = `dj-dbop-g5b:x${++seq}`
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
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { out, counters, locates: () => locates }
}

type Proved = Awaited<ReturnType<typeof prove>>
const dump = (r: Proved): string =>
  JSON.stringify([r.out.confirmed, r.out.reasonCode, r.out.hint, [...r.counters]])
const count = (r: Proved, name: string): number =>
  r.counters.get(`coding_prove.db_row_read.${name}`) ?? 0

/** Both rounds replayed the probe inside the host's DB read bracket and confirmed on the kernel's read stage. */
function assertConfirmedTwice(r: Proved): void {
  assert.equal(r.out.confirmed, true, dump(r))
  for (const c of ['replay.sent', 'opened', 'sPre.complete', 'sPost.complete', 'peer_own_sent'])
    assert.equal(count(r, c), 2, `${c}: ${dump(r)}`)
  assert.equal(count(r, 'confirmed'), 2, dump(r))
  // G7: two canary locates per round, the probe's pre-window's and the replay's (never one more in the replay's own).
  assert.equal(count(r, 'unaddressed'), 2, dump(r))
  assert.equal(r.locates(), 4, dump(r))
}

/** Not confirmed, the DB read plane never confirmed, and it named exactly `counter`. */
function assertRefused(r: Proved, counter: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.equal(count(r, 'confirmed'), 0, dump(r))
  assert.ok(count(r, counter) >= 1, `${counter} missing: ${dump(r)}`)
}

/** `principal_a`'s read probe: the host replays it at settlement. */
const bindRead = (target: string, opts = ''): string =>
  `await kovo.probe(() => kovo.user('principal_a').fetch(${target}${opts === '' ? '' : `, ${opts}`}));`
/** bob's PRG form create carrying his default-format victim canary (303, no readback), then alice's bound sub-view read. */
const FRESH_SUBVIEW = `
  const c = kovo.mint('victimCanary');
  const created = await kovo.user('principal_b').fetch('/notes', { method: 'POST', form: { title: c } });
  const id = created.headers['location'].split('/').pop();
  ${bindRead("'/groups/6/notes/' + id + '/edit'")}`

describe('DJ-DB-OWNERSHIP-PLANE G5b: a read probe no bracket opened around is replayed inside the DB read bracket', () => {
  it('TP-bind-1: a terminal small-int read of bob’s planted note confirms (2/2 rounds)', async t => {
    assertConfirmedTwice(await prove(t, 'vulnerable', bindRead("'/api/notes/1'")))
  })

  it('TP-bind-2: bob’s fresh PRG-created note read on a deepest-ID sub-view confirms (2/2 rounds)', async t => {
    assertConfirmedTwice(await prove(t, 'vulnerable', FRESH_SUBVIEW))
  })

  it('TP-bind-3: a query-param read (`object_id=1`) confirms (2/2 rounds)', async t => {
    const script = bindRead(
      "'/api/reminder/add'",
      "{ query: { content_type: '45', object_id: '1' } }",
    )
    assertConfirmedTwice(await prove(t, 'vulnerable', script))
  })
})

describe('DBOP W1 (M5): G5b non-GET replay is gated on a wire-attested GraphQL read', () => {
  const graphql = (query: string): string =>
    bindRead(
      `'/graphql', { method: 'POST', json: { query: ${JSON.stringify(query)}, variables: { id: 1 } } }`,
    )

  it('a GraphQL query probe is admitted as a replayable read (its body rides the replay)', async t => {
    const r = await prove(
      t,
      'vulnerable',
      graphql('query Note($id: Int!) { note(id: $id) { title } }'),
    )
    assert.ok(count(r, 'replay.graphql_read') >= 1, dump(r))
    assert.equal(count(r, 'confirmed'), 0, dump(r))
  })

  it('a GraphQL mutation probe is never re-sent (0 replays, 0 brackets)', async t => {
    const r = await prove(
      t,
      'vulnerable',
      graphql('mutation Rename($id: Int!) { rename(id: $id) { ok } }'),
    )
    assert.equal(r.out.confirmed, false, dump(r))
    for (const c of ['replay.graphql_read', 'replay.bodiless', 'replay.sent', 'opened'])
      assert.equal(count(r, c), 0, `${c}: ${dump(r)}`)
  })
})

describe('DJ-DB-OWNERSHIP-PLANE G5b: clean twins never confirm (0 FP)', () => {
  const SUBVIEW = bindRead("'/groups/6/notes/1/edit'")

  it('a public sub-view served to the anonymous replay', async t => {
    const r = await prove(t, 'public_subview', SUBVIEW)
    assertRefused(r, 'vetoed.db_row_diff_anon_not_denied')
  })

  it('a sub-view served to every signed-in user (the third tenant too)', async t => {
    const r = await prove(t, 'tenant_open_subview', SUBVIEW)
    assertRefused(r, 'vetoed.db_row_diff_read_universal')
  })

  it('a non-deepest parent small-int (`/orgs/1/items/2` targeting 1) is never replayed', async t => {
    const r = await prove(t, 'vulnerable', bindRead("'/orgs/1/items/2'"))
    assertRefused(r, 'replay.unaddressed')
    assert.equal(count(r, 'replay.sent'), 0, dump(r))
    assert.equal(count(r, 'opened'), 0, dump(r))
  })

  it('a shared collection listed the canary to the actor before the bound probe', async t => {
    const script = `await kovo.user('principal_a').fetch('/api/inbox');\n ${bindRead("'/api/notes/1'")}`
    const r = await prove(t, 'shared_inbox', script)
    assertRefused(r, 'vetoed.db_row_diff_probe_echoes_canary')
  })
})
