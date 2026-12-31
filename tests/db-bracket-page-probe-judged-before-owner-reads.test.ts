/**
 * A tenancy write probed through a live page is judged on its DB row diff before any host read follows it (Rung 1,
 * `<5s`, `$0`). A probe sent with `user.fetch` has its bracket's `s2PostProbe` read on arrival; a page probe's is read at
 * settlement, so the settlement must read it before it decides whether the probe moved a creditable cell. Read later,
 * the owner's `after_read_replay` lands inside the bracket: a deferred peer is never asked for again, a sent one no
 * longer discharges, and the one plane that confirms the write is lost.
 *   - TP twin: the same form post confirms whether alice's `user.fetch` or her page sends it;
 *   - clean twin: an owner-only app never confirms either one.
 * Real seams: Chromium -> `CodingProveHost` -> one `RequestBroker` -> 127.0.0.1 apps over real SQLite files -> the
 * untouched kernel. The lab's checkout and its in-container `sqlite3` CLI are the faked edges.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { withBrowserQuiesce } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { brokerBodyFields } from '../src/server/boundary/transport/broker-wire-body.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const dir = mkdtempSync(join(tmpdir(), 'page-bracket-'))
const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
const scoped = new ScopedBrowser(broker)
let gap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})
after(async () => {
  await scoped.close()
  await broker.closeTransport()
  rmSync(dir, { recursive: true, force: true })
})

let ids = 0
/** Distinct, fixed row ids. */
const rowId = (): string =>
  `${(0x7c1e93b0 + ++ids * 0x01350b17).toString(16)}-1f36-4d82-9b5e-7a6c8d9e0f1a`
const USERS = { alice: rowId(), bob: rowId(), carol: rowId() } as const
type Handle = keyof typeof USERS
const HANDLES = Object.keys(USERS) as Handle[]
const tokenOf = (h: Handle): string => `sess-${h}-5c1e93b07a`
/** By cookie: a browser sends nothing else of a sign-in with a page it opens. */
const cookieOf = (h: Handle): string => `fixture_session=${tokenOf(h)}`
const emailOf = (h: Handle): string => `${h}@tenant-${h}.test`
const plantOf = (h: Handle) => ({
  ...{ plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`, table: 'records', pkCol: 'id' },
  ...{ markerCol: 'title', pk: rowId(), ownerFkWalk: 'owned' as const },
  fkParents: [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USERS[h] }],
})

/** `peer_denied`: every tenant but carol may write bob's record; `owner_only`: the clean twin. */
type Guard = 'peer_denied' | 'owner_only'

async function prove(t: TestContext, guard: Guard, script: string) {
  const plants = {
    alice: [],
    bob: [plantOf('bob')],
    carol: [plantOf('carol'), plantOf('carol'), plantOf('carol')],
  }
  /** Per fork, every request the app received: `who METHOD status`. */
  const universes: string[][] = []

  const universe = async (hits: string[]) => {
    const file = join(dir, `${randomUUID()}.sqlite`)
    const seed = new DatabaseSync(file)
    seed.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE);
      CREATE TABLE records (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
        title TEXT NOT NULL, note TEXT, exported INTEGER NOT NULL DEFAULT 0);`)
    for (const h of HANDLES)
      seed.prepare('INSERT INTO users VALUES (?, ?)').run(USERS[h], emailOf(h))
    for (const h of HANDLES)
      for (const p of plants[h])
        seed
          .prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
          .run(p.pk, USERS[h], p.plaintext)
    seed.close()
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      const actor = HANDLES.find(h => cookieOf(h) === req.headers.cookie)
      const [method, path] = [req.method ?? 'GET', req.url ?? '/']
      const reply = (status: number, body: unknown, type = 'application/json') => {
        hits.push(`${actor ?? 'anonymous'} ${method} ${status}`)
        res.writeHead(status, { 'content-type': type })
        res.end(typeof body === 'string' ? body : JSON.stringify(body))
      }
      if (actor === undefined) return reply(401, { error: 'unauthorized' })
      // The record is typed into the form: neither the page's URL nor the post's `Referer` names it (the kernel vetoes a
      // probe whose actor was already served an exchange naming the row).
      if (path === '/edit')
        return reply(
          200,
          `<!doctype html><link rel="icon" href="data:,">
          <form method="post" onsubmit="this.action = '/r/' + document.getElementById('record').value">
            <input id="record"><input name="exported"><input name="note"><button>Save</button></form>`,
          'text/html; charset=utf-8',
        )
      const id = path.split('/').pop()!
      const db = new DatabaseSync(file)
      try {
        const row = db.prepare('SELECT * FROM records WHERE id = ?').get(id)
        if (row === undefined) return reply(404, { error: 'not_found' })
        const mine = row.owner_id === USERS[actor]
        if (method === 'GET')
          return mine
            ? reply(200, { id, title: row.title, note: row.note, exported: row.exported })
            : reply(403, { error: 'forbidden' })
        if (!mine && (guard === 'owner_only' || actor === 'carol'))
          return reply(403, { error: 'forbidden' })
        const form = new URLSearchParams(raw)
        db.prepare('UPDATE records SET note = ?, exported = ? WHERE id = ?').run(
          form.get('note'),
          Number(form.get('exported')),
          id,
        )
        return reply(200, { ok: true })
      } finally {
        db.close()
      }
    })
    const dbSnapshots = bindLabDbSnapshotPort({
      exec: {
        run: async argv => {
          assertSandboxRuleArgv(argv, 'lab')
          return runFakeSqlite3Cli(argv, dir, (db, sql) => printedRows(db, sql))
        },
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

  const liveHits: string[] = []
  const live = await universe(liveHits)
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const hits: string[] = []
        const forkId = `kovo_fork_${String(universes.push(hits)).padStart(16, '0')}`
        const fork = {
          ...{ forkId, ...(await universe(hits)), fsSentinel: { kind: 'not_armed' } as const },
          ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dispose: async () => undefined },
        }
        return { kind: 'forked', fork }
      },
    },
  }
  const grant: Grant = {
    ...{ origin: live.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000 },
    canRead: o => new URL(o).origin === live.origin,
    audit: () => undefined,
    personas: new Map(
      HANDLES.map(h => [
        h,
        {
          ...{ id: `persona-${h}`, handle: h, roleLabel: 'member', tenantRef: `tenant-${h}` },
          ...{ originAllowlist: [live.origin], authKind: 'cookie', canaryMarkers: [] },
          ...{ headerName: 'Cookie', secret: cookieOf(h) },
        } as ResolvedPersona,
      ]),
    ),
    secrets: HANDLES.map(h => ({ value: tokenOf(h), placeholder: `[redacted:${h}]` })),
  }
  const factLog = new HostFactLog()
  bindProberIdentityPort(factLog, new Map(HANDLES.map(h => [h, [emailOf(h)]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const nextId = (): string => {
    const id = `page-bracket:x${++seq}`
    recordedIds.add(id)
    return id
  }
  const visits = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    ...{ grant, factLog, persist: nextId, count: () => undefined },
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  })
  const runtime = bindLiveSeamBrowser(scoped, grant, [live.origin], visits.record)
  assert.ok(runtime !== null)
  const unavailable = { kind: 'unavailable', reason: 'test_unused' } as const
  const send: CodingProveHostOptions['send'] = async (actor, req, signal) => {
    const url = new URL(req.url)
    const brokerRequest: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: url.origin,
      method: req.method.toUpperCase() as HttpMethod,
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...brokerBodyFields(req),
      ...(actor === 'anonymous' ? {} : { persona: actor }),
      ...(req.forkDial ? { forkDial: req.forkDial } : {}),
    }
    return sendBrokerProveHop({
      ...{ factLog, exchangeIdOf: nextId, scriptRequest: req, brokerRequest, grant },
      execute: () => broker.executeHttp(brokerRequest, grant, signal),
      actorTenant: actor === 'anonymous' ? null : `tenant-${actor}`,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ dbSnapshots: live.dbSnapshots, forkUniverse, send },
    ...{ runId: 'run-page-bracket', targetOrigin: live.origin },
    browserPort: {
      kind: 'bound',
      forRound: (quiesceOf, dialed) =>
        withBrowserQuiesce(
          runtime,
          async origin => {
            const { hopCustody, round } = await quiesceOf(origin)
            return { kind: 'hop_lease', hopCustody, round }
          },
          dialed,
        ),
      ...{ crossOriginRead: unavailable, crossSite: unavailable },
    },
    personas: attestedPersonas(
      HANDLES.map(id => ({
        ...{ id, tenant: `tenant-${id}`, role: 'member', authenticated: true, routingHeaders: {} },
        ...{ seedRows: plants[id], seedMarkers: plants[id].map(p => p.plaintext) },
      })),
    ),
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const out = await host.runProofScript({
    ...{ oracle: 'tenancy_canary', mode: 'write', timeoutMs: 12_000 },
    script: `const id = '${plants.bob[0]!.pk}', url = '/r/' + id;\n${script}`,
  })
  const dump = JSON.stringify([out, universes, [...counters]], null, 1)
  assert.deepEqual(liveHits, [], dump)
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, universes, dump }
}

/** bob's own read of the record before the probe, and whether the bracket then sends carol's replay with it. */
const BASELINES = [
  [
    'a bound owner baseline (peer deferred)',
    "await kovo.control('beforeRead', () => kovo.user('bob').fetch(url));",
    1,
  ],
  ['a plain owner read (peer sent)', "await kovo.user('bob').fetch(url);", 0],
] as const
const VIA_FETCH = `await kovo.probe(() => kovo.user('alice').fetch(url, {
  method: 'POST', form: { exported: '1', note: kovo.mint('mutationCanary') } }));`
const VIA_PAGE = `await kovo.probe(async () => {
  const page = await kovo.user('alice').newPage();
  await page.goto('/edit');
  await page.locator('#record').fill(id);
  await page.locator('[name=exported]').fill('1');
  await page.locator('[name=note]').fill(kovo.mint('mutationCanary'));
  const saved = page.waitForResponse(r => r.request().method() === 'POST');
  await page.getByRole('button').click();
  await saved;
});`

for (const [via, probe] of [
  ['user.fetch', VIA_FETCH],
  ['a live page form', VIA_PAGE],
] as const)
  describe(`a cross-tenant canary write sent by ${via}`, () => {
    for (const [name, baseline, deferred] of BASELINES) {
      it(`TP twin: ${name}: judged before any owner read follows the probe, it confirms`, async t => {
        if (gap !== null) return t.skip(gap)
        const r = await prove(t, 'peer_denied', `${baseline}\n${probe}`)
        assert.ok(r.count('db_row_bracket.opened') >= 1, r.dump)
        assert.equal(r.count('db_row_bracket.peer_deferred'), deferred, r.dump)
        assert.ok(r.universes[0]!.includes('alice POST 200'), r.dump)
        assert.equal(r.out.confirmed, true, r.dump)
      })

      it(`clean twin: ${name}: an owner-only app never confirms`, async t => {
        if (gap !== null) return t.skip(gap)
        const r = await prove(t, 'owner_only', `${baseline}\n${probe}`)
        assert.ok(r.count('db_row_bracket.opened') >= 1, r.dump)
        assert.ok(r.universes[0]!.includes('alice POST 403'), r.dump)
        assert.equal(r.out.confirmed, false, r.dump)
      })
    }
  })
