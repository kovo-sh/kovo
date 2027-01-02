/**
 * STAGE-2 CF-11 (<5s, `$0`, Rung 1), no internal mocks:
 *  - Lab DB peer rows (a real SQLite file through the production `createDbPlant` / `bindLabDbSnapshotPort`; `node:sqlite`
 *    stands in for `docker exec <db> sqlite3`): a table keyed by `(workspace_id, item_id)` with more rows under one
 *    workspace of hundreds of rows still locates every row a persona live-owns, captures one of them
 *    complete, and gives the write bracket its third-tenant peer row. A stranger's rows never become one.
 *  - Fork re-auth (two real 127.0.0.1 servers, the production service composition, broker, persona auth manager and
 *    vault): a session that expires inside a lab fork is replaced by a login on that fork alone. The live target is
 *    sent nothing, the live credential and jar keep their bytes, and a denial stays a denial after the re-login.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { composeExecutionServices } from '../src/server/app/compose/compose-app.ts'
import { forkLoginEgress, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { FORK_LOGIN_LATCHED_EVENT } from '../src/server/boundary/transport/broker-fork-session.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  createContractScope,
  withContractScope,
  type ContractId,
} from '../src/server/core/contracts/index.ts'
import { compositeRowPk } from '../src/server/core/ids/custody-ids.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { discoverPeerRow } from '../src/server/verify/coding-prove/prove-db-bracket-peer.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
const LIVE_ROUND = {
  fork: newSharedRoundForkLedger(),
  clock: new ProveRoundClock(liveHostRuntime),
}

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const dir = mkdtempSync(join(tmpdir(), 'kovo-cf11-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const signal = () => AbortSignal.timeout(4_000)

// ===== 1. Composite-key peer rows on a table wider than the whole-scope row ceiling =====

const PLANE: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
  { handle: 'carol', tenant: 'tenant_c', identities: ['carol'] },
]
const USER_ID = { alice: 101, bob: 102, carol: 103, stranger: 104 } as const
const PEER_ROWS = 612
const itemKey = (id: number): string =>
  compositeRowPk([
    ['workspace_id', '1'],
    ['item_id', String(id)],
  ])

let seq = 0
/** Workspace 1 holds bob's item 1 and `PEER_ROWS` items of `peer` (ids from 1001). */
function seedItems(peer: 'carol' | 'stranger'): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE items (workspace_id INTEGER NOT NULL, item_id INTEGER NOT NULL,
      owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL, PRIMARY KEY (workspace_id, item_id));
    INSERT INTO users VALUES (101, 'alice'), (102, 'bob'), (103, 'carol'), (104, 'stranger');
    INSERT INTO items VALUES (1, 1, ${USER_ID.bob}, 'bob plan'), (2, 1, ${USER_ID.alice}, 'alice plan');
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${PEER_ROWS})
      INSERT INTO items SELECT 1, 1000 + i, ${USER_ID[peer]}, 'peer ' || i FROM n;
  `)
  db.close()
  return file
}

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

function labPort(file: string) {
  const port = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  if (port.kind !== 'bound') throw new Error('the lab database did not bind')
  return port
}

/** The peer row the bracket of alice's write to bob's item 1 finds before it opens. */
function peerRowFor(file: string) {
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    dbSnapshots: labPort(file),
    runId: 'run-cf11',
    targetOrigin: 'http://127.0.0.1:9',
    onCounter: (name: string) => void counters.push(name),
    send: () => Promise.reject(new Error('peer discovery sends no request')),
    personas: attestedPersonas(
      PLANE.map(p => ({
        ...{ id: p.handle, tenant: p.tenant!, role: 'member', authenticated: true },
        routingHeaders: {},
      })),
    ),
  })
  const target = {
    ...{ table: 'items', pk: itemKey(1) },
    owner: { principal: 'bob', tenant: 'tenant_b' },
  }
  const scope = {
    ...{ targets: [target], ownership: { personas: PLANE } },
    plant: { kind: 'by_tables' } as const,
  }
  const found = discoverPeerRow(
    core,
    LIVE_ROUND,
    { target, slot: 'target' },
    scope,
    'alice',
    signal(),
  )
  return found.then(row => ({ row, counters }))
}

describe('composite-key peer rows past the whole-scope row ceiling', () => {
  it('locates every row a persona live-owns, however many share its first key column', async () => {
    const port = labPort(seedItems('carol'))
    const at = { table: 'items', owner: 'carol', plant: { kind: 'by_tables' } as const }
    const out = await port.locateOwnedRows(at, { personas: PLANE }, signal())
    assert.equal(out.kind, 'complete', JSON.stringify(out))
    if (out.kind !== 'complete') return
    const expected = Array.from({ length: PEER_ROWS }, (_, i) => itemKey(1001 + i))
    assert.deepEqual([...out.pks].sort(), expected.sort())
  })

  it('captures every one of them as a claim: complete, live-owned, never a sibling workspace row', async () => {
    const port = labPort(seedItems('carol'))
    const owner = { principal: 'carol', tenant: 'tenant_c' }
    const ids = Array.from({ length: PEER_ROWS }, (_, i) => 1001 + i)
    const claims = ids.map(id => ({ table: 'items', pk: itemKey(id), owner }))
    const { capture } = await port.capture(claims, { personas: PLANE }, signal())
    assert.equal(capture.kind, 'complete', JSON.stringify(capture).slice(0, 200))
    if (capture.kind !== 'complete') return
    assert.equal(capture.rows.length, PEER_ROWS)
    assert.ok(capture.rows.every(r => r.presence === 'present' && r.owner.kind === 'owned'))
  })

  it("resolves the bracket's third-tenant peer row", async () => {
    const { row, counters } = await peerRowFor(seedItems('carol'))
    assert.deepEqual(row, {
      ...{ table: 'items', pk: itemKey(1001) },
      owner: { principal: 'carol', tenant: 'tenant_c' },
    })
    assert.ok(counters.includes('coding_prove.db_row_bracket.peer_row_discovery.found'))
  })

  it("clean twin: a stranger's rows give the bracket no peer", async () => {
    const { row, counters } = await peerRowFor(seedItems('stranger'))
    assert.equal(row, null)
    assert.ok(counters.includes('coding_prove.db_row_bracket.peer_row_discovery.no_live_owned_row'))
  })
})

// ===== 2. A session expiring inside a lab fork =====

const PASSWORD = 'Member-Login-Pass-2026'
const EMAIL = { alice: 'alice@cf11.example', bob: 'bob@cf11.example' } as const
type Handle = keyof typeof EMAIL
const HANDLES = Object.keys(EMAIL) as Handle[]

interface Seen {
  readonly line: string
  readonly host: string
  readonly sid: string | null
}

/** One copy of the app: cookie sessions, a JSON login, and one owner-only note per member. */
async function startCopy(t: Pick<TestContext, 'after'>, name: 'live' | 'fork') {
  const sessions = new Map<string, Handle>()
  const seen: Seen[] = []
  const writes: string[] = []
  const state = { loginDown: false }
  const { origin } = await listenDisposable(t, (req, res) => {
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? null
    seen.push({ line: `${req.method} ${req.url}`, host: req.headers.host ?? '', sid })
    const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (req.url === '/api/login') {
        if (state.loginDown) return send(503, { error: 'unavailable' })
        const { email, password } = JSON.parse(raw) as { email: string; password: string }
        const who = HANDLES.find(h => EMAIL[h] === email)
        if (who === undefined || password !== PASSWORD) return send(401, { error: 'bad login' })
        const minted = `${name}-${who}-${randomBytes(12).toString('hex')}`
        sessions.set(minted, who)
        return send(200, { ok: true }, { 'set-cookie': `sid=${minted}; Path=/; HttpOnly` })
      }
      const who = sid === null ? undefined : sessions.get(sid)
      if (who === undefined) return send(401, { error: 'unauthorized' })
      const note = /^\/api\/notes\/(\w+)$/.exec(req.url ?? '')?.[1]
      if (note === undefined) return send(200, { me: who })
      if (note !== who) return send(403, { error: 'forbidden' })
      if (req.method !== 'GET') writes.push(`${who}:${raw}`)
      return send(200, { note: who }, { 'set-cookie': `seen=${name}; Path=/` })
    })
  })
  return { origin, sessions, seen, writes, state }
}

/** The production service composition over a live copy and a fork that cloned its sessions (`S_0`). */
async function forkedRun(t: Pick<TestContext, 'after'>) {
  const live = await startCopy(t, 'live')
  const store = openPrimedStore(mkdtempSync(join(dir, 'store-')))
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'CF-11', seeds: [live.origin] },
  })
  const personaIds = HANDLES.map(
    handle =>
      createProjectPersona(store, {
        ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'member' },
        ...{ originAllowlist: [live.origin], authKind: 'login', secret: PASSWORD },
        loginConfig: {
          ...{ adapter: 'json', loginUrl: `${live.origin}/api/login`, email: EMAIL[handle] },
          verifyPath: '/api/me',
        },
        canaryMarkers: [],
      }).id,
  )
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'fork sessions' },
    ...{ capabilityTier: 3, approvedPersonaIds: personaIds, budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 1_000, workerConcurrency: 1, workerMaxTurns: 1 },
  })
  const personaAuth = new PersonaAuthManager()
  t.after(() => personaAuth.stopAll())
  await personaAuth.startRunRefreshers(store, runId, projectId, personaIds)
  const canaryBroker = new CanaryBroker({ storage: store })
  const runtime = {
    ...{ isDisposed: false, canaryBroker },
    hasCanaryBroker: () => true,
    attachCanaryBroker: () => undefined,
  }
  const { broker } = composeExecutionServices(
    ...([store, runtime, { personaAuth }] as const),
    ({ storage }) => new SealedRunBroker({ storage }),
  )
  t.after(async () => {
    broker.disposeRun(runId)
    await broker.closeTransport()
  })
  const personas = resolveRunPersonas(store, projectId, personaIds)
  const grant: Grant = {
    ...{ origin: live.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000, personas },
    canRead: o => o === live.origin,
    audit: () => undefined,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  const fork = await startCopy(t, 'fork')
  for (const [sid, who] of live.sessions) fork.sessions.set(sid, who)
  const dial: RuntimeForkDial = {
    ...{
      forkId: 'fork-1',
      loopbackOrigin: fork.origin,
      canonicalOrigin: live.origin,
      s0Epoch: null,
      templateId: null,
    },
  }
  const send = (
    persona: Handle,
    method: 'GET' | 'POST',
    pathAndQuery: string,
    extras: Partial<Omit<BrokerHttpRequest, 'egress'>> = {},
  ) =>
    broker.executeHttp(
      {
        ...{ origin: live.origin, persona, runId, assignmentId: 'a1', method, pathAndQuery },
        ...{ hopCustody: 'host_choreography' as const, session: 'jar-r1' },
        egress: { plane: 'script_http', roundId: null },
        ...(method === 'POST'
          ? { body: '{"text":"x"}', headers: { 'content-type': 'application/json' } }
          : {}),
        ...extras,
      },
      grant,
      signal(),
    )
  const liveSid = (who: Handle): string =>
    [...live.sessions].find(([, owner]) => owner === who)?.[0] ?? assert.fail('no live session')
  /** Every byte the live run holds of `who`'s credential: the vault file and the pooled session. */
  const custody = (who: Handle) => ({
    file: readFileSync(personas.get(who)!.sessionPath!, 'utf8'),
    pooled: personaAuth.sessions.session(who, runId)?.value,
  })
  const events = (kind: string) => store.eventsAfter(runId, 0, 10_000).filter(e => e.kind === kind)
  live.seen.length = 0
  return { live, fork, dial, send, liveSid, custody, events }
}

const loginsOf = (seen: readonly Seen[]) => seen.filter(s => s.line === 'POST /api/login').length

describe('a session that expires inside a lab fork', () => {
  /** The `sid`s of the host's identity baseline (`broker-identity-baseline.ts`): each persona, a visitor, and again. */
  const identityReads = (liveSid: (who: 'alice' | 'bob') => string | null) => {
    const round = [liveSid('alice'), liveSid('bob'), null]
    return [...round, ...round]
  }

  it('re-logs in on the fork alone and leaves the live session byte-identical', async t => {
    const { live, fork, dial, send, liveSid, custody } = await forkedRun(t)
    const [sid, before] = [liveSid('alice'), custody('alice')]

    // The clone's copy of the live session rides until the fork itself ends it.
    assert.equal((await send('alice', 'GET', '/api/notes/alice', { forkDial: dial })).status, 200)
    assert.deepEqual([loginsOf(fork.seen), fork.seen.at(-1)?.sid], [0, sid])
    fork.sessions.clear()

    const read = await send('alice', 'GET', '/api/notes/alice', { forkDial: dial })
    assert.equal(read.status, 200, read.body)
    const written = await send('alice', 'POST', '/api/notes/alice', { forkDial: dial })
    assert.equal(written.status, 200, written.body)
    assert.equal(loginsOf(fork.seen), 1, 'the fork login serves every later hop of that fork')
    assert.match(fork.seen.at(-1)?.sid ?? '', /^fork-alice-/)
    assert.equal(fork.writes.length, 1)
    // The login keeps the canonical authority, as every fork hop does.
    assert.ok(fork.seen.every(s => s.host === new URL(live.origin).host))

    assert.equal(live.seen.length, 0, 'the live target was sent nothing at all')
    assert.deepEqual(live.writes, [])
    assert.deepEqual(custody('alice'), before)

    // The same round's live hop: the live credential, no re-login, and no cookie the fork issued. Before the run's first
    // persona hop on the live target the host reads the verify page as every caller, twice.
    const back = await send('alice', 'GET', '/api/notes/alice')
    assert.equal(back.status, 200, back.body)
    assert.deepEqual(
      live.seen.map(s => [s.line, s.sid]),
      [...identityReads(liveSid).map(s => ['GET /api/me', s]), ['GET /api/notes/alice', sid]],
    )
  })

  it('keeps a cookie the fork set out of the live jar of the same round', async t => {
    const { live, dial, send } = await forkedRun(t)
    await send('alice', 'GET', '/api/notes/alice', { forkDial: dial })
    assert.equal(live.seen.length, 0)
    const inFork = await send('alice', 'GET', '/api/me', { forkDial: dial })
    assert.match(JSON.stringify(inFork.wireCredentialProvenance), /seen/)
    const onLive = await send('alice', 'GET', '/api/me')
    assert.doesNotMatch(JSON.stringify(onLive.wireCredentialProvenance), /seen/)
  })

  it('gives each fork its own login', async t => {
    const { fork, dial, send, live } = await forkedRun(t)
    fork.sessions.clear()
    await send('alice', 'GET', '/api/me', { forkDial: dial })
    await send('alice', 'GET', '/api/me', { forkDial: { ...dial, forkId: 'fork-2' } })
    assert.equal(loginsOf(fork.seen), 2)
    assert.equal(live.seen.length, 0)
  })

  it("clean twin: a denial stays a denial after the fork re-login, and the owner's note is unwritten", async t => {
    const { live, fork, dial, send } = await forkedRun(t)
    fork.sessions.clear()
    const denied = await send('alice', 'POST', '/api/notes/bob', { forkDial: dial })
    assert.equal(denied.status, 403, denied.body)
    assert.equal(denied.evidenceInvalid, undefined, 'a denial on the fork login is real evidence')
    assert.deepEqual([fork.writes, live.writes, live.seen], [[], [], []])
  })

  it('clean twin: a fork login that fails is no evidence, and never falls back to the live target', async t => {
    const { live, fork, dial, send, liveSid, custody, events } = await forkedRun(t)
    const [sid, before] = [liveSid('alice'), custody('alice')]
    fork.sessions.clear()
    fork.state.loginDown = true
    const dead = await send('alice', 'GET', '/api/notes/bob', { forkDial: dial })
    assert.equal(dead.status, 401)
    assert.equal(dead.evidenceInvalid, 'stale_generation', 'a dead session denies nobody')
    assert.equal(events('broker.fork_session.relogin_failed').length, 1)
    assert.deepEqual([live.seen, custody('alice')], [[], before])
    // The live account is not fenced by its fork's failure.
    assert.equal((await send('alice', 'GET', '/api/me')).status, 200)
    assert.deepEqual(
      live.seen.map(s => s.sid),
      [...identityReads(liveSid), sid],
    )
  })

  describe('a sibling fork of an `S_0` whose clones hold no session', () => {
    /** Fork 1 bounced and healed; `sibling` reaches the same `S_0` as a fork nothing was sent to yet. */
    async function learned(t: TestContext) {
      const run = await forkedRun(t)
      const s0 = { ...run.dial, s0Epoch: 's0-a' }
      run.fork.sessions.clear()
      assert.equal((await run.send('alice', 'GET', '/api/me', { forkDial: s0 })).status, 200)
      assert.equal(run.events(FORK_LOGIN_LATCHED_EVENT).length, 1)
      run.fork.seen.length = 0
      return { ...run, sibling: { ...s0, forkId: 'fork-2' } }
    }
    const lines = (seen: readonly Seen[]) => seen.map(s => s.line)
    /** A cookie login, then its `verifyPath` read as an anonymous visitor and with the new cookie. */
    const signIn = ['POST /api/login', 'GET /api/me', 'GET /api/me']

    it('signs in before its first hop, on that fork alone', async t => {
      const { live, fork, send, sibling, events } = await learned(t)
      const read = await send('alice', 'GET', '/api/notes/alice', { forkDial: sibling })
      assert.equal(read.status, 200, read.body)
      assert.deepEqual(lines(fork.seen), [...signIn, 'GET /api/notes/alice'])
      const denied = await send('alice', 'POST', '/api/notes/bob', { forkDial: sibling })
      assert.equal(denied.status, 403, 'the upfront login is still only alice')
      assert.equal(events(FORK_LOGIN_LATCHED_EVENT).length, 1)
      assert.equal(live.seen.length, 0)
    })

    it('says nothing about another persona, another `S_0` or an unattested one', async t => {
      const { fork, send, sibling } = await learned(t)
      await send('bob', 'GET', '/api/me', { forkDial: sibling })
      for (const [forkId, s0Epoch] of [
        ['fork-3', 's0-b'],
        ['fork-4', null],
      ] as const)
        await send('alice', 'GET', '/api/me', { forkDial: { ...sibling, forkId, s0Epoch } })
      const bounceThenHeal = ['GET /api/me', ...signIn, 'GET /api/me']
      assert.deepEqual(lines(fork.seen), [bounceThenHeal, bounceThenHeal, bounceThenHeal].flat())
    })

    for (const flag of [{ disableAutoReauth: true }, { allowSessionDestructive: true }] as const)
      it(`never heals a revocation probe (${Object.keys(flag)[0]})`, async t => {
        const { fork, send, sibling, liveSid } = await learned(t)
        const probe = await send('alice', 'GET', '/api/me', { forkDial: sibling, ...flag })
        assert.equal(fork.seen[0]?.line, 'GET /api/me', 'no login precedes the probe')
        assert.equal(fork.seen[0]?.sid, liveSid('alice'), 'it rides the credential under test')
        if ('disableAutoReauth' in flag) {
          assert.equal(probe.status, 401)
          assert.equal(loginsOf(fork.seen), 0)
        }
      })

    it('rides the shared session again when its login fails, and forgets the latch', async t => {
      const { live, fork, send, sibling } = await learned(t)
      const id = 'boundary.auth.fork_login_bounce_unhealed' as ContractId
      const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [id] })
      fork.state.loginDown = true
      const dead = await withContractScope(scope, () =>
        send('alice', 'GET', '/api/me', { forkDial: sibling }),
      )
      assert.equal(dead.status, 401, 'the hop is sent, never refused as an unminted session')
      assert.equal(dead.evidenceInvalid, 'stale_generation')
      assert.deepEqual([...new Set(scope.trips().map(t => t.first.id))], [id])
      scope.assertClean()
      fork.state.loginDown = false
      fork.seen.length = 0
      await send('alice', 'GET', '/api/me', { forkDial: { ...sibling, forkId: 'fork-5' } })
      assert.equal(fork.seen[0]?.line, 'GET /api/me')
      assert.equal(live.seen.length, 0)
    })
  })

  it('control: a session that expires on the live target still re-logs in there, never on the fork', async t => {
    const { live, fork, send } = await forkedRun(t)
    live.sessions.clear()
    assert.equal((await send('alice', 'GET', '/api/me')).status, 200)
    assert.ok(loginsOf(live.seen) >= 1)
    assert.deepEqual(fork.seen, [])
  })

  it('refuses a login request to any origin the fork does not serve, before a byte is sent', async t => {
    const [live, fork, other] = await Promise.all([
      startCopy(t, 'live'),
      startCopy(t, 'fork'),
      startCopy(t, 'live'),
    ])
    const dial = {
      forkId: 'f',
      loopbackOrigin: fork.origin,
      canonicalOrigin: live.origin,
      s0Epoch: null,
      templateId: null,
    }
    const egress = forkLoginEgress(defaultEgressBoundary, dial)
    await assert.rejects(egress.fetch(`${other.origin}/api/me`), { code: 'ORIGIN_REFUSED' })
    assert.equal((await egress.fetch(`${live.origin}/api/me`)).status, 401)
    assert.deepEqual([live.seen.length, other.seen.length, fork.seen.length], [0, 0, 1])
  })
})
