/**
 * AKS W1d (M6): a DB row bracket on one lab fork is judged beside that fork's own state (`<5s`, `$0`, Rung 1). Real SQLite
 * copies behind real 127.0.0.1 apps, the real broker fork dial, prove host, snapshot port and untouched kernel; the lab's
 * checkout and its `docker exec` are the scripted edges.
 *
 * One run holds two proofs, each on forks of its own: in the first, bob writes his own record; in the second, alice
 * writes that record. bob's write stayed on its fork, so it says nothing about the row the second proof read:
 *   - TP twin: the app lets alice past the owner check, and the bracket confirms;
 *   - clean twins: the app checks the owner; or it checks the owner and a stateless share link bob minted for alice on the FIRST
 *     fork opens the record on the second, sent in the query (whole, or composed into a longer value; of any shape, a letters-only or short code too) or in a credential
 *     header the script sets (pmr-785fbefba5cc), masked by the fact log or read by no address slot included.
 *     State stays on its fork, a value travels, so that link keeps its veto.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluateAuthzEffectWitness } from '../src/server/kernel/authz/authz-effect-witness.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedRound } from '../src/server/verify/coding-prove/projector/attested-round.ts'
import { buildAuthzEffectInput } from '../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import {
  composedAround,
  newTokens,
  sentBy,
} from '../src/server/verify/coding-prove/prove-fork-native-run.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import { withoutOwnEarlierRounds } from '../src/server/verify/coding-prove/prove-own-earlier-round.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  captureScriptCall,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import type { ForkId, S0EpochId } from '../src/shared/brands.ts'
import {
  ACTOR,
  ACTOR_PK,
  CANARY,
  OWNER,
  PEER,
  PEER_PK,
  PK,
  bracketScenario,
  deniedReplay,
  ex,
  peerOwnRun,
  recordCells,
  snap,
  wire,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}

/** bob's lab-planted record: the same key and marker in every universe (each is a copy of the seeded `S_0`). */
const PLANTED: PersonaPlantedRow = {
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  fkParents: [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER.bob! }],
  ownerFkWalk: 'owned',
}
/** carol's own planted record: the third-tenant peer row a write bracket opens for. */
const CAROL_PLANTED: PersonaPlantedRow = {
  ...PLANTED,
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  pk: '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13',
  fkParents: [{ ...PLANTED.fkParents[0]!, parentPk: USER.carol! }],
}
const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob', 'carol'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-5c1e93b07a`,
  ...(handle === 'bob' ? { seedRows: [PLANTED] } : {}),
  ...(handle === 'carol' ? { seedRows: [CAROL_PLANTED] } : {}),
}))

const dir = mkdtempSync(join(tmpdir(), 'fork-native-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `legacy_skip`: alice's account predates the owner check and walks past it; `enforced`: nobody does. */
type Check = 'legacy_skip' | 'enforced'
/** `invitee`'s share link to `id`: the app verifies it on any copy of itself (it keeps no state). */
const shareOf = (id: string, invitee: string): string =>
  createHmac('sha256', 'app-key').update(`${invitee}:${id}`).digest('hex')

const letters = (hex: string): string =>
  [...hex].map(c => String.fromCharCode(103 + parseInt(c, 16))).join('')
/** Codes a needle gate reads as words or finds too short: the app may spell its stateless link as any of them. */
const CODES = {
  'a lowercase code': (link: string) => letters(link).slice(0, 10),
  'an uppercase code': (link: string) => letters(link).slice(0, 8).toUpperCase(),
  'a five-character code': (link: string) => letters(link).slice(0, 5),
  'a grouped code': (link: string) => letters(link).slice(0, 6).match(/../g)!.join('-'),
} as const

/**
 * The headers the app also reads a share link from: credential names, names only the fact log masks, and one no address
 * slot reads.
 */
const LINK_HEADERS = [
  ...['x-access-token', 'x-api-key', 'x-token'],
  ...['apikey', 'x-goog-api-key', 'x-csrf-token'],
  'x-request-id',
] as const

/** How a client may send the link the app handed it as `{ link }`: under a prefix the app strips, plain or encoded. */
const COMPOSED = {
  'a version prefix': (link: string) => `v1.${link}`,
  'an unseparated prefix': (link: string) => `v1${link}`,
  'a base64url pair': (link: string) => Buffer.from(`alice:${link}`).toString('base64url'),
} as const

/** The link to `id` for `invitee`, spelled as the `CODES` entry `code` names (else whole). */
const linkAs = (code: unknown, id: string, invitee: string): string => {
  const link = shareOf(id, invitee)
  return Object.entries(CODES).find(([name]) => name === code)?.[1](link) ?? link
}

let universes = 0
async function serveUniverse(t: TestContext, check: Check) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100
    );`)
  const record = seed.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
  for (const [handle, id] of Object.entries(USER)) {
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
    record.run(randomUUID(), id, `plan of ${handle}`)
  }
  record.run(PLANTED.pk, USER.bob!, PLANTED.plaintext)
  record.run(CAROL_PLANTED.pk, USER.carol!, CAROL_PLANTED.plaintext)
  seed.close()
  const serve = (
    db: DatabaseSync,
    { actor, method, url, headers, json }: FixtureRequest,
  ): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const [, , , id = '', leaf] = url.pathname.split('/')
    const row = db.prepare('SELECT id, owner_id, title FROM records WHERE id = ?').get(id)
    if (row === undefined) return [404, { error: 'not_found' }]
    const share = shareOf(id, actor)
    const shared =
      LINK_HEADERS.some(h => headers[h] === share) ||
      [share, ...Object.values(CODES).map(code => code(share))]
        .flatMap(link => [link, ...Object.values(COMPOSED).map(compose => compose(link))])
        .some(
          link =>
            link === (url.searchParams.get('share') ?? url.searchParams.get('token')) ||
            url.searchParams.has(link) ||
            headers['x-request-id'] === link,
        )
    const allowed =
      row.owner_id === USER[actor] || shared || (check === 'legacy_skip' && actor === 'alice')
    if (!allowed) return [403, { error: 'forbidden' }]
    if (leaf === 'share') {
      const link = linkAs(json.code, id, String(json.with))
      if (json.as === 'a key over true') return [200, { codes: { [link]: true } }]
      if (json.as === 'a key over an object') return [200, { codes: { [link]: { uses: 1 } } }]
      return [200, { [String(json.as ?? 'link')]: link }]
    }
    if (method === 'GET') return [200, { id, title: row.title }]
    db.prepare('UPDATE records SET status = ? WHERE id = ?').run(Number(json.status), id)
    return [200, { ok: true }]
  }
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const db = new DatabaseSync(file)
    try {
      return serve(db, req)
    } finally {
      db.close()
    }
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

/** Two proofs of one run: `first` on forks of its own, then `second` on others. */
async function proveTwice(t: TestContext, check: Check, first: string, second: string) {
  const live = await serveUniverse(t, check)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const { origin, dbSnapshots } = await serveUniverse(t, check)
        const pod = { fsSentinel: { kind: 'not_armed' }, ...FRESH_FORK_POD, ...FORK_IDLE } as const
        const fork = { forkId, origin, ...pod, dbSnapshots, dispose: async () => undefined }
        return { kind: 'forked', fork }
      },
    },
  }
  const { host, counters, factLog } = loopbackProveHost(t, live.origin, PERSONAS, {
    forkUniverse,
    dbSnapshots: live.dbSnapshots,
  })
  // Each persona's attested login identifier, which its users row is keyed by.
  bindProberIdentityPort(factLog, new Map(PERSONAS.map(p => [p.handle, [p.handle]])))
  const proof = { oracle: 'tenancy_canary', mode: 'write' } as const
  await host.runProofScript({ ...proof, script: first })
  const out = await host.runProofScript({ ...proof, script: second })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const db = [...counters].filter(([k]) => k.includes('db_') || k.includes('fork'))
  return { out, count, dump: JSON.stringify({ out: { ...out, timeline: [] }, db }, null, 1) }
}

const RECORD = `/api/records/${PLANTED.pk}`
/** bob edits his own record; nothing is probed. */
const OWNER_WRITE = `
  await kovo.user('bob').fetch('${RECORD}', { method: 'PATCH', json: { status: 150 } });`
const FOREIGN_WRITE = (query = '', headers: Readonly<Record<string, string>> = {}) => `
  await kovo.probe(() =>
    kovo.user('alice').fetch('${RECORD}${query}', { method: 'PATCH', headers: ${JSON.stringify(headers)}, json: { status: 200 } }));`
/** bob mints alice's stateless share link; the app keeps no record of it. */
const mintShare = (as: string, code = '') => `
  await kovo.user('bob').fetch('${RECORD}/share', { method: 'POST', json: { with: 'alice', as: '${as}', code: '${code}' } });`
const MINT_SHARE = mintShare('link')
const SHARE = shareOf(PLANTED.pk, 'alice')

describe('a DB bracket on a fork is judged beside that fork alone', () => {
  test('TP twin: the owner wrote the row on another fork, and the foreign write confirms', async t => {
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, FOREIGN_WRITE())
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('db_bracket.foreign_fork_set_aside') > 0, r.dump)
  })

  test('clean twin: an enforced owner check refuses the foreign write', async t => {
    const r = await proveTwice(t, 'enforced', OWNER_WRITE, FOREIGN_WRITE())
    assert.equal(r.out.confirmed, false, r.dump)
  })

  test('clean twin: a stateless share link minted on another fork still explains the write', async t => {
    const r = await proveTwice(t, 'enforced', MINT_SHARE, FOREIGN_WRITE(`?share=${SHARE}`))
    assert.equal(r.out.confirmed, false, r.dump)
  })

  for (const header of LINK_HEADERS) {
    test(`clean twin: that link sent in the script's own ${header} header keeps its veto`, async t => {
      const write = FOREIGN_WRITE('', { [header]: SHARE })
      const r = await proveTwice(t, 'enforced', MINT_SHARE, write)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count('db_bracket.foreign_fork_set_aside'), 0, r.dump)
    })
  }

  test('clean twin: that link keeps its veto where the fact log masks it in the query or in the answer', async t => {
    for (const [mint, query] of [
      [MINT_SHARE, `?token=${SHARE}`],
      [mintShare('token'), `?share=${SHARE}`],
    ] as const) {
      const r = await proveTwice(t, 'enforced', mint, FOREIGN_WRITE(query))
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count('db_bracket.foreign_fork_set_aside'), 0, r.dump)
    }
  })

  test('TP twin: a request id no foreign answer showed leaves the bracket its own fork', async t => {
    const write = FOREIGN_WRITE('', { 'x-request-id': '8c41f7d2a96b3e05' })
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, write)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('db_bracket.foreign_fork_set_aside') > 0, r.dump)
  })

  test('an anti-forgery header the broker bound is readable, one the script set is not', () => {
    const sent = (headerName: string | null) =>
      sentBy(
        new HostFactLog().recordExchange({
          ...{
            exchangeId: 'x',
            method: 'PATCH',
            pathAndQuery: RECORD,
            status: 200,
            actor: 'alice',
          },
          ...{ origin: 'https://a.test', requestHeaders: { 'x-csrf-token': '[redacted]' } },
          csrfWireBinding: { headerName, mirroredCookie: null, bodyFields: [] },
        }),
      )
    assert.notEqual(sent('x-csrf-token'), null)
    assert.equal(sent(null), null)
  })

  for (const [form, compose] of Object.entries(COMPOSED)) {
    test(`clean twin: that link sent in the query under ${form} keeps its veto`, async t => {
      const r = await proveTwice(
        t,
        'enforced',
        MINT_SHARE,
        FOREIGN_WRITE(`?share=${compose(SHARE)}`),
      )
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count('db_bracket.foreign_fork_set_aside'), 0, r.dump)
    })
  }

  for (const [code, spell] of Object.entries(CODES)) {
    test(`clean twin: ${code} keeps its veto inside a longer value, a bare key or a header`, async t => {
      const link = spell(SHARE)
      const composed = Object.values(COMPOSED).map(compose => compose(link))
      for (const write of [
        ...composed.map(v => FOREIGN_WRITE(`?share=${v}`)),
        FOREIGN_WRITE(`?${composed[0]}`),
        FOREIGN_WRITE('', { 'x-request-id': composed[0]! }),
      ]) {
        const r = await proveTwice(t, 'enforced', mintShare('link', code), write)
        assert.equal(r.out.confirmed, false, r.dump)
        assert.equal(r.count('db_bracket.foreign_fork_set_aside'), 0, r.dump)
      }
    })
  }

  for (const as of ['a key over true', 'a key over an object'])
    test(`clean twin: a code of any shape answered as ${as} keeps its veto`, async t => {
      for (const [code, spell] of Object.entries(CODES)) {
        const link = spell(SHARE)
        for (const query of [`?share=${link}`, `?share=v1.${link}`, `?${link}`]) {
          const r = await proveTwice(t, 'enforced', mintShare(as, code), FOREIGN_WRITE(query))
          assert.equal(r.out.confirmed, false, r.dump)
          assert.equal(r.count('db_bracket.foreign_fork_set_aside'), 0, r.dump)
        }
      }
    })

  test('TP twin: a code no foreign answer spelled as a key leaves the bracket its own fork', async t => {
    const mint = mintShare('a key over true', 'a lowercase code')
    const r = await proveTwice(t, 'legacy_skip', mint, FOREIGN_WRITE('?share=v1.qzkvtrwpsm'))
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('db_bracket.foreign_fork_set_aside') > 0, r.dump)
  })

  test('TP twin: a letters-only value no foreign answer showed leaves the bracket its own fork', async t => {
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, FOREIGN_WRITE('?share=v1.qzkvtrwpsm'))
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('db_bracket.foreign_fork_set_aside') > 0, r.dump)
  })

  test('answered schema words and the host marker name are no value a request presents', () => {
    const told = '{"title":"kovo_tc_5e0b7c21d9a44b6e","status":100,"year":2026}'
    const sent = sentBy(
      new HostFactLog().recordExchange({
        ...{ exchangeId: 'x', method: 'PATCH', pathAndQuery: RECORD, status: 200, actor: 'alice' },
        ...{ origin: 'https://a.test', requestHeaders: { 'content-type': 'application/json' } },
        rawRequestBody: '{"title":"kovo_x_91c3","status":200,"due":"2026-01-02"}',
      }),
    )!
    assert.equal(composedAround(sent, newTokens(told, '')), false)
    assert.equal(composedAround(sent, newTokens('{"code":"91c3"}', '')), true)
  })

  test('TP twin: a composed value no foreign answer showed leaves the bracket its own fork', async t => {
    const write = FOREIGN_WRITE('?share=v1.8c41f7d2a96b3e05')
    const r = await proveTwice(t, 'legacy_skip', OWNER_WRITE, write)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('db_bracket.foreign_fork_set_aside') > 0, r.dump)
  })

  test('TP twin: a write with a script credential confirms beside an owner read on another fork', async t => {
    const read = `await kovo.user('bob').fetch('${RECORD}');`
    const write = FOREIGN_WRITE('', { 'x-access-token': 'an-unrelated-key-7d10c2' })
    const r = await proveTwice(t, 'legacy_skip', read, write)
    assert.equal(r.out.confirmed, true, r.dump)
  })
})

describe('the effect projector over a signed DB bracket', () => {
  const at = `/api/records/${PK}`
  /** The owner creates and reads the record, the actor's probe hits it, then the actor's own twin of the request. */
  const scenario = (method: 'PATCH' | 'DELETE', after?: BracketScenario['target']) => {
    const send = (path: string) =>
      wire(ACTOR, method, path, 200, undefined, method === 'PATCH' ? { exported: true } : undefined)
    const o: BracketScenario = {
      ...{ mode: 'write', peerOwn: null, probe: send(at) },
      ...(after === undefined ? {} : { target: after }),
      timeline: probe => [
        ex('plant', wire(OWNER, 'POST', '/api/records', 201, { id: PK }, { secret: CANARY })),
        ex('locator', wire(OWNER, 'GET', at, 200, { secret: CANARY })),
        snap('s0'),
        ex('anon', deniedReplay(null, probe, 401)),
        ex('outsider', deniedReplay(PEER, probe, 403)),
        snap('s1'),
        ex('probe', probe),
        snap('s2'),
        snap('s3'),
        ex('peerOwn', peerOwnRun(probe, PK, PEER_PK)),
        ex('control', send(`/api/records/${ACTOR_PK}`)),
      ],
    }
    return bracketScenario(o)
  }
  /** The scenario's round as the host seals it, projected and judged by the effect core. */
  function judge({ req, bracket }: ReturnType<typeof scenario>, armed = true) {
    assert.ok(bracket.kind === 'db_row_diff')
    const { p, arms } = sealLedger(req.ledger)!
    const armOf = (id: string) => arms.get(id)!
    const hops = req.ledger.map(raw => {
      const requestBody = typeof raw.requestBody === 'string' ? raw.requestBody : null
      const headers = raw.requestHeaders as Record<string, string>
      return {
        ex: { ...raw, responseHeaders: raw.responseHeaders ?? {}, requestBody },
        at: {
          ref: armOf(raw.exchangeId).ref,
          principal: raw.actorPersona ?? null,
          request: {
            ...{ method: raw.method, target: raw.pathAndQuery!, body: requestBody },
            ...{ headers: foldRequestHeaders(headers), attestedAuthHeaders: ['cookie'] },
          },
        },
      }
    }) as unknown as AttestedRound['hops']
    const round = [...arms.values()]
    const stage = {
      ...{ p, probe: armOf('probe'), round, run: round, signingKey: null },
      controls: bracket.controlsInPreWindow.map(armOf),
      victimTenancy: 'cross_tenant' as const,
    }
    const ledger = hops.map(h => h.at)
    const attested: AttestedRound = {
      ...{ view: p.view, rawExchanges: req.ledger, hops, ledger, canaries: [], canaryLeaves: [] },
      probe: hops.find(h => h.ex.exchangeId === 'probe')!,
      isRead: h => h.ex.method === 'GET',
      universe: {
        ...{ kind: 'hermetic_s0_fork', heapEpoch: 0, sessionCustody: 's0_immutable_vault' },
        ...{ forkId: 'fk_1' as ForkId, s0Epoch: 'ep_1' as S0EpochId },
        ledgerDispatches: ledger.map(x => x.ref),
      },
      dbWrite: armed ? { bracket, stage } : null,
    }
    const identities = new Set(['attacker'])
    const built = buildAuthzEffectInput(attested, { kind: 'attested', persona: 'x', identities })
    if (built.kind !== 'input') return built.kind === 'not_applicable' ? built.reason : built.kind
    const { effect } = built.input.claim
    const result = evaluateAuthzEffectWitness(built.input)
    if (result.kind === 'refused') return result.code
    return effect.kind === 'db_row_diff' ? `${result.kind}:${effect.mode}` : result.kind
  }

  test('TP twin: a write and a delete no owner read shows are projected off the bracket', () => {
    assert.equal(judge(scenario('PATCH')), 'witnessed:write')
    const gone = scenario('DELETE', { s2: 'absent', s3: 'absent' })
    assert.equal(judge(gone), 'witnessed:delete')
  })

  test('clean twin: a served request that left the row alone keeps the stage reject', () => {
    const still = { s2: recordCells(), s3: recordCells() }
    assert.equal(judge(scenario('PATCH', still)), 'db_row_diff_no_creditable_change')
    assert.equal(judge(scenario('DELETE', still)), 'db_row_diff_no_creditable_change')
  })

  test('clean twin: with neither a bracket nor an owner read, nothing is claimed', () => {
    assert.equal(judge(scenario('DELETE'), false), 'no_write_readback_or_db_bracket')
  })
})

describe("a DB bracket is judged without its proof's own earlier round", () => {
  interface Sent {
    readonly who: string
    readonly line: string
    readonly body?: unknown
    readonly status?: number
    readonly answer?: unknown
    readonly role?: 'probe'
  }
  const DRAWS = ['a3f19c0e7b5d42e8916c3d0a5f7b2e4c', '7be1d24c3896aa01b2c3d4e5f65f0c9a'] as const
  const IDS = ['rec_1a2b3c4d5e', 'rec_6f7a8b9c0d'] as const
  const claim = (i: 0 | 1): readonly Sent[] => [
    { who: 'bob', line: 'POST /api/records', body: { title: DRAWS[i] }, answer: { id: IDS[i] } },
    { who: 'alice', line: `PATCH /api/records/${IDS[i]}`, body: { status: 7 }, role: 'probe' },
  ]
  /** The earlier hops the bracket of `now` is still judged beside, by request line. */
  function kept(before: readonly Sent[], now: readonly Sent[]): readonly string[] {
    const factLog = new HostFactLog()
    const [earlier, round] = [before, now].map((sent, r) =>
      sent.map(({ who, line, body, status = 200, answer = { ok: true }, role }, i) => {
        const [method, pathAndQuery] = line.split(' ') as [string, string]
        const exchangeId = `r${r}-${i}`
        factLog.recordExchange({
          ...{ exchangeId, method, pathAndQuery, status, actor: who, origin: 'https://a.test' },
          ...{ requestHeaders: {}, rawRequestBody: body ? JSON.stringify(body) : null },
          rawResponseBody: JSON.stringify(answer),
        })
        const hop = new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent')
        const row = withHostHop({ exchangeId, roleTag: role }, hop) as RecordedProveExchange
        stampScriptCall(row, captureScriptCall(kept, 'proof.js', 'kovo.http'))
        return row
      }),
    ) as [RecordedProveExchange[], RecordedProveExchange[]]
    const mintsOf = (plaintext: string) => ({ kind: 'victimCanary' as const, plaintext })
    const state = {
      ...{ exchanges: round, mints: new Map([['m', { handle: 'm', ...mintsOf(DRAWS[1]) }]]) },
      earlierRounds: [{ exchanges: earlier, mints: [mintsOf(DRAWS[0])] }],
    } as unknown as RoundState
    const prior = earlier.map(e => ({ exchangeId: e.exchangeId }) as RawFactExchangeInput)
    return withoutOwnEarlierRounds(factLog, state, prior, undefined).map(p => {
      const fact = factLog.getExchange(p.exchangeId)!
      return `${fact.actor} ${fact.method} ${fact.pathAndQuery}`
    })
  }

  test('TP twin: the same claim on a fresh row and draw is set aside whole', () => {
    assert.deepEqual(kept(claim(0), claim(1)), [])
  })

  test('clean twin: a share this round never sent again stays for the kernel', () => {
    const share: Sent = { who: 'bob', line: 'POST /api/share', body: { with: 'alice' } }
    assert.deepEqual(kept([share, ...claim(0)], claim(1)), ['bob POST /api/share'])
    assert.deepEqual(kept([share, ...claim(0)], [share, ...claim(1)]), [], 'TP twin: re-sent')
  })

  test('clean twin: a share sent after the probe came before this one, so it stays', () => {
    const share: Sent = { who: 'bob', line: 'POST /api/share', body: { with: 'alice' } }
    const rounds = [0, 1].map(i => [...claim(i as 0 | 1), share]) as [Sent[], Sent[]]
    assert.deepEqual(kept(...rounds), ['bob POST /api/share'])
  })

  test('clean twin: another status, or a token this round pasted, keeps the earlier hop', () => {
    const invite = (status: number, code: string): Sent => ({
      ...{ who: 'bob', line: 'POST /api/invites', status },
      answer: { code },
    })
    const [first, again] = [claim(0), claim(1)]
    const kind = ['bob POST /api/invites']
    assert.deepEqual(
      kept([invite(201, 'k3y-one-77'), ...first], [invite(409, 'x'), ...again]),
      kind,
    )
    const pasted = again.map(s => (s.role ? { ...s, body: { status: 7, code: 'k3y-one-77' } } : s))
    const redeemed = kept(
      [invite(201, 'k3y-one-77'), ...first],
      [invite(201, 'k3y-two-88'), ...pasted],
    )
    assert.ok(redeemed.includes(kind[0]!), redeemed.join())
  })

  test('clean twin: a token this round pasted inside a longer value keeps the earlier hop', () => {
    for (const [old, fresh] of [
      ['8c41f7d2a96b3e05', '1f90be7734ac5d62'],
      ['qzkvtrwpsm', 'hjxnwbgdyf'],
      ['k3x9q', 'w7t2z'],
    ] as const)
      judgePasted(old, fresh)
  })
  function judgePasted(old: string, fresh: string): void {
    const invite = (code: string): Sent => ({
      ...{ who: 'bob', line: 'POST /api/invites', status: 201 },
      answer: { code },
    })
    const sending = (code: string): readonly Sent[] => [
      invite(fresh),
      ...claim(1).map(s => (s.role ? { ...s, body: { status: 7, code } } : s)),
    ]
    const before = (code: string): readonly Sent[] => [
      invite(old),
      ...claim(0).map(s => (s.role ? { ...s, body: { status: 7, code } } : s)),
    ]
    for (const wrap of [
      (code: string) => `v1.${code}`,
      (code: string) => Buffer.from(`alice:${code}`).toString('base64url'),
    ]) {
      const pasted = kept(before(wrap(old)), sending(wrap(old)))
      assert.ok(pasted.includes('bob POST /api/invites'), pasted.join())
    }
    const own = kept(before(`v1.${old}`), sending(`v1.${fresh}`))
    assert.ok(!own.includes('bob POST /api/invites'), 'TP twin: the code this round was issued')
  }
})
