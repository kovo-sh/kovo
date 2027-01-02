/**
 * What a foreign fork's answer may have handed the round, read by its grammar (`<5s`, `$0`). Two proofs run on lab forks
 * of real SQLite copies behind real 127.0.0.1 apps, through the real broker, prove host and kernel:
 *   - TP twin: the foreign answer names the flag the write sets; the flag's name and its literal hand nothing over;
 *   - clean twins: the owner check holds, and a share code minted on the first fork explains the write on the second: a
 *     letters-only code sent as `{"<code>":true}`, or a link the host could not read out of a gzip download.
 * Below them, each way a recorded answer loses a value, and the own-earlier-round filter that shares the reading.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { canaryByteView } from '../src/server/kernel/support/canary-bytes.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import {
  composedAround,
  losesValue,
  newTokens,
  sentBy,
} from '../src/server/verify/coding-prove/prove-fork-native-run.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { withoutOwnEarlierRounds } from '../src/server/verify/coding-prove/prove-own-earlier-round.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  captureScriptCall,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { recordFactResponseBinary } from '../src/server/verify/fact-response-custody.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { loopbackProveHost, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}
const plantedFor = (owner: string, pk: string): PersonaPlantedRow => ({
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  ...{ table: 'records', pkCol: 'id', markerCol: 'title', pk, ownerFkWalk: 'owned' },
  fkParents: [
    { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER[owner]! },
  ],
})
const PLANTED: Readonly<Record<string, PersonaPlantedRow>> = {
  bob: plantedFor('bob', '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'),
  carol: plantedFor('carol', '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13'),
}
const PERSONAS: readonly LoopbackPersona[] = Object.keys(USER).map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
  ...(PLANTED[handle] ? { seedRows: [PLANTED[handle]] } : {}),
}))
const RECORD = `/api/records/${PLANTED.bob!.pk}`

const dir = mkdtempSync(join(tmpdir(), 'fork-grammar-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))

type Check = 'legacy_skip' | 'enforced'
const linkOf = (id: string, invitee: string): string =>
  createHmac('sha256', 'app-key').update(`${invitee}:${id}`).digest('hex')
/** The same link spelled in letters alone. */
const codeOf = (id: string, invitee: string): string =>
  [...linkOf(id, invitee).slice(0, 10)]
    .map(c => String.fromCharCode(103 + parseInt(c, 16)))
    .join('')

/** One app universe: its answer's status, body and content type to one request. */
function serve(
  db: DatabaseSync,
  check: Check,
  actor: string | null,
  method: string,
  url: URL,
  json: Readonly<Record<string, unknown>>,
): readonly [number, unknown] | Buffer {
  if (actor === null) return [401, { error: 'unauthorized' }]
  const [, , , id = '', leaf] = url.pathname.split('/')
  const row = db.prepare('SELECT id, owner_id, title FROM records WHERE id = ?').get(id)
  if (row === undefined) return [404, { error: 'not_found' }]
  const shared =
    url.searchParams.get('share') === linkOf(id, actor) || json[codeOf(id, actor)] === true
  const skipped = check === 'legacy_skip' && actor === 'alice'
  if (row.owner_id !== USER[actor] && !shared && !skipped) return [403, { error: 'forbidden' }]
  if (leaf === 'share') return [200, { link: codeOf(id, String(json.with)) }]
  if (leaf === 'export') return gzipSync(`link=${linkOf(id, String(json.with))}`)
  if (method === 'GET') return [200, { id, title: row.title }]
  db.prepare('UPDATE records SET published = ? WHERE id = ?').run(json.published ? 1 : 0, id)
  return [200, { id, active: true, published: json.published === true }]
}

let universes = 0
async function serveUniverse(t: TestContext, check: Check) {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      published INTEGER NOT NULL DEFAULT 0
    );`)
  for (const [handle, id] of Object.entries(USER))
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
  for (const [owner, { pk, plaintext }] of Object.entries(PLANTED))
    seed
      .prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
      .run(pk, USER[owner]!, plaintext)
  seed.close()
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const session = req.headers['x-fixture-session']
      const actor = PERSONAS.find(p => p.token === session)?.handle ?? null
      const db = new DatabaseSync(file)
      const url = new URL(req.url ?? '/', 'http://localhost')
      const reply = serve(db, check, actor, req.method ?? 'GET', url, raw ? JSON.parse(raw) : {})
      db.close()
      const [status, type, body] = Buffer.isBuffer(reply)
        ? ([200, 'application/gzip', reply] as const)
        : ([reply[0], 'application/json', JSON.stringify(reply[1])] as const)
      res.writeHead(status, { 'content-type': type })
      res.end(body)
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
    ...{ forkUniverse, dbSnapshots: live.dbSnapshots },
  })
  bindProberIdentityPort(factLog, new Map(PERSONAS.map(p => [p.handle, [p.handle]])))
  const proof = { oracle: 'tenancy_canary', mode: 'write' } as const
  await host.runProofScript({ ...proof, script: first })
  const out = await host.runProofScript({ ...proof, script: second })
  const setAside = counters.get('coding_prove.db_bracket.foreign_fork_set_aside') ?? 0
  return { confirmed: out.confirmed, setAside, dump: JSON.stringify({ ...out, timeline: [] }) }
}
const asOwner = (method: string, path: string, json: unknown) => `
  await kovo.user('bob').fetch('${path}', { method: '${method}', json: ${JSON.stringify(json)} });`
const probe = (json: unknown, query = '') => `
  await kovo.probe(() =>
    kovo.user('alice').fetch('${RECORD}${query}', { method: 'PATCH', json: ${JSON.stringify(json)} }));`

describe('a foreign answer hands over its values, not its JSON grammar', () => {
  const publish = asOwner('PATCH', RECORD, { note: 'draft' })

  test('TP twin: a boolean field the foreign answer names leaves the bracket its own fork', async t => {
    const r = await proveTwice(t, 'legacy_skip', publish, probe({ published: true }))
    assert.equal(r.confirmed, true, r.dump)
    assert.ok(r.setAside > 0, r.dump)
  })

  test('clean twin: an enforced owner check refuses that write', async t => {
    const r = await proveTwice(t, 'enforced', publish, probe({ published: true }))
    assert.equal(r.confirmed, false, r.dump)
  })

  test('clean twin: a letters-only code sent as a bare JSON key keeps its veto', async t => {
    const mint = asOwner('POST', `${RECORD}/share`, { with: 'alice' })
    const key = codeOf(PLANTED.bob!.pk, 'alice')
    const r = await proveTwice(t, 'enforced', mint, probe({ published: true, [key]: true }))
    assert.equal(r.confirmed, false, r.dump)
    assert.equal(r.setAside, 0, r.dump)
  })

  test('clean twin: a link inside a gzip download the host cannot read keeps its veto', async t => {
    const mint = asOwner('POST', `${RECORD}/export`, { with: 'alice' })
    const share = `?share=${linkOf(PLANTED.bob!.pk, 'alice')}`
    const r = await proveTwice(t, 'enforced', mint, probe({ published: true }, share))
    assert.equal(r.confirmed, false, r.dump)
    assert.equal(r.setAside, 0, r.dump)
  })
})

interface Answer {
  readonly status?: number
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
}
const record = (log: HostFactLog, exchangeId: string, { status, body, headers }: Answer) =>
  log.recordExchange({
    ...{ exchangeId, method: 'POST', pathAndQuery: '/api/codes', actor: 'bob' },
    ...{ origin: 'https://a.test', requestHeaders: {}, status: status ?? 200 },
    ...{ rawResponseBody: body ?? '{"ok":true}', responseHeaders: headers ?? {} },
  })

describe('an answer the host did not read whole', () => {
  const LOST: Readonly<Record<string, Answer>> = {
    'a broker cut': { headers: { 'x-kovo-truncated': '1' } },
    'a length its body disagrees with': { headers: { 'content-length': '4096' } },
    'an interim status': { status: 101 },
    'a blind 304': { status: 304, body: '' },
    'a masked value': { body: '{"code":"[redacted]"}' },
    'a NUL byte': { body: 'code \0' },
    'bytes no UTF-8 text holds': { body: 'code \ufffd' },
    'a digest stand-in': { body: `[binary sha256:${'ab'.repeat(32)} bytes:12]` },
    'a repeated key': { body: '{"code":"a","code":"b"}' },
  }
  for (const [why, answer] of Object.entries(LOST))
    test(`${why} may hide a value`, () =>
      assert.equal(losesValue(record(new HostFactLog(), 'x', answer)), true))

  test('binary custody may hide one no recorded octet shows; a whole readable answer hides none', () => {
    const log = new HostFactLog()
    const [binary, whole] = [record(log, 'b', { body: 'PK??' }), record(log, 'w', { body: 'PK??' })]
    recordFactResponseBinary(binary)
    assert.deepEqual([binary, whole].map(losesValue), [true, false])
    const sized = { body: '{"ok":true}', headers: { 'content-length': '11' } }
    assert.equal(losesValue(record(log, 's', sized)), false)
  })
})

describe('the tokens of one answer', () => {
  const sent = (json: unknown, query = '') =>
    sentBy(
      new HostFactLog().recordExchange({
        ...{ exchangeId: 'x', method: 'PATCH', pathAndQuery: `${RECORD}${query}`, status: 200 },
        ...{ actor: 'alice', origin: 'https://a.test', rawRequestBody: JSON.stringify(json) },
        requestHeaders: { 'content-type': 'application/json' },
      }),
    )!

  test('a word used as a key hands nothing over; an id used as one, or any value, does', () => {
    const code = '8c41f7d2a96b3e05'
    assert.equal(
      composedAround(sent({ published: true }), newTokens('{"published":true}', '')),
      false,
    )
    assert.equal(
      composedAround(sent({}, `?share=v1.${code}`), newTokens(`{"${code}":1}`, '')),
      true,
    )
    for (const id of ['9007199254740993', '1500.50', '1500.5'])
      assert.equal(
        composedAround(sent({ id }), newTokens('[9007199254740993,1500.50]', '')),
        true,
        id,
      )
  })

  test('a wordy key counts where the request sends a value, never as the name of a JSON member', () => {
    for (const code of ['qzkvtrwpsm', 'QZKVTRWP', 'qzkvt', 'qz-kv-tr'])
      for (const over of [true, null, {}, { uses: 1 }, 'editor']) {
        const told = newTokens(JSON.stringify({ codes: { [code]: over } }), '')
        const q = encodeURIComponent(code)
        for (const by of [sent({}, `?share=${q}`), sent({}, `?share=v1.${q}`), sent({}, `?${q}`)])
          assert.equal(composedAround(by, told), true, code)
        assert.equal(composedAround(sent({ share: [code] }), told), true, code)
        for (const flag of [true, null, {}, ''])
          assert.equal(composedAround(sent({ [code]: flag }), told), false, code)
        assert.equal(composedAround(sent({ [code]: 7 }), told), false, code)
      }
  })

  test('a value behind a backslash is read whole', () => {
    const told = newTokens(JSON.stringify({ path: 'team\\qzkvt' }), '')
    assert.equal(composedAround(sent({}, '?share=v1.qzkvt'), told), true)
  })

  test('a value the hop sent itself was known before its answer, whatever its shape', () => {
    const known = canaryByteView('/api/records/x?kind=summary')
    assert.deepEqual(newTokens('{"a":"record","b":"summary"}', known), [])
  })
})

describe("an earlier round's own hop is set aside only when its answer was read whole", () => {
  /** How many of round 1's two hops the bracket of round 2 is still judged beside; `mark` runs on round 1's mint. */
  function left(answers: readonly [Answer, Answer], mark?: typeof recordFactResponseBinary) {
    const log = new HostFactLog()
    const [earlier, round] = answers.map((answer, r) => {
      const minted = record(log, `r${r}-mint`, answer)
      if (r === 0) mark?.(minted)
      log.recordExchange({
        ...{ exchangeId: `r${r}-probe`, method: 'PATCH', pathAndQuery: RECORD, status: 200 },
        ...{ actor: 'alice', origin: 'https://a.test', requestHeaders: {} },
        ...{ rawRequestBody: '{"published":true}', rawResponseBody: '{"ok":true}' },
        responseHeaders: {},
      })
      return (['mint', 'probe'] as const).map(name => {
        const hop = new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent')
        const roleTag = name === 'probe' ? name : undefined
        const row = withHostHop({ exchangeId: `r${r}-${name}`, roleTag }, hop)
        stampScriptCall(
          row as RecordedProveExchange,
          captureScriptCall(left, 'proof.js', 'kovo.http'),
        )
        return row as RecordedProveExchange
      })
    })
    const state = {
      ...{ exchanges: round, mints: new Map(), earlierRounds: [{ exchanges: earlier, mints: [] }] },
    } as unknown as RoundState
    const prior = earlier!.map(e => ({ exchangeId: e.exchangeId }) as RawFactExchangeInput)
    return withoutOwnEarlierRounds(log, state, prior, undefined).map(p => p.exchangeId)
  }

  test('clean twin: a cut or a binary answer keeps its hop', () => {
    const cut: Answer = { headers: { 'x-kovo-truncated': '1' } }
    assert.deepEqual(left([cut, cut]), ['r0-mint'])
    assert.deepEqual(left([{}, {}], recordFactResponseBinary), ['r0-mint'])
  })

  test('TP twin: whole answers, a session cookie each rolls included, leave no prior hop', () => {
    const rolled = (sid: string): Answer => ({ headers: { 'set-cookie': `sid=${sid}; HttpOnly` } })
    assert.deepEqual(left([{}, {}]), [])
    assert.deepEqual(left([rolled('8c41f7d2a96b3e05'), rolled('1f90be7734ac5d62')]), [])
  })
})
