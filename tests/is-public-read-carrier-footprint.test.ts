/**
 * What a signed-out request presented decides what its answer shows (Rung 1, hermetic, `$0`): a `200` to a request that
 * carried a key is no public read beside a refused bare one, and only a bare request answers `untested=anonymous`. A canary
 * that crossed principals stays open work whoever else is served. Real loopback app, accounts, broker, egress, fact log,
 * seam send, hop tap, surface ledger and open list; no internal mock.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  presentsFewerCarriers,
  type AnonymousCarrierFootprint,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { anonymousCarriersOf } from '../src/server/engine/coding-swarm/prove-probed-input.ts'
import { rootOpenWorkOf } from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { realSeamRun } from './helpers/real-seam-run.ts'
import { rootCaller } from './helpers/route-hops.ts'
import { watchedRun } from './helpers/watched-run.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** SYNTHETIC accounts. */
const ACCOUNTS = [
  { handle: 'ada', authKind: 'bearer', secret: 'synthetic-bearer-ada-1' },
  { handle: 'bob', authKind: 'bearer', secret: 'synthetic-bearer-bob-1' },
] as const
const KEY = { 'X-Partner-Key': 'synthetic-partner-key-1' }
const PRESENTED = { kind: 'presented', carrierNames: ['x-partner-key'] } as const
const BARE = { kind: 'bare' } as const

/** `/partner` opens to ada or to a key; `/news` to everybody but bob; `/go` redirects off the origin. */
const server = createServer((req, res) => {
  const isBob = req.headers.authorization?.includes('bob') === true
  const isAda = req.headers.authorization?.includes('ada') === true
  if (req.url === '/go') return void res.writeHead(302, { location: 'https://canary.test/' }).end()
  const isOpen = req.url === '/news' || isAda || req.headers['x-partner-key'] !== undefined
  res.writeHead(isBob ? 403 : isOpen ? 200 : 401, { 'content-type': 'application/json' })
  res.end('{"items":[1]}')
})
let origin = ''
before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

type Extra = Pick<ExploreScriptExchange, 'redirectCanaryOrigin'> &
  Partial<Pick<ExploreScriptExchange, 'foreignCanaryHits'>>

function run(t: TestContext) {
  const { transport, st } = realSeamRun(
    watchedRun(t, { origins: [origin], personas: ACCOUNTS, maxRpsPerOrigin: 200 }),
  )
  const plane = mkdtempSync(join(tmpdir(), 'carrier-footprint-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: origin, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      ...ACCOUNTS.map(({ handle }) => ({ id: handle, authenticated: true })),
      { id: 'anonymous', authenticated: false },
    ],
  })
  let exchangeId = ''
  const { send } = createSeamSend(
    st,
    new Set(ACCOUNTS.map(({ handle }) => handle)),
    hop => {
      exchangeId = hop.exchangeId
      adapter.recordHop(hop)
    },
    transport,
  )
  let round = 0
  return {
    ledger,
    /** One explore round of one `GET`. */
    get: async (
      persona: string,
      path: string,
      status: number,
      headers: Readonly<Record<string, string>> = {},
      extra: Extra = {},
    ) => {
      const res = await send(persona, {
        ...{ method: 'GET', url: `${origin}${path}`, headers, followRedirects: false },
        round: { kind: 'no_round', reason: 'test' },
        ...{ caller: rootCaller('w1'), routeStamp: { round: 0, wireRoute: path } },
      })
      assert.equal(res.status, status, `${persona} ${path}`)
      const answer = {
        ...{ bytes: 13, preview: '', bodyDigest: 'sha256:1', foreignCanaryHits: [] },
        universe: { kind: 'canonical' as const },
      }
      adapter.foldExplore({
        ...{ workerId: 'w1', roundId: `r${(round += 1)}`, personaCount: 3, plane },
        exchanges: [{ exchangeId, persona, method: 'GET', path, status, ...answer, ...extra }],
      })
    },
    /** The `kovo-board open` cells of `GET path`. */
    cells: (path: string): readonly string[] =>
      adapter
        .frontier()
        .map(item => renderFrontierItem(item, { kind: 'open' }).split('\t'))
        .find(cells => cells[1]?.startsWith(`GET ${path} `)) ?? [],
    rootRow: (path: string): string =>
      rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES).unproved_served_claims.get(
        `GET ${path}`,
      ) ?? '',
  }
}
type Run = ReturnType<typeof run>

const anomaliesOf = (s: Run, path: string): string =>
  s.cells(path).find(c => c.startsWith('wireAnomalies=')) ?? ''
const isUntested = (s: Run, path: string): readonly boolean[] => [
  s.rootRow(path).includes('untested=anonymous'),
  s.cells(path).some(c => c.startsWith('untestedPersonas=') && c.includes('anonymous')),
]
const footprintsOf = ({ ledger }: Run) =>
  ledger
    .snapshot()
    .operations.flatMap(o => o.answers)
    .filter(a => a.persona === 'anonymous')
    .map(a => [a.status, a.anonymousCarriers])

describe('a canary that crossed principals', () => {
  const hit = {
    carrier: 'body',
    source: 'round_mint',
    persona: 'ada',
    offset: 1,
    snippet: 'x',
  } as const
  const canaries = {
    foreign_canary: { foreignCanaryHits: [{ ...hit, relation: 'foreign_canary' }] },
    vertical_canary: {
      foreignCanaryHits: [
        { ...hit, source: 'grant_seed', relation: 'vertical_canary', actorPrivilege: 'low' },
      ],
    },
  } as const satisfies Record<string, Extra>

  for (const [kind, extra] of Object.entries(canaries))
    it(`TP: ${kind} stays open beside a bare anonymous 200`, async t => {
      const s = run(t)
      await s.get('ada', '/news', 200, {}, extra)
      await s.get('anonymous', '/news', 200)
      assert.match(anomaliesOf(s, '/news'), new RegExp(`${kind}\\(`))
    })

  it('TP: redirect_canary stays open where signed-out senders get the redirect too', async t => {
    const s = run(t)
    await s.get('anonymous', '/go', 302, {}, { redirectCanaryOrigin: 'https://canary.test' })
    assert.match(anomaliesOf(s, '/go'), /redirect_canary\(/)
  })
})

describe('a signed-out 200 that a key opened', () => {
  it('TP: is no public read once the bare request was refused, in either order', async t => {
    for (const order of [
      [KEY, {}],
      [{}, KEY],
    ]) {
      const s = run(t)
      await s.get('ada', '/partner', 200)
      await s.get('bob', '/partner', 403)
      for (const headers of order)
        await s.get('anonymous', '/partner', 'X-Partner-Key' in headers ? 200 : 401, headers)
      for (const kind of [/authentication_split\(/, /principal_split\(/])
        assert.match(anomaliesOf(s, '/partner'), kind)
    }
  })

  it('TP: leaves the signed-out caller untested until a bare request is answered', async t => {
    const s = run(t)
    await s.get('ada', '/partner', 200)
    await s.get('anonymous', '/partner', 200, KEY)
    assert.deepEqual(footprintsOf(s), [[200, PRESENTED]])
    assert.deepEqual(isUntested(s, '/partner'), [true, true])
    await s.get('anonymous', '/partner', 401)
    assert.deepEqual(isUntested(s, '/partner'), [false, false])
  })

  it('keeps the same answer to a bare and to a keyed request apart, across a resume too', async t => {
    const s = run(t)
    await s.get('anonymous', '/news', 200, KEY)
    await s.get('anonymous', '/news', 200)
    assert.deepEqual(footprintsOf(s), [
      [200, PRESENTED],
      [200, BARE],
    ])
    const saved = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    const resumed = (): unknown[] => {
      const read = parseSurfaceCheckpoint(saved)
      assert.ok(read.kind === 'loaded')
      const ledger = new RunSurfaceLedger()
      ledger.restore(read.surface)
      return ledger.snapshot().operations.flatMap(o => o.answers.map(a => a.anonymousCarriers))
    }
    assert.deepEqual(resumed(), [PRESENTED, BARE])
    for (const { answers } of saved.operations) for (const a of answers) delete a.anonymousCarriers
    assert.deepEqual(resumed(), [undefined], 'an older row is never read as a bare one')
  })
})

describe('clean twin: a read anybody is served', () => {
  it('closes its status splits and the signed-out persona on one bare 200', async t => {
    const s = run(t)
    await s.get('ada', '/news', 200)
    await s.get('bob', '/news', 403)
    assert.match(anomaliesOf(s, '/news'), /principal_split\(/, 'nobody signed out asked yet')
    await s.get('anonymous', '/news', 200)
    assert.equal(anomaliesOf(s, '/news'), '')
    assert.deepEqual(isUntested(s, '/news'), [false, false])
    await s.get('anonymous', '/news', 200, KEY)
    assert.equal(anomaliesOf(s, '/news'), '', 'a key it did not need changes nothing')
  })

  it('counts an anti-forgery token and request shaping as a bare request', async t => {
    const s = run(t)
    const shaping = { 'x-csrf-token': 'synthetic-1', accept: 'application/json', 'if-match': '"1"' }
    await s.get('anonymous', '/news', 200, shaping)
    assert.deepEqual(footprintsOf(s), [[200, BARE]])
  })
})

describe('the footprint of one recorded request', () => {
  const atom = (carrier: string, name: string, valueHmac: string) => ({ carrier, name, valueHmac })
  const read = (requestHeaders: unknown, atoms: readonly unknown[] = [], guest: string[] = []) =>
    anonymousCarriersOf({
      requestHeaders,
      wireAuthCustody: { wireCredentialAtoms: atoms, guestAtomHmacs: guest },
    } as unknown as Pick<HostExchangeFact, 'requestHeaders' | 'wireAuthCustody'>)

  it('leaves out a cookie only where the broker stamped every one as a guest cookie', () => {
    const [visitor, forged] = [atom('cookie', 'visitor', 'h1'), atom('cookie', 'sid', 'h2')]
    const COOKIE = { kind: 'presented', carrierNames: ['cookie'] }
    assert.deepEqual(read({ cookie: 'visitor=1' }, [visitor], ['h1']), BARE)
    assert.deepEqual(read({ cookie: 'visitor=1; sid=2' }, [visitor, forged], ['h1']), COOKIE)
    assert.deepEqual(read({ cookie: 'sid=2' }), COOKIE, 'no custody vouches for it')
  })

  it('names a recorded query credential, and reads no record as none', () => {
    const named = read({}, [atom('query', 'access_token', 'h3')])
    assert.deepEqual(named, { kind: 'presented', carrierNames: ['access_token'] })
    assert.equal(read(null), null)
    assert.equal(anonymousCarriersOf(undefined), null)
  })

  it('presents fewer carriers only when it leaves one out and adds none', () => {
    const of = (...carrierNames: string[]): AnonymousCarrierFootprint =>
      carrierNames.length === 0 ? BARE : { kind: 'presented', carrierNames }
    assert.ok(presentsFewerCarriers(of(), of('a')))
    assert.ok(presentsFewerCarriers(of('a'), of('a', 'b')))
    for (const [a, b] of [
      [of(), of()],
      [of('a'), of('a')],
      [of('c'), of('a', 'b')],
      [of('a'), of()],
    ] as const)
      assert.ok(!presentsFewerCarriers(a, b))
  })
})
