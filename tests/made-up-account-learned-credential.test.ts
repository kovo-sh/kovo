/**
 * The made-up account carries the kinds of credential the scan learned that a page takes. An app that refuses a cookie and
 * a token together would otherwise turn the made-up account away for carrying both: a public page would look protected, and
 * an ended session alive. Real `RequestBroker` with a run id over a 127.0.0.1 `app-a`. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const RUN = 'run-learned-credential'
const SID = 'vault-ada-7f3a91c25b'
const TOKEN = 'opaque-ada-4e8d06b51f'
const WALL = '/desk/wall'
const NOTE = '/desk/notes/1'

/**
 * `app-a` refuses a cookie and a token together. Its wall opens to any cookie (`public`) or to a living session
 * (`members`); the note belongs to somebody else. `endSession` ends Ada's session without a word.
 */
async function deskApp(t: TestContext, wall: 'public' | 'members') {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const wire: { path: string; sent: string; status: number }[] = []
  let isAlive = true
  const { origin: address } = await listenDisposable(t, (req, res) => {
    const { cookie, authorization } = req.headers
    const isAda = cookie === `sid=${SID}`
    const whose = isAda || authorization === `Bearer ${TOKEN}` ? 'ada' : 'made-up'
    const kinds = [cookie && 'cookie', authorization && 'token'].filter(Boolean)
    const opens = wall === 'public' || (isAda && isAlive)
    const isCookieAlone = cookie !== undefined && authorization === undefined
    const status = !isCookieAlone ? 401 : req.url === WALL && opens ? 200 : 403
    const sent = kinds.length === 0 ? 'nothing' : `${whose} ${kinds.join(' + ')}`
    wire.push({ path: req.url!, sent, status })
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(status === 200 ? { notes: ['news'] } : { error: 'refused' }))
  })
  const origin = requireCanonicalOrigin(address)
  const ada: ResolvedPersona = {
    ...{ id: 'p-ada', handle: 'ada', roleLabel: 'member', canaryMarkers: [] },
    ...{ originAllowlist: [origin], authKind: 'login', headerName: null, secret: 'unused-pass' },
    session: {
      ...{ headerType: 'bearer', value: TOKEN, adapterUsed: 'browser_session' },
      bundle: {
        cookies: [{ name: 'sid', value: SID, domain: '127.0.0.1', path: '/' }],
        attachments: [{ origin, headers: { Authorization: `Bearer ${TOKEN}` } }],
      },
    },
  }
  const grant: Grant = {
    ...{ origin, tier: 2, maxRpsPerOrigin: 50, allowLocalLab: true },
    ...{ personas: new Map([['ada', ada]]), canRead: () => true, audit: () => {} },
  }
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const send = async (pathAndQuery: string, as: Partial<BrokerHttpRequest>) => {
    const from = wire.length
    const result = await broker.executeHttp(
      {
        ...{ origin, method: 'GET', pathAndQuery, runId: RUN, hopCustody: 'host_choreography' },
        ...{ egress: { plane: 'script_http', roundId: 'round-1' }, roundMints: [], ...as },
      },
      grant,
      AbortSignal.timeout(4_000),
    )
    return { result, wire: wire.slice(from) }
  }
  return {
    asAda: (path: string) => send(path, { persona: 'ada' }),
    asNobody: (path: string) =>
      send(path, { hostMadeUpTwinOf: { kind: 'persona', personaHandle: 'ada' } }),
    endSession: () => void (isAlive = false),
  }
}

/** Ada reads the wall: refused with both, served with the cookie alone, which the scan remembers. */
async function learned(t: TestContext, wall: 'public' | 'members') {
  const app = await deskApp(t, wall)
  const read = await app.asAda(WALL)
  assert.equal(read.result.status, 200)
  assert.deepEqual(
    read.wire.map(({ sent }) => sent),
    ['ada cookie + token', 'ada cookie', 'nothing', 'ada cookie'],
  )
  return app
}

for (const [wall, status] of [
  ['public', 200],
  ['members', 403],
] as const)
  test(`a ${wall} page answers ${status} to a made-up account that sends the cookie alone`, async t => {
    const app = await learned(t, wall)
    const { result, wire } = await app.asNobody(WALL)
    assert.deepEqual(wire, [{ path: WALL, sent: 'made-up cookie', status }])
    assert.equal(result.status, status)
  })

for (const { wall, name, ends } of [
  { wall: 'public', name: 'an ended session is not called alive by a public page', ends: true },
  { wall: 'members', name: 'a living session is shown alive by a page for members', ends: false },
] as const)
  test(name, async t => {
    const app = await learned(t, wall)
    if (ends) app.endSession()
    const served = await app.asAda(WALL)
    assert.equal(served.result.status, 200)
    const at = served.result.personaSession?.answeredAt
    assert.ok(at !== undefined)
    const { result, wire } = await app.asAda(NOTE)
    assert.equal(result.status, 403)
    const gaps = result.personaSession?.gaps ?? []
    const countsForNobody = gaps.some(({ after, until }) => after < at && at <= until)
    assert.equal(countsForNobody, ends, 'whether what the wall served counts for nobody')
    const strangers = wire.filter(({ sent }) => sent.startsWith('made-up'))
    assert.deepEqual(strangers[0], {
      ...{ path: WALL, sent: 'made-up cookie' },
      status: ends ? 200 : 403,
    })
    assert.ok(strangers.every(({ sent }) => sent === 'made-up cookie'))
  })
