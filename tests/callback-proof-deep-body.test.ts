/**
 * Rung-1 (<10s, $0): a request body nested past `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` in a callback proof (a block editor's
 * document). Real prove host, request broker, canary broker and untouched kernel over one loopback app.
 *   - a deep document without our address does not end the proof: the app that calls back confirms, its twin does not;
 *   - the address beside a deep document (in the query) still counts;
 *   - a deep document that holds our address is refused by name, as it is or spelled with a JSON escape.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { jsonTexts, scalarLeaves } from '../src/server/verify/coding-prove/support/json-leaves.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { failureOf } from './helpers/result-arms.ts'
import { LOOPBACK_RUN_ID, loopbackProveHost } from './helpers/universal-prove-loopback.ts'

const PERSONAS = [
  { handle: 'alice', tenant: 't-a', role: 'member', privilege: 'member', token: 'sess-alice-9c1f' },
] as const
const TOO_DEEP = 'payload_leaf_depth_exceeded'
const LEVELS = 20
assert.ok(LEVELS > VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
const pause = () => new Promise(resolve => setTimeout(resolve, 3))

/** `app-a`: `/docs` keeps a document, `/fetch` reads the URL of its body or query and shows it, if it fetches at all. */
async function serveApp(t: TestContext, callsBack: boolean) {
  const bodies: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const serve = async (): Promise<unknown> => {
        bodies.push(raw)
        const json = JSON.parse(raw || '{}') as Record<string, unknown>
        const { pathname, searchParams } = new URL(req.url ?? '/', 'http://app-a.test')
        if (pathname.startsWith('/docs')) return { id: 'doc-1' }
        if (pathname === '/token') return { token: String(json['url']).split('/').at(-1) }
        const url = searchParams.get('url') ?? String(json['url'] ?? '')
        if (!callsBack || !URL.canParse(url) || new URL(url).hostname.endsWith('.invalid'))
          return { read: '' }
        await pause()
        const read = await (await fetch(url)).text()
        await pause()
        return { read }
      }
      serve().then(
        body =>
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body)),
        (e: unknown) => res.writeHead(500).end(String(e)),
      )
    })
  })
  return { origin, bodies }
}

/** A document `LEVELS` deep around `text`, and the control and probe addresses. */
const PRELUDE = `const a = kovo.user('alice')
  const doc = text => { let n = text; for (let i = 0; i < ${LEVELS}; i++) n = { child: n }; return n }
  const post = (path, json) => a.fetch(path, { method: 'POST', json })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  const live = kovo.mint('oobCanary')
`
const PAIR = `
  await kovo.control(() => post('/fetch', { url: inert }))
  await kovo.probe(() => post('/fetch', { url: live }))`

async function prove(t: TestContext, script: string, callsBack = true) {
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canary.stopListener()
    canary.closeOob()
  })
  const app = await serveApp(t, callsBack)
  const { host, counters } = loopbackProveHost(t, app.origin, PERSONAS, {
    hopSpacing: 'distinct_ms',
    oobCustody: bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, app.origin, OOB_DIRECT_TARGET),
  })
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(150)
  const out = await host.runProofScript({ oracle: 'oob_custody', script: PRELUDE + script })
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, app, dump: JSON.stringify({ out, counters: [...counters] }) }
}

describe('a deep document beside a callback proof', () => {
  const SAVE_FIRST = `await post('/docs', { body: doc('meeting notes') })${PAIR}`

  it('TP twin: the app calls back and the round confirms', async t => {
    const r = await prove(t, SAVE_FIRST)
    assert.equal(r.out.confirmed, true, r.dump)
  })

  it('clean twin, same requests, no callback: the kernel judges it and nothing is confirmed', async t => {
    const r = await prove(t, SAVE_FIRST, false)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_no_connection_hit', r.dump)
  })

  const IN_QUERY = `
    const send = url => post('/fetch?url=' + encodeURIComponent(url), { body: doc('meeting notes') })
    await kovo.control(() => send(inert))
    await kovo.probe(() => send(live))`

  it('TP twin (query): an address beside a deep body still counts', async t => {
    const r = await prove(t, IN_QUERY)
    assert.equal(r.out.confirmed, true, r.dump)
  })

  it('clean twin of the query address: nothing is confirmed', async t => {
    const r = await prove(t, IN_QUERY, false)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_no_connection_hit', r.dump)
  })
})

describe('a deep body that holds our address', () => {
  /** Refused by name: the hint names the request and shows no address. */
  const assertRefused = (r: Awaited<ReturnType<typeof prove>>, request: RegExp): void => {
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, TOO_DEEP, r.dump)
    assert.match(r.out.hint ?? '', request)
    assert.doesNotMatch(r.out.hint ?? '', /kovo-canary-/)
    assert.equal(r.count(`oob.custody_rejected.${TOO_DEEP}`), 1, r.dump)
    assert.equal(r.count('oob.event_recorded'), 0, r.dump)
  }

  it('refuses the round and names the request, although the app called back', async t => {
    const r = await prove(t, `await post('/docs', { body: doc(live) })${PAIR}`)
    assertRefused(r, /POST \/docs /)
  })

  it('an address in the path of that request stays out of the hint', async t => {
    const r = await prove(
      t,
      `const { token } = await (await post('/token', { url: live })).json()
      await post('/docs/' + token, { body: doc(live) })${PAIR}`,
    )
    assertRefused(r, /POST \/docs\/:id /)
  })

  it('an inert address is refused too: the control may not be dropped unseen', async t => {
    const r = await prove(t, `await post('/docs', { body: doc(inert) })${PAIR}`)
    assertRefused(r, /POST \/docs /)
  })

  it('an address spelled with a JSON escape is seen', async t => {
    const r = await prove(
      t,
      `const { token } = await (await post('/token', { url: live })).json()
      const body = JSON.stringify({ body: doc('TEXT') }).replace('TEXT', '\\\\u006b' + token.slice(1))
      await a.fetch('/docs', { method: 'POST', body, headers: { 'content-type': 'application/json' } })${PAIR}`,
    )
    const saved = r.app.bodies.find(raw => raw.includes('u006b'))
    assert.ok(
      saved !== undefined && !/kovo-canary-[a-f0-9]{32}/.test(saved),
      r.app.bodies.join('\n'),
    )
    assert.match(saved, /\\u006bovo-canary-[a-f0-9]{32}/)
    assertRefused(r, /POST \/docs /)
  })

  it('a body nested far deeper than any call stack is still searched', () => {
    const levels = 200_000
    const json = JSON.parse('{"a":'.repeat(levels) + '"address"' + '}'.repeat(levels)) as unknown
    assert.deepEqual(failureOf(scalarLeaves(json)), {
      ...{ kind: 'body_too_deep', maxDepth: VERIFY_PAYLOAD_MAX_LEAF_DEPTH },
    })
    assert.ok(jsonTexts(json).includes('address'))
  })

  it('is no refutation: the object was never judged', () => {
    assert.equal(classifyKernelRejectCode(TOO_DEEP), 'inconclusive')
  })
})
