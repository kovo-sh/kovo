/**
 * Rung-1 (<10s, $0): a callback address the run's listener cannot make is a named failure, never a skipped control.
 * Real prove host, request broker, canary broker and untouched kernel over one loopback app that fetches what it is sent;
 * the refused address is the scripted edge.
 *   - every way the host's comparison request can end early leaves the round unconfirmed, for the plain callback proof and
 *     the stored one sent again as `principal_b`, although the app calls an earlier address of the round again meanwhile;
 *     the twin in which that request runs confirms;
 *     (`dj-ssm-s1-stored-sink-auto-armer.test.ts` holds the stored comparison that still carries the live address);
 *   - an escalation step without an address is named in the hint and the next one still runs; a wrong URL of ours throws;
 *   - a script reads the same error as before, and an unbacked host still hands it an opaque handle.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { err } from '../src/server/core/fx/result.ts'
import '../src/server/storage/oob-relay.ts'
import {
  bindBrokerOobCustody,
  mintRoundOobCanary,
  OOB_MINT_USAGE,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type {
  ProveOobCarrier,
  ProveOobCustodyPort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { failureOf } from './helpers/result-arms.ts'
import { LOOPBACK_RUN_ID, loopbackProveHost } from './helpers/universal-prove-loopback.ts'

const PERSONAS = [
  { handle: 'alice', tenant: 't-a', role: 'member', privilege: 'member', token: 'sess-alice-9c1f' },
  { handle: 'bob', tenant: 't-a', role: 'member', privilege: 'member', token: 'sess-bob-3e7a' },
] as const
const AUTOBROKER = 'oob.inert_autobroker'
const STORED = 'auto_armer.stored_sink'
const ESCALATION = 'auto_armer.oob_escalation'
const pause = () => new Promise(resolve => setTimeout(resolve, 3))
type BoundPort = Extract<ProveOobCustodyPort, { kind: 'bound' }>

/**
 * `app-a`: `/fetch` fetches a URL, `/save` keeps one for a later `/run`; `echoes` says whether it shows what it read. On
 * every request it also calls the first address it was ever given again (a late callback of an earlier request). The
 * writer's own `/run` comes 20 s after its `/save` on the clock, past the time a callback counts for the `/save` itself.
 */
async function serveApp(t: TestContext, { echoes = true, quickRun = false }: Case) {
  const now = Date.now
  let skewMs = 0
  t.mock.method(Date, 'now', () => now() + skewMs)
  const calls: string[] = []
  let first: string | null = null
  let stored = ''
  const callOut = async (url: string): Promise<string> => {
    if (!URL.canParse(url) || new URL(url).hostname.endsWith('.invalid')) return ''
    calls.push(url)
    await pause()
    const text = await (await fetch(url, { redirect: 'manual' })).text()
    await pause()
    return text
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const serve = async (): Promise<readonly [number, unknown]> => {
        const json = JSON.parse(raw || '{}') as Record<string, unknown>
        if (req.url === '/token') return [200, { token: String(json['url']).split('/').at(-1) }]
        const actor = PERSONAS.find(p => p.token === req.headers['x-fixture-session'])
        if (req.url?.startsWith('/run') && actor?.handle === 'alice' && !quickRun)
          skewMs += 20_000
        if (first !== null) await callOut(first)
        const url = String(json['url'] ?? '')
        if (url.startsWith('http://')) first ??= url
        if (req.url === '/save') {
          stored = url
          return [201, { id: 'hook-7f3a' }]
        }
        const read = await callOut(req.url?.startsWith('/run') ? stored : url)
        return [200, { read: echoes ? read : '' }]
      }
      serve().then(
        ([status, body]) => {
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(body))
        },
        (e: unknown) => res.writeHead(500).end(String(e)),
      )
    })
  })
  return { origin, calls, firstCalls: () => calls.filter(c => c === first).length }
}

const PRELUDE = `const a = kovo.user('alice')
  const post = (path, json, init) => a.fetch(path, { method: 'POST', json, ...init })
  const live = kovo.mint('oobCanary')
`
/** No comparison request at all: the host makes it (`oob_control_missing`). */
const PLAIN = `${PRELUDE}
  await kovo.probe(() => post('/fetch', { url: live }))`
/** The comparison was stored but never run: the host runs both again as `principal_b` (`oob_control_trigger_missing`). */
const STORED_FLOW = (init = '{}') => `${PRELUDE}
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => post('/save', { url: inert }, ${init}))
  await kovo.probe(() => post('/save', { url: live }, ${init}))
  await kovo.control('afterRead', () => post('/run', {}, ${init}))`
/** A stored probe whose run names the id its write returned: sent again, it would run the first object. */
const RUN_BY_ID = `${PRELUDE}
  const { probe } = await kovo.probe(() => post('/save', { url: live }))
  const { id } = await probe.json()
  await kovo.control('afterRead', () => post('/run/' + id, {}))`

interface Case {
  readonly script: string
  /** Whether the app shows what it fetched (default: yes). */
  readonly echoes?: boolean
  /** The writer's `/run` comes at once, not 20 s later. */
  readonly quickRun?: boolean
  /** The listener behind the round (default: the run's real one). */
  readonly port?: (real: BoundPort, canary: CanaryBroker, origin: string) => ProveOobCustodyPort
}

async function prove(t: TestContext, c: Case) {
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canary.stopListener()
    canary.closeOob()
  })
  const app = await serveApp(t, c)
  const real = bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, app.origin, OOB_DIRECT_TARGET)
  assert.ok(real.kind === 'bound')
  const { host, counters } = loopbackProveHost(t, app.origin, PERSONAS, {
    hopSpacing: 'distinct_ms',
    oobCustody: c.port?.(real, canary, app.origin) ?? real,
  })
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(150)
  const out = await host.runProofScript({ oracle: 'oob_custody', script: c.script })
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, app, dump: JSON.stringify({ out, counters: [...counters] }) }
}

/** The real listener, which has no address for the host's own `carrier` mints (the script's `skip` mints still work). */
const without =
  (carrier: ProveOobCarrier, skip: number) =>
  (real: BoundPort): BoundPort => {
    let asked = 0
    return {
      ...real,
      mintOobCallback: (c, reply) =>
        c === carrier && ++asked > skip
          ? err({ kind: 'no_base', carrier: c, base: 'isolated internal base' })
          : real.mintOobCallback(c, reply),
    }
  }

describe('plain callback proof: no comparison request, no finding', () => {
  it('TP twin: the host makes the comparison and the round confirms', async t => {
    const r = await prove(t, { script: PLAIN })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count('oob.inert_control_brokered'), 2, r.dump)
  })

  for (const [step, port, calls] of [
    ['the comparison address', without('inert', 0), 1],
    ['the fresh address of the probe after it', without('live', 1), 2],
  ] as const)
    it(`${step} cannot be made: unconfirmed, and the reason names the control`, async t => {
      const r = await prove(t, { script: PLAIN, port })
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, 'oob_control_missing', r.dump)
      assert.equal(r.count(`${AUTOBROKER}.unminted`), 1, r.dump)
      assert.equal(r.count('oob.inert_control_brokered'), 0, r.dump)
      assert.ok(r.app.firstCalls() >= calls, `the app called back ${r.app.firstCalls()} times`)
    })

  it('a comparison that still carries the live address is no comparison', async t => {
    // The app gave the bare token back: the host swaps the address, and the token stays.
    const script = `${PRELUDE}
      const { token } = await (await post('/token', { url: live })).json()
      await kovo.probe(() => post('/fetch', { url: live, note: token }))`
    const r = await prove(t, { script })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_control_missing', r.dump)
    assert.equal(r.count(`${AUTOBROKER}.not_carried`), 1, r.dump)
  })

  it('a stored probe run by the id its write returned is not sent again', async t => {
    const r = await prove(t, { script: RUN_BY_ID, quickRun: true })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_control_missing', r.dump)
    assert.equal(r.count(`${AUTOBROKER}.create_bound_trigger_skipped`), 1, r.dump)
  })
})

describe('stored callback proof sent again as principal_b: no comparison request, no finding', () => {
  it('TP twin: both flows run again and the round confirms', async t => {
    const r = await prove(t, { script: STORED_FLOW() })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count(`${STORED}.confirmed`), 2, r.dump)
  })

  for (const [step, port] of [
    ['the comparison address', without('inert', 1)],
    ['the fresh address of the probe after it', without('live', 1)],
  ] as const)
    it(`${step} cannot be made: unconfirmed, and the reason names the control`, async t => {
      const r = await prove(t, { script: STORED_FLOW(), port })
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, 'oob_control_trigger_missing', r.dump)
      assert.equal(r.count(`${STORED}.rejected.unminted`), 1, r.dump)
      assert.equal(r.count(`${STORED}.confirmed`), 0, r.dump)
      assert.ok(r.app.firstCalls() >= 1, 'the app called an earlier address')
    })

  it('a flow run by the id its write returned is not sent again', async t => {
    const r = await prove(t, { script: RUN_BY_ID })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_control_trigger_missing', r.dump)
    assert.equal(r.count(`${STORED}.declined.create_bound_trigger`), 1, r.dump)
  })

  it('a flow with a credential of its own is not sent as somebody else', async t => {
    const script = STORED_FLOW(`{ headers: { 'x-api-key': 'own' } }`)
    const r = await prove(t, { script })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_control_trigger_missing', r.dump)
    assert.equal(r.count(`${STORED}.declined.write_carries_caller_auth_headers`), 1, r.dump)
    assert.equal(r.count(`${STORED}.confirmed`), 0, r.dump)
  })
})

describe('escalation steps', () => {
  const PAIRED = `${PRELUDE}
    await kovo.control(() => post('/fetch', { url: kovo.mint('oobCanary', { carrier: 'inert' }) }))
    await kovo.probe(() => post('/fetch', { url: live }))`

  it('a step without an address does not stop the next one, which confirms', async t => {
    const r = await prove(t, { script: PAIRED, echoes: false, port: without('redirect', 0) })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count(`${ESCALATION}.redirect.unminted`), 2, r.dump)
  })

  it('steps without an address confirm nothing and are named in the hint', async t => {
    const port = (real: BoundPort) => without('imds', 0)(without('redirect', 0)(real))
    const r = await prove(t, { script: PAIRED, echoes: false, port })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_external_blind_webhook_only', r.dump)
    const [, named = ''] = (r.out.hint ?? '').split('Host escalation not minted: ')
    assert.match(named, /^redirect: kovo\.mint\("oobCanary".* imds: kovo\.mint\("oobCanary"/s)
  })

  it('a metadata URL of ours that is wrong is a bug, not a missing address', async t => {
    const proof = prove(t, {
      script: PAIRED,
      echoes: false,
      port: (_real, canary, origin) => {
        const issue = canary.issueImdsCarrierSentinel.bind(canary)
        canary.issueImdsCarrierSentinel = (...args) => {
          const target = issue(...args)
          return target && { ...target, credentialsUrl: 'http://elsewhere.test/x' }
        }
        return bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, OOB_DIRECT_TARGET)
      },
    })
    await assert.rejects(proof, /not under its own base/)
  })
})

describe('what a script sees', () => {
  it('a carrier without its base is the same misuse, word for word', async t => {
    const r = await prove(t, {
      script: `kovo.mint('oobCanary', { carrier: 'https' })`,
      port: (_real, canary, origin) => {
        canary.issueHttpsReadbackToken = () => null
        return bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, OOB_DIRECT_TARGET)
      },
    })
    assert.equal(r.out.reasonCode, 'sandbox_api_misuse', r.dump)
    const text =
      `kovo.mint("oobCanary", { carrier: 'https' }): this run's canary broker has no TLS listener ` +
      `(a public base fronts it); use live instead.. Usage: ${OOB_MINT_USAGE}`
    assert.ok(r.out.hint?.includes(text), r.dump)
  })

  it('a host without a listener hands out an opaque handle and proves nothing', async t => {
    const none = { kind: 'unavailable', reason: 'no listener' } as const
    assert.deepEqual(failureOf(mintRoundOobCanary(none, 'live', SECRET_READBACK_REPLY)), {
      ...{ kind: 'unbacked', reason: 'no listener' },
    })
    const r = await prove(t, { script: PLAIN, port: () => none })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'verify_backend_unavailable', r.dump)
  })
})
