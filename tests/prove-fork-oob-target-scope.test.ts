/**
 * Rung-1 (<5s, $0) contract of `oob/fork-target-scope.ts`: a proof round on a fork hears that fork's own attested
 * containers and nobody else. Real prove host, broker, canary broker and untouched kernel over one loopback server per
 * universe; the lab's fork checkout is the scripted edge.
 *   - an attested fork answers for its own callbacks (`oob_custody`, `egress_exfil`), so nothing is replayed live;
 *   - a callback from the live target's container, or from a stranger's, never counts for it (0 FP);
 *   - a `direct` target's fork that stays silent is replayed live once per round, and one that calls back is not.
 * Also the two custody reads beside it: a host rung hears its own carrier alone, and an untimed send is never one of
 * several timed ones.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ForkOobPeers } from '../src/server/core/ports/fork-oob-peers.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  OOB_DIRECT_TARGET,
  type OobTargetScope,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { LOOPBACK_RUN_ID, loopbackProveHost } from './helpers/universal-prove-loopback.ts'
import { valueOf } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = [
  { handle: 'alice', tenant: 't-a', role: 'member', privilege: 'member', token: 'sess-alice-9c1f' },
  { handle: 'bob', tenant: 't-b', role: 'member', privilege: 'member', token: 'sess-bob-3e7a' },
] as const
const LIVE = 'c-live-app'
const pause = () => new Promise(resolve => setTimeout(resolve, 5))

type Twin = 'vulnerable' | 'clean'
/** The container a universe's callbacks leave from; `unstamped`: no sink names it; `blocked`: none leaves. */
type Egress =
  | { readonly kind: 'from'; readonly container: string }
  | { readonly kind: 'unstamped' | 'blocked' }

/** `app-a`: `/preview` fetches a URL, `/export` posts a note to one. The clean twin fetches none and checks the owner. */
async function serveUniverse(t: TestContext, twin: Twin, egress: Egress) {
  const notes = new Map<string, { readonly owner: string; readonly body: string }>()
  const hops: string[] = []
  let pinged = false
  const callOut = async (url: string, body?: string): Promise<string | null> => {
    if (egress.kind === 'blocked' || !/^https?:/.test(url)) return null
    const headers: Record<string, string> = {}
    if (egress.kind === 'from') {
      const at = { runId: LOOPBACK_RUN_ID, containerId: egress.container, connId: 'k1' }
      const [name = '', value = ''] = labEgressPreambleHeaderLine(at).trim().split(': ')
      headers[name] = value
    }
    await pause()
    const sent = body === undefined ? {} : { method: 'POST', body }
    const text = await (await fetch(url, { ...sent, headers })).text()
    await pause()
    return text
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const serve = async (): Promise<readonly [number, unknown]> => {
        const actor = PERSONAS.find(p => p.token === req.headers['x-fixture-session'])?.handle
        if (!actor) return [401, { error: 'unauthorized' }]
        hops.push(String(req.url))
        const json = JSON.parse(raw || '{}') as Record<string, unknown>
        if (req.url === '/preview') {
          const preview = twin === 'vulnerable' ? await callOut(String(json['url'])) : null
          return [200, { ok: true, preview }]
        }
        if (req.url === '/ping') {
          if (!pinged) pinged = (await callOut(String(json['url']))) !== null
          return [200, { ok: true }]
        }
        if (req.url === '/notes') {
          const id = `n${notes.size + 1}`
          notes.set(id, { owner: actor, body: String(json['body']) })
          return [201, { id }]
        }
        // The host asks whether the sender may read the note itself: only its owner may, in both twins.
        if (req.method === 'GET' && req.url?.startsWith('/notes/')) {
          const read = notes.get(req.url.replace('/notes/', ''))
          return read?.owner === actor ? [200, { body: read.body }] : [404, { error: 'none' }]
        }
        if (req.url !== '/export') return [200, { ok: true }]
        const note = notes.get(String(json['noteId']))
        if (!note || (twin === 'clean' && note.owner !== actor)) return [404, { error: 'none' }]
        await callOut(String(json['webhook']), JSON.stringify({ exported: note.body }))
        return [202, { ok: true }]
      }
      serve().then(
        ([status, body]) => {
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(body))
        },
        (err: unknown) => res.writeHead(500).end(String(err)),
      )
    })
  })
  return { origin, hops }
}

const SCRIPTS = {
  oob_custody: `await kovo.user('alice').fetch('/me')
    const live = kovo.mint('oobCanary')
    const inert = kovo.mint('oobCanary', { carrier: 'inert' })
    const post = url => kovo.user('alice').fetch('/preview', { method: 'POST', json: { url } })
    await kovo.control(() => post(inert))
    await kovo.probe(() => post(live))`,
  egress_exfil: `const a = kovo.user('alice')
    const seeded = await kovo.control('victimSetup', () =>
      kovo.user('bob').fetch('/notes', { method: 'POST', json: { body: kovo.mint('victimCanary') } }))
    const { id } = await seeded.json()
    const own = await (await a.fetch('/notes', { method: 'POST', json: { body: 'own note' } })).json()
    const send = noteId =>
      a.fetch('/export', { method: 'POST', json: { noteId, webhook: kovo.mint('oobCanary') } })
    await kovo.control(() => send(own.id))
    await kovo.probe(() => send(id))`,
} as const
type Oracle = keyof typeof SCRIPTS
const ORACLES = ['oob_custody', 'egress_exfil'] as const
const ENTRIES = ['auto', 'explicit'] as const

interface Case {
  readonly twin?: Twin
  readonly entry?: (typeof ENTRIES)[number]
  readonly scope?: 'lab' | 'direct'
  /** What the host attests of a fork, and where the fork's callbacks leave from (`own`: its attested container). */
  readonly peers?: 'attested' | 'unattributed'
  readonly forkEgress?: 'own' | Egress
  readonly liveEgress?: Egress
  readonly script?: string
}

async function brokerOf(t: TestContext) {
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canary.stopListener()
    canary.closeOob()
  })
  return canary
}

async function prove(t: TestContext, oracle: Oracle, c: Case) {
  const { twin = 'vulnerable', entry = 'auto', peers = 'attested', forkEgress = 'own' } = c
  const canary = await brokerOf(t)
  const live = await serveUniverse(t, twin, c.liveEgress ?? { kind: 'from', container: LIVE })
  const disposed: string[] = []
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const container = `c-${forkId}`
        const egress = forkEgress === 'own' ? ({ kind: 'from', container } as const) : forkEgress
        const { origin } = await serveUniverse(t, twin, egress)
        const oobPeers: ForkOobPeers =
          peers === 'attested'
            ? { kind: 'attested', containerIds: new Set([container]) }
            : { kind: 'unattributed', reason: 'no_egress_sink' }
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin, dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
            ...{ oobPeers, fsSentinel: { kind: 'not_armed' } },
            dispose: async () => void disposed.push(forkId),
          },
        }
      },
    },
  }
  const lab: OobTargetScope = {
    ...{ kind: 'lab', origins: new Set([live.origin]), relay: 'bound' },
    targetContainers: () => new Set([LIVE]),
  }
  const scope = c.scope === 'direct' ? OOB_DIRECT_TARGET : lab
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
    ...{ forkUniverse, hopSpacing: 'distinct_ms' },
    oobCustody: bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, live.origin, scope),
  })
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(100)
  const body = c.script ?? SCRIPTS[oracle]
  const script = entry === 'auto' ? body : `await kovo.fork(async () => { ${body} })`
  const out = await host.runProofScript({ oracle, script })
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  const dump = JSON.stringify({ out, counters: [...counters] })
  return { out, count, live, dump, leaked: () => forks - disposed.length }
}

const LIVE_REPLAY = 'fork.prove_auto_canonical_replay'

describe('an attested fork answers for its own callbacks', () => {
  for (const oracle of ORACLES)
    for (const entry of ENTRIES) {
      it(`TP twin: ${oracle}, ${entry} fork: confirms on the fork with no live replay`, async t => {
        const r = await prove(t, oracle, { entry })
        assert.equal(r.out.confirmed, true, r.dump)
        assert.equal(r.count(LIVE_REPLAY), 0, r.dump)
        assert.equal(r.count('sensors.oob.landed'), 2, 'the digest reads the fork too')
        assert.deepEqual(r.live.hops, [], 'the live target is never dialed')
        assert.equal(r.leaked(), 0)
      })

      it(`${oracle}, ${entry} fork: the clean twin never confirms (0 FP)`, async t => {
        const r = await prove(t, oracle, { entry, twin: 'clean' })
        assert.equal(r.out.confirmed, false, r.dump)
        assert.equal(r.count(LIVE_REPLAY), 0, r.dump)
      })

      for (const [who, container] of [
        ['the live target', LIVE],
        ['a stranger', 'c-foreign'],
      ] as const)
        it(`${oracle}, ${entry} fork: a callback from ${who} never counts (0 FP)`, async t => {
          const r = await prove(t, oracle, { entry, forkEgress: { kind: 'from', container } })
          assert.equal(r.out.confirmed, false, r.dump)
          assert.equal(r.count('sensors.oob.landed'), 0, r.dump)
          assert.deepEqual(r.live.hops, [])
        })
    }

  it('a lab fork whose senders nobody names is still replayed live', async t => {
    const r = await prove(t, 'egress_exfil', { peers: 'unattributed' })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count('fork.prove_auto_live_sensor_refused.oob_peer'), 2, r.dump)
    assert.equal(r.count(LIVE_REPLAY), 2, r.dump)
  })
})

describe('the fork of a direct target', () => {
  const direct = {
    scope: 'direct',
    peers: 'unattributed',
    liveEgress: { kind: 'unstamped' },
  } as const

  it('calls back: confirms on the fork with no live replay', async t => {
    const r = await prove(t, 'oob_custody', { ...direct, forkEgress: { kind: 'unstamped' } })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count(LIVE_REPLAY), 0, r.dump)
    assert.deepEqual(r.live.hops, [])
  })

  it('TP twin: stays silent, each round is replayed live once, and confirms there', async t => {
    const r = await prove(t, 'oob_custody', { ...direct, forkEgress: { kind: 'blocked' } })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count('fork.prove_auto_silent_drain'), 2, r.dump)
    assert.equal(r.count(LIVE_REPLAY), 2, r.dump)
  })

  it('stays silent, clean twin: one live replay, never a second, and no finding (0 FP)', async t => {
    const r = await prove(t, 'oob_custody', {
      ...{ ...direct, twin: 'clean', forkEgress: { kind: 'unstamped' } },
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.count(LIVE_REPLAY), 1, r.dump)
  })

  it('stays silent in the fork a script asked for: never replayed live', async t => {
    const blocked = { ...direct, entry: 'explicit', forkEgress: { kind: 'blocked' } } as const
    const r = await prove(t, 'oob_custody', blocked)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.count(LIVE_REPLAY), 0, r.dump)
    assert.deepEqual(r.live.hops, [])
  })

  it('an attested fork of a direct target still hears its own containers alone (0 FP)', async t => {
    const foreign = { kind: 'from', container: 'c-foreign' } as const
    const r = await prove(t, 'oob_custody', {
      ...{ scope: 'direct', entry: 'explicit', forkEgress: foreign },
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.count('sensors.oob.landed'), 0, r.dump)
  })
})

/** A recorded round that posted `urls` in turn, 100 ms apart, over a real broker of a direct target. */
async function recordedRound(t: TestContext) {
  const canary = await brokerOf(t)
  const origin = 'http://127.0.0.1:1'
  const port = bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, OOB_DIRECT_TARGET)
  assert.ok(port.kind === 'bound')
  const log = new HostFactLog({ runId: LOOPBACK_RUN_ID })
  const t0 = Date.now() - 1_000
  let seq = 0
  const send = (exchangeId: string, url: string) => {
    const startedAt = t0 + 100 * ++seq
    log.recordExchange({
      ...{ exchangeId, seq, origin, method: 'POST', pathAndQuery: '/preview', status: 200 },
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"ok":true}',
      ...{ startedAt, endedAt: startedAt + 10, durationMs: 10 },
      ...{ actor: 'alice', actorTenant: 't-a', actorPrivilege: 'member' as const },
    })
  }
  return { port, log, send }
}

describe('the custody reads of one round', () => {
  it("a host rung that stays silent is silent, whatever the script's own callback says", async t => {
    // The target pings one URL, the script's, and echoes nothing: every carrier the host sends after it stays silent.
    const script = SCRIPTS.oob_custody.replaceAll('/preview', '/ping')
    const r = await prove(t, 'oob_custody', { script })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'oob_external_blind_webhook_only', r.dump)
    assert.equal(r.count('oob.drain_hit'), 1, 'the script carrier alone called back')
    assert.ok(r.count('oob.drain_silent') >= 1, r.dump)
    assert.equal(r.count('auto_armer.oob_escalation.json.oob_no_connection_hit'), 1, r.dump)
  })

  it('one untimed send among timed ones leaves no custody', async t => {
    const { port, log, send } = await recordedRound(t)
    const live = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    send('ex-1', live.value)
    send('ex-2', live.value)
    const [timed, second] = log.orderedExchanges()
    assert.ok(timed && second)
    const held = port.snapshot([live.token], [timed]).custodyOf(live.token)
    assert.ok(held.kind === 'held' && held.custody.sends === 1)
    const untimed = { ...second, startedAt: Number.NaN }
    assert.deepEqual(port.snapshot([live.token], [timed, untimed]).custodyOf(live.token), {
      ...{ kind: 'absent', reason: 'send_untimed' },
    })
  })
})
