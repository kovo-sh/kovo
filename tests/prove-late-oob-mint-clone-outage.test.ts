/**
 * Rung-1 (<5s, $0) contract of the replay order in `prove-round-runner.ts` `quietWindowAttempt`: a round that mints an
 * `oobCanary` after its first hop on a template clone demands the live target AND outgrows its clone. The live replay needs
 * no fork, so it never waits on an independent boot, which may be out. Real prove host, broker, canary broker and untouched
 * kernel over one loopback server per universe; the lab's fork checkout is the scripted edge.
 *   (1) every Round 1 independent boot fails (an outage over by Round 2): the vulnerable twin confirms, the clean twin is
 *       judged live and rejected;
 *   (2) a clone that refuses an earlier `fsSentinel` mint never reaches the canary: the independent boot does, and the
 *       live replay still follows it.
 */
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ForkNeed, ForkServing } from '../src/server/core/ports/fork-entropy.ts'
import type { ForkWitnessPort } from '../src/server/core/ports/guest-witness-ports.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  labFsSentinelPortOf,
  type ProveForkUniverse,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean'
/** `round1_outage`: no independent boot launches while Round 1 asks for one. */
type Boots = 'healthy' | 'round1_outage'

const PERSONAS: readonly LoopbackPersona[] = [
  {
    handle: 'alice',
    tenant: 't-a',
    role: 'member',
    privilege: 'member',
    token: 'sess-alice-7e20b4',
  },
]
const LIVE_CONTAINER = 'c-live-app'
/** The kernel orders a callback strictly inside its probe on ms clocks: keep both edges off its own millisecond. */
const pause = () => new Promise(resolve => setTimeout(resolve, 5))

/** One universe of `app-a`: the vulnerable twin's `/preview` fetches the URL it is given, from `container`. */
async function serveUniverse(t: TestContext, twin: Twin, container: string) {
  const previews: string[] = []
  const fetchPreview = async (url: string): Promise<string> => {
    const line = labEgressPreambleHeaderLine({
      ...{ runId: LOOPBACK_RUN_ID, containerId: container, connId: 'k1' },
    })
    const [name = '', value = ''] = line.trim().split(': ')
    await pause()
    const text = await (await fetch(url, { headers: { [name]: value } })).text()
    await pause()
    return text
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      void (async () => {
        const reply: Record<string, unknown> = { ok: true }
        if (req.url === '/preview') {
          const target = String(JSON.parse(Buffer.concat(chunks).toString('utf8')).url)
          previews.push(target)
          if (twin === 'vulnerable' && /^https?:/.test(target))
            reply.preview = await fetchPreview(target)
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(reply))
      })().catch((err: unknown) => res.writeHead(500).end(String(err)))
    })
  })
  return { origin, previews }
}

/** A clone's own witness: no round plants or lists an FS sentinel in it. */
const UNUSED_WITNESS: Extract<ForkWitnessPort, { readonly kind: 'bound' }> = {
  kind: 'bound',
  backend: 'kvm_guest',
  witnessDir: '/run/kovo-witness',
  witnessUrl: 'http://127.0.0.1:27204',
  arm: () => assert.fail('no round arms the witness of a clone'),
  fence: () => assert.fail('no round fences the witness of a clone'),
}

/** A lab that serves a template clone wherever one may serve, and an independent boot unless `boots` are out. */
function labOf(t: TestContext, twin: Twin, boots: Boots, sentinelRoot: string) {
  const needs: ForkNeed[] = []
  const fork = async <N extends ForkNeed>(_signal: AbortSignal, _purpose: string, need: N) => {
    const forkId = `kovo_fork_${String(needs.push(need)).padStart(16, '0')}`
    const cloned = need.kind === 'fresh_state'
    if (need.kind === 'independent_boot' && need.why !== 'round_two' && boots === 'round1_outage')
      return { kind: 'unavailable', reason: 'not_started' } as const
    const { origin } = await serveUniverse(t, twin, `c-${forkId}`)
    const universe = {
      ...{ forkId, origin, ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots: NO_FORK_DB },
      fsSentinel: cloned
        ? { kind: 'guest_witness', witness: UNUSED_WITNESS }
        : { kind: 'private_write_dir', hostDir: mkdtempSync(join(sentinelRoot, 'fork-')) },
      entropy: cloned
        ? { kind: 'template_clone', templateId: 'tpl-a', cloneId: forkId, vmgenidUuid: forkId }
        : OWN_BOOT,
      dispose: async () => {},
    } satisfies ProveForkUniverse
    return { kind: 'forked' as const, fork: universe as ForkServing<N, typeof universe> }
  }
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: { forkability: forkableAtS0, fork },
  }
  return { needs, forkUniverse }
}

/** Prove the callback of `/preview` with both canaries minted after the round's first hop (and after `beforeCanary`). */
async function prove(t: TestContext, twin: Twin, boots: Boots, beforeCanary = '') {
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canary.stopListener()
    canary.closeOob()
  })
  const mount = mintLabFsSentinel({ baseDir: tmpdir() })
  t.after(() => removeLabFsSentinel(mount))
  const live = await serveUniverse(t, twin, LIVE_CONTAINER)
  const { needs, forkUniverse } = labOf(t, twin, boots, mount.hostDir)
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
    forkUniverse,
    fsSentinels: labFsSentinelPortOf(mount, 'unused'),
    oobCustody: bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, live.origin, {
      kind: 'lab',
      origins: new Set([live.origin]),
      targetContainers: () => new Set([LIVE_CONTAINER]),
      relay: 'bound',
    }),
  })
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
  const post = (url: string) =>
    `kovo.user('alice').fetch('/preview', { method: 'POST', json: { url: ${url} } })`
  const script = `await kovo.user('alice').fetch('/me')
    ${beforeCanary}
    const live = kovo.mint('oobCanary')
    const inert = kovo.mint('oobCanary', { carrier: 'inert' })
    await kovo.control(() => ${post('inert')})
    await kovo.probe(() => ${post('live')})`
  const out = await host.runProofScript({ oracle: 'oob_custody', script })
  const count = (name: string) => counters.get(`coding_prove.fork.${name}`) ?? 0
  return { out, needs, live, count }
}

const FRESH = { kind: 'fresh_state' } as const
const ROUND_TWO = { kind: 'independent_boot', why: 'round_two' } as const
const HOST_BOUND = { kind: 'independent_boot', why: 'host_bound_sensor_or_fs_sentinel' } as const

describe('a canary minted late on a template clone while independent boots are out', () => {
  it('vulnerable twin: replayed live without asking for a boot, and confirms', async t => {
    const { out, needs, count } = await prove(t, 'vulnerable', 'round1_outage')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(needs, [FRESH, ROUND_TWO])
    assert.equal(count('independent_boot_replay'), 0)
    assert.equal(count('prove_auto_canonical_replay'), 2, 'once per round')
  })

  it('clean twin: judged on the live target and rejected (0 FP)', async t => {
    const { out, needs, live, count } = await prove(t, 'clean', 'round1_outage')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.receiptId, undefined)
    assert.notEqual(out.reasonCode, 'fork_unavailable')
    assert.notEqual(out.reasonCode, 'fork_scope_unsupported')
    assert.deepEqual(needs, [FRESH])
    assert.equal(count('prove_auto_canonical_replay'), 1)
    assert.ok(live.previews.length >= 2, 'the control and the probe reached the live target')
  })
})

describe('a canary only an independent boot reaches', () => {
  const SENTINEL = `kovo.mint('fsSentinel', { webRoot: '/app/public' })`

  it('vulnerable twin: the live replay still follows the independent boot, and confirms', async t => {
    const { out, needs, count } = await prove(t, 'vulnerable', 'healthy', SENTINEL)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(needs, [FRESH, HOST_BOUND, ROUND_TWO])
    assert.equal(count('independent_boot_replay'), 1)
    assert.equal(count('prove_auto_canonical_replay'), 2, 'once per round')
  })

  it('clean twin: takes the same replays and is rejected (0 FP)', async t => {
    const { out, needs, count } = await prove(t, 'clean', 'healthy', SENTINEL)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'fork_scope_unsupported')
    assert.deepEqual(needs, [FRESH, HOST_BOUND])
    assert.equal(count('prove_auto_canonical_replay'), 1)
  })
})
