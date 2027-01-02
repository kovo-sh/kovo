/**
 * Every blind out-of-band carrier the guidance advertises can confirm on a relay run (Rung 1, < 5s, `$0`).
 *
 * Topology: a real `CanaryBroker` with a public callback base and an internal listener co-bound beside it, so the host
 * cannot attest the two disjoint and the planner sends `internal` only as the redirect's refusal twin. The scripts are lifted verbatim from the
 * agent-facing texts and run through the real prove host and kernel over 127.0.0.1:
 *   - each advertised carrier is a planner rung, confirms on a blind fetcher and never on a target that does not fetch;
 *   - a blind `internal` probe rejects, and its hint steers to those carriers instead of another `internal` probe.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { attestOobAddressClass } from '../src/server/kernel/support/oob-custody-trigger.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../src/server/run-safety-budgets.ts'
import {
  isRefusalTwinStep,
  OOB_MINT_USAGE,
  planOobEscalation,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  externalOnlyHint,
  INTERNAL_CONTROL_OVERLAP_HINT,
} from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// Process-wide: the rounds below run side by side, and `node --test` gives each file its own process.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

const PUBLIC_BASE = 'http://198.18.0.10:8080'
const OVERLAP = 'oob_internal_control_overlap'
const ADDRESS_CLASS = 'oob_internal_address_class_unattested'
const SEND =
  "const send = (url) => kovo.users.owner.fetch('/api/webhooks/test', { method: 'POST', json: { url } })\n"

async function relayBroker(t: TestContext): Promise<CanaryBroker> {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  await broker.startListener({ host: '127.0.0.1', port: 0, publicBaseUrl: PUBLIC_BASE })
  return broker
}

/** One round against a webhook that answers nothing it fetched; `fetches: false` is its clean twin. */
async function prove(t: TestContext, broker: CanaryBroker, fetches: boolean, script: string) {
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { url } = JSON.parse(raw) as { url: string }
    if (fetches && url.startsWith('http://')) {
      // The callback window opens strictly after the probe's host millisecond.
      await new Promise(resolve => setTimeout(resolve, 5))
      const routed = url.replace(PUBLIC_BASE, broker.listenerInfo().localBaseUrl ?? PUBLIC_BASE)
      await (await fetch(routed, { signal: AbortSignal.timeout(2_000) })).text()
    }
    res.writeHead(202, { 'content-type': 'application/json' }).end('{"queued":true}')
  })
  const alice = {
    headers: { 'x-session': 'tok-a' },
    tenant: 'tenant-a',
    role: 'member',
    privilege: 'member',
  } as const
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { alice },
    canaryBroker: broker,
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'oob_custody', script })
  return { out, counters: rt.counters() }
}

const topicSection = (): string => {
  const md = renderProveSdkDocs().find(d => d.file === '03-mint-and-handles.md')?.markdown ?? ''
  const section = /\n## Out-of-band arms[\s\S]*?(?=\n## )/.exec(md)?.[0]
  assert.ok(section, 'the out-of-band section')
  return section
}

/** The carrier each `kovo.probe(...)` of a text mints explicitly. */
const probedCarriers = (text: string): string[] =>
  [...text.matchAll(/kovo\.probe\([^\n]*?carrier: '(\w+)'/g)].map(m => m[1]!)

/** The control + probe pair a hint spells out inline. */
const inlineScript = (hint: string): string =>
  SEND + [...hint.matchAll(/await kovo\.(?:control|probe)\(.*?\}\)\)\)/g)].map(m => m[0]).join('\n')

describe('blind OOB carriers advertised on a relay run', () => {
  it('each advertised script is a planner rung that confirms on the blind fetcher and not on its clean twin', async t => {
    const broker = await relayBroker(t)
    const sentinel = broker.internalSentinelPort()
    assert.equal(sentinel.kind, 'bound')
    const att = attestOobAddressClass(broker.addressClass())
    assert.equal(att, 'cohosted_private_internal')
    const plan = planOobEscalation('json', sentinel, att)
    assert.equal(plan.kind, 'ladder')
    const steps = plan.kind === 'ladder' ? plan.steps : []
    const rungs: readonly string[] = steps.filter(step => !isRefusalTwinStep(step, att))
    assert.ok(!rungs.includes('internal'), 'a relay run settles no blind internal rung on its own')

    const doc = topicSection()
    const docScript = /```ts\n([\s\S]*?)\n```/.exec(doc)?.[1] ?? ''
    const taught = [
      { from: 'topic doc', text: doc, script: `const { owner } = kovo.users\n${docScript}` },
      ...[INTERNAL_CONTROL_OVERLAP_HINT, externalOnlyHint(sentinel)].map(text => ({
        ...{ from: text.slice(0, 40), text, script: inlineScript(text) },
      })),
    ]
    for (const { from, text } of taught) {
      const carriers = probedCarriers(text)
      assert.ok(carriers.length > 0, `${from}: names a blind carrier`)
      for (const c of carriers) assert.ok(rungs.includes(c), `${from}: ${c} is a planner rung`)
    }
    // The two hints spell out one script: each distinct script runs once.
    const scripts = [...new Map(taught.map(x => [x.script, x.from]))]
    await Promise.all(
      scripts.map(async ([script, from]) => {
        const [vulnerable, clean] = await Promise.all(
          [true, false].map(fetches => prove(t, broker, fetches, script)),
        )
        assert.equal(vulnerable?.out.confirmed, true, `${from}: ${JSON.stringify(vulnerable?.out)}`)
        const tier = 'coding_prove.oob.causal.confirmed.internal_imds_boundary'
        assert.ok((vulnerable?.counters[tier] ?? 0) > 0, from)
        assert.equal(clean?.out.confirmed, false, from)
        assert.equal(clean?.out.reasonCode, 'oob_no_connection_hit', from)
      }),
    )
  })

  it('a blind internal probe rejects and is steered to a confirmable proof, not to another internal probe', async t => {
    const script =
      SEND +
      "await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))\n" +
      "await kovo.probe(() => send(kovo.mint('oobCanary', { carrier: 'internal' })))"
    const broker = await relayBroker(t)
    // The host clock jumps the kernel's grace as the broker reads the round: the drain's real wait, without its 15s.
    const now = Date.now.bind(Date)
    const check = broker.checkCanary.bind(broker)
    let skewMs = 0
    t.mock.method(Date, 'now', () => now() + skewMs)
    t.mock.method(broker, 'checkCanary', (...args: Parameters<typeof check>) => {
      const read = check(...args)
      if (read.hits.length > 0 && skewMs === 0) skewMs = OOB_CUSTODY_GRACE_DEFAULT_MS
      return read
    })
    const { out } = await prove(t, broker, true, script)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, ADDRESS_CLASS)
    const hint = out.hint ?? ''
    assert.match(hint, /externalIsPrivate=null, internalIsPrivate=true/)
    assert.deepEqual(probedCarriers(hint), ['imds'])
    assert.match(hint, /read that body back/)
    assert.match(hint, /prove file_boundary/)
  })

  it('the overlap code reads as an evidence gap: no defect of the attempt, no refutation and no lead', () => {
    assert.equal(classifyKernelRejectCode(OVERLAP), 'inconclusive')
    assert.equal(isKernelRefutation(OVERLAP), false)
  })

  it('neither the mint usage nor the SDK carrier docs promise a blind internal confirmation', () => {
    assert.match(SDK_SURFACE_SPEC.mints.oobCanary.doc, /`internal` = [^;]*never blind/)
    assert.match(OOB_MINT_USAGE, /carrier: 'internal'[^;]*a blind hit never confirms/)
    assert.doesNotMatch(OOB_MINT_USAGE, /proves the (?:blind internal|internal redirect) boundary/)
  })
})
