/**
 * The next step two non-kernel rejections carry, with every verdict unchanged.
 *   - `browser_exec_probe_hydration_unsettled`: a live probe page that closed silent (`hydration: null`, no callback), a
 *     refused binding call and a visit that never settled each name their own cause.
 *   - `query_differential`: volatile create answers are sent to their `GET` readbacks and an erroring false arm to a slot
 *     that answers `2xx`. Real prove host -> live egress -> untouched kernel over a `127.0.0.1` target.
 */
import assert from 'node:assert/strict'
import { text } from 'node:stream/consumers'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { probeHydrationUnsettledHint } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { liveRound } from './helpers/live-witness-round.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** The v1 script members a hint must never send the model back to. */
const RETIRED = /\bkovo\.(?:prove|diff|bind|http|browser)\b|\bbrowser\.visit\b/

describe('browser_exec_probe_hydration_unsettled names its cause', () => {
  const unswept = { viewerArm: 'probe', settleSweep: 'unavailable' } as const

  it('a live probe page that closed silent rejects with a next step', async () => {
    const { out } = await liveRound('bob', 0, undefined, unswept)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_probe_hydration_unsettled')
    const hint = out.hint ?? ''
    assert.match(hint, /live user\.newPage\(\) page that closed before any call/)
    assert.match(hint, /Before the phase returns, await/)
    assert.match(hint, /\.waitFor\(\{ state: 'attached' \}\)/)
    assert.doesNotMatch(hint, RETIRED)
  })

  it('a clean twin that fired still rejects, and an executing probe still confirms', async () => {
    const fired = await liveRound('bob', 1, undefined, { ...unswept, twin: 'fired' })
    assert.deepEqual([fired.out.confirmed, fired.out.reasonCode], [false, 'clean_twin_fired'])
    const { out } = await liveRound('bob', 1, undefined, unswept)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  const probe = (over: Partial<BrowserAttestationRecord>): BrowserAttestationRecord =>
    ({
      ...{ rejectedAttempts: 0, callbackCount: 0, hydration: null },
      ...{ renderedMarkupCarriesNonce: false, ...over },
    }) as unknown as BrowserAttestationRecord

  it('says whether the rendered markup held the nonce', () => {
    assert.match(probeHydrationUnsettledHint(probe({})), /was not seen in the rendered markup/)
    const rendered = probeHydrationUnsettledHint(probe({ renderedMarkupCarriesNonce: true }))
    assert.match(rendered, /was in the rendered markup/)
  })

  it('a refused binding call and an unsettled visit are never told to wait for the target', () => {
    const refused = probeHydrationUnsettledHint(probe({ rejectedAttempts: 2 }))
    assert.match(refused, /called the host execution binding 2 time\(s\)/)
    const hydration = { kind: 'unreadable', reason: 'test', elapsedMs: 900 } as const
    const unsettled = probeHydrationUnsettledHint(probe({ hydration }))
    assert.match(unsettled, /never settled \(unreadable after 900ms\)/)
    for (const hint of [refused, unsettled]) {
      assert.doesNotMatch(hint, /waitFor/)
      assert.doesNotMatch(hint, RETIRED)
    }
  })
})

/** `bound`: the integer-parsing clean twin, whose reads never depend on the predicate. */
type Variant = 'interpreted' | 'bound'

/**
 * `POST|PUT /filters` saves a filter under a fresh id, `GET /results` runs the last one saved; `GET /rows` runs its own
 * `id`, stamps each answer (`/rows/stamped`) or refuses the unequal predicate (`/rows/<status>`).
 */
async function run(t: TestContext, variant: Variant, script: string): Promise<ProofScriptOutcome> {
  let saved = ''
  let n = 0
  const shows = (filter: string): boolean => {
    const eq = /(\d+)\s*=\s*(\d+)/.exec(filter)
    return variant === 'interpreted' ? !eq || eq[1] === eq[2] : Number.parseInt(filter, 10) === 1
  }
  const { origin } = await listenDisposable(t, async (req, res) => {
    const send = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    const url = new URL(req.url ?? '/', 'http://loopback')
    n += 1
    if (req.method !== 'GET') {
      saved = (JSON.parse(await text(req)) as { filter: string }).filter
      return send(201, { id: `f-${n}` })
    }
    const filter = url.pathname === '/results' ? saved : (url.searchParams.get('id') ?? '')
    const rows = shows(filter) ? [{ label: 'alpha-record' }] : []
    const mode = url.pathname.split('/')[2]
    if (mode === 'stamped') return send(200, { rows, stamp: `s-${n}` })
    if (mode !== undefined && rows.length === 0) return send(Number(mode), { error: 'refused' })
    return send(200, { rows })
  })
  const rt = await createSeamScanRuntime({ target: origin })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'query_differential', mode: 'sqli_boolean', script })
}

const PAIR = "const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })"
const saveBy = (method: string): string =>
  `const save = filter => kovo.users.anon.fetch('/filters', { method: '${method}', json: { filter } })`
const armsOf = (send: string): string => `
  await kovo.control('baseline', () => ${send}(bp.base))
  await kovo.control('trueArm', () => ${send}(bp.trueArm))
  await kovo.control('falseArm', () => ${send}(bp.falseArm))`
const readArms = (path: string): string => `${PAIR}
  const read = id => kovo.users.anon.fetch('${path}?id=' + encodeURIComponent(id))
  ${armsOf('read')}`
/** The round the volatile hint describes. */
const READBACKS = `${PAIR}
  ${saveBy('POST')}
  const results = () => kovo.users.anon.fetch('/results')
  await kovo.setup(async () => { await save(bp.base); await save(bp.trueArm) })
  await kovo.control(results)
  await save(bp.falseArm)
  await kovo.probe(results)`

const VOLATILE_STEP = /judge only the GET readbacks/

describe('query_differential ambiguous_baseline_volatile', () => {
  for (const method of ['POST', 'PUT'])
    it(`${method} create arms are sent to kovo.setup() and their GET readbacks`, async t => {
      const out = await run(t, 'interpreted', `${PAIR}\n${saveBy(method)}\n${armsOf('save')}`)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'ambiguous_baseline_volatile', JSON.stringify(out))
      const hint = out.hint ?? ''
      assert.ok(hint.includes(`The judged arms are ${method} answers`), hint)
      assert.match(hint, VOLATILE_STEP)
      assert.match(hint, /true arm in kovo\.setup\(\)/)
      assert.doesNotMatch(hint, RETIRED)
    })

  it('the round the hint describes confirms, and never on the bound twin', async t => {
    const vulnerable = await run(t, 'interpreted', READBACKS)
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    const clean = await run(t, 'bound', READBACKS)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.doesNotMatch(clean.hint ?? '', VOLATILE_STEP)
  })

  it('volatile GET arms of a bound twin reject without the create advice', async t => {
    const out = await run(t, 'bound', readArms('/rows/stamped'))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'ambiguous_baseline_volatile', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', VOLATILE_STEP)
  })
})

describe('query_differential false_arm_error', () => {
  for (const status of [400, 404, 500])
    it(`a ${status} false arm: both arms must answer 2xx`, async t => {
      const out = await run(t, 'interpreted', readArms(`/rows/${status}`))
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'false_arm_error', JSON.stringify(out))
      const hint = out.hint ?? ''
      assert.ok(hint.includes(`The false arm answered HTTP ${status} (`), hint)
      assert.match(hint, /Both the true arm and the false arm must answer HTTP 2xx/)
      assert.match(hint, /answers 200 with an empty or reduced result/)
      assert.doesNotMatch(hint, RETIRED)
    })

  it('a slot that answers 200 either way confirms, and never on the bound twin', async t => {
    const vulnerable = await run(t, 'interpreted', readArms('/rows'))
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    const clean = await run(t, 'bound', readArms('/rows'))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })
})
