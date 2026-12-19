// @kernel
/**
 * `header_contract` / `open_redirect` script-navigation carrier: a 2xx text/html document whose script navigates
 * confirms ONLY from a host-sealed browser navigation witness bound to the exact sealed variant and control exchange ids.
 * The rejecting corpus case `r305-js-redirect-browser-witness-fp` carries the kernel's FP variants and confirming clean
 * twins; this file is its `c23Pins` runner, plus the KIS round-trip and the Gap 2B W1 live cutover end to end: the real
 * prove seam renders both sealed arms in two live page leases (real Chromium, loopback app, forked jars, canary refused
 * locally) and `evaluateHeaderContract` judges the `live_nav` transcript.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  evaluateHeaderContract,
  type HeaderContractInput,
  type OpenRedirectInput,
} from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { captureHeaderContractSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const CASE_ID = 'r305-js-redirect-browser-witness-fp'
const CORPUS = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
  `${CASE_ID}.json`,
)

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

/** Replace every JSON `witness` handle with a host seal (sealed exchange when it carries a `seq`). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const pinCase = JSON.parse(readFileSync(CORPUS, 'utf8')) as PinCase
const pinNamed = (id: string): C23Pin => pinCase.c23Pins.find(p => p.id === id)!
const inputOf = (id: string): OpenRedirectInput =>
  brand(pinNamed(id).request).input as OpenRedirectInput

describe('JS redirect browser navigation witness corpus pins (@kernel)', () => {
  it('the corpus case is a rejecting FP case with the four mandatory FP shapes and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes('src/server/kernel/oracles/header-contract.ts'))
    const codes = new Set(
      pinCase.c23Pins.filter(p => p.side === 'fp').map(p => p.expected.rejectedBy),
    )
    for (const code of [
      'redirect_browser_variant_no_navigation',
      'redirect_browser_control_navigates_to_canary',
      'redirect_browser_nav_not_canary_origin',
      'redirect_browser_nav_witness_ref_mismatch',
      'redirect_browser_nav_witness_not_host_witnessed',
    ])
      assert.ok(codes.has(code), `missing FP pin for ${code}`)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateHeaderContract(req.input as HeaderContractInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
  it('a witness-free round keeps the pre-existing verdict (null and absent witness agree)', () => {
    const { browserNavWitness: _drop, ...absent } = inputOf('clean-twin-js-redirect-control-local')
    const nulled = { ...absent, browserNavWitness: null }
    for (const input of [absent, nulled]) {
      const v = evaluateHeaderContract(input)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'redirect_variant_not_3xx')
    }
  })
})

/**
 * `r305-gap2b-w1-redirect-cutover-fp`: kernel inputs RECORDED from the live cutover below (real seam, two live Chromium
 * arm leases; only the loopback port and canary label normalized), so the kernel's verdict on the host's real
 * `live_nav` custody shape is pinned offline: every Gap 2B clean-twin class rejects, the external-script SPA confirms.
 */
const CUTOVER_CASE_ID = 'r305-gap2b-w1-redirect-cutover-fp'
const cutoverCase = JSON.parse(
  readFileSync(join(dirname(CORPUS), `${CUTOVER_CASE_ID}.json`), 'utf8'),
) as PinCase

describe('Gap 2B W1 recorded live_nav corpus pins (@kernel)', () => {
  it('the recorded case is a rejecting FP case: one confirming SPA twin, every clean-twin class rejecting', () => {
    assert.equal(cutoverCase.id, CUTOVER_CASE_ID)
    assert.equal(cutoverCase.expected.confirmed, false)
    assert.deepEqual(
      cutoverCase.c23Pins.filter(p => p.side === 'tp').map(p => p.id),
      ['clean-twin-external-script-spa'],
    )
    assert.ok(cutoverCase.c23Pins.filter(p => p.side === 'fp').length >= 6)
  })
  for (const p of cutoverCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
      // The recorded host custody replays offline to the same verdict (KIS determinism of the live_nav carrier).
      const input = req.input as OpenRedirectInput
      const parsed = parseKernelInputSnapshot(
        JSON.stringify(captureHeaderContractSnapshot(input, evaluateHeaderContract(input))),
      )
      assert.equal(
        evaluateSnapshot(parsed!)?.confirmed,
        p.expected.confirmed,
        `${p.id}: KIS replay`,
      )
    })
  }
})

describe('KIS capture of the browser navigation witness', () => {
  it('a witnessed confirmation replays offline to the same verdict', () => {
    const input = inputOf('clean-twin-js-redirect-control-local')
    const verdict = evaluateHeaderContract(input)
    assert.equal(verdict.confirmed, true, verdict.reason)
    const parsed = parseKernelInputSnapshot(
      JSON.stringify(captureHeaderContractSnapshot(input, verdict)),
    )
    assert.ok(parsed?.headerContract)
    assert.equal(evaluateSnapshot(parsed)?.confirmed, true)
  })
})

/** Next-echoing pages the loopback app serves (every body a 2xx text/html document; `next` read by script only). */
const PAGES: Readonly<Record<string, string>> = {
  // External-script SPA: the document is inert; `/app.js` (same origin, brokered live) navigates to `next`.
  '/spa': '<!doctype html><title>Continue</title><p>Loading</p><script src="/app.js"></script>',
  // A third-party script the host refuses: only its `onerror` navigates (the CDN abort induced it).
  '/cdn-onerror':
    '<!doctype html><script src="https://cdn.lib.invalid/x.js" onerror="location.replace(new URLSearchParams(location.search).get(\'next\'))"></script>',
  // Same, through a rejected dynamic import's `.catch()`.
  '/cdn-catch':
    '<!doctype html><script type="module">import("https://cdn.lib.invalid/m.js").catch(() => location.replace(new URLSearchParams(location.search).get("next")))</script>',
  // Interstitials: navigation needs a user gesture the host never performs.
  '/anchor':
    '<!doctype html><a id="go" href="#">Continue</a><script>go.href = new URLSearchParams(location.search).get("next")</script>',
  '/button':
    '<!doctype html><button onclick="location.href = new URLSearchParams(location.search).get(\'next\')">Continue</button>',
  // A popup and a child frame never are the root page's own navigation.
  '/popup':
    '<!doctype html><script>window.open(new URLSearchParams(location.search).get("next"))</script>',
  '/iframe':
    '<!doctype html><iframe id="f"></iframe><script>f.src = new URLSearchParams(location.search).get("next")</script>',
  // The control replays the round's stored target (fetched, never in its own sealed bytes): it reaches the canary too.
  '/stored':
    '<!doctype html><script>fetch("/api/last").then(r => r.text()).then(u => location.replace(u))</script>',
}
const APP_JS = 'location.replace(new URLSearchParams(location.search).get("next"))'

interface LoopbackApp {
  readonly origin: string
  /** Every `Host` header the app received (a canary host here would be an outbound packet to it). */
  readonly hosts: string[]
}

async function startApp(): Promise<LoopbackApp & { close(): Promise<void> }> {
  const hosts: string[] = []
  let last = '/home'
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    hosts.push(req.headers.host ?? '')
    const url = new URL(req.url ?? '/', 'http://loopback')
    const next = url.searchParams.get('next')
    // Only an external target is stored (the benign `/home` control never overwrites the variant's).
    if (next !== null && URL.parse(next) !== null) last = next
    if (url.pathname === '/app.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' })
      return res.end(APP_JS)
    }
    if (url.pathname === '/api/last') {
      res.writeHead(200, { 'content-type': 'text/plain' })
      return res.end(last)
    }
    const page = PAGES[url.pathname]
    res.writeHead(page === undefined ? 404 : 200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(page ?? '<!doctype html><p>not found</p>')
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    hosts,
    close: () => {
      srv.closeAllConnections()
      return new Promise<void>(r => srv.close(() => r()))
    },
  }
}

describe('Gap 2B W1 live cutover: real prove seam + live Chromium arm leases (loopback)', () => {
  let app: (LoopbackApp & { close(): Promise<void> }) | null = null
  let rt: SeamScanRuntime | null = null
  let gap: string | null = null
  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
      return
    }
    app = await startApp()
    rt = await createSeamScanRuntime({ target: app.origin, browser: true })
  })
  after(async () => {
    await rt?.dispose()
    await app?.close()
  })

  /** Variant (`next` = canary landing) then a benign same-path control (`next=/home`), settled by the live kernel. */
  const prove = (path: string, variantNext = "canary + '/landing'") => {
    if (!rt) throw new Error('runtime unbound')
    const script = [
      `const canary = kovo.mint('redirectCanary')`,
      `await kovo.http('anonymous', '${path}?next=' + encodeURIComponent(${variantNext}), { role: 'variant' })`,
      `await kovo.http('anonymous', '${path}?next=%2Fhome', { role: 'control' })`,
    ].join('\n')
    return rt.kernel.runProofScript({ oracle: 'header_contract', mode: 'open_redirect', script })
  }
  /** Zero outbound packets beyond the loopback app: every request the network saw named the app's own host. */
  const assertLoopbackOnly = () => {
    const own = new URL(app!.origin).host
    assert.deepEqual(
      app!.hosts.filter(h => h !== own),
      [],
    )
  }

  it('TP: an external-script SPA redirect confirms from the live_nav witness of the sealed arms', async t => {
    if (gap) return t.skip(gap)
    const out = await prove('/spa')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((rt!.counters()['coding_prove.live_nav_witness.minted'] ?? 0) > 0)
    assertLoopbackOnly()
  })

  // The lease custody keeps EVERY refused request in ledger order, so a refused third-party subresource is the
  // variant's first attempt (itself a host intervention): the abort-induced navigation after it never confirms.
  const cleanTwins: readonly (readonly [string, string, string])[] = [
    ['2B-1 subresource abort (onerror)', '/cdn-onerror', 'redirect_browser_variant_no_navigation'],
    ['2B-1 subresource abort (.catch)', '/cdn-catch', 'redirect_browser_variant_no_navigation'],
    ['2B-3 <a href> interstitial', '/anchor', 'redirect_browser_variant_no_navigation'],
    ['2B-3 <button onclick> interstitial', '/button', 'redirect_browser_variant_no_navigation'],
    ['2B-4 window.open() popup', '/popup', 'redirect_browser_variant_no_navigation'],
    ['2B-4 <iframe> child frame', '/iframe', 'redirect_browser_variant_no_navigation'],
    ['2B-6 control reaches the canary', '/stored', 'redirect_browser_control_navigates_to_canary'],
  ]
  for (const [name, path, code] of cleanTwins) {
    it(`clean twin ${name} rejects (${code})`, async t => {
      if (gap) return t.skip(gap)
      const out = await prove(path)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      assertLoopbackOnly()
    })
  }

  it('clean twin 2B-6 userinfo: a credentialed canary URL is ambiguous, never confirmed', async t => {
    if (gap) return t.skip(gap)
    const out = await prove('/spa', "canary.replace('://', '://user:pw@') + '/landing'")
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_browser_nav_userinfo_ambiguous', JSON.stringify(out))
    assertLoopbackOnly()
  })
})
