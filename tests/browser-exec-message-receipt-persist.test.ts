/**
 * DJ-CBR-1a G3: a kernel-confirmed Mode-2 `postMessage` -> DOM execution persists as a finding. Unmocked chain: the real
 * seam kernel port -> `CodingProveHost` -> `kovo.crossSite` on the run's real `ScopedBrowser` (real Chromium, bound by
 * the production `bindLiveSeam*` ports) -> `sealCrossSiteMessageDelivery` -> the untouched `browser_exec` kernel ->
 * `bindHostReceiptPersistence` -> the real `FindingSink` -> a real `Store`. The round sends no HTTP exchange, so the
 * finding rests on the receipt's host-attested executing page alone; a receipt without one is refused as
 * `host_receipt_target_unrecorded`. A node without Playwright Chromium skips (never a silent pass).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  bindLiveSeamBrowser,
  bindLiveSeamCrossSiteOrigin,
} from '../src/server/engine/live-seam-browser.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { attestedPersonas } from './helpers/prove-host-test-ports.ts'
import { loopbackBrokerSend } from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

const RUN_ID = 'message-receipt-persist'

/** How the app's `/embed/widget` page handles a `message` event. */
type Receiver = 'any_origin_html' | 'same_origin_only'

const widget = (receiver: Receiver): string =>
  '<!doctype html><meta charset="utf-8"><title>widget</title><main id="out"></main><script>' +
  'addEventListener("message", e => {' +
  (receiver === 'same_origin_only' ? 'if (e.origin !== location.origin) return;' : '') +
  'document.getElementById("out").innerHTML = String(e.data) })</script>'

/** The cross-site page frames the widget and posts it the nonce-calling payload once the frame loads. */
const POST_MESSAGE_SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
  const target = kovo.origin + '/embed/widget?theme=dark'
  const xs = await kovo.crossSite({
    '/': '<!doctype html><iframe id="f" src="' + target + '"></iframe><script>' +
      'const f = document.getElementById("f");' +
      'f.addEventListener("load", () => f.contentWindow.postMessage(' + JSON.stringify(payload) + ', "*"))' +
      '</script>',
  })
  const page = await xs.newPage()
  await page.goto(xs.origin + '/')
  await page.waitForLoadState('networkidle')
`

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

/** Prove the widget through the production seam and settle into the real FindingSink. */
async function proveAndPersist(t: TestContext, receiver: Receiver) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => labEnv[Symbol.dispose]())
  const { origin } = await listenDisposable(t, (req, res) => {
    const served = req.url?.startsWith('/embed/widget') === true
    res.writeHead(served ? 200 : 404, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    })
    res.end(served ? widget(receiver) : 'not found')
  })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-message-receipt-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { seeds: [origin] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'message', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment })

  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const browser = new ScopedBrowser(broker)
  t.after(async () => {
    await browser.close()
    broker.closeTransport()
  })
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map(),
  }
  const factLog = new HostFactLog({ runId: RUN_ID })
  const counters: string[] = []
  const kernel = createSeamKernelPort(
    {
      runId: RUN_ID,
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: bindLiveSeamBrowser(browser, grant, [origin], () => {
          throw new Error('unused: the script opens no same-origin page')
        }),
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: bindLiveSeamCrossSiteOrigin(browser, grant, [origin], new Map()),
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: recorded.sink,
            factLog,
            secrets: [],
          }),
        },
      },
      counters: new Map(),
      bump: name => counters.push(name),
    },
    loopbackBrokerSend(t, origin, [], factLog),
    [origin],
    attestedPersonas([
      { id: 'principal_a', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  )
  const out = await kernel.runProofScript({ oracle: 'xss_dom', script: POST_MESSAGE_SCRIPT })
  const findingOf = (id: string) =>
    storage.queryFindings(run.id, { id, includeSuperseded: true, limit: 1 })[0]
  return { out, origin, counters, recorded, findingOf }
}

describe('a confirmed Mode-2 postMessage execution persists through the FindingSink', () => {
  test('the finding names the widget page that executed, with no HTTP exchange cited', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, origin, counters, recorded, findingOf } = await proveAndPersist(
      t,
      'any_origin_html',
    )
    const dump = JSON.stringify(out, null, 2)
    assert.notEqual(out.reasonCode, 'host_receipt_target_unrecorded', dump)
    assert.equal(out.confirmed, true, dump)
    assert.ok(counters.includes('kernel.script_host_receipt_persisted'), counters.join(' '))

    assert.equal(recorded.outcomes.length, 1)
    const [outcome] = recorded.outcomes
    assert.ok(outcome?.kind === 'kernel')
    assert.equal(outcome.vulnClass, 'xss_dom')
    assert.equal(outcome.origin, origin)
    assert.equal(outcome.method, 'GET')
    assert.equal(outcome.path, '/embed/widget', "the frame document's path, never the embedder's")
    assert.deepEqual(outcome.finding.exchangeIds ?? [], [])
    assert.equal(findingOf(out.receiptId ?? '')?.status, 'confirmed')

    for (const round of ['round1', 'round2'] as const) {
      const receipt = out.receipt?.[round] as Record<string, unknown>
      const page = receipt['executingPage'] as Record<string, unknown>
      const ids = receipt['navigationIds'] as string[]
      assert.equal(new Set(ids).size, 2, 'the probe and its inert-token twin')
      assert.equal(page['navigationId'], ids[0], 'the probe navigation executed, never the twin')
    }
  })

  test('clean twin: a same-origin-only widget confirms and persists nothing (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, recorded } = await proveAndPersist(t, 'same_origin_only')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(recorded.outcomes.length, 0)
  })
})
