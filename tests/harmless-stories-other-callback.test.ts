/**
 * Harmless stories of the retired callback rule, told to the rule a scan uses today (`oob_custody`): one link-preview app
 * on 127.0.0.1, the real host and its real metadata listener. Beside each harmless round the same script confirms on the
 * same app with the real bug, a server-side fetch of any address.
 */
import assert from 'node:assert/strict'
import { after, before, describe, mock, test, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const drainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
let broker: CanaryBroker
before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  drainWindow[Symbol.dispose]()
  await broker.stopListener()
  broker.closeOob()
})

/** The address to preview travels in a header, or in the body. */
const SEND = {
  header: "kovo.user('mel').fetch('/preview', { headers: { 'x-source-url': url } })",
  body: "kovo.user('mel').fetch('/preview', { method: 'POST', json: { url } })",
} as const
const scriptOf = (carrier: keyof typeof SEND): string => `
  const preview = url => ${SEND[carrier]}
  await kovo.control(() => preview(kovo.mint('oobCanary', { carrier: 'inert' })))
  await kovo.probe(() => preview(kovo.mint('oobCanary', { carrier: 'imds' })))
`

interface App {
  readonly fetches: boolean
  /** The clock stands still until the app took the probe, then it jumps 50 ms ahead. */
  readonly stillClock?: boolean
}

async function prove(t: TestContext, carrier: keyof typeof SEND, { fetches, stillClock }: App) {
  let now = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { url = req.headers['x-source-url'] } = JSON.parse(raw || '{}') as { url?: string }
    if (fetches && typeof url === 'string') {
      if (!url.includes('.invalid')) now += 50
      // A callback counts only after the millisecond the probe was sent in.
      await new Promise(r => setTimeout(r, 5))
      await fetch(url, { signal: AbortSignal.timeout(2_000) }).then(
        r => r.text(),
        () => '',
      )
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"title":"Preview"}')
  })
  const headers = { authorization: 'Bearer mel-session-token' }
  const mel = { headers, tenant: 'tenant-a', role: 'member', privilege: 'member' as const }
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { mel },
    canaryBroker: broker,
  })
  t.after(() => rt.dispose())
  now = Date.now()
  const clock = stillClock ? mock.method(Date, 'now', () => now) : null
  try {
    return await rt.kernel.runProofScript({ oracle: 'oob_custody', script: scriptOf(carrier) })
  } finally {
    clock?.mock.restore()
  }
}

describe('stories told to oob_custody', () => {
  test('an address in a header is ignored (tp-backfill-egress-oob-header-preview-readback-fp)', async t => {
    const clean = await prove(t, 'header', { fetches: false })
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.equal(clean.reasonCode, 'oob_no_connection_hit')
    const bug = await prove(t, 'header', { fetches: true })
    assert.equal(bug.confirmed, true, JSON.stringify(bug))
  })

  // The control ended in the millisecond the probe was sent, so a late call may belong to the control.
  test('a tie of control and probe (r305-kfix-mk-oob-imds-settle-v2-5a493bcdc664-fp)', async t => {
    const tied = await prove(t, 'body', { fetches: true, stillClock: true })
    assert.equal(tied.confirmed, false, JSON.stringify(tied))
    assert.equal(tied.reasonCode, 'oob_imds_control_overlap')
    const bug = await prove(t, 'body', { fetches: true })
    assert.equal(bug.confirmed, true, JSON.stringify(bug))
  })
})
