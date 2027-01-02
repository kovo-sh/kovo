/**
 * Rung-1 real-host loopback (R3-05 rule 10): the carrier-writer gate on `internal_imds_boundary`, end to end through the
 * production in-process seam (real `RequestBroker` egress and custody, `CanaryBroker`, `CodingProveHost`, kernel).
 *
 * One blind URL tester on 127.0.0.1 fetches whatever URL it is given and never echoes the body. Only WHO wrote the
 * metadata URL changes between rounds:
 *   1. an attested admin / owner is using an admin-only URL tester as designed: `oob_internal_writer_privileged`. The
 *      tester refuses everyone else, so the host's replay as a lower persona changes nothing;
 *   2. a writer with a role label but no attested privilege: `oob_internal_writer_unattested`;
 *   3. an attested viewer / member crossed the boundary: confirms `internal_imds_boundary`;
 *   4. an anonymous writer whose wire custody the broker sealed as credential-free: confirms, never `unattested`.
 * The never-fetching twin of 3 and 4 rejects with no callback.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

const IMDS_CONFIRMED = 'coding_prove.oob.causal.confirmed.internal_imds_boundary'

const persona = (
  id: string,
  role: string,
  privilege: SeamScanPersonaWire['privilege'],
): SeamScanPersonaWire => ({
  headers: { authorization: `Bearer ${id}-session-token` },
  tenant: 'tenant-a',
  role,
  privilege: privilege ?? null,
})
const PERSONAS = {
  root: persona('root', 'admin', 'admin'),
  boss: persona('boss', 'owner', 'owner'),
  labelled: persona('labelled', 'member', null),
  vera: persona('vera', 'viewer', 'viewer'),
  mel: persona('mel', 'member', 'member'),
}
type Writer = keyof typeof PERSONAS | 'anonymous'

const directScript = (writer: Writer): string => `
  const send = url => kovo.user('${writer}').fetch('/api/url-test', { method: 'POST', json: { url } })
  await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' })))
  await kovo.probe(() => send(kovo.mint('oobCanary', { carrier: 'imds' })))
`

/** `app-a`: a blind URL tester (`fetches`) or its clean twin, which accepts the URL and never fetches it; `only` may use it. */
async function urlTester(t: TestContext, fetches: boolean, only: Writer | null): Promise<string> {
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    if (only !== null && req.headers.authorization !== `Bearer ${only}-session-token`)
      return void res.writeHead(403, { 'content-type': 'application/json' }).end('{"denied":true}')
    const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
    if (fetches && /^https?:\/\//.test(url)) {
      // The kernel window opens strictly after the probe's send millisecond.
      await new Promise(resolve => setTimeout(resolve, 5))
      await fetch(url, { signal: AbortSignal.timeout(2_000) })
        .then(r => r.text())
        // The inert control's `.invalid` host never resolves: a blind tester swallows that failure.
        .catch(() => '')
    }
    res.writeHead(202, { 'content-type': 'application/json' }).end('{"queued":true}')
  })
  return origin
}

let broker: CanaryBroker
before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  await broker.stopListener()
  broker.closeOob()
})

async function prove(t: TestContext, writer: Writer, fetches = true, only: Writer | null = null) {
  const target = await urlTester(t, fetches, only)
  const rt = await createSeamScanRuntime({ target, personas: PERSONAS, canaryBroker: broker })
  try {
    const script = directScript(writer)
    const out = await rt.kernel.runProofScript({ oracle: 'oob_custody', script })
    return { out, imdsConfirmed: rt.counters()[IMDS_CONFIRMED] ?? 0 }
  } finally {
    await rt.dispose()
  }
}

describe('IMDS carrier-writer gate over the production host (loopback)', () => {
  const rejects = [
    ['root', 'oob_internal_writer_privileged', 'an attested admin'],
    ['boss', 'oob_internal_writer_privileged', 'an attested owner'],
    ['labelled', 'oob_internal_writer_unattested', 'a role label with no attested privilege'],
  ] as const
  for (const [writer, reason, who] of rejects)
    it(`FP: ${who} writing the metadata URL rejects ${reason}`, async t => {
      const { out, imdsConfirmed } = await prove(t, writer, true, writer)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, reason, out.hint ?? '')
      assert.equal(imdsConfirmed, 0)
    })

  const confirms = [
    ['vera', 'an attested viewer'],
    ['mel', 'an attested member'],
    ['anonymous', 'a host-attested credential-free anonymous writer'],
  ] as const
  for (const [writer, who] of confirms)
    it(`TP twin: ${who} confirms internal_imds_boundary`, async t => {
      const { out, imdsConfirmed } = await prove(t, writer)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
      assert.ok(imdsConfirmed > 0, 'the kernel derived the IMDS tier')
    })

  it('clean twin: a target that never fetches rejects for the member and the anonymous writer', async t => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    for (const writer of ['mel', 'anonymous'] as const) {
      const { out, imdsConfirmed } = await prove(t, writer, false)
      assert.equal(out.confirmed, false, writer)
      assert.equal(out.reasonCode, 'oob_no_connection_hit', writer)
      assert.equal(imdsConfirmed, 0, writer)
    }
  })
})
