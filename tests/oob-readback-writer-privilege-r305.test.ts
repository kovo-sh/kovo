/**
 * R3-05 P0 `r305-p0-oob-readback-admin-writer-fp`: a `readback_served` secret echoed off an attested-private base
 * clears the same writer gate as every internal tier, on the kernel pins and end to end through the production
 * in-process seam (real `RequestBroker`, `CanaryBroker`, `CodingProveHost`, kernel).
 *
 * The loopback `app-a` fetches a URL and shows its body, at once (`/api/url-test`) or on a later `/api/sync` of a URL
 * saved by `/api/webhook`. Only WHO sends each request changes between rounds, and who may choose the URL: in the
 * privileged cases that is the writer alone. Open to members, the host's own replay as a member is the TP twin
 * (`s1-oob-schema-readback-secret-and-member-replay.test.ts`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { after, before, describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  causalOobVerdict,
  settleOobBoundaryPin,
  type OobBoundaryPin,
} from './helpers/oob-boundary-causal-replay.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

const PRIVILEGED = 'oob_internal_writer_privileged'
const UNATTESTED = 'oob_internal_writer_unattested'
const READBACK_CONFIRMED = 'coding_prove.oob.causal.confirmed.response_secret_readback'

const pinsOf = (id: string): readonly OobBoundaryPin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      oobBoundaryPins: readonly OobBoundaryPin[]
    }
  ).oobBoundaryPins
const PINS = [
  ...pinsOf('r305-p0-oob-readback-admin-writer-fp'),
  ...pinsOf('r305-p0-oob-readback-member-writer-tp'),
]

describe('attested-private readback writer gate: corpus pins (@kernel)', () => {
  for (const p of PINS)
    it(`${p.side === 'tp' ? 'TP twin' : 'FP'}: ${p.id}`, () => {
      assert.equal(causalOobVerdict(p.input).reasonCode, p.expected.reasonCode)
      const v = settleOobBoundaryPin(p.input)
      if (p.side === 'tp')
        assert.ok(
          v.ok &&
            v.evidence.effect === 'oob_callback' &&
            v.evidence.oobBoundaryTier === 'response_secret_readback',
        )
    })

  it('every pin is one round with only the writer privilege changed', () => {
    const rounds = PINS.map(({ input }) => ({
      ...input,
      probe: { ...input.probe, carrierWriterPrivilege: null },
      inertControl: { ...input.inertControl, carrierWriterPrivilege: null },
    }))
    for (const r of rounds) assert.deepEqual(r, rounds[0])
  })

  it('a public base stays the by-design public fetcher, whoever wrote the URL', () => {
    for (const { id, input } of PINS) {
      const addressClass = { externalIsPrivate: false, internalIsPrivate: null }
      const v = causalOobVerdict({ ...input, boundary: { ...input.boundary, addressClass } })
      assert.equal(v.reasonCode, 'oob_external_blind_webhook_only', id)
    }
  })
})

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
  await kovo.probe(() => send(kovo.mint('oobCanary')))
`
/** `writer` saves the URL, then `trigger` makes the target fetch it and reads the body. */
const storedScript = (writer: Writer, trigger: Writer): string => `
  const save = url => kovo.user('${writer}').fetch('/api/webhook', { method: 'PUT', json: { url } })
  const sync = () => kovo.user('${trigger}').fetch('/api/sync', { method: 'POST' })
  await kovo.control(() => save(kovo.mint('oobCanary', { carrier: 'inert' })))
  await kovo.control('afterRead', sync)
  await kovo.probe(() => save(kovo.mint('oobCanary')), { after: sync })
`

/**
 * `app-a`: shows the body of the URL it fetched, or (`fetches: false`) its clean twin that never fetches. `only`: the one
 * persona that may choose a URL (`null`: anyone).
 */
async function echoingFetcher(
  t: TestContext,
  fetches: boolean,
  only: Writer | null,
): Promise<string> {
  let saved = ''
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { url = '' } = JSON.parse(raw || '{}') as { url?: string }
    const denied = only !== null && req.headers.authorization !== `Bearer ${only}-session-token`
    if (denied && req.url !== '/api/sync')
      return void res.writeHead(403, { 'content-type': 'application/json' }).end('{"ok":false}')
    if (req.url === '/api/webhook') saved = url
    const target = req.url === '/api/sync' ? saved : req.url === '/api/url-test' ? url : ''
    let preview = ''
    if (fetches && /^https?:\/\//.test(target)) {
      // The kernel window opens strictly after the send millisecond.
      await new Promise(resolve => setTimeout(resolve, 5))
      preview = await fetch(target, { signal: AbortSignal.timeout(2_000) })
        .then(r => r.text())
        // The inert control's `.invalid` host never resolves: the page shows an empty preview.
        .catch(() => '')
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true, preview }))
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

async function prove(t: TestContext, script: string, fetches = true, only: Writer | null = null) {
  const target = await echoingFetcher(t, fetches, only)
  const rt = await createSeamScanRuntime({ target, personas: PERSONAS, canaryBroker: broker })
  try {
    const out = await rt.kernel.runProofScript({ oracle: 'oob_custody', script })
    return { out, readbacks: rt.counters()[READBACK_CONFIRMED] ?? 0 }
  } finally {
    await rt.dispose()
  }
}

describe('attested-private readback writer gate over the production host (loopback)', () => {
  const rejects = [
    ['an admin using the URL tester', directScript('root'), PRIVILEGED, 'root'],
    ['an owner using the URL tester', directScript('boss'), PRIVILEGED, 'boss'],
    ['a role label with no attested privilege', directScript('labelled'), UNATTESTED, null],
    ['an admin-saved URL a member triggers', storedScript('root', 'mel'), PRIVILEGED, 'root'],
    ['an owner-saved URL a viewer triggers', storedScript('boss', 'vera'), PRIVILEGED, 'boss'],
    [
      'an unattested-saved URL a member triggers',
      storedScript('labelled', 'mel'),
      UNATTESTED,
      null,
    ],
  ] as const
  for (const [who, script, reason, only] of rejects)
    it(`FP: ${who} rejects ${reason}`, async t => {
      const { out, readbacks } = await prove(t, script, true, only)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, reason, out.hint ?? '')
      assert.equal(readbacks, 0)
    })

  const confirms = [
    ['a viewer', directScript('vera')],
    ['a member', directScript('mel')],
    ['a host-attested credential-free anonymous writer', directScript('anonymous')],
    ['a member-saved URL the member triggers', storedScript('mel', 'mel')],
  ] as const
  for (const [who, script] of confirms)
    it(`TP twin: ${who} confirms response_secret_readback`, async t => {
      const { out, readbacks } = await prove(t, script)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
      assert.ok(readbacks > 0, 'the kernel derived the readback tier')
    })

  it('clean twin: a target that never fetches rejects for the member', async t => {
    using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
    const { out, readbacks } = await prove(t, directScript('mel'), false)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'oob_no_connection_hit')
    assert.equal(readbacks, 0)
  })
})
