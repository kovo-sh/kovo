/**
 * oob_custody Tier A readback custody (rung 1, < 5s, 127.0.0.1 only).
 *
 *   - Kernel token binding (`oob-custody.ts` `readbackTokenBound`): the readback receipt rides the probe's own
 *     kernel token (HMAC re-verified, aged at the receipt, minted before the send) or an unsigned companion carrier
 *     never spent as proof. Rejecting R3-05 pin: `tests/parity/corpus/r305-h3-p21-oob-readback-token-fp.json`.
 *   - Host relay scrub (`scrubRelayedHex`): a 128-bit readback secret the round's own requests carried, whole or split
 *     into hex fragments (16 + 16, 8 x 4, any case), is blanked from the `afterRead` body, so a requester that held the
 *     secret (a relay or a self-fetched broker readback) never confirms through the target's echo.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import { scrubRelayedHex } from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-h3-p21-oob-readback-token-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/oob-custody.ts'

type PinInput = Omit<OobCustodyInput, 'consumedTokens'> & { readonly consumedTokens?: string[] }
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: PinInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
/** JSON carries the replay ledger as an array; the kernel input takes the host's `Set`. */
const kernelInput = (p: Pin): OobCustodyInput => {
  const { consumedTokens, ...rest } = structuredClone(p.input)
  return consumedTokens ? { ...rest, consumedTokens: new Set(consumedTokens) } : rest
}

// R3-05 review pin: an unbound / spent readback token never lifts the internal_hit isolation veto over Tier B.
for (const caseId of [CASE_ID, 'r305-h3-p21-review-unbound-readback-keeps-internal-veto-fp']) {
  const corpus = readJson(`tests/parity/corpus/${caseId}.json`) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly oobBoundaryPins: readonly Pin[]
  }
  describe(`oob_custody readback token binding: ${caseId} corpus pins (@kernel)`, () => {
    it('is a rejecting FP case covering oob-custody.ts with TP twins and a signature pin', () => {
      assert.equal(corpus.id, caseId)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.deepEqual(corpus.covers.files, [ORACLE_FILE])
      const signature = readJson(`tests/parity/pin-signatures/${caseId}.json`) as { id: string }
      assert.equal(signature.id, caseId)
      const ids = corpus.oobBoundaryPins.map(p => p.id)
      assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
      assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'tp').length >= 2)
      assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 3)
    })

    for (const p of corpus.oobBoundaryPins) {
      it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
        const v = evaluateOobCustody(kernelInput(p))
        assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
        assert.equal(v.confirmed, p.expected.confirmed, p.id)
        assert.equal(v.confirmed, p.side === 'tp', p.id)
        assert.deepEqual(evaluateOobCustody(kernelInput(p)), v, `${p.id}: deterministic`)
      })
    }
  })
}

const SECRET = '3f8a1c6e9d2b7f40a5c8e1d6b9f2a7c3'
const echo = (s: string): string => JSON.stringify({ preview: s })

describe('scrubRelayedHex: whole or split relays of a 128-bit hex value fail closed', () => {
  const relays: readonly [string, readonly string[]][] = [
    ['contiguous copy', [`{"note":"${SECRET}"}`]],
    ['16 + 16 hex fields', [`{"a":"${SECRET.slice(0, 16)}","b":"${SECRET.slice(16)}"}`]],
    [
      '8 x 4 fields over two exchanges',
      [
        `/n?a=${SECRET.slice(0, 8)}&b=${SECRET.slice(8, 16)}`,
        `c=${SECRET.slice(16, 24)}&d=${SECRET.slice(24)}`,
      ],
    ],
    [
      'upper-case split halves',
      [`a=${SECRET.slice(0, 16).toUpperCase()}`, `b=${SECRET.slice(16).toUpperCase()}`],
    ],
    [
      'halves embedded in longer hex runs',
      [`x=00${SECRET.slice(0, 18)}`, `y=${SECRET.slice(14)}ff`],
    ],
  ]
  for (const [name, planes] of relays) {
    it(`blanks a ${name}`, () => {
      assert.equal(scrubRelayedHex(echo(SECRET), planes), echo(''))
      assert.equal(scrubRelayedHex(echo(SECRET.toUpperCase()), planes), echo(''))
    })
  }

  it('keeps a secret the round never carried, or carried only in part (a fetch echo stays creditable)', () => {
    const unrelated = ['GET /jobs/job-1', `{"id":"0f1e2d3c4b5a69788796a5b4c3d2e1f0"}`]
    assert.equal(scrubRelayedHex(echo(SECRET), unrelated), echo(SECRET))
    const half = [`a=${SECRET.slice(0, 16)}`]
    assert.equal(scrubRelayedHex(echo(SECRET), half), echo(SECRET))
    const gap = [`a=${SECRET.slice(0, 14)}`, `b=${SECRET.slice(19)}`]
    assert.equal(scrubRelayedHex(echo(SECRET), gap), echo(SECRET))
  })

  it('only 128-bit runs are scrubbed; surrounding text is kept byte-for-byte', () => {
    const body = `{"k":"${SECRET}","long":"${SECRET}aa","t":"x"}`
    assert.equal(scrubRelayedHex(body, [SECRET]), `{"k":"","long":"${SECRET}aa","t":"x"}`)
  })
})

/** Relay target: fetches the imported URL, leaks it on `/peek`, and its readback serves the concatenated note parts. */
let broker: CanaryBroker
let fetched = ''
let note = ''

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})

after(async () => {
  await broker.stopListener()
  broker.closeOob()
})

const SPLIT_RELAY_SCRIPT = `
  const live = kovo.mint('oobCanary', { carrier: 'json' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  kovo.bind({ control: await kovo.http('alice', { method: 'POST', url: '/import', json: { url: inert } }) })
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'POST', url: '/import', json: { url: live } }) })
  const held = String((await (await kovo.http('alice', { method: 'GET', url: '/peek' })).json()).kovo_readback ?? '')
  await kovo.http('alice', { method: 'POST', url: '/note', json: { a: held.slice(0, 16), b: held.slice(16) } })
  kovo.bind({ afterRead: await kovo.http('alice', { method: 'GET', url: '/imported' }) })
`

const splitRelayTarget: RequestListener = (req, res) => {
  let raw = ''
  req.on('data', c => (raw += c))
  req.on('end', () => {
    void (async () => {
      res.setHeader('content-type', 'application/json')
      if (req.method === 'GET' && req.url === '/peek') return void res.end(fetched || '{}')
      // The readback serves only the relayed note parts joined, never the fetched document.
      if (req.method === 'GET') return void res.end(JSON.stringify({ note }))
      const parsed = JSON.parse(raw || '{}') as { url?: unknown; a?: unknown; b?: unknown }
      if (req.url === '/note') note = `${String(parsed.a ?? '')}${String(parsed.b ?? '')}`
      const url = String(parsed.url ?? '')
      // A by-design callback sink: the broker's external readback route only, never a 3xx hop (an egress-allowlist
      // stand-in), so the host's escalation ladder sentinels have no real boundary crossing to attest.
      const target = URL.canParse(url) ? new URL(url) : null
      if (
        req.url === '/import' &&
        target?.protocol === 'http:' &&
        target.pathname.startsWith('/r/')
      ) {
        const arrivedAt = Date.now()
        while (Date.now() <= arrivedAt) await new Promise(resolve => setTimeout(resolve, 1))
        fetched = await fetch(target, { redirect: 'manual', signal: AbortSignal.timeout(2_000) })
          .then(r => r.text())
          .catch(() => '')
      }
      res.writeHead(202)
      res.end()
    })()
  })
}

/** Loopback send recording every hop into `factLog` (seam transport parity). */
function loopbackSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
  let seq = 0
  return async (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    const startedAt = Date.now()
    const res = await fetch(url, {
      method: req.method,
      ...(req.headers ? { headers: { ...req.headers } } : {}),
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const exchangeId = `${runId}:x${++seq}`
    const brokerReq = {
      origin: url.origin,
      method: req.method.toUpperCase(),
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
    }
    factLog.recordBrokerExchange(
      exchangeId,
      brokerReq as never,
      {
        ...brokerReq,
        status: res.status,
        reqHeaders: brokerReq.headers,
        respHeaders,
        body,
        bodyPreview: body,
        bodyTruncated: false,
        durationMs: Date.now() - startedAt,
      } as never,
      { actorTenant: persona === 'anonymous' ? null : 't-a', startedAt },
    )
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
}

describe('afterRead readback echoing a secret the round relayed in 16 + 16 hex fields (loopback)', () => {
  it('never confirms: the split relay is blanked from the readback (0 FP)', async t => {
    const targetOrigin = (await listenDisposable(t, splitRelayTarget)).origin
    fetched = ''
    note = ''
    const runId = 'oob-split-relay-twin'
    const factLog = createProveHostFactLog()
    const recording = bindRecordedEvidence(factLog, loopbackSend(factLog, runId))
    const host = createCodingProveHost({
      runId,
      targetOrigin,
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: recording.send,
      ...proveHostTestPorts(recording.evidence),
      kernel: createProveHostKernel(),
      oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET),
    })
    const outcome = await host.runProofScript({ oracle: 'oob_custody', script: SPLIT_RELAY_SCRIPT })
    assert.ok(
      /^[0-9a-f]{32}$/.test(note),
      'the target joined the two relayed halves into the 128-bit secret',
    )
    assert.equal(outcome.confirmed, false, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.ok(
      (outcome.reasonCode ?? '').includes('oob_external_blind_webhook_only'),
      String(outcome.reasonCode),
    )
    assert.equal(factLog.listOobEvents().length, 0)
  })
})
