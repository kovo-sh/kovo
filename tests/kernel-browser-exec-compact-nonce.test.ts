// @kernel
/**
 * `browser_exec` compact (>= 72-bit, 12-char base64url) host-minted sink nonce. Runs every
 * `tests/parity/corpus/c56-h2-browser-compact-fp.json` `c56CompactPins` entry against the real oracle, and pins that
 * the default (>= 22-char) nonce path is unchanged: it ignores `mintedByHost` and confirms only on the long-binding
 * `isolated_binding` channel.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { browserSinkGate } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { judgeLegacyBrowserVerdict } from './helpers/browser-exec-legacy-pin.ts'
import { browserSinkCustody } from './helpers/browser-sink-custody.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_FILE = join(ROOT, 'tests', 'parity', 'corpus', 'c56-h2-browser-compact-fp.json')
const XSS_FILE = 'src/server/kernel/causal/adapters/browser-exec-parity.ts'

/** The retired legacy pin input (recorded JSON), judged by the causal microkernel through the pin translator. */
interface BrowserExecWitness {
  readonly nonce: string
  readonly context: string
  readonly [k: string]: unknown
}
interface BrowserExecNav {
  readonly witnesses: readonly BrowserExecWitness[]
  readonly [k: string]: unknown
}
interface BrowserExecInput {
  readonly runId: string
  readonly sinkNonce: {
    readonly runId: string
    readonly nonce: string
    readonly mintedByHost?: boolean
  }
  readonly probe: BrowserExecNav
  readonly cleanTwin?: BrowserExecNav | null
  readonly [k: string]: unknown
}
const evaluateBrowserExec = (input: BrowserExecInput) =>
  judgeLegacyBrowserVerdict(input as unknown as Record<string, unknown>)

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'browser_exec'
  input: BrowserExecInput
  expected: { confirmed: boolean; reasonCode: string }
}
interface CompactCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  c56CompactPins: Pin[]
}

const compactCase = JSON.parse(readFileSync(CASE_FILE, 'utf8')) as CompactCase
/** R3-05 reviewer case: the clean twin firing on the other binding channel must still reject a compact round. */
const REVIEW_FILE = join(
  ROOT,
  'tests',
  'parity',
  'corpus',
  'r305-c56-h2-browser-compact-cross-channel-twin-fp.json',
)
const reviewCase = JSON.parse(readFileSync(REVIEW_FILE, 'utf8')) as CompactCase
const pins = compactCase.c56CompactPins
const tpInput = (): BrowserExecInput => {
  const p = pins.find(x => x.side === 'tp')
  assert.ok(p, 'missing confirming compact twin')
  return structuredClone(p.input)
}

/** The TP twin re-armed with a default-length nonce on `channel`, `mintedByHost` as given. */
function defaultNonceInput(
  nonce: string,
  channel: string,
  mintedByHost: boolean | undefined,
): BrowserExecInput {
  const base = tpInput()
  const [w] = base.probe.witnesses
  assert.ok(w)
  return {
    ...base,
    sinkNonce: {
      runId: base.runId,
      nonce,
      ...(mintedByHost === undefined ? {} : { mintedByHost }),
    },
    probe: { ...base.probe, witnesses: [{ ...w, nonce, context: channel }] },
  }
}

describe('browser_exec compact host-minted nonce (@kernel)', () => {
  it('corpus case is a rejecting FP with a confirming twin and every rejecting variant', () => {
    assert.equal(compactCase.side, 'fp')
    assert.equal(compactCase.expected.confirmed, false)
    assert.ok(compactCase.covers.files.includes(XSS_FILE))
    // The recorded legacy reason codes name each FP variant (the causal kernel names its own reason).
    const codes = new Set(pins.filter(p => p.side === 'fp').map(p => p.expected.reasonCode))
    for (const code of ['xss_weak_nonce', 'xss_not_isolated_binding', 'xss_clean_twin_fired'])
      assert.ok(codes.has(code), `missing FP variant rejecting with ${code}`)
    assert.equal(pins.filter(p => p.side === 'tp').length, 1)
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length, 'pin ids are unique')
  })

  it('reviewer case pins the cross-channel clean-twin fire as a rejecting FP', () => {
    assert.equal(reviewCase.side, 'fp')
    assert.equal(reviewCase.expected.confirmed, false)
    assert.ok(reviewCase.covers.files.includes(XSS_FILE))
    const cross = reviewCase.c56CompactPins.find(
      p => p.id === 'r305-compact-twin-fires-long-channel',
    )
    assert.ok(cross)
    assert.equal(cross.input.sinkNonce.mintedByHost, true)
    assert.equal(cross.input.probe.witnesses[0]?.context, 'isolated_short_binding')
    assert.equal(cross.input.cleanTwin?.witnesses[0]?.context, 'isolated_binding')
  })

  for (const p of [...pins, ...reviewCase.c56CompactPins]) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
      const v = evaluateBrowserExec(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode ?? 'confirmed'}`)
    })
  }

  it('confirming twin is exactly 12 chars and its 11-char prefix is weak even when host-minted', () => {
    const input = tpInput()
    assert.equal(input.sinkNonce.nonce.length, 12)
    assert.equal(input.sinkNonce.mintedByHost, true)
    const short = input.sinkNonce.nonce.slice(0, 11)
    const [w] = input.probe.witnesses
    assert.ok(w)
    const v = evaluateBrowserExec({
      ...input,
      sinkNonce: { ...input.sinkNonce, nonce: short },
      probe: { ...input.probe, witnesses: [{ ...w, nonce: short }] },
    })
    assert.equal(v.reasonCode, 'sink_nonce_weak')
  })

  it('default 22-char nonce path is unchanged: long channel confirms with or without mintedByHost', () => {
    const nonce = 'c56DefaultN0nce_7fQ2xL'
    assert.equal(nonce.length, 22)
    for (const minted of [undefined, false, true]) {
      const v = evaluateBrowserExec(defaultNonceInput(nonce, 'isolated_binding', minted))
      assert.equal(v.confirmed, true, `mintedByHost=${String(minted)}: ${v.reasonCode}`)
    }
  })

  it('default nonce never confirms on the alias channel, and its distinct floor stays 10', () => {
    const nonce = 'c56DefaultN0nce_7fQ2xL'
    const alias = evaluateBrowserExec(defaultNonceInput(nonce, 'isolated_short_binding', true))
    assert.equal(alias.reasonCode, 'witness_not_isolated_binding')
    const nineDistinct = 'abcdefghiabcdefghiabcd'
    assert.equal(nineDistinct.length, 22)
    assert.equal(new Set(nineDistinct).size, 9)
    const weak = evaluateBrowserExec(defaultNonceInput(nineDistinct, 'isolated_binding', true))
    assert.equal(weak.reasonCode, 'sink_nonce_weak')
  })
})

/** P2-2B-Pre-3k: the causal adapter's parity gate holds the same compact / default nonce and channel rules. */
describe('browser_exec compact nonce through the causal parity gate (@kernel)', () => {
  const ORIGIN = 'https://app.example.test'
  const [frameLoad] = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'ex-1',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/search?q=x',
        requestHeaders: { accept: 'text/html' },
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: '<!doctype html><title>search</title>',
      },
    ],
  }).exchanges
  assert.ok(frameLoad)
  // A reflected probe: its clean twin is a second visit of the same page (its own sealed document load id).
  const twinLoad = { ...frameLoad, exchangeId: 'ex-0' }
  const loads = { frameLoad: frameLoad.exchangeId, twinLoad: twinLoad.exchangeId }
  const gate = (nonce: string, channel: string, mintedByHost: boolean) => {
    const c = browserSinkCustody(ORIGIN, '/search', loads, { kind: 'reflected' })
    const probe = {
      ...c.probe,
      witnesses: c.probe.witnesses.map(w => ({ ...w, nonce, context: channel })),
    }
    const custody = { ...c, mint: { nonce, mintedByHost }, probe }
    const r = browserSinkGate(custody, { frameLoad, twinLoad, write: null })
    return r === null ? 'admitted' : r.unsat.reason
  }

  it('a 12-char compact nonce admits only host-minted on the alias channel', () => {
    const nonce = 'c56CmpctN0nc'
    assert.equal(gate(nonce, 'isolated_short_binding', true), 'admitted')
    assert.equal(gate(nonce, 'isolated_short_binding', false), 'compact_nonce_not_host_minted')
    assert.equal(gate(nonce, 'isolated_binding', true), 'witness_not_isolated_binding')
    assert.equal(gate(nonce.slice(0, 11), 'isolated_short_binding', true), 'sink_nonce_weak')
  })

  it('a default 22-char nonce admits on the long channel only, ignoring mintedByHost', () => {
    const nonce = 'c56DefaultN0nce_7fQ2xL'
    for (const minted of [false, true])
      assert.equal(gate(nonce, 'isolated_binding', minted), 'admitted')
    assert.equal(gate(nonce, 'isolated_short_binding', true), 'witness_not_isolated_binding')
    assert.equal(gate('abcdefghiabcdefghiabcd', 'isolated_binding', true), 'sink_nonce_weak')
  })
})
