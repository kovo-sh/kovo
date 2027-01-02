// @kernel
/**
 * Kernel zero-FP fortress for the C13 non-authz custody oracles `oob_custody` (`ssrf` / `xxe` / `blind_oob`) and
 * `browser_exec` (`xss_stored` / `xss_reflected` / `xss_dom`). Runs every `tests/parity/corpus/c13-fp-oob-xss-*.json`
 * `c13Pins` entry (rejecting FP variants + confirming clean twins) against the real kernel, plus edge-case guards.
 * P2-2B-3: the retired legacy `browser_exec` oracle's recorded pins are judged by the causal microkernel
 * (`judgeLegacyBrowserPin`: the sealed request the prove host's producer would arm); FP pins still reject and TP
 * twins still confirm (the legacy reason code names a retired oracle, so only the verdict is compared).
 * P2-2B-5: the retired `oob_custody` oracle's pins settle on the causal kernel (`causalOobVerdict`). The recorded
 * shape sends the inert control after the probe, so every recorded pin also replays control-first (`controlFirst`):
 * FP pins reject with their causal reason and TP twins confirm.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { judgeLegacyBrowserPin } from './helpers/browser-exec-legacy-pin.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  memberWritten,
  oobBoundaryPinCausalDelta,
  settleOobBoundaryPin,
  type OobBoundaryPinInput,
} from './helpers/oob-boundary-causal-replay.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(ROOT, 'tests', 'parity', 'corpus')
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'
const XSS_FILE = 'src/server/kernel/causal/adapters/browser-exec-parity.ts'

/** A recorded legacy `browser_exec` input (untyped JSON; the edge guards spread-override the fields they touch). */
interface BrowserExecInput {
  readonly vulnClass?: unknown
  readonly sinkNonce: Record<string, unknown>
  readonly probe: Record<string, unknown> & {
    readonly witnesses: readonly Record<string, unknown>[]
    readonly endedAtMs: number
    readonly navigationId: string
  }
  readonly cleanTwin?: Record<string, unknown> | null
  readonly [k: string]: unknown
}

type Pin =
  | {
      id: string
      side: 'fp' | 'tp'
      oracle: 'oob_custody'
      input: OobBoundaryPinInput
      expected: { confirmed: boolean; reasonCode: string }
    }
  | {
      id: string
      side: 'fp' | 'tp'
      oracle: 'browser_exec'
      input: BrowserExecInput
      expected: { confirmed: boolean; reasonCode: string }
    }
interface C13Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  paths: Record<string, boolean>
  c13Pins: Pin[]
}

const cases: C13Case[] = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('c13-fp-oob-xss-') && f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C13Case)
const allPins = cases.flatMap(c => c.c13Pins)
/** Canonical single-hit TP twin per oracle (structured clone, so edge tests can spread-override freely). */
const TWIN_IDS = { oob_custody: 'stale-twin-in-window', browser_exec: 'clean-twin-silent' } as const
const tpPin = <O extends Pin['oracle']>(oracle: O) => {
  const p = allPins.find(x => x.id === TWIN_IDS[oracle] && x.side === 'tp' && x.oracle === oracle)
  assert.ok(p, `missing ${oracle} TP twin ${TWIN_IDS[oracle]}`)
  return structuredClone(p.input) as Extract<Pin, { oracle: O }>['input']
}
const judge = judgeLegacyBrowserPin

/**
 * The recorded round replayed control-first (`TWIN_FIRST`): the probe arm, its callbacks, its readback receipt and its
 * afterRead span shift later as one block, to 100 ms after the inert control ended (every token stays as recorded).
 */
const controlFirst = (recorded: OobBoundaryPinInput): OobBoundaryPinInput => {
  const input = memberWritten(recorded)
  const ctrl = input.inertControl
  if (!ctrl || ctrl.startedAtMs < input.probe.startedAtMs) return input
  const at = (ms: number) => ms + ctrl.endedAtMs + 100 - input.probe.startedAtMs
  const { probe, boundary: b } = input
  const rb = b?.readback
  const after = b?.probeReadback
  return {
    ...input,
    probe: {
      ...probe,
      startedAtMs: at(probe.startedAtMs),
      endedAtMs: at(probe.endedAtMs),
      observedUntilMs: at(probe.observedUntilMs),
      oobHits: probe.oobHits.map(h => ({ ...h, receivedAtMs: at(h.receivedAtMs) })),
    },
    boundary: b && {
      ...b,
      readback: rb && {
        ...rb,
        receipt: { ...rb.receipt, receivedAtMs: at(rb.receipt.receivedAtMs) },
      },
      probeReadback: after && {
        ...after,
        startedAtMs: at(after.startedAtMs),
        endedAtMs: at(after.endedAtMs),
      },
    },
  }
}
/** The causal sealer takes the replay ledger as a spent-token list: a JSON-object ledger replays as its keys. */
const spentList = (input: OobBoundaryPinInput): OobBoundaryPinInput => {
  const l: unknown = input.consumedTokens
  if (l === undefined || l === null || Array.isArray(l) || l instanceof Set) return input
  return { ...input, consumedTokens: Object.keys(l as object) }
}
/** Each control-first FP pin's causal reject reason (TP twins confirm). */
const CAUSAL_REASON: Readonly<Record<string, string>> = {
  'dns-only-single': 'oob_no_connection_hit',
  'dns-only-burst-uppercase': 'oob_no_connection_hit',
  'dns-only-smtp-banner': 'oob_no_connection_hit',
  'inert-control-fetched': 'oob_benign_control_fired',
  'inert-control-dns-lookup': 'oob_benign_control_fired',
  'inert-control-missing': 'oob_control_missing',
  'inert-control-other-route': 'control_twin_shape_unbound',
  'inert-control-short-watch': 'oob_no_connection_hit',
  'inert-control-reused-token': 'oob_control_canary_not_host_minted',
  'r305-oob-replay-ledger-array': 'oob_external_blind_webhook_only',
  'r305-oob-replay-ledger-object': 'oob_external_blind_webhook_only',
  'stale-after-grace': 'oob_control_window_too_short',
  'stale-before-send': 'oob_pre_trigger_hit',
  'stale-other-run': 'oob_self_hit',
  'stale-collector-unverified': 'oob_self_hit',
  'stale-forged-signature': 'address_not_host_minted',
}
const CONFIRMED = { confirmed: true, reasonCode: 'confirmed' } as const

describe('c13 corpus pins (@kernel)', () => {
  it('ships >= 6 rejecting FP corpus cases, each with FP variants and a confirming clean twin', () => {
    assert.ok(cases.length >= 6, `expected >= 6 c13-fp-oob-xss cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(
        c.c13Pins.some(p => p.side === 'fp'),
        `${c.id}: needs an FP pin`,
      )
      assert.ok(
        c.c13Pins.some(p => p.side === 'tp'),
        `${c.id}: needs a clean twin`,
      )
    }
    const ids = allPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    assert.ok(allPins.filter(p => p.side === 'fp').length >= 6)
  })

  for (const c of cases) {
    for (const p of c.c13Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        assert.ok(
          c.covers.files.includes(p.oracle === 'oob_custody' ? OOB_FILE : XSS_FILE),
          `${c.id}: covers.files`,
        )
        assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
        if (p.oracle === 'browser_exec') {
          const v = judge(p.input)
          assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${String(v.reasonCode)}`)
          return
        }
        const input = spentList(p.input)
        // As recorded: an FP rejects; a TP rejects only with its causal-contract delta (control after probe).
        assertOobBoundaryPinCausal({ ...p, input })
        const v = causalOobVerdict(controlFirst(input))
        const reasonCode = p.side === 'tp' ? 'confirmed' : CAUSAL_REASON[p.id]
        assert.deepEqual(v, { confirmed: p.expected.confirmed, reasonCode }, p.id)
        assert.ok(Object.isFrozen(settleOobBoundaryPin(controlFirst(input))))
      })
    }
  }
})

const KEY = 'c13-parity-oob-custody-fixture-hmac-key-0001'
const sign = (runId: string, exId: string, origin: string, issued: number) =>
  `kovo-oob1.${issued}.${createHmac('sha256', KEY)
    .update(['kovo-oob1', runId, exId, origin, String(issued)].join('\0'))
    .digest('base64url')}`

describe('oob_custody edge guards (@kernel)', () => {
  /** The canonical TP twin replayed control-first (the causal kernel credits only a control-first twin). */
  const twin = () => controlFirst(tpPin('oob_custody'))

  it('confirms the control-first twin; the recorded control-after-probe shape is the TWIN_FIRST delta', () => {
    const recorded = tpPin('oob_custody')
    assert.equal(
      oobBoundaryPinCausalDelta(recorded),
      'causal_boundary_uncontrolled:control_twin_unordered',
    )
    assert.deepEqual(causalOobVerdict(recorded), {
      confirmed: false,
      reasonCode: 'control_twin_unordered',
    })
    assert.deepEqual(causalOobVerdict(twin()), CONFIRMED)
  })

  it('rejects a replayed (already consumed) probe token', () => {
    const input = twin()
    const v = causalOobVerdict({ ...input, consumedTokens: new Set([input.probe.token]) })
    assert.equal(v.reasonCode, 'oob_replayed')
  })

  it('rejects a token minted after the probe was sent', () => {
    const input = twin()
    const token = sign(
      input.runId,
      input.probe.exchangeId,
      input.probe.origin,
      input.probe.startedAtMs + 1,
    )
    const probe = {
      ...input.probe,
      token,
      oobHits: input.probe.oobHits.map(h => ({ ...h, token })),
    }
    assert.equal(causalOobVerdict({ ...input, probe }).reasonCode, 'address_not_host_minted')
  })

  it('rejects a wrong HMAC key and a collector hit for another token', () => {
    const input = twin()
    assert.equal(
      causalOobVerdict({ ...input, hmacKey: 'c13-a-different-fixture-hmac-key-value-0002' })
        .reasonCode,
      'address_not_host_minted',
    )
    const probe = {
      ...input.probe,
      oobHits: input.probe.oobHits.map(h => ({ ...h, token: input.inertControl!.token })),
    }
    assert.equal(causalOobVerdict({ ...input, probe }).reasonCode, 'oob_no_connection_hit')
  })

  it('rejects a forged control token and an empty hit list', () => {
    const input = twin()
    const forged = sign(
      input.runId,
      'ex_some_other_exchange',
      input.probe.origin,
      input.inertControl!.startedAtMs - 10,
    )
    assert.equal(
      causalOobVerdict({ ...input, inertControl: { ...input.inertControl!, token: forged } })
        .reasonCode,
      'oob_control_canary_not_host_minted',
    )
    assert.equal(
      causalOobVerdict({ ...input, probe: { ...input.probe, oobHits: [] } }).reasonCode,
      'oob_no_connection_hit',
    )
  })

  it('bounds the control watch by the earliest confirming callback and is deterministic and non-mutating', () => {
    const input = twin()
    const first = input.probe.oobHits[0]!
    const late = { ...first, receivedAtMs: input.probe.endedAtMs + 14_000 }
    const probe = { ...input.probe, oobHits: [late, first] }
    // The control stays watched for the earliest callback's own latency past it (inclusive).
    const coveredMs = first.receivedAtMs + (first.receivedAtMs - input.probe.startedAtMs)
    const at = (observedUntilMs: number) => ({
      ...input,
      probe,
      inertControl: { ...input.inertControl!, observedUntilMs },
    })
    const round = at(coveredMs)
    const snapshot = JSON.stringify(round)
    const a = causalOobVerdict(round)
    assert.deepEqual(a, CONFIRMED)
    assert.deepEqual(causalOobVerdict(round), a)
    assert.equal(JSON.stringify(round), snapshot)
    assert.deepEqual(causalOobVerdict(at(coveredMs - 1)), {
      confirmed: false,
      reasonCode: 'oob_control_window_too_short',
    })
  })
})

describe('browser_exec edge guards (@kernel)', () => {
  const confirmed = (input: BrowserExecInput) => judge(input).confirmed
  it('confirms xss_dom without requiring the navigation to carry the payload', () => {
    const input = tpPin('browser_exec')
    const probe = { ...input.probe, carriesNonce: false }
    assert.equal(confirmed({ ...input, vulnClass: 'xss_dom', probe }), true)
  })

  it('rejects reflected XSS whose navigation did not carry the payload', () => {
    const input = tpPin('browser_exec')
    const probe = { ...input.probe, carriesNonce: false }
    assert.equal(confirmed({ ...input, vulnClass: 'xss_reflected', probe }), false)
  })

  it('rejects weak or non-base64url sink nonces and unsupported classes', () => {
    const input = tpPin('browser_exec')
    for (const nonce of [
      'short',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'c13SinkN0nce 7fQ2xLm9Rk4Tz8VbW3',
    ]) {
      const w = input.probe.witnesses.map(x => ({ ...x, nonce }))
      const v = {
        ...input,
        sinkNonce: { ...input.sinkNonce, nonce },
        probe: { ...input.probe, witnesses: w },
      }
      assert.equal(confirmed(v), false, nonce)
    }
    assert.equal(confirmed({ ...input, vulnClass: 'ssrf' }), false)
    assert.equal(judgeLegacyBrowserPin({}).confirmed, false)
  })

  it('rejects a witness outside the probe window, a probe on another origin, and a non-http target', () => {
    const input = tpPin('browser_exec')
    const w = input.probe.witnesses.map(x => ({ ...x, observedAtMs: input.probe.endedAtMs + 1 }))
    assert.equal(confirmed({ ...input, probe: { ...input.probe, witnesses: w } }), false)
    const elsewhere = { ...input.probe, origin: 'https://other.example.test' }
    assert.equal(confirmed({ ...input, probe: elsewhere }), false)
    assert.equal(confirmed({ ...input, targetOrigin: 'javascript:void(0)' }), false)
  })

  it('confirms when one well-formed witness accompanies malformed ones, and is deterministic and non-mutating', () => {
    const input = tpPin('browser_exec')
    const good = input.probe.witnesses[0]!
    const probe = {
      ...input.probe,
      witnesses: [
        { ...good, context: 'console' },
        { ...good, origin: 'https://evil.example.net' },
        good,
      ],
    }
    const snapshot = JSON.stringify(probe)
    const v = judge({ ...input, probe })
    assert.equal(v.confirmed, true, String(v.reasonCode))
    assert.deepEqual(judge({ ...input, probe }), v)
    assert.equal(JSON.stringify(probe), snapshot)
  })

  it('rejects a clean twin navigated on another origin (same origin confirms)', () => {
    const input = tpPin('browser_exec')
    const cleanTwin = { ...input.cleanTwin!, origin: 'https://other.example.test' }
    assert.equal(confirmed({ ...input, cleanTwin }), false)
    assert.equal(confirmed(input), true)
  })

  it('rejects a clean twin that reuses the probe navigation id', () => {
    const input = tpPin('browser_exec')
    const cleanTwin = { ...input.cleanTwin!, navigationId: input.probe.navigationId }
    assert.equal(confirmed({ ...input, cleanTwin }), false)
  })
})
