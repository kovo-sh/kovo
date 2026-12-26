/**
 * @kernel
 * 4D-02 (R4D-S4D-K3): one fail-closed run-level percent decoder (`src/server/kernel/support/percent-decode-run.ts`)
 * replaces the three whole-text `decodeURIComponent` needle searches of `read-disclosure-effect.ts`,
 * `role-entitlement.ts` and `exported-artifact-target-custody.ts`. A benign bare `%` (`10% off`, `width:100%`) no
 * longer reads as "may show every secret", while an encoded baseline leak, an invalid UTF-8 `%XX` run and a legacy
 * `%uHHHH` escape still fail closed. The rejecting FP pin `r305-r4k3-percent-decode-fp` is replayed here on one real
 * sealed fact projection through `evaluateReadDisclosureEffect`; its clean twin is the confirming noisy TP.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateReadDisclosureEffect,
  type HostSecretMint,
  type ReadDisclosureEffectResult,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { textCarriesPercentDecoded } from '../src/server/kernel/support/percent-decode-run.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const CASE = 'r305-r4k3-percent-decode-fp'
const ORIGIN = 'https://app.example.test'
const LEASED = [
  'src/server/kernel/causal/effects/exported-artifact-target-custody.ts',
  'src/server/kernel/causal/effects/read-disclosure-effect.ts',
  'src/server/kernel/causal/role-entitlement.ts',
  'src/server/kernel/support/percent-decode-run.ts',
]

describe('textCarriesPercentDecoded: the shared run-level decoder', () => {
  test('a benign bare `%` decides like any other text (never `null`)', () => {
    for (const text of ['10% off', 'width:100%', '50%', '100%% done', '%', 'a%2', '%zz', '%u12'])
      assert.equal(textCarriesPercentDecoded(text, 'secret'), false, text)
    assert.equal(textCarriesPercentDecoded('width:100%', '100%'), true)
  })

  test('a valid `%XX` run beside a bare `%` still decodes (an encoded leak is seen)', () => {
    assert.equal(textCarriesPercentDecoded('10% off %73ecret', 'secret'), true)
    assert.equal(textCarriesPercentDecoded('%%73ecret', 'secret'), true)
    assert.equal(textCarriesPercentDecoded('caf%C3%A9 at 50%', 'café'), true)
    assert.equal(textCarriesPercentDecoded('%2573ecret', 'secret'), false, 'one decode pass only')
  })

  test('an invalid UTF-8 `%XX` run or a legacy `%uHHHH` escape fails closed (`null`)', () => {
    for (const text of [
      '%FF%C3%A9',
      '%C0%AF',
      '%E2%82',
      '10% off %FF then %73ecret',
      '%u0073ecret',
    ])
      assert.equal(textCarriesPercentDecoded(text, 'secret'), null, text)
    assert.equal(textCarriesPercentDecoded('%FF%C3%A9', 'é'), null)
    assert.equal(textCarriesPercentDecoded('%U0073ecret', 'secret'), null)
  })

  test('it agrees with whole-text `decodeURIComponent` whenever that one succeeds', () => {
    const texts = [
      'plain',
      '%73ecret',
      'a%20b%2Fc',
      'caf%C3%A9',
      '%E2%82%AC5',
      '%25%37%33',
      'x%41y%42z',
    ]
    for (const text of texts)
      for (const needle of ['secret', 'a b/c', 'café', '€5', '%73', 'AyB', 'zz'])
        assert.equal(
          textCarriesPercentDecoded(text, needle),
          text.includes(needle) || decodeURIComponent(text).includes(needle),
          `${text} / ${needle}`,
        )
  })
})

// ------------------------------------------------------------------------------------- corpus pin replay
interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Readonly<Record<string, string>>
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly PinExchange[]
  readonly readDisclosurePin: {
    readonly mode: 'secret_mint'
    readonly mint: HostSecretMint
    readonly plant: string
    readonly lowBefore: string
    readonly exposure: string
    readonly anonControl: string
    readonly fieldPath: CodecPath
    readonly expectedReason: string
  }
}
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
const PIN = readRepoJson(`tests/parity/corpus/${CASE}.json`) as PinCase
const SECRET = PIN.readDisclosurePin.mint.value

type Edit = (ex: PinExchange) => PinExchange
/** The pin's exchanges sealed in recorded order (`edit` rewrites one), judged by the pin's `secret_mint` effect. */
function replay(edit: Edit = ex => ex): ReadDisclosureEffectResult {
  const headerOf = new Map(PIN.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const exchanges = PIN.exchanges.map(edit).map((ex, i) => ({
    origin: ORIGIN,
    exchangeId: ex.id,
    seq: i + 1,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(headerOf.get(ex.persona ?? '') ?? {}),
      ...(ex.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
      ...ex.requestHeaders,
    },
    ...(ex.requestJson === undefined ? {} : { requestBody: JSON.stringify(ex.requestJson) }),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const fact = facts.find(f => f.exchangeId === id)
    assert.ok(fact, `pin exchange ${id}`)
    const arm = p.arm(fact)
    assert.ok(arm)
    return arm
  }
  const pin = PIN.readDisclosurePin
  const exposure = armOf(pin.exposure)
  return evaluateReadDisclosureEffect(p, exposure, {
    kind: 'secret_mint',
    mint: pin.mint,
    plant: armOf(pin.plant),
    viewerBaseline: { kind: 'observed', arm: armOf(pin.lowBefore) },
    exposure,
    fieldPath: pin.fieldPath,
    anonControl: armOf(pin.anonControl),
    otherWrites: [],
  })
}

function rejects(r: ReadDisclosureEffectResult, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal('code' in r.unsat ? r.unsat.code : r.unsat.reason, reason, JSON.stringify(r.unsat))
}
const CONFIRMED = { ok: true, mode: 'secret_mint', entropyBits: 128, disclosures: 1 } as const

/** Rewrites the baseline body's `share` link (`null`: drops it, the clean twin). */
const baselineShare =
  (share: string | null): Edit =>
  ex => {
    if (ex.id !== PIN.readDisclosurePin.lowBefore) return ex
    const { share: _drop, ...rest } = JSON.parse(ex.body) as Record<string, unknown>
    return { ...ex, body: JSON.stringify(share === null ? rest : { ...rest, share }) }
  }
/** Sends one header value on both viewer reads (one request identity) and the anonymous control. */
const viewerHeader =
  (value: string): Edit =>
  ex => {
    const pin = PIN.readDisclosurePin
    const viewer = [pin.lowBefore, pin.exposure, pin.anonControl]
    return viewer.includes(ex.id) ? { ...ex, requestHeaders: { 'x-promo': value } } : ex
  }

describe(`4D-02 R3-05: ${CASE} corpus pin (@kernel)`, () => {
  test('the case is a signed rejecting FP pin covering every leased decoder site', () => {
    const sig = readRepoJson(`tests/parity/pin-signatures/${CASE}.json`) as { readonly id: string }
    assert.equal(PIN.id, CASE)
    assert.equal(sig.id, CASE)
    assert.equal(PIN.side, 'fp')
    assert.equal(PIN.expected.confirmed, false)
    for (const f of LEASED) assert.ok(PIN.covers.files.includes(f), f)
    const baseline = PIN.exchanges.find(ex => ex.id === PIN.readDisclosurePin.lowBefore)
    assert.ok(baseline)
    assert.ok(baseline.body.includes('10% off') && baseline.body.includes('width:100%'))
    assert.ok(
      !baseline.body.includes(SECRET),
      'the baseline spells the secret only percent-encoded',
    )
  })

  test('FP: a percent-encoded secret in the baseline beside a bare `%` rejects (secret_in_baseline)', () => {
    rejects(replay(), PIN.readDisclosurePin.expectedReason)
    assert.equal(PIN.readDisclosurePin.expectedReason, 'secret_in_baseline')
  })

  test('FP: an invalid UTF-8 `%XX` run or a legacy `%uHHHH` escape in the baseline fails closed', () => {
    for (const share of [
      '/r?k=%FF%C3%A9',
      '/r?k=%C0%AF',
      '/r?k=%E2%82',
      `/r?k=%u0034${SECRET.slice(1)}`,
    ])
      rejects(replay(baselineShare(share)), 'secret_in_baseline')
  })

  test('TP (clean twin): the baseline and anonymous control carry only a bare `%`: the disclosure confirms', () => {
    assert.deepEqual(replay(baselineShare(null)), CONFIRMED)
    // A benign `%XX` run beside them (a decoded share link without the secret) is no veto either.
    assert.deepEqual(replay(baselineShare('/r?k=caf%C3%A9&off=10%')), CONFIRMED)
  })

  test('TP: a bare `%` on the viewer request plane is no poisoning; the encoded secret on it is', () => {
    const clean = (ex: PinExchange): PinExchange => baselineShare(null)(ex)
    assert.deepEqual(
      replay(ex => viewerHeader('10% off')(clean(ex))),
      CONFIRMED,
    )
    const encoded = [...SECRET].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')
    rejects(
      replay(ex => viewerHeader(`10% off; k=${encoded}`)(clean(ex))),
      'secret_poisoned',
    )
    rejects(
      replay(ex => viewerHeader('10% off; k=%FF%C3%A9')(clean(ex))),
      'secret_poisoned',
    )
  })
})
