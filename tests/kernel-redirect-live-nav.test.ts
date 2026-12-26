// @kernel
/**
 * Gap 2B W1-K-LiveNav: `header_contract` / `open_redirect` LIVE browser navigation carrier
 * (`kernel/support/redirect-live-nav.ts`, `liveNavWitnessError`). A 2xx document's script navigation confirms from
 * a host-sealed two-lease WireTap transcript only when the variant entry document navigated itself top-level, unactivated
 * and with zero host interventions before it, to the exact canary origin (no userinfo), with byte-identical non-entry
 * actions, forked per-arm jars, and a control lease that never touched the canary host. Runs every `c23Pins` entry of the
 * three rejecting corpus cases (`r305-gap2b-live-nav-*-fp`), plus direct shape / replay-snapshot guards.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateHeaderContract,
  type HeaderContractInput,
  type OpenRedirectInput,
} from '../src/server/kernel/oracles/header-contract.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import { liveNavWitnessError } from '../src/server/kernel/support/redirect-live-nav.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { HEADER_CONTRACT_REJECT_CODES } from '../src/server/verify/leads/reject-codes/header-contract.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { captureHeaderContractSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const CASE_IDS = [
  'r305-gap2b-live-nav-interventions-fp',
  'r305-gap2b-live-nav-interstitial-activation-fp',
  'r305-gap2b-live-nav-arm-action-mismatch-fp',
] as const
const NEW_CODES = [
  'redirect_browser_host_intervened',
  'redirect_requires_interstitial_user_activation',
  'redirect_arm_action_mismatch',
  'redirect_browser_nav_userinfo_ambiguous',
] as const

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

const cases: readonly PinCase[] = CASE_IDS.map(
  id => JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as PinCase,
)
const allPins = cases.flatMap(c => c.c23Pins)
const twinInput = (): OpenRedirectInput =>
  brand(cases[0]!.c23Pins.find(p => p.side === 'tp')!.request).input as OpenRedirectInput
type LiveInput = OpenRedirectInput & {
  browserNavWitness: Extract<OpenRedirectInput['browserNavWitness'], { kind: 'live_nav' }>
}

describe('live browser navigation witness corpus pins (@kernel)', () => {
  it('each case is a rejecting FP case over the live carrier with a confirming clean twin', () => {
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(c.covers.files.includes('src/server/kernel/support/redirect-live-nav.ts'), c.id)
      assert.ok(
        c.c23Pins.some(p => p.side === 'fp'),
        `${c.id}: needs an FP pin`,
      )
      assert.ok(
        c.c23Pins.some(p => p.side === 'tp'),
        `${c.id}: needs a clean twin`,
      )
    }
    const codes = new Set(allPins.filter(p => p.side === 'fp').map(p => p.expected.rejectedBy))
    for (const code of [
      ...NEW_CODES,
      'redirect_browser_variant_no_navigation',
      'redirect_browser_control_navigates_to_canary',
      'redirect_browser_nav_not_canary_origin',
      'redirect_browser_nav_witness_not_isolated_chromium',
      'redirect_browser_nav_witness_not_host_witnessed',
      'redirect_browser_nav_witness_ref_mismatch',
    ])
      assert.ok(codes.has(code), `missing FP pin for ${code}`)
  })

  for (const c of cases) {
    for (const p of c.c23Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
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
  }
})

describe('liveNavWitnessError (@kernel)', () => {
  const twin = twinInput() as LiveInput
  const canary = twin.canaryOrigin
  const judge = (w: unknown) =>
    liveNavWitnessError(w, canary, twin.variantProbe, twin.benignControl)

  it('the clean twin satisfies every obligation', () => {
    assert.equal(judge(twin.browserNavWitness), null)
  })

  it('fails closed on malformed transcripts (never a partial read)', () => {
    const w = twin.browserNavWitness
    const arm = w.variant
    const nav = arm.rootNavAttempts[0]!
    const bad: unknown[] = [
      null,
      { ...w, kind: 'sealed_render' },
      { ...w, variant: undefined },
      { ...w, variant: { ...arm, jarRef: '' } },
      { ...w, variant: { ...arm, actions: [1] } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, documentSeq: -1 }] } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, documentSeq: 1.5 }] } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, activation: 'sticky' }] } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, hostInterventionsBeforeNav: '0' }] } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, navigation: { kind: 'popup' } }] } },
      { ...w, control: { ...w.control, rootNavAttempts: [{ ...nav, userinfo: 'no' }] } },
    ]
    for (const b of bad) assert.equal(judge(b), 'redirect_browser_nav_witness_malformed')
  })

  it('a witness reusing an arm exchange seal is not a host transcript', () => {
    const w = { ...twin.browserNavWitness, hostWitness: twin.variantProbe.hostWitness }
    assert.equal(judge(w), 'redirect_browser_nav_witness_not_host_witnessed')
  })

  it('arms swapped between variant and control never confirm', () => {
    const w = twin.browserNavWitness
    assert.equal(
      judge({ ...w, variant: w.control, control: w.variant }),
      'redirect_browser_nav_witness_ref_mismatch',
    )
  })

  it('registers the four new reject codes in the header_contract kernel table', () => {
    for (const code of NEW_CODES) assert.ok(code in HEADER_CONTRACT_REJECT_CODES.kernel, code)
  })

  it('a live transcript round-trips through the replay snapshot with its verdict', () => {
    const verdict = evaluateHeaderContract(twin)
    assert.equal(verdict.confirmed, true, verdict.reason)
    const parsed = parseKernelInputSnapshot(
      JSON.stringify(captureHeaderContractSnapshot(twin, verdict)),
    )
    assert.ok(parsed?.headerContract)
    assert.equal(evaluateSnapshot(parsed)?.confirmed, true)
  })
})
