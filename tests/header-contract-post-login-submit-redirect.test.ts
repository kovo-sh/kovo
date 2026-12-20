// @kernel
/**
 * Gap 2B Track 5A: post-login script-page JS redirects (`header_contract` / `open_redirect`, `live_submit_nav`).
 *
 * A login page posts its form by `fetch()` and runs `location = next` on the 2xx answer. The script drives two plain
 * Playwright pages (`kovo.users.anon.newPage()`, `goto`, `fill`, `click`, `waitForResponse`; zero custom SDK verbs):
 * the canary-entry variant first, then a benign same-path control. The host pairs them from the minted canary and entry
 * order, and the kernel (`kernel/support/redirect-live-submit-nav.ts`) confirms only a Chromium-reported
 * `script_initiated` off-grant navigation that followed a delivered same-origin 2xx submit with no input after it, with
 * a control that delivered the same submits.
 *
 *  - Corpus pins: the rejecting clean-twin FP cases `r305-gap2b-live-submit-*-fp` (anchor interstitial, user onclick
 *    without a submit, clean twin redirecting home, mismatched control submit, round exchanges outside both leases),
 *    each with a confirming clean twin.
 *  - Lease provenance: a round exchange is an arm's only when its lease brokered it (`leaseExchangeRefs`), held under
 *    its id, on the arm's principal and credential, sent strictly after the arm's entry completed.
 *  - Ledger / CDP units: lease-clock submit facts and `inputsAfterDelivery`, Chromium reason classification.
 *  - Loopback Chromium end to end over the real prove seam (zero outbound non-loopback packets), including a session
 *    login whose `Set-Cookie` mint the control's `GET /home` rides: every lease hop seals the broker's projected
 *    wire-auth custody, and a cookie minted outside the arms (an uncommitted static response) still rejects.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CdpNavRequestListener } from '../src/server/boundary/browser/cdp-nav-request-listener.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  isSubmitRequest,
  WireTapNavLedger,
} from '../src/server/boundary/browser/wire-tap-nav-ledger.ts'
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
import { liveSubmitNavWitnessError } from '../src/server/kernel/support/redirect-live-submit-nav.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { HEADER_CONTRACT_REJECT_CODES } from '../src/server/verify/leads/reject-codes/header-contract.ts'
import { captureHeaderContractSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const CASE_IDS = [
  'r305-gap2b-live-submit-anchor-fp',
  'r305-gap2b-live-submit-onclick-fp',
  'r305-gap2b-live-submit-clean-twin-home-fp',
  'r305-gap2b-live-submit-control-submit-fp',
  'r305-gap2b-live-submit-lease-extras-fp',
  'r305-gap2b-live-submit-forged-cookie-fp',
] as const
const NEW_CODES = [
  'redirect_live_submit_canary_in_actions',
  'redirect_live_submit_nav_not_off_grant',
  'redirect_live_submit_nav_not_script_initiated',
  'redirect_live_submit_no_submit_response',
  'redirect_live_submit_input_after_delivery',
  'redirect_live_submit_control_mismatch',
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
type SubmitInput = OpenRedirectInput & {
  browserNavWitness: Extract<OpenRedirectInput['browserNavWitness'], { kind: 'live_submit_nav' }>
}
const twinInput = (): SubmitInput =>
  brand(cases[0]!.c23Pins.find(p => p.side === 'tp')!.request).input as SubmitInput

describe('post-submit live navigation corpus pins (@kernel)', () => {
  it('each case is a rejecting FP case over the live_submit_nav carrier with a confirming clean twin', () => {
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(
        c.covers.files.includes('src/server/kernel/support/redirect-live-submit-nav.ts'),
        c.id,
      )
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
      'redirect_browser_host_intervened',
      'redirect_browser_control_navigates_to_canary',
      'redirect_arm_action_mismatch',
      'redirect_round_exchange_outside_arms',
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

describe('liveSubmitNavWitnessError (@kernel)', () => {
  const twin = twinInput()
  const canary = twin.canaryOrigin
  const judge = (w: unknown) =>
    liveSubmitNavWitnessError(w, canary, twin.variantProbe, twin.benignControl)
  const w = twin.browserNavWitness
  const arm = w.variant
  const nav = arm.rootNavAttempts[0]!
  const submit = arm.submitResponses[0]!

  it('the clean twin satisfies every obligation', () => {
    assert.equal(judge(w), null)
  })

  it('fails closed on malformed transcripts (never a partial read)', () => {
    const bad: unknown[] = [
      null,
      { ...w, kind: 'live_nav' },
      { ...w, variant: { ...arm, submitResponses: undefined } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, requested: 'guessed' }] } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, refusal: 'offGrant' }] } },
      { ...w, variant: { ...arm, rootNavAttempts: [{ ...nav, navAtSeq: -1 }] } },
      { ...w, variant: { ...arm, submitResponses: [{ ...submit, initiator: 'document' }] } },
      { ...w, variant: { ...arm, submitResponses: [{ ...submit, inputsAfterDelivery: '0' }] } },
      { ...w, control: { ...w.control, submitResponses: [{ ...submit, method: '' }] } },
    ]
    for (const b of bad) assert.equal(judge(b), 'redirect_browser_nav_witness_malformed')
  })

  it('every lease-clock obligation fails closed on its own', () => {
    const variant = (patch: object) => ({ ...w, variant: { ...arm, ...patch } })
    const withNav = (patch: object) => variant({ rootNavAttempts: [{ ...nav, ...patch }] })
    const withSubmit = (patch: object) => variant({ submitResponses: [{ ...submit, ...patch }] })
    const cases: readonly (readonly [unknown, string])[] = [
      [withNav({ refusal: 'host_refused' }), 'redirect_live_submit_nav_not_off_grant'],
      [withNav({ requested: 'unattested' }), 'redirect_live_submit_nav_not_script_initiated'],
      [withNav({ requested: 'form_submission' }), 'redirect_live_submit_nav_not_script_initiated'],
      [withNav({ hostInterventionsBeforeNav: 1 }), 'redirect_browser_host_intervened'],
      [withNav({ documentSeq: 2 }), 'redirect_browser_variant_no_navigation'],
      [withSubmit({ deliveredAtSeq: nav.navAtSeq }), 'redirect_live_submit_no_submit_response'],
      [withSubmit({ method: 'GET' }), 'redirect_live_submit_no_submit_response'],
      [withSubmit({ outcome: 'failed' }), 'redirect_live_submit_no_submit_response'],
      [
        withSubmit({ origin: 'https://sso.target.test' }),
        'redirect_live_submit_no_submit_response',
      ],
      [withSubmit({ inputsAfterDelivery: 1 }), 'redirect_live_submit_input_after_delivery'],
      [
        withNav({ url: 'https://u:p@' + new URL(canary).host + '/x' }),
        'redirect_browser_nav_userinfo_ambiguous',
      ],
    ]
    for (const [witness, code] of cases) assert.equal(judge(witness), code, code)
  })

  it('an action naming the canary (raw or percent-encoded) never confirms, even in both arms', () => {
    const host = new URL(canary).host
    for (const action of [
      `["page","fill",["${host}"]]`,
      `["page","fill",["${encodeURIComponent(`//${host}`)}"]]`,
    ]) {
      const actions = [...arm.actions, action]
      assert.equal(
        judge({ ...w, variant: { ...arm, actions }, control: { ...w.control, actions } }),
        'redirect_live_submit_canary_in_actions',
      )
    }
  })

  it('registers the new reject codes in the header_contract kernel table', () => {
    for (const code of NEW_CODES) assert.ok(code in HEADER_CONTRACT_REJECT_CODES.kernel, code)
  })

  it('a post-submit transcript round-trips through the replay snapshot with its verdict', () => {
    const verdict = evaluateHeaderContract(twin)
    assert.equal(verdict.confirmed, true, verdict.reason)
    const parsed = parseKernelInputSnapshot(
      JSON.stringify(captureHeaderContractSnapshot(twin, verdict)),
    )
    assert.ok(parsed?.headerContract)
    assert.equal(evaluateSnapshot(parsed)?.confirmed, true)
  })
})

/** The unbranded JSON shape of a `live_submit_nav` round the lease tests mutate before sealing. */
interface RawHop {
  witness: string
  seq: number
  status: number
  principal: string
  credentialFingerprint: string
  sentOrder: number
  doneOrder: number
  responseHeaders: Record<string, string>
}
interface RawLeaseArm {
  exchangeRef: string
  leaseExchangeRefs: unknown
}
interface RawLeaseRound {
  canaryOrigin: string
  variantProbe: RawHop
  benignControl: RawHop
  transcript: RawHop[]
  browserNavWitness: { witness: string; variant: RawLeaseArm; control: RawLeaseArm }
}

describe('live_submit_nav lease-provenance round accounting (@kernel)', () => {
  const leaseCase = cases.find(c => c.id === 'r305-gap2b-live-submit-lease-extras-fp')!
  const raw = (): RawLeaseRound =>
    structuredClone(
      leaseCase.c23Pins.find(p => p.side === 'tp')!.request.input,
    ) as unknown as RawLeaseRound
  const judge = (mutate: (r: RawLeaseRound) => void) => {
    const r = raw()
    mutate(r)
    return evaluateHeaderContract(brand(r) as unknown as HeaderContractInput)
  }
  const hopOf = (r: RawLeaseRound, suffix: string) =>
    r.transcript.find(h => h.witness.endsWith(suffix))!

  it('TP: a multi-hop round (bootstrap XHR, both submits, a 503 retry, control /home) inside its leases confirms', () => {
    const v = judge(() => undefined)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('a lease hop is never admitted without the lease naming it (same principal, after entry)', () => {
    const v = judge(r => {
      r.browserNavWitness.variant.leaseExchangeRefs = []
    })
    assert.equal(v.rejectedBy, 'redirect_round_exchange_outside_arms')
  })

  it('every lease hop must ride its own arm: credential, order and unique id each fail closed', () => {
    const cases: readonly (readonly [string, (r: RawLeaseRound) => void])[] = [
      ['credential differs', r => void (hopOf(r, 'v-login').credentialFingerprint = 'fp-other')],
      ['principal differs', r => void (hopOf(r, 'c-home').principal = 'owner')],
      // A control-lease hop sent between the arms (before the control entry was even sent).
      [
        'control hop before control entry',
        r => void Object.assign(hopOf(r, 'c-config'), { sentOrder: 9, doneOrder: 10 }),
      ],
      // A half-stamped lease hop never orders after its arm.
      ['unstamped lease hop', r => void Object.assign(hopOf(r, 'v-config'), { sentOrder: null })],
      [
        'duplicate lease id in the transcript',
        r =>
          void r.transcript.push({ ...hopOf(r, 'v-login'), seq: 99, sentOrder: 30, doneOrder: 31 }),
      ],
      [
        'variant hop listed under the control lease',
        r => {
          const vl = r.browserNavWitness.variant.leaseExchangeRefs as string[]
          const moved = vl.pop()!
          r.browserNavWitness.control.leaseExchangeRefs = [
            ...(r.browserNavWitness.control.leaseExchangeRefs as string[]),
            moved,
          ]
        },
      ],
    ]
    for (const [name, mutate] of cases)
      assert.equal(judge(mutate).rejectedBy, 'redirect_round_exchange_outside_arms', name)
  })

  it('malformed lease refs (overlap, an arm entry, the witness id, a non-ref) fail closed', () => {
    const w = (r: RawLeaseRound) => r.browserNavWitness
    const cases: readonly (readonly [string, (r: RawLeaseRound) => void])[] = [
      ['overlap', r => void (w(r).control.leaseExchangeRefs = [hopOf(r, 'v-config').witness])],
      ['own entry', r => void (w(r).variant.leaseExchangeRefs = [w(r).variant.exchangeRef])],
      ['other entry', r => void (w(r).control.leaseExchangeRefs = [w(r).variant.exchangeRef])],
      ['witness id', r => void (w(r).variant.leaseExchangeRefs = [w(r).witness])],
      ['empty ref', r => void (w(r).variant.leaseExchangeRefs = [''])],
      ['not a list', r => void (w(r).control.leaseExchangeRefs = 'x')],
    ]
    for (const [name, mutate] of cases)
      assert.equal(judge(mutate).rejectedBy, 'redirect_browser_nav_witness_malformed', name)
  })

  it('lease refs are never read outside a validated live_submit_nav carrier (a 3xx variant rejects its extras)', () => {
    const v = judge(r => {
      const target = `${r.canaryOrigin}/landing`
      // The variant and its transcript copy (one host record) both answer with a `Location` to the canary.
      for (const h of [r.variantProbe, r.transcript[0]!]) {
        h.status = 302
        h.responseHeaders = { ...h.responseHeaders, location: target }
      }
    })
    assert.equal(v.rejectedBy, 'redirect_round_exchange_outside_arms', v.reason)
  })
})

/** One sealed broker wire-auth custody plane in its JSON form (`WireAuthCustodyPlane`). */
interface RawCustody {
  kind: string
  custody: {
    wireCredentialAtoms: { carrier: string; name: string; valueHmac: string }[]
    setCookieTransitions: { kind: string; name: string; valueHmac?: string }[]
    livenessAblatedAtomHmac: string | null
    hostPersonaBinding: { kind: string; personaHandle?: string; atomHmacs?: string[] }
  }
}
type RawCookieHop = RawHop & {
  requestHeaders: Record<string, string>
  wireAuthCustody?: RawCustody
}
type RawCookieRound = Omit<RawLeaseRound, 'variantProbe' | 'benignControl' | 'transcript'> & {
  variantProbe: RawCookieHop
  benignControl: RawCookieHop
  transcript: RawCookieHop[]
}

describe('live_submit_nav in-arm Set-Cookie credential transition (@kernel)', () => {
  const cookieCase = cases.find(c => c.id === 'r305-gap2b-live-submit-forged-cookie-fp')!
  const raw = (): RawCookieRound =>
    structuredClone(
      cookieCase.c23Pins.find(p => p.side === 'tp')!.request.input,
    ) as unknown as RawCookieRound
  const judge = (mutate: (r: RawCookieRound) => void) => {
    const r = raw()
    mutate(r)
    return evaluateHeaderContract(brand(r) as unknown as HeaderContractInput)
  }
  const hopOf = (r: RawCookieRound, suffix: string) =>
    r.transcript.find(h => h.witness.endsWith(suffix))!
  const custodyOf = (h: RawCookieHop) => h.wireAuthCustody!.custody
  /** The control entry: the sealed arm and its byte-identical transcript copy. */
  const controlEntries = (r: RawCookieRound) => [r.benignControl, hopOf(r, '-ctl')]
  const sidOf = (h: RawCookieHop) => custodyOf(h).setCookieTransitions[0]!.valueHmac!
  const cookie = (name: string, valueHmac: string) => ({ carrier: 'cookie', name, valueHmac })
  const OTHER = 'c'.repeat(64)

  it('TP (live redacted wire): the control /home rides the sid its own login answer minted and confirms', () => {
    const r = raw()
    const home = hopOf(r, 'c-home')
    assert.equal(home.requestHeaders.cookie, '[redacted]')
    assert.notEqual(home.credentialFingerprint, r.benignControl.credentialFingerprint)
    const v = judge(() => undefined)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('TP (raw header text): the same sealed custody confirms whatever the header text shows', () => {
    const v = judge(r => {
      hopOf(r, 'c-login').responseHeaders['set-cookie'] = 'sid=4f1c; Path=/; HttpOnly'
      hopOf(r, 'c-home').requestHeaders.cookie = 'sid=4f1c'
    })
    assert.equal(v.confirmed, true, v.reason)
  })

  it('TP: a login rotating an entry cookie (minted anew, the old pair dropped) confirms', () => {
    const v = judge(r => {
      for (const e of controlEntries(r)) custodyOf(e).wireCredentialAtoms = [cookie('sid', OTHER)]
    })
    assert.equal(v.confirmed, true, v.reason)
  })

  it('every unexplained credential move fails closed as outside the arms', () => {
    const cases: readonly (readonly [string, (r: RawCookieRound) => void])[] = [
      [
        'header text alone, no sealed custody on the hop',
        r => {
          hopOf(r, 'c-home').requestHeaders.cookie = 'sid=4f1c'
          delete hopOf(r, 'c-home').wireAuthCustody
        },
      ],
      [
        'no sealed custody on the minting hop',
        r => void delete hopOf(r, 'c-login').wireAuthCustody,
      ],
      [
        'no sealed custody on the arm entry',
        r => controlEntries(r).forEach(e => void delete e.wireAuthCustody),
      ],
      [
        'custody plane unprojected on the hop',
        r =>
          void ((hopOf(r, 'c-home') as { wireAuthCustody: unknown }).wireAuthCustody = {
            kind: 'unprojected',
            reason: 'broker_unprojected',
          }),
      ],
      [
        'a forged sid no in-arm Set-Cookie minted',
        r => void (custodyOf(hopOf(r, 'c-home')).wireCredentialAtoms = [cookie('sid', OTHER)]),
      ],
      [
        'the sid the other arm minted',
        r =>
          void (custodyOf(hopOf(r, 'c-home')).wireCredentialAtoms = [
            cookie('sid', sidOf(hopOf(r, 'v-login'))),
          ]),
      ],
      [
        'the minted value under another cookie name',
        r =>
          void (custodyOf(hopOf(r, 'c-home')).wireCredentialAtoms = [
            cookie('session', sidOf(hopOf(r, 'c-login'))),
          ]),
      ],
      [
        'a new Authorization credential after the in-arm mint',
        r =>
          void custodyOf(hopOf(r, 'c-home')).wireCredentialAtoms.push({
            carrier: 'header',
            name: 'authorization',
            valueHmac: OTHER,
          }),
      ],
      [
        'a persona binding the entry never had',
        r =>
          void (custodyOf(hopOf(r, 'c-home')).hostPersonaBinding = {
            kind: 'persona',
            personaHandle: 'owner',
            atomHmacs: [sidOf(hopOf(r, 'c-login'))],
          }),
      ],
      [
        'cross-principal hop riding the minted sid',
        r => void (hopOf(r, 'c-home').principal = 'owner'),
      ],
      [
        'the mint completed after the hop was sent',
        r => void Object.assign(hopOf(r, 'c-login'), { sentOrder: 19, doneOrder: 20 }),
      ],
      [
        'the sid minted only by the arm entry, never a later lease hop',
        r => {
          const t = custodyOf(hopOf(r, 'c-login')).setCookieTransitions.pop()!
          for (const e of controlEntries(r)) custodyOf(e).setCookieTransitions = [t]
        },
      ],
      [
        'the sid minted by a hop outside the arm leases',
        r => {
          const login = hopOf(r, 'c-login')
          const ctl = r.browserNavWitness.control
          ctl.leaseExchangeRefs = (ctl.leaseExchangeRefs as string[]).filter(
            id => id !== login.witness,
          )
        },
      ],
      [
        'an entry cookie dropped with no in-arm Set-Cookie of its name',
        r => {
          for (const e of controlEntries(r))
            custodyOf(e).wireCredentialAtoms = [cookie('pref', OTHER)]
        },
      ],
      [
        'a fingerprint move with no cookie change at all',
        r => void (custodyOf(hopOf(r, 'c-home')).wireCredentialAtoms = []),
      ],
    ]
    for (const [name, mutate] of cases)
      assert.equal(judge(mutate).rejectedBy, 'redirect_round_exchange_outside_arms', name)
  })
})

describe('lease-clock submit ledger + CDP navigation-request custody', () => {
  it('stamps submits, inputs and root attempts on one clock; inputsAfterDelivery counts later inputs', () => {
    const ledger = new WireTapNavLedger(
      () => undefined,
      () => 'script_initiated',
    )
    ledger.stampUserActivation() // fill
    ledger.stampUserActivation() // click
    ledger.recordSubmitResponse(
      { method: 'POST', origin: 'https://a.test', path: '/api/login' },
      200,
    )
    const nav = ledger.recordDenied({
      url: 'https://evil.test/x',
      origin: 'https://evil.test',
      userinfo: false,
      navigation: { kind: 'top_level_document', method: 'GET' },
      reason: { kind: 'policy', code: 'off_grant', offGrant: true },
    })
    const [s] = ledger.submitResponses()
    assert.equal(s!.deliveredAtSeq, 3)
    assert.equal(nav.navAtSeq, 4)
    assert.equal(nav.requested, 'script_initiated')
    assert.equal(s!.inputsAfterDelivery, 0)
    assert.equal(s!.outcome, 'ok')
    ledger.stampUserActivation()
    assert.equal(ledger.submitResponses()[0]!.inputsAfterDelivery, 1)
    assert.equal(isSubmitRequest('post', 'fetch'), true)
    assert.equal(isSubmitRequest('GET', 'xhr'), false)
    assert.equal(isSubmitRequest('POST', 'document'), false)
  })

  it('maps Chromium Page.frameRequestedNavigation reasons of the main frame only; unknown URLs are unattested', async () => {
    const listeners = new Map<string, (p: unknown) => void>()
    const session = {
      send: async (method: string) =>
        method === 'Page.getFrameTree' ? { frameTree: { frame: { id: 'main' } } } : {},
      on: (event: string, fn: (p: unknown) => void) => void listeners.set(event, fn),
    }
    const cdp = new CdpNavRequestListener()
    assert.equal(cdp.requestedOf('https://evil.test/a'), 'unattested')
    assert.deepEqual(await cdp.attach({ newCDPSession: async () => session }, {}), {
      kind: 'attached',
    })
    const fire = listeners.get('Page.frameRequestedNavigation')!
    const ev = (url: string, reason: string, frameId = 'main', disposition = 'currentTab') =>
      fire({ frameId, url, reason, disposition })
    ev('https://evil.test/a#frag', 'scriptInitiated')
    ev('https://evil.test/b', 'anchorClick')
    ev('https://evil.test/c', 'formSubmissionPost')
    ev('https://evil.test/d', 'scriptInitiated', 'child')
    ev('https://evil.test/e', 'scriptInitiated', 'main', 'newTab')
    assert.equal(cdp.requestedOf('https://evil.test/a'), 'script_initiated')
    assert.equal(cdp.requestedOf('https://evil.test/b'), 'anchor_click')
    assert.equal(cdp.requestedOf('https://evil.test/c'), 'form_submission')
    assert.equal(cdp.requestedOf('https://evil.test/d'), 'unattested')
    assert.equal(cdp.requestedOf('https://evil.test/e'), 'other')
    assert.deepEqual(await new CdpNavRequestListener().attach({}, {}), {
      kind: 'unavailable',
      reason: 'page_exposes_no_cdp_session',
    })
  })
})

/** The login form every page shares: `fetch()` POST, then the page-specific `after(next, path)` on a 2xx. */
const loginPage = (opts: {
  readonly after: string
  readonly api?: string
  readonly button?: string
  readonly head?: string
}) =>
  '<!doctype html><title>Sign in</title>' +
  (opts.head ?? '') +
  '<form id="f"><label>Email <input name="email"></label><button>Sign in</button></form>' +
  (opts.button ?? '') +
  '<script>const next = new URLSearchParams(location.search).get("next");' +
  'f.onsubmit = async e => { e.preventDefault();' +
  `const r = await fetch(${opts.api ?? '"/api/login"'}, { method: "POST", headers: { "content-type": "application/json" },` +
  ' body: JSON.stringify({ email: f.email.value }) });' +
  `if (r.ok) { ${opts.after} } }</script>`

/** Next-reading login pages the loopback app serves (every body a 2xx text/html document). */
const PAGES: Readonly<Record<string, string>> = {
  // The vulnerable shape: the 2xx login answer runs `location = next`.
  '/login': loginPage({ after: 'location = next' }),
  // Clean twins.
  '/login-anchor': loginPage({
    after:
      'const a = document.createElement("a"); a.href = next; a.textContent = "Continue"; document.body.append(a)',
  }),
  '/login-onclick': loginPage({
    after: '',
    button: '<button type="button" onclick="location = next">Continue</button>',
  }),
  '/login-home': loginPage({ after: 'location = "/"' }),
  '/login-split': loginPage({
    after: 'location = next',
    api: 'next.startsWith("/") ? "/api/session" : "/api/login"',
  }),
  // Multi-asset app-a login: external CSS / JS and a bootstrap `fetch('/api/config')` before the form posts.
  '/login-assets': loginPage({
    after: 'location = next',
    head:
      '<link rel="stylesheet" href="/app.css"><script src="/app.js"></script>' +
      '<script>fetch("/api/config")</script>',
  }),
  // Clean twin: the URL `next` is ignored; the login answer carries a one-shot org redirect an owner stored earlier.
  '/login-org': loginPage({
    after: 'const j = await r.json(); location = j.next ?? "/home"',
    api: '"/api/login-org"',
  }),
  // app-a session login: the 2xx answer mints `Set-Cookie: ACCESS_TOKEN=<fresh>; HttpOnly`, then runs `location = next`.
  '/login-session': loginPage({ after: 'location = next', api: '"/api/login-session"' }),
  // Clean twin: the session cookie is minted by a static script response the round ledger never commits (no arm hop).
  '/login-asset-cookie': loginPage({
    after: 'location = next',
    head: '<script src="/session.js"></script>',
  }),
  '/': '<!doctype html><title>Home</title><p>Home</p>',
  '/home': '<!doctype html><title>Home</title><p>Home</p>',
}

interface LoopbackApp {
  readonly origin: string
  readonly hosts: string[]
  /** The `Cookie` header every `GET /home` presented (`''` = none). */
  readonly homeCookies: string[]
  close(): Promise<void>
}

async function startApp(): Promise<LoopbackApp> {
  const hosts: string[] = []
  const homeCookies: string[] = []
  // The one-shot org redirect (hex-encoded target) the next `/api/login-org` answer consumes.
  let orgRedirect: string | null = null
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    hosts.push(req.headers.host ?? '')
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/home') homeCookies.push(req.headers.cookie ?? '')
    const json = (body: unknown) => {
      req.resume()
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (url.pathname === '/app.css') {
      res.writeHead(200, { 'content-type': 'text/css' })
      return res.end('body { margin: 0 }')
    }
    if (url.pathname === '/app.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' })
      return res.end('window.appReady = true')
    }
    if (url.pathname === '/session.js') {
      res.writeHead(200, {
        'content-type': 'text/javascript',
        'set-cookie': `ACCESS_TOKEN=${randomUUID()}; Path=/; HttpOnly`,
      })
      return res.end('window.sessionReady = true')
    }
    if (url.pathname === '/api/config') return json({ locale: 'en' })
    if (req.method === 'PATCH' && url.pathname === '/api/org/redirect') {
      let body = ''
      req.on('data', (c: Buffer) => (body += c.toString()))
      req.on('end', () => {
        orgRedirect = Buffer.from(String(JSON.parse(body).redirect), 'hex').toString('utf8')
        res.writeHead(204).end()
      })
      return
    }
    if (req.method === 'POST' && url.pathname === '/api/login-org') {
      const next = orgRedirect
      orgRedirect = null
      return json({ ok: true, next })
    }
    if (req.method === 'POST' && url.pathname === '/api/login-session') {
      req.resume()
      res.writeHead(200, {
        'content-type': 'application/json',
        'set-cookie': `ACCESS_TOKEN=${randomUUID()}; Path=/; HttpOnly`,
      })
      return res.end('{"ok":true}')
    }
    if (
      req.method === 'POST' &&
      (url.pathname === '/api/login' || url.pathname === '/api/session')
    ) {
      req.resume()
      res.writeHead(200, { 'content-type': 'application/json' })
      return res.end('{"ok":true}')
    }
    const page = PAGES[url.pathname]
    res.writeHead(page === undefined ? 404 : 200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(page ?? '<!doctype html><p>not found</p>')
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    hosts,
    homeCookies,
    close: () => {
      srv.closeAllConnections()
      return new Promise<void>(r => srv.close(() => r()))
    },
  }
}

describe('Gap 2B Track 5A: post-login script pages over the real prove seam (loopback Chromium)', () => {
  let app: LoopbackApp | null = null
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
    rt = await createSeamScanRuntime({
      target: app.origin,
      browser: true,
      personas: {
        owner: { headers: { authorization: 'Bearer owner-app-a' }, tenant: 't1', role: 'admin' },
      },
    })
  })
  after(async () => {
    await rt?.dispose()
    await app?.close()
  })

  /**
   * Plain Playwright: the canary-entry variant page, then a benign same-path control page, each signing in through
   * the form. `extra` runs after the login answer (identical in both arms).
   */
  const prove = (path: string, extra = '', before = '') => {
    if (!rt) throw new Error('runtime unbound')
    const script = [
      `const canary = kovo.mint('redirectCanary')`,
      before,
      `for (const next of [canary + '/landing', '/home']) {`,
      `  const page = await kovo.users.anon.newPage()`,
      `  await page.goto('${path}?next=' + encodeURIComponent(next))`,
      `  await page.getByLabel('Email').fill('demo@example.test')`,
      `  await Promise.all([page.waitForResponse('**/api/**'),`,
      `    page.getByRole('button', { name: 'Sign in' }).click()])`,
      `  ${extra}`,
      // The control lands in-grant; the variant's canary navigation is refused (the wait ends on its failure).
      `  await page.waitForURL(/\\/(home|landing)?$/, { timeout: 3000 }).catch(() => undefined)`,
      `  await page.close()`,
      `}`,
    ].join('\n')
    return rt.kernel.runProofScript({ oracle: 'header_contract', mode: 'open_redirect', script })
  }
  const assertLoopbackOnly = () => {
    const own = new URL(app!.origin).host
    assert.deepEqual(
      app!.hosts.filter(h => h !== own),
      [],
    )
  }

  it('TP: a post-login XHR answer running `location = next` confirms from the live_submit_nav witness', async t => {
    if (gap) return t.skip(gap)
    const out = await prove('/login')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((rt!.counters()['coding_prove.live_submit_nav.minted'] ?? 0) > 0)
    assertLoopbackOnly()
  })

  it('TP: a multi-asset login (CSS / JS, bootstrap XHR, submit, control /home) confirms inside its leases', async t => {
    if (gap) return t.skip(gap)
    const out = await prove('/login-assets')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assertLoopbackOnly()
  })

  it('clean twin: an owner fetch planting a hex-encoded one-shot redirect before the pages rejects', async t => {
    if (gap) return t.skip(gap)
    const plant = [
      `const hex = [...new TextEncoder().encode(canary + '/landing')]`,
      `  .map(b => b.toString(16).padStart(2, '0')).join('')`,
      `await kovo.users.owner.fetch('/api/org/redirect', { method: 'PATCH',`,
      `  headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect: hex }) })`,
    ].join('\n')
    const out = await prove('/login-org', '', plant)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_round_exchange_outside_arms', JSON.stringify(out))
    assertLoopbackOnly()
  })

  /** The last `header_contract` kernel input the run tapped (its verdict replays from the capsule). */
  const lastHeaderContractCapsule = () => {
    const runId = rt!.cell.run.id
    const store = rt!.cell.seam.storage as unknown as {
      listKernelInputSnapshots(
        runId: string,
      ): Array<{ oracle: string; outcome: string; snapshotJson: string }>
      readKisExchange(runId: string, sha256: string): string | null
    }
    const row = store
      .listKernelInputSnapshots(runId)
      .filter(r => r.oracle === 'header_contract')
      .at(-1)
    assert.ok(row, 'no header_contract capsule')
    const parsed = parseKernelInputSnapshot(row.snapshotJson, sha256 =>
      store.readKisExchange(runId, sha256),
    )
    const hc = parsed?.headerContract
    assert.ok(parsed && hc && hc.mode !== 'cors_credentialed_read', 'capsule does not read back')
    assert.equal(evaluateSnapshot(parsed)?.confirmed, row.outcome === 'confirmed')
    return hc
  }

  it('TP: a session login (`Set-Cookie` mint, control GET /home rides it) confirms on projected lease custody', async t => {
    if (gap) return t.skip(gap)
    app!.homeCookies.length = 0
    const out = await prove('/login-session')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // The control's own login minted the cookie its post-login `GET /home` presented on the wire.
    assert.ok(
      app!.homeCookies.some(c => c.startsWith('ACCESS_TOKEN=')),
      JSON.stringify(app!.homeCookies),
    )
    const hc = lastHeaderContractCapsule()
    const exchanges = [hc.variantProbe, hc.benignControl, ...hc.transcript]
    // Every arm entry and lease hop carries the broker's host-attested custody (never `broker_unprojected`).
    for (const e of exchanges)
      assert.equal(e.wireAuthCustody?.kind, 'projected', `${e.method} ${e.path}`)
    const custodyOf = (e: (typeof exchanges)[number]) =>
      e.wireAuthCustody?.kind === 'projected' ? e.wireAuthCustody.custody : null
    const mint = exchanges.find(e => e.path === '/api/login-session')
    assert.deepEqual(
      custodyOf(mint!)?.setCookieTransitions.map(x => [x.kind, x.name]),
      [['minted', 'ACCESS_TOKEN']],
    )
    const home = exchanges.find(e => e.path === '/home')
    assert.deepEqual(
      custodyOf(home!)?.wireCredentialAtoms.map(a => [a.carrier, a.name]),
      [['cookie', 'ACCESS_TOKEN']],
    )
    assertLoopbackOnly()
  })

  it('clean twin: a cookie minted outside the arms (an uncommitted static script response) rejects', async t => {
    if (gap) return t.skip(gap)
    app!.homeCookies.length = 0
    const out = await prove('/login-asset-cookie')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_round_exchange_outside_arms', JSON.stringify(out))
    // The cookie really rode the control's post-login hops on the wire.
    assert.ok(
      app!.homeCookies.some(c => c.startsWith('ACCESS_TOKEN=')),
      JSON.stringify(app!.homeCookies),
    )
    // The rejection rests on projected custody (the cookie atom has no in-arm mint), never on unprojected hops.
    const hc = lastHeaderContractCapsule()
    for (const e of [hc.variantProbe, hc.benignControl, ...hc.transcript])
      assert.equal(e.wireAuthCustody?.kind, 'projected', `${e.method} ${e.path}`)
    assertLoopbackOnly()
  })

  const cleanTwins: readonly (readonly [string, string, string, string])[] = [
    [
      '<a href> interstitial clicked after login',
      '/login-anchor',
      `await page.getByRole('link', { name: 'Continue' }).click().catch(() => undefined)`,
      'redirect_live_submit_nav_not_script_initiated',
    ],
    [
      'user onclick redirect without a post-submit XHR',
      '/login-onclick',
      `await page.getByRole('button', { name: 'Continue' }).click().catch(() => undefined)`,
      'redirect_live_submit_input_after_delivery',
    ],
    ['clean twin redirecting home', '/login-home', '', 'redirect_browser_variant_no_navigation'],
    ['control submits elsewhere', '/login-split', '', 'redirect_live_submit_control_mismatch'],
  ]
  for (const [name, path, extra, code] of cleanTwins) {
    it(`clean twin ${name} rejects (${code})`, async t => {
      if (gap) return t.skip(gap)
      const out = await prove(path, extra)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      assertLoopbackOnly()
    })
  }
})
