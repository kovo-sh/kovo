/**
 * B4 reflected inert-mint gate of a reflected-class probe (`layer: verify`), BEFORE the untouched kernel: the host replays
 * the probe with the nonce swapped for a same-length inert mint. A control that still attests, or cannot run
 * conclusively, rejects the round. One the page stayed wholly silent on is also a clean render of the probe's page the
 * host itself watched settle, so it stands as the clean twin of a round that tagged none; the kernel judges it like any other.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import {
  judgedVulnClassOf,
  plantingWriteOf,
  XSS_STORED,
} from './prove-browser-exec-judged-class.ts'
import {
  CLEAN_TWIN_TAG,
  executingPageOf,
  inertControlReject,
  reflectedInertControlOf,
  sweptRecordOf,
  type InertControlBrowser,
  type InertControlReject,
  type ReflectedInertControl,
} from './prove-browser-exec-twin-controls.ts'
import type { BrowserAttestationRecord, RoundState } from './prove-round-state.ts'

/** `passed` also when the gate does not apply (`inertTwin: null`): the judge then rejects its own custody gaps. */
export type ReflectedInertGate =
  | { readonly kind: 'rejected'; readonly reject: InertControlReject }
  | { readonly kind: 'passed'; readonly inertTwin: BrowserAttestationRecord | null }

const PASSED_WITHOUT_TWIN: ReflectedInertGate = { kind: 'passed', inertTwin: null }

/**
 * The clean twin a passed control supplies. `silent` only says no call carried the armed nonce: a page that ran the inert
 * copy of the input, or that calls the binding whatever its input, made a refused call. That page is not clean, so it is
 * counted and withheld (its calls are never dropped from the record), and the round still needs a control of its own.
 */
function inertTwinOf(
  state: RoundState,
  control: ReflectedInertControl,
  browser: InertControlBrowser,
): BrowserAttestationRecord | null {
  switch (control.kind) {
    case 'silent': {
      const called = control.render.attestation.rejectedAttempts > 0
      if (browser.kind === 'bound')
        browser.emitCounter(
          `coding_prove.browser_exec.inert_twin.${called ? 'withheld_binding_called' : 'sealed'}`,
        )
      return called ? null : sweptRecordOf(state, control.render, CLEAN_TWIN_TAG)
    }
    case 'not_replayable':
    case 'fired':
    case 'unrun':
      return null
    default:
      return assertNever(control, 'ReflectedInertControl')
  }
}

export async function reflectedInertGate(
  state: RoundState,
  input: ProofScriptInput,
  probe: BrowserAttestationRecord,
  browser: InertControlBrowser,
): Promise<ReflectedInertGate> {
  const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
  if (mint === undefined || executingPageOf(probe) === null) return PASSED_WITHOUT_TWIN
  const planting = plantingWriteOf(state, probe, mint)
  if (planting.kind === 'ambiguous') return PASSED_WITHOUT_TWIN
  if (judgedVulnClassOf(state, input, probe, mint, planting.write) === XSS_STORED)
    return PASSED_WITHOUT_TWIN
  const control = await reflectedInertControlOf(probe, mint.nonce, browser)
  const reject = inertControlReject(control)
  return reject === null
    ? { kind: 'passed', inertTwin: inertTwinOf(state, control, browser) }
    : { kind: 'rejected', reject }
}
