/**
 * `browser_exec` self-controlled navigation adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex),
 * extracted from `non-authz-causal-adapter.ts`. Pre-3k2 reflected / DOM (the probe navigation delivered the nonce),
 * Pre-3k3 a writer's authorized stored write, and DJ-CBR-1a a cross-site `postMessage` the probe navigation's frame
 * received: each is the self-controlled `browser_sink` leaf on the viewer's sealed load and its silent clean twin.
 * The adapter only binds the cited arms to the projection (`armsForeign`) and tags the leaf's delivery; the
 * `evaluateCausalProof` discharge is the only confirm.
 */
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import { executionKindOf, type BrowserSinkDelivery } from '../effects/browser-sink-effect.ts'
import { evaluateCausalProof } from '../evaluator.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import type { BrowserSinkCustody } from './browser-exec-parity.ts'
import { armsForeign, type CausalAdapterEvaluation } from './non-authz-causal-adapter.ts'

/** Pre-3k2 reflected / DOM, Pre-3k3 a writer's authorized stored write, DJ-CBR-1a a cross-site message delivery. */
export interface BrowserNavigationExecEvidence {
  readonly family: 'browser_exec'
  /** The probe navigation's sealed top-level document load (the executing frame load). */
  readonly probe: CustodyArm
  /** The clean twin navigation's sealed document load (the same page, no payload). */
  readonly controlTwin: CustodyArm
  readonly delivery: BrowserSinkDelivery<CustodyArm>
  readonly sinkCustody: BrowserSinkCustody
  readonly premises: readonly PremiseHandoff[]
}

/**
 * The leaf's delivery tag and the delivery's cited arms. A probe-navigation delivery whose custody records a
 * cross-origin message execution is the message delivery (the request's `direct_navigation` shape: probe + twin, no
 * write); the leaf rejects any other execution / delivery pairing (`execution_delivery_mismatch`).
 */
function leafDelivery(e: BrowserNavigationExecEvidence): {
  readonly delivery: BrowserSinkDelivery<string>
  readonly arms: readonly CustodyArm[]
} {
  const d = e.delivery
  switch (d.kind) {
    case 'navigation': {
      const message = executionKindOf(e.sinkCustody) === 'cross_origin_message'
      const delivery = message ? ({ kind: 'cross_origin_message' } as const) : d
      return { delivery, arms: [e.probe] }
    }
    case 'cross_origin_message':
      return { delivery: d, arms: [e.probe] }
    case 'stored_write':
      return {
        delivery: { kind: 'stored_write', write: d.write.fact.exchangeId },
        arms: [e.probe, d.write],
      }
    default:
      return assertNever(d)
  }
}

export function adaptBrowserNavigationExec(
  e: BrowserNavigationExecEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const twinLoad = e.controlTwin.fact.exchangeId
  const control = { declaredId: twinLoad, arm: e.controlTwin, probes: [e.probe] }
  const { delivery, arms } = leafDelivery(e)
  const unowned = armsForeign(p, e.family, arms, [control])
  if (unowned !== null) return unowned
  const effect = {
    kind: 'browser_sink',
    input: { custody: e.sinkCustody, twinLoad, delivery },
  } as const
  const { probe, premises } = e
  return evaluateCausalProof({ boundary: 'effect_controlled', probe, effect, premises } as const, p)
}

function assertNever(x: never): never {
  throw new TypeError(`unknown browser_exec delivery ${JSON.stringify(x)}`)
}
