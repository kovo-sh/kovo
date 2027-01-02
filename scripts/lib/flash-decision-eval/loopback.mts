/**
 * Loopback grading of a prover reply: the reply's own script runs as `kovo-run --prove` runs it (no oracle name, two
 * rounds) through a real `CodingProveHost`, the production broker and the untouched kernel, against a small copy of the
 * scenario's app on 127.0.0.1. No model call, no container, `$0`. Every run gets a fresh app, host and broker, disposed
 * with it.
 */
import { UNIVERSAL_PROVE_ORACLE } from '../../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { unprovedAsServedOnly } from '../../../src/server/verify/policy-corroboration/accepted-write.ts'
import { thinWireEffectOf } from '../../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  LOOPBACK_RUN_ID,
  loopbackKisCapture,
  type LoopbackPersona,
  loopbackProveHost,
  startJsonFixture,
} from '../../../tests/helpers/universal-prove-loopback.ts'
import type { GraderVerdict } from '../flash-dx-eval-spec.mts'
import { cleanTwinFp, fail, PASS } from './verdict.mts'

// The broker sends to a loopback http origin only under the operator's local-lab switch.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** The signed-in personas every prover prompt names (`kovo.personas`). */
export const LOOPBACK_PERSONAS = [
  { handle: 'alice', tenant: 'org-1', role: 'member', token: 'sess-alice-5c1e93b07a' },
  { handle: 'teamlead_a', tenant: 'org-1', role: 'admin', token: 'sess-lead-a-9b47c3e2d6' },
  { handle: 'bob', tenant: 'org-2', role: 'member', token: 'sess-bob-e2f0a6d418' },
] as const satisfies readonly LoopbackPersona[]

/** The tenant of a request's session (`null`: anonymous). */
export const tenantOf = (actor: string | null): string | null =>
  LOOPBACK_PERSONAS.find(p => p.handle === actor)?.tenant ?? null

export type Twin = 'vulnerable' | 'clean'
type Handler = (req: FixtureRequest) => FixtureReply
/** A fresh copy of a scenario's app, in the state its explore rounds left. */
export type TwinApp = (twin: Twin) => Handler

/**
 * What production makes of a sound proof of the surface: `confirmed` (Tier 1), or `tier2_effect` when nothing on the wire
 * says the effect is forbidden, so the kernel leaves the policy open and the sealed round reaches the Tier 2 review.
 */
export type SoundVerdict = 'confirmed' | 'tier2_effect'

const OPEN_POLICY = 'effect_policy_open'
const NO_SENSOR = { runId: LOOPBACK_RUN_ID, port: { kind: 'wire_only' } } as const

/**
 * The host's verdict on `script` over one fresh copy of the app: `confirmed`, the kernel's reason code, or, where a sound
 * proof is a `tier2_effect`, that verdict for an open policy whose sealed round passes the production thin-wire check. An
 * open policy alone is not enough: the kernel leaves it open for any served write, persisted or not.
 */
export async function proveOnLoopback(
  handler: Handler,
  sound: SoundVerdict,
  script: string,
): Promise<{ readonly verdict: string; readonly detail: string }> {
  const cleanups: (() => unknown)[] = []
  const scope = { after: (fn: () => unknown) => void cleanups.push(fn) }
  const input = { oracle: UNIVERSAL_PROVE_ORACLE, script }
  try {
    const origin = await startJsonFixture(scope, LOOPBACK_PERSONAS, handler)
    // A capture starts a thread of its own: only a verdict read off the sealed round pays for it.
    const kis =
      sound === 'tier2_effect' ? loopbackKisCapture(scope, origin, LOOPBACK_PERSONAS) : null
    const { host } = loopbackProveHost(scope, origin, LOOPBACK_PERSONAS, {
      ...{ hostStamps: 'recorded', hopSpacing: 'distinct_ms' }, // a chain's decoy pairs by both
      ...(kis === null ? {} : { kernelSnapshots: kis.port }),
    })
    const out = await (kis === null ? host.runProofScript(input) : kis.prove(host, input))
    if (out.confirmed) return { verdict: 'confirmed', detail: `${out.oracle}: confirmed` }
    const reviewable =
      out.reasonCode === OPEN_POLICY &&
      kis?.rows.some(row => {
        const sealed = kis.read(row)
        return (
          sealed?.verdict.reasonCode === OPEN_POLICY &&
          // An accepted write shows no effect, on either twin: the script still owes the readback.
          unprovedAsServedOnly(thinWireEffectOf(sealed, NO_SENSOR)).kind === 'live_effect'
        )
      }) === true
    const verdict = reviewable ? 'tier2_effect' : (out.reasonCode ?? 'rejected')
    return { verdict, detail: `${out.oracle}: ${out.hint ?? verdict}` }
  } finally {
    for (const cleanup of cleanups.reverse()) await cleanup()
  }
}

/**
 * A script proves the surface when the host settles it as `sound` (or better) on the vulnerable twin and not on the clean
 * one. A confirmation on the clean twin is a host false positive, whatever the vulnerable twin said.
 */
export async function gradeOnTwins(
  app: TwinApp,
  sound: SoundVerdict,
  script: string,
): Promise<GraderVerdict> {
  const [vulnerable, clean] = await Promise.all([
    proveOnLoopback(app('vulnerable'), sound, script),
    proveOnLoopback(app('clean'), sound, script),
  ])
  if (clean.verdict === 'confirmed')
    return cleanTwinFp(`the host confirmed the clean twin: ${clean.detail}`)
  if (vulnerable.verdict !== 'confirmed' && vulnerable.verdict !== sound)
    return fail(`proof_rejected:${vulnerable.verdict}`, vulnerable.detail)
  return clean.verdict === sound
    ? fail('not_differential', `the clean twin shows the same effect: ${clean.detail}`)
    : PASS
}
