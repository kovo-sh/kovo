/**
 * A round's transport session keys (`layer: verify`).
 *
 * Every prove host counts its rounds from 1, and several hosts may share one broker and one run (a Gate-6 control beside
 * its patched retest, a Verify-Fix beside the live run). The broker keys a round's jars, leases, redeemed tokens and
 * egress judge by this key alone, so it carries the host's own namespace: no host reads, or releases, another's round.
 */
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { upstreamLoginSessionKey } from '../../broker-session-isolation.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { oracleModeContractsOf } from './prove-oracle-routing.ts'
import {
  roundSessionLifecycleOf,
  type RoundSessionPlan,
} from './prove-session-lifecycle-custody.ts'

/** A fresh namespace of one prove host's round keys. */
export const newRoundNamespace = (): string => randomBytes(6).toString('hex')

/**
 * The sessions of the host's `sessionSeq`-th round: `r1:7@<namespace>`, or `explore:3@<namespace>`. A round declaring no
 * session-ending oracle rides one round jar; whether a hop of it may re-authenticate is read off the round's own runtime
 * facts (`prove-session-lifecycle-custody.ts` `roundHopAutoReauth`).
 */
export function roundSessionPlan(
  namespace: string,
  round: 0 | 1 | 2,
  sessionSeq: number,
  input: Pick<ProofScriptInput, 'mode'> & Partial<Pick<ProofScriptInput, 'oracle'>>,
): RoundSessionPlan {
  const key = `${round === 0 ? 'explore' : `r${round}`}:${sessionSeq}@${namespace}`
  if (round === 0 || input.oracle === undefined) return { kind: 'round_jar', session: key }
  const lifecycle = roundSessionLifecycleOf(oracleModeContractsOf(input.oracle, input.mode))
  switch (lifecycle.kind) {
    case 'session_preserving':
      return { kind: 'round_jar', session: key }
    case 'session_ending':
      return {
        kind: 'session_ending',
        session: upstreamLoginSessionKey(key),
        roundJar: key,
        lifecycle,
      }
    default:
      return assertNever(lifecycle, 'RoundSessionLifecycle')
  }
}
