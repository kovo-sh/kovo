/**
 * What one kernel-rejected attempt says about the other attempts on its object (`layer: verify`), read by the Tier 2 wire
 * selector (`lead-admission.ts`). Pure and synchronous over one sealed capsule.
 */
import { isDeepStrictEqual } from 'node:util'
import type { LeadRejectClass } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { NonceReflection } from '../../core/coverage/nonce-reflection.ts'
import { carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { requestPathSegments } from '../../kernel/support/object-address.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { factScopeOf } from '../policy-corroboration/verdict-facts-shared.ts'
import {
  isAnonymousKisFact,
  isSameOperation,
  namesProbedObject,
  pathAndQueryOf,
} from '../policy-corroboration/wire-facts.ts'
import { isActorlessKisFact } from '../replay/kis-capsule-arms.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { kernelJudgmentOf } from '../replay/kis-host-gap-capsule.ts'
import { integrityReadingOf, refutedReadingOf, type ProbeSelection } from './reject-lattice.ts'
import type { StageEReading } from './stage-e-reading.ts'

export const isAccessControlCapsule = (s: KernelInputSnapshotV1): boolean =>
  factScopeOf(kisOracleIdentityOf(s)) === 'access_control'

/** Whether a kernel oracle evaluated the round, replayable or not. */
export function isKernelJudged(s: KernelInputSnapshotV1): boolean {
  const judgment = kernelJudgmentOf(s)
  switch (judgment) {
    case 'judged_replayable':
    case 'judged_direct':
    case 'judged_capsule_lost':
      return true
    case 'unjudged_host_gap':
      return false
    default:
      return assertNever(judgment, 'KernelJudgment')
  }
}

/** Which oracles' attempts on the object a rejection speaks for. */
export type RefutationReach = 'none' | 'own_oracle' | 'every_oracle'

export interface RowRefutation {
  /** Whose sibling attempts it refutes. */
  readonly reach: RefutationReach
  /** It vetoes its question on the object with no admissible attempt beside it: the wire showed the target safe. */
  readonly alone: boolean
}

const REFUTES_NOTHING: RowRefutation = { reach: 'none', alone: false }

const responseTextOf = (f: KisFact): string =>
  typeof f.responseBody === 'string' ? f.responseBody : JSON.stringify(f.responseJson ?? null)

/**
 * The victim canaries the round was judged on. Only a tenancy capsule claims its one; every other capture (an AuthZ core,
 * a codec-less kernel) records its mints in the host ledger alone. There the probe must show none of another persona's
 * seeds: with one of them shown, the absence the kernel judged is not the whole answer.
 */
function victimSeedsOf(s: KernelInputSnapshotV1, probe: KisFact): readonly string[] {
  if (s.claims.victimCanary) return [s.claims.victimCanary]
  const seeds = s.canaries
    .filter(c => c.purpose === 'victim_seed' && c.ownerPersona !== probe.actorPersona)
    .map(c => c.value)
  const answer = responseTextOf(probe)
  return seeds.some(seed => carriesCanaryBytes(answer, seed)) ? [] : seeds
}

/**
 * `f` with its path spelled as the probe's when both decode to the same segments: a percent-escaped spelling is one more
 * way to ask for the same object. Its query stays its own; any other path, or a malformed escape, is left as recorded.
 */
function inProbeSpelling(f: KisFact, probe: KisFact): KisFact {
  const [sent, asked] = [requestPathSegments(f.path), requestPathSegments(probe.path)]
  if (sent === null || asked === null || !isDeepStrictEqual(sent, asked)) return f
  const query = f.path.indexOf('?')
  const path = probe.path.split('?')[0]! + (query < 0 ? '' : f.path.slice(query))
  return { ...f, path }
}

/** `f` is the request the probe repeats: the same method, operation and object, however its path is escaped. */
function isProbeRequest(s: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean {
  if (f.method.toUpperCase() !== probe.method.toUpperCase()) return false
  const asked = inProbeSpelling(f, probe)
  return isSameOperation(asked, probe, s.opId) && namesProbedObject(s, asked, probe)
}

/**
 * Whether the sealed wire shows that the probe selected the object holding a victim canary: before the probe, another
 * authenticated persona was served the canary by the request the probe repeats (same operation, method and object).
 * Another operation's answer (a create or update echo, a list, a detail view) may show a field this one never returns, so
 * its canary does not make the absence here a safe answer.
 */
function probeSelectionOf(s: KernelInputSnapshotV1): ProbeSelection {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  if (probe === undefined || probe.seq === null) return 'unattested'
  const { seq: probedAt, origin, actorPersona } = probe
  const seeds = victimSeedsOf(s, probe)
  const isSelected = s.facts.some(f => {
    if (f.seq === null || f.seq >= probedAt || f.origin !== origin) return false
    if (isActorlessKisFact(f) || isAnonymousKisFact(s, f) || f.actorPersona === actorPersona)
      return false
    if (!outcomeIsOk(foldStatus(f.status))) return false
    if (!isProbeRequest(s, f, probe)) return false
    const shown = responseTextOf(f)
    return seeds.some(seed => carriesCanaryBytes(shown, seed))
  })
  return isSelected ? 'owner_object' : 'unattested'
}

/**
 * Whether the sealed wire shows that the object a delete probed is still there: the owner's after-read, or a later repeat
 * of that same read, was served and carries the victim canary. A throttled, failed, refused or cut read shows neither.
 */
export function isOwnerCanaryStillServed(s: KernelInputSnapshotV1): boolean {
  const { victimCanary } = s.claims
  const after = s.facts.find(f => f.exchangeId === s.claims.after)
  if (!victimCanary || after === undefined) return false
  const isRepeat = (f: KisFact): boolean =>
    typeof f.seq === 'number' &&
    typeof after.seq === 'number' &&
    f.seq > after.seq &&
    f.actorPersona === after.actorPersona &&
    f.origin === after.origin &&
    f.method === after.method &&
    pathAndQueryOf(f) === pathAndQueryOf(after) &&
    (f.requestBody ?? '') === (after.requestBody ?? '')
  return s.facts.some(
    f =>
      (f === after || isRepeat(f)) &&
      outcomeIsOk(foldStatus(f.status)) &&
      carriesCanaryBytes(responseTextOf(f), victimCanary),
  )
}

/** The browser round's sealed reflection fact; a capsule of another family, or an older one, holds none. */
const nonceReflectionOf = (s: KernelInputSnapshotV1): NonceReflection =>
  s.causal === undefined ? 'unattested' : (s.nonceReflection ?? 'unattested')

/** The reading of the reject code itself, for a rejection a kernel oracle judged. */
function codeRefutationOf(
  s: KernelInputSnapshotV1,
  cls: LeadRejectClass,
  code: string,
): RowRefutation {
  if (cls === 'refuted') {
    const reading = refutedReadingOf(code, probeSelectionOf(s), nonceReflectionOf(s))
    switch (reading) {
      case 'target_safe':
        return { reach: 'own_oracle', alone: true }
      case 'actor_entitled':
        return { reach: 'own_oracle', alone: false }
      case 'attempt_defect':
        return REFUTES_NOTHING
      default:
        return assertNever(reading, 'RefutedReading')
    }
  }
  if (cls !== 'integrity') return REFUTES_NOTHING
  const reading = integrityReadingOf(code)
  switch (reading) {
    case 'provenance_taint':
      return isAccessControlCapsule(s) ? { reach: 'every_oracle', alone: false } : REFUTES_NOTHING
    case 'script_defect':
      return REFUTES_NOTHING
    default:
      return assertNever(reading, 'IntegrityReading')
  }
}

/**
 * A rejection's refutation. A `target_safe` premise speaks for its own oracle only (a public owner anchor refutes a
 * tenancy claim, never an access-control one); an `actor_entitled` one only for its own persona's attempts, so it never
 * vetoes alone; a provenance taint or a Stage E refutation (the write never persisted) is
 * a wire / custody fact that speaks for every oracle. A claim that is no access-control question is tainted on its own
 * sink custody (a browser binding, a callback window), which says nothing about any claim. A defect of the attempt
 * itself (`attempt_defect`, `script_defect`) and a Stage E gap refute nothing (`leadHoldOf`).
 *
 * A round the host rejected before any oracle ran refutes nothing. One a kernel oracle judged refutes alike whether its
 * capsule replays, has no codec (`kernel_direct`) or was not saved (`kernel_capsule_lost`).
 */
export function refutationOf(
  s: KernelInputSnapshotV1,
  cls: LeadRejectClass,
  code: string,
  stageE: StageEReading,
): RowRefutation {
  if (s.outcome !== 'rejected' || !isKernelJudged(s)) return REFUTES_NOTHING
  // Broken or unjudged evidence never vetoes alone, whatever Stage E reads in it.
  const isSettled = cls !== 'integrity' && cls !== 'inconclusive'
  return stageE === 'refuted'
    ? { reach: 'every_oracle', alone: isSettled }
    : codeRefutationOf(s, cls, code)
}

/**
 * Which sealed leads a rejection holds back. `self_only`: Stage E could not settle this attempt's own write, so no lead
 * rests on it, and a settled attempt on the same object still may. `cross_attempt`: its refutation (`RowRefutation.reach`)
 * speaks for other attempts too.
 */
export type LeadHoldReach = 'none' | 'self_only' | 'cross_attempt'

export function leadHoldOf(
  s: KernelInputSnapshotV1,
  refutes: RowRefutation,
  stageE: StageEReading,
): LeadHoldReach {
  if (refutes.reach !== 'none') return 'cross_attempt'
  const isGap = s.outcome === 'rejected' && isKernelJudged(s) && stageE === 'unsettled'
  return isGap ? 'self_only' : 'none'
}
