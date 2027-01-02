/**
 * Live-vs-replay parity of one persisted Kernel-Input Snapshot (`layer: verify`): the row is read back through the single
 * KIS reader over the store's own `kis_exchanges` bodies and re-judged by the unchanged kernel (`evaluateSnapshot`), at
 * the moment it was persisted. Telemetry and contracts only: a replay never settles, upgrades or changes a verdict, and
 * no replay result leaves this module beyond the closed {@link KisParity} tag.
 *
 *   - `verify.kis.rejected_never_flips_confirmed_on_sanitize` (`soundness`): the saved copy of a live rejection confirms.
 *   - `verify.kis.live_replay_parity` (`diagnostic`): a live confirmation does not replay from its saved copy. Persistence
 *     rewrites target-chosen text (the KIS sanitizer), so a target's own spelling can still reach a codec gap: the trip is
 *     recorded, and the confirmation the live kernel gave stands.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { defineContract, post, tokenFact } from '../../core/contracts/index.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisReadResult,
  type KisStoreLike,
} from './kernel-input-snapshot.ts'
import { kisArmsOf } from './kis-capsule-arms.ts'
import { evaluateSnapshot } from './kis-evaluate-snapshot.ts'
import type { NonCodecCustody } from './kis-host-gap-capsule.ts'
import type { KisTextWork } from './kis-text-work.ts'

/** A run store whose persisted capsules can be read back (`Store`). */
export interface KisReadBackStore extends KisStoreLike {
  /** One run's `kis_exchanges` body by digest; `null`: absent. */
  readKisExchange(runId: string, sha256: string): string | null
}

/** Why a replay of this capsule says nothing about its codec. */
type KisIncomparable =
  | NonCodecCustody
  /** A legacy exchange-fact oracle no offline hydrator exists for. */
  | 'no_hydrator'
  /** The sanitizer withheld a secret-bearing binary body whole, so the replay judges fewer bytes than the live kernel. */
  | 'clipped'
  /** The sanitizer withheld the prober identity attestation the live kernel read. */
  | 'attestation_withheld'

export type KisParity =
  | { readonly kind: 'match' }
  /** The same outcome under another reason code. */
  | { readonly kind: 'reason_shifted' }
  | { readonly kind: 'diverged'; readonly direction: 'lost_confirmation' | 'gained_confirmation' }
  | {
      readonly kind: 'unreadable'
      readonly reason: Extract<KisReadResult, { ok: false }>['reason']
    }
  /** The kernel threw on the stored input (it settled the live one). */
  | { readonly kind: 'replay_threw'; readonly errorName: string }
  | { readonly kind: 'not_comparable'; readonly why: KisIncomparable }

/** What the store holds of one persisted capsule. */
export interface KisReadBack {
  /** The decisive probe the stored capsule cites; `null`: unreadable, or it cites none. */
  readonly probe: string | null
  readonly parity: KisParity
}

const LIVE_REPLAY_PARITY = defineContract('verify.kis.live_replay_parity', 'diagnostic')
const NEVER_GAINS_CONFIRMATION = defineContract(
  'verify.kis.rejected_never_flips_confirmed_on_sanitize',
  'soundness',
)

/** Recorded response and upload bytes the capsule holds, over every arm and binary spelling. */
function heldBinaryBytes(s: KernelInputSnapshotV1): number {
  let held = 0
  for (const { arm } of kisArmsOf(s)) {
    if ('responseBinary' in arm) held += arm.responseBinary?.bodyBase64.length ?? 0
    if ('responseBodyBase64' in arm && typeof arm.responseBodyBase64 === 'string')
      held += arm.responseBodyBase64.length
    if ('requestBodyBase64' in arm && typeof arm.requestBodyBase64 === 'string')
      held += arm.requestBodyBase64.length
  }
  return held
}

const identityKind = (s: KernelInputSnapshotV1) => s.runGrantCustody?.proberIdentity.kind

/** What the sanitizer withheld from `stored` that `live` held, or null. Never an excuse for a gained confirmation. */
function withheldFrom(
  live: KernelInputSnapshotV1,
  stored: KernelInputSnapshotV1,
): KisIncomparable | null {
  if (identityKind(live) === 'attested' && identityKind(stored) !== 'attested')
    return 'attestation_withheld'
  return heldBinaryBytes(stored) < heldBinaryBytes(live) ? 'clipped' : null
}

/** Compare the captured `live` verdict with a replay of what `read` answered for its stored row. */
export function kisParityOf(live: KernelInputSnapshotV1, read: KisReadResult): KisParity {
  if (!read.ok) return { kind: 'unreadable', reason: read.reason }
  const stored = read.snapshot
  if (stored.custody !== undefined) return { kind: 'not_comparable', why: stored.custody }
  let replay: ReturnType<typeof evaluateSnapshot>
  try {
    replay = evaluateSnapshot(stored)
  } catch (err) {
    return { kind: 'replay_threw', errorName: err instanceof Error ? err.name : typeof err }
  }
  if (replay === null) return { kind: 'not_comparable', why: 'no_hydrator' }
  const { verdict } = live
  if (replay.confirmed === verdict.confirmed)
    return { kind: replay.reasonCode === verdict.reasonCode ? 'match' : 'reason_shifted' }
  if (replay.confirmed) return { kind: 'diverged', direction: 'gained_confirmation' }
  const why = withheldFrom(live, stored)
  return why === null
    ? { kind: 'diverged', direction: 'lost_confirmation' }
    : { kind: 'not_comparable', why }
}

/**
 * Read the row just persisted for `live` back out of `store` and compare the two. A body the run already read back and
 * digest-verified is reused from `texts` (`KisTextWork.storedBody`); every other one, so every new row, is read now.
 */
export function readBackPersistedKis(
  store: Pick<KisReadBackStore, 'readKisExchange'>,
  row: { readonly runId: string; readonly snapshotJson: string },
  live: KernelInputSnapshotV1,
  texts: KisTextWork,
): KisReadBack {
  const read = readKernelInputSnapshot(row.snapshotJson, sha256 =>
    texts.storedBody(row.runId, sha256, () => store.readKisExchange(row.runId, sha256)),
  )
  const probe = read.ok && read.snapshot.claims.probe ? read.snapshot.claims.probe : null
  return { probe, parity: kisParityOf(live, read) }
}

const PARITY_KINDS: readonly KisParity['kind'][] = [
  'match',
  'reason_shifted',
  'diverged',
  'unreadable',
  'replay_threw',
  'not_comparable',
]

/** Trip the contract `parity` breaks, if any; a gained confirmation throws (`soundness`). */
export function checkKisParity(live: KernelInputSnapshotV1, parity: KisParity): void {
  const facts = {
    live_confirmed: live.verdict.confirmed,
    parity: tokenFact(PARITY_KINDS, parity.kind),
  }
  switch (parity.kind) {
    case 'match':
    case 'reason_shifted':
    case 'not_comparable':
      return
    case 'unreadable':
    case 'replay_threw':
      post(LIVE_REPLAY_PARITY, !live.verdict.confirmed, facts)
      return
    case 'diverged':
      post(NEVER_GAINS_CONFIRMATION, parity.direction !== 'gained_confirmation', facts)
      post(LIVE_REPLAY_PARITY, false, facts)
      return
    default:
      return assertNever(parity, 'KisParity')
  }
}
