/**
 * The settlement probe and its owner readbacks (`layer: verify`; pure selectors over the host-recorded round, the kernel stays
 * the only judge). The probe is exactly the ONE exchange the script tagged `role: 'probe'`, verbatim whatever its persona: the
 * host never picks, substitutes or retags one. The `beforeRead` / `afterRead` pair is read off one owner persona's own reads.
 */
import { isBodilessReadMethod } from '../../../core/http/method-semantics.ts'
import type { AuthenticatedPersona } from '../../../core/ports/surface-types.ts'
import { ambiguousProbeTagOf, type AmbiguousProbeTag } from '../prove-probe-tag.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isAuthenticatedActor,
  isHttp2xx,
  isTenantAttributedActor,
  stepOf,
} from '../prove-request-targets.ts'

/** Role tags the host settlements consume for a non-probe slot: never listed as a probe-tag candidate. */
const HOST_SLOT_ROLE_TAGS: Readonly<Record<string, true>> = {
  victimSetup: true,
  control: true,
  privilegedControl: true,
  attackerBaseline: true,
  beforeRead: true,
  afterRead: true,
  baseline: true,
  anon: true,
}

/**
 * An owner readback candidate: an explicit `beforeRead` / `afterRead` tag, a decoded read operation, or a Server Action
 * POST (`Next-Action` reads are opaque to the decoder); the kernel still judges the before/after state it carries.
 */
function isOwnerReadback(ex: RecordedProveExchange): boolean {
  if (ex.roleTag === 'beforeRead' || ex.roleTag === 'afterRead') return true
  const decoded = decodedRequestOf(ex)
  return decoded.isReadOperation || decoded.transport === 'next-action'
}

/**
 * Which rule picked the owner `beforeRead` (`canary` => counted `coding_prove.before_read.canary_matched`;
 * `create_reanchored` => `coding_prove.tenancy.before_read_anchored`).
 */
export type BeforeReadBasis =
  | 'create_reanchored'
  | 'tagged'
  | 'canary'
  | 'probe_path'
  | 'latest'
  | 'none'

/**
 * The owner persona whose readbacks settle a round: the explicit `ownerPersona` (the bound mint / baseline owner),
 * else the persona of the owner tenant's latest pre-probe 2xx `role: 'victimSetup'` exchange; `null` (tenant-wide)
 * when neither exists. Attested host values only (persona id + credential + configured tenant).
 */
function readbackOwnerOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  ownerTenant: string | null,
  ownerPersona: AuthenticatedPersona | undefined,
): string | null {
  if (ownerPersona !== undefined) return ownerPersona
  const setup = exchanges.findLast(
    e =>
      e.roleTag === 'victimSetup' &&
      e.seq < probe.seq &&
      isTenantAttributedActor(e) &&
      e.actorTenant === ownerTenant &&
      isHttp2xx(e.status),
  )
  return setup?.actorPersona ?? null
}

/**
 * Which exchanges fill a settlement's owner `afterRead` and `probe` slots: the ones the round recorded ({@link
 * selectOwnerReadbacks}, the tagged probe), or the host's jar-ablation replay of one (`prove-jar-snapshot-replay.ts`:
 * `jar_replayed` the owner `afterRead`, `probe_jar_replayed` a peer read's probe), whose original stays on the transcript.
 */
export type SettledAfterRead =
  | { readonly kind: 'recorded' }
  | { readonly kind: 'jar_replayed'; readonly exchange: RecordedProveExchange }
  | { readonly kind: 'probe_jar_replayed'; readonly exchange: RecordedProveExchange }

export const RECORDED_AFTER_READ: SettledAfterRead = Object.freeze({ kind: 'recorded' })

/** The tenancy settlement modes these hints serve (`secondary_fk_write` settles through its own planner). */
export type TenancyHintMode = 'read' | 'write' | 'delete'

/** A decoded bodiless owner read the host can replay verbatim (its `afterRead` arm; a bodied read or a create never). */
export const isReplayableRead = (ex: RecordedProveExchange): boolean =>
  isBodilessReadMethod(ex.method) && decodedRequestOf(ex).isReadOperation

/**
 * Chronological owner readbacks of ONE owner persona (a second persona of the same tenant never stands in, so the
 * kernel never sees a `victim_anchor_persona_mismatch` the host introduced), with matching paths preferred and no
 * invented exchanges. A tagged `beforeRead` is the LATEST tagged pre-probe read (the state right before the probe).
 * An untagged write / delete `beforeRead` first prefers the latest earlier owner 2xx readback whose response carries
 * the bound owner canary (the object's pre-mutation state, by host custody value), before the probe-path /
 * latest-read fallbacks. The kernel judges a write / delete `afterRead` only as the `beforeRead`'s own operation, so
 * beside a replayable `beforeRead` an untagged one must be that exact request (method, origin, path + query); with none
 * recorded the slot stays empty and the host replays the `beforeRead` (`afterReadReplayOf`).
 */
export function selectOwnerReadbacks<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  probe: E,
  ownerTenant: string | null,
  victim: { readonly mode: TenancyHintMode; readonly canary: string | null },
  ownerPersona?: AuthenticatedPersona,
): { beforeRead?: E; afterRead?: E; readonly beforeReadBasis: BeforeReadBasis } {
  const owner = readbackOwnerOf(exchanges, probe, ownerTenant, ownerPersona)
  const ownerReads = exchanges.filter(
    e =>
      isTenantAttributedActor(e) &&
      e.actorTenant === ownerTenant &&
      (owner === null || e.actorPersona === owner) &&
      isOwnerReadback(e),
  )
  const before = ownerReads.filter(e => e.seq < probe.seq)
  const after = ownerReads.filter(e => e.seq > probe.seq)
  const canary = victim.mode === 'read' ? null : victim.canary
  const tagged = before.findLast(e => e.roleTag === 'beforeRead')
  const echoing = canary
    ? before.findLast(e => isHttp2xx(e.status) && e.responseBody.includes(canary))
    : undefined
  // The write / delete kernel anchor IS the `beforeRead`: a tagged non-read (create) whose response never echoed the
  // owner canary cannot carry its object id, so the owner's latest readback echoing the canary anchors instead.
  const nonEchoingCreate =
    canary !== null &&
    tagged !== undefined &&
    !decodedRequestOf(tagged).isReadOperation &&
    !tagged.responseBody.includes(canary)
  const picks: readonly [Exclude<BeforeReadBasis, 'none'>, E | undefined][] = [
    ['create_reanchored', nonEchoingCreate ? echoing : undefined],
    ['tagged', tagged],
    ['canary', echoing],
    [
      'probe_path',
      [...before].reverse().find(e => e.origin === probe.origin && e.path === probe.path),
    ],
    ['latest', before.at(-1)],
  ]
  const picked = picks.find(([, e]) => e !== undefined)
  const beforeRead = picked?.[1]
  const hostReplays =
    victim.mode !== 'read' &&
    beforeRead !== undefined &&
    beforeRead.actorPersona !== probe.actorPersona &&
    isReplayableRead(beforeRead)
  const afterRead =
    after.find(e => e.roleTag === 'afterRead') ??
    (hostReplays
      ? after.find(
          e =>
            e.method.toUpperCase() === beforeRead.method.toUpperCase() &&
            e.origin === beforeRead.origin &&
            e.pathAndQuery === beforeRead.pathAndQuery,
        )
      : (after.find(e => e.origin === beforeRead?.origin && e.path === beforeRead.path) ??
        after.find(e => e.origin === probe.origin && e.path === probe.path) ??
        after[0]))
  return {
    ...(beforeRead ? { beforeRead } : {}),
    ...(afterRead ? { afterRead } : {}),
    beforeReadBasis: picked?.[0] ?? 'none',
  }
}

const isHostSlot = (ex: RecordedProveExchange): boolean =>
  ex.roleTag !== undefined && Object.hasOwn(HOST_SLOT_ROLE_TAGS, ex.roleTag)

/**
 * The settlement probe: exactly the ONE exchange the script tagged `role: 'probe'` (`kovo.bind({ probe })` retags its
 * exchange), returned verbatim whatever its persona — the kernel judges it. The host never picks an untagged
 * exchange, never substitutes another exchange for the tagged one, and never retags. With no `probe` tag the result
 * is `missing_probe_tag` carrying the `candidate` exchanges (authenticated, never a host slot tag) the settlement can
 * list for the author; two or more `probe` tags reject with `ambiguous_probe_tag` naming the conflicting steps.
 */
export function selectSettlementProbe<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  candidate: (ex: E) => boolean,
): SettlementProbeSelection<E> {
  // Several `probe` tags fail fast (never a silent first pick): the worker re-tags exactly one decisive step.
  const ambiguous = ambiguousProbeTagOf(exchanges)
  if (ambiguous) return ambiguous
  const probe = exchanges.find(e => e.roleTag === 'probe')
  if (probe) return { kind: 'probe', probe }
  const candidates = exchanges.filter(
    e => !isHostSlot(e) && isAuthenticatedActor(e) && candidate(e),
  )
  return { kind: 'missing_probe_tag', candidates }
}

/** Settlement probe selection: the one tagged probe, a missing tag (with candidates), or {@link AmbiguousProbeTag}. */
export type SettlementProbeSelection<E> =
  | { readonly kind: 'probe'; readonly probe: E }
  | { readonly kind: 'missing_probe_tag'; readonly candidates: readonly E[] }
  | AmbiguousProbeTag

/**
 * Hint for a round with no `role: 'probe'` tag: lists each candidate step (`#n`, numbered like the rejection `trace`)
 * so the author tags exactly one; the host never picks it. `scope` names the candidates (e.g. `authenticated
 * cross-tenant`).
 */
export function missingProbeTagHint(
  exchanges: readonly RecordedProveExchange[],
  candidates: readonly RecordedProveExchange[],
  scope: string,
): string {
  const intro = 'No exchange fills the probe slot (the host never picks a settlement probe)'
  if (candidates.length === 0)
    return `${intro} and no ${scope} exchange was recorded: send one as the kovo.diff probe arm (or kovo.bind({ probe: res })).`
  const steps = candidates.map(
    e => `${stepOf(exchanges, e)} ${e.actorPersona} ${e.method} ${e.path}`,
  )
  return (
    `${intro}. ${scope} candidate steps: ${steps.join('; ')} — bind exactly ONE decisive exchange ` +
    'as the probe: the kovo.diff probe arm (or kovo.bind({ probe: res })).'
  )
}
