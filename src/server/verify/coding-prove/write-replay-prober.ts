/**
 * The two seats of a remapped write replay (`layer: verify`; selection only, the untouched kernel judges every claim):
 * the prober that sends it and the third-tenant peer whose denied replay is its control (`cleanReplaySeatsOf`).
 *
 * A write replay is armed by a served explore write. Its writer can never prove it: the kernel's run-wide veto refuses
 * any earlier served write of the actor (`db_row_diff_actor_prior_write`) or of the discharging peer
 * (`db_row_diff_control_not_denied`), matching either party by principal OR tenant. So the replay is seated on two
 * personas whose principal and tenant sent no served write in the whole run, each of a tenant of its own, at the
 * writer's declared rank: the writer is then an equal-rank stranger to the claim, which the kernel judges on its own
 * terms. The run record itself is never filtered.
 *
 * The control seat goes to the persona the bracket's own pick prefers (`thirdTenantPeerOf`: lexicographic order at
 * equal rank), so taking a prober never displaces it. A vault pool user takes neither seat: only the round that drew it
 * can send as it (`disposableUserVisible`), never the later proof rounds. No two such personas: `null`, and the writer
 * re-sends its own write as before.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import { declaredPersonaRank } from './prove-persona-privilege.ts'
import { admitAutoReplayProbe } from './wire-replay-custody.ts'

/** One run exchange as the served-write read sees it (a `HostExchangeFact` satisfies it). */
export interface RunExchangeView {
  readonly actor: string | null
  readonly actorTenant: string | null
  readonly method: string
  /** `null`: no status was recorded (the write may have landed). */
  readonly status: number | null
}

/** Every principal and tenant that sent a write the application did not refuse with a `4xx`. */
export interface ServedWriters {
  readonly principals: ReadonlySet<string>
  readonly tenants: ReadonlySet<string>
}

const isClientRefusal = (status: number | null): boolean =>
  status !== null && status >= 400 && status < 500

/** The run's served writers. By method alone: a protocol read sent as `POST` only withholds a seat. */
export function servedWritersOf(run: Iterable<RunExchangeView>): ServedWriters {
  const principals = new Set<string>()
  const tenants = new Set<string>()
  for (const e of run) {
    if (isReplaySafeReadMethod(e.method) || isClientRefusal(e.status)) continue
    if (e.actor !== null) principals.add(norm(e.actor))
    if (e.actorTenant !== null) tenants.add(norm(e.actorTenant))
  }
  return { principals, tenants }
}

export interface ReplaySeatsInput {
  readonly writer: CodingProvePersonaInfo
  readonly owner: CodingProvePersonaInfo
  readonly personas: readonly CodingProvePersonaInfo[]
  readonly writers: ServedWriters
  /** Whether the persona owns a sealed row of the judged table (the control's own-row run needs one). */
  readonly holdsRow: (p: CodingProvePersonaInfo) => boolean
}

export interface ReplaySeats {
  readonly prober: CodingProvePersonaInfo
  readonly controlPeer: CodingProvePersonaInfo
}

/** The replay's clean prober and control peer (module doc), or `null` when the run holds no such pair. */
export function cleanReplaySeatsOf(input: ReplaySeatsInput): ReplaySeats | null {
  const { writer, owner, personas, writers, holdsRow } = input
  const rank = declaredPersonaRank(writer)
  // A writer of the owner's own tenant is the owner's party to the kernel: no other prober lifts that veto.
  if (rank === null || norm(writer.tenant) === norm(owner.tenant)) return null
  const taken = new Set([norm(writer.tenant), norm(owner.tenant)])
  const clean = personas.filter(
    p =>
      isNamedTenant(p.tenant) &&
      !taken.has(norm(p.tenant)) &&
      !writers.tenants.has(norm(p.tenant)) &&
      !writers.principals.has(norm(p.id)) &&
      p.lifecycle !== 'round_owned_disposable' &&
      declaredPersonaRank(p) === rank &&
      admitAutoReplayProbe({ persona: p, caller: owner, replay: 'nondestructive_write' }).kind ===
        'admitted',
  )
  const byId = (a: CodingProvePersonaInfo, b: CodingProvePersonaInfo): number =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0
  for (const controlPeer of clean.filter(holdsRow).sort(byId)) {
    const prober = clean.find(p => norm(p.tenant) !== norm(controlPeer.tenant))
    if (prober !== undefined) return { prober, controlPeer }
  }
  return null
}
