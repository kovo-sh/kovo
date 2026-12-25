/**
 * Causal-arm plan ADTs (`layer: verify`, pure: no I/O, no clock). A host-brokered causal arm is one control /
 * baseline / readback exchange the confirmation kernel needs beside the script's own `role: 'probe'`, named by a closed
 * {@link ArmDemandCode} and placed relative to the probe ({@link ArmPlacement}). Which arms a round may broker comes
 * strictly from its {@link RoundSettlementIntent}: the proof call's DECLARED oracle + resolved mode — never a raw HTTP
 * verb or the mere presence of a canary mint.
 */
import { assertNever } from '../../run-status.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { HANDLE_SQUAT_ORACLE } from './prove-handle-squat-settlement.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'

/** A host counter sink (required on every arm plan: a brokered arm is never silent). */
export type CounterSink = (name: string, delta?: number) => void

/**
 * Closed set of host-brokered causal arm demands (one dispatch per demand per decoded operation per round):
 * - `delete_anon_control`: a destructive tenancy probe's same-object anonymous control, sent BEFORE the probe;
 * - `owner_baseline_read` of a tenancy `read` round (`prove-pre-probe-arms.ts`): the owner's read of the probe's exact
 *   target when its one `200` / `201` create returned the probed id but not the canary (the write form is listed below);
 * - `attacker_baseline`: the probe persona's REST parent-collection read between the owner anchor and the probe;
 * - `twin_disposal_read`: a disposable-twin RBAC form-`POST` round's `beforeRead` replayed on the twin before the probe;
 * - CONTROL_FIRST tenancy write arms (`prove-control-first-arms.ts`), sent before an unsafe write probe in this order:
 *   `owner_baseline_read` (an in-round owner create with no scripted owner read: the owner's `GET` of the probe's own
 *   URL, else of the create's `Location`), the peer's `forgery_plane_render` (a read), `owner_baseline_reread` (an
 *   adopted entity's single owner read replayed), `control_first_anon`, `control_first_peer`, then `post_control_reread`;
 * - post-probe tenancy arms (`tactics/causal-refuters.ts`): `owner_probe_readback` (the owner's view of the probe's
 *   exact safe read), `prober_listing` / `prober_source_read` (E2 prior-entitlement witnesses), `after_read_replay`
 *   (the owner's bodiless `beforeRead` replayed after a write / delete probe) and `after_read_reread` (DJ-3: that
 *   owner readback replayed once more after it, the persistence witness `afterAgain` of a write);
 * - `db_read_probe_replay` (`prove-db-read-bracket.ts`, G5b): a `kovo.bind` read probe's byte-exact replay by its own
 *   actor at settlement, re-sent as the round's `probe` hop so the host's DB read bracket opens around it;
 * - `db_insert_bracket_arm` (`prove-db-insert-bracket.ts`, KU-3): a recorded round exchange's replay inside the host's
 *   DB row-insert bracket (each bracket member its own `demandKey`);
 * - `owner_prg_readback` (`prove-prg-owner-readback.ts`, FL-ANCHOR-ID): a tenancy `read` round's bound PRG `302` / `303`
 *   create read back once by its owner at the one `Location` before the probe (the settlement's flash drain re-reads it);
 * - `missing_auth_witness` (`prove-missing-auth-witness.ts`): a recorded create replayed credential-free (then as its own
 *   persona) after a served anonymous probe, the guard denial its kernel names missing.
 */
export type ArmDemandCode =
  | 'delete_anon_control'
  | 'attacker_baseline'
  | 'twin_disposal_read'
  | 'control_first_anon'
  | 'forgery_plane_render'
  | 'owner_baseline_read'
  | 'owner_baseline_reread'
  | 'owner_prg_readback'
  | 'control_first_peer'
  | 'post_control_reread'
  | 'owner_probe_readback'
  | 'prober_listing'
  | 'prober_source_read'
  | 'after_read_replay'
  | 'after_read_reread'
  | 'db_read_probe_replay'
  | 'db_insert_bracket_arm'
  | 'missing_auth_witness'

/** Where an arm sits relative to the probe on the host order. */
export type ArmPlacement = 'pre_probe' | 'post_probe' | 'sandwich_replay'

/** The tenancy hop modes whose kernel judges host-brokered pre-probe arms. */
export type TenancyHopMode = 'read' | 'write' | 'delete'

/**
 * What a round's settlement will judge, from the declared proof call only (`none`: no arm is ever brokered).
 * `intra_tenant_rbac`: a same-tenant RBAC round. Its declared modes never name a destructive probe, so the hop's own
 * protocol semantics do: an HTTP `DELETE` probe (RFC 9110 §9.3.5), or a form `POST` probe whose round holds a
 * same-operation distinct-target (disposable-twin) privileged control, gets the same-object anonymous control strictly
 * BEFORE it (afterwards the object is gone and no control can witness its boundary).
 * `universal`: a flagless `kovo.prove` round. Setup-time hooks arm on it as is; each probe resolves it to one of the
 * other kinds ({@link HopSettlementIntent}).
 */
export type RoundSettlementIntent =
  | { readonly kind: 'tenancy'; readonly mode: TenancyHopMode }
  | { readonly kind: 'intra_tenant_rbac' }
  | { readonly kind: 'universal' }
  | {
      readonly kind: 'none'
      readonly reason:
        | 'explore'
        | 'non_tenancy_oracle'
        | 'non_hop_tenancy_mode'
        | 'unauthenticated_probe'
        | 'non_authz_mint'
    }

/** A round's intent resolved for ONE probe hop (`prove-universal-intent.ts`): what the arm brokers switch on. */
export type HopSettlementIntent = Exclude<RoundSettlementIntent, { readonly kind: 'universal' }>

/**
 * One host-brokered arm: its demand, placement, the persona it sends as, its host-owned role tag (`null`: an untagged
 * owner replay), and the exact request (`R`: a `kovo.http` request; a matrix row's arms carry its request object).
 */
export interface CausalArm<R = ProveHttpRequest, Role extends string | null = string | null> {
  readonly code: ArmDemandCode
  readonly placement: ArmPlacement
  readonly persona: string
  readonly role: Role
  readonly request: R
  /** The decoded operation the demand is keyed on (the arm's own target: dedupe never spans operations). */
  readonly demandKey: string
}

/** Any arm shape (the sandwich executor is generic over request / role). */
export type AnyCausalArm = CausalArm<unknown, string | null>

/** The arms one probe hop (or matrix row) demands under its round's intent. */
export interface ArmPlan<A extends AnyCausalArm = CausalArm> {
  readonly intent: RoundSettlementIntent
  readonly arms: readonly A[]
  readonly onCounter: CounterSink
}

/**
 * The round's settlement intent from its DECLARED proof call: an `intra_tenant_rbac`-settled oracle, or a
 * tenancy-settled oracle (never the handle-squat sub-route, whose kernel orders its own arms) with a resolved `read` /
 * `write` / `delete` mode (the settlement default is `read`). A flagless round (no oracle) is `universal`. Explore rounds never settle, so they never broker an arm.
 */
export function roundSettlementIntentOf(
  round: 0 | 1 | 2,
  input: { readonly oracle?: string | undefined; readonly mode?: string | undefined },
): RoundSettlementIntent {
  if (round === 0 || input.oracle === undefined) return { kind: 'none', reason: 'explore' }
  if (isUniversalProveOracle(input.oracle)) return { kind: 'universal' }
  const route = resolveOracleRoute(settlementOracleName(input.oracle))
  if (route?.settlement === 'intra_tenant_rbac') return { kind: 'intra_tenant_rbac' }
  if (route?.settlement !== 'tenancy' || route.canonical === HANDLE_SQUAT_ORACLE)
    return { kind: 'none', reason: 'non_tenancy_oracle' }
  const mode = input.mode ?? 'read'
  switch (mode) {
    case 'read':
    case 'write':
    case 'delete':
      return { kind: 'tenancy', mode }
    default:
      return { kind: 'none', reason: 'non_hop_tenancy_mode' }
  }
}

/**
 * Residual Heuristic (Debt): host copy of the tenancy kernel's REST parent derivation (`tenancy-canary.ts`, the
 * caller-baseline `restParentPath`): the probe's decoded `pathTemplate` minus its last segment, only when that last
 * segment is an id placeholder (`{id}` / `:id`) and at least two segments remain; else `null` (the kernel accepts no
 * parent read). Pinned by the host/decoder parity test in `tests/coding-prove-preprobe-and-multipart.test.ts`.
 * Deletion trigger: the kernel exports its parent derivation, or returns it in a typed rejection (future R3-05).
 */
export function restParentOf(pathTemplate: string): string | null {
  const segs = pathTemplate.split('/').filter(Boolean)
  const last = segs[segs.length - 1] ?? ''
  return segs.length >= 2 && (last.startsWith('{') || last.startsWith(':'))
    ? `/${segs.slice(0, -1).join('/')}`
    : null
}

/**
 * Where a same-operation anonymous control must sit relative to its probe for the kernel that judges it:
 * `after_probe` (read / write tenancy, secondary FK: a post-probe replay), `before_probe` (destructive delete: only the
 * control sent ahead of the probe at dispatch (`brokerPreProbeArms`, `delete_anon_control`) can still reach the owner
 * object;
 * settlement never sends one after it), `any` (the caller's kernel orders the control itself).
 */
export type AnonControlPlacement = 'any' | 'after_probe' | 'before_probe'

/** `keepSecrets`: host-minted plaintexts the control keeps verbatim (the owner object id, the probe's mutation canary). */
export interface AnonControlPlan {
  readonly placement: AnonControlPlacement
  readonly keepSecrets: readonly string[]
}

/** The default anonymous-control plan (the caller's kernel orders the control; no secret kept). */
export const ANY_ANON_CONTROL: AnonControlPlan = { placement: 'any', keepSecrets: [] }

/** True when a control at `seq` sits on the plan's side of the probe at `probeSeq`. */
export function anonControlPlacedFor(
  placement: AnonControlPlacement,
  seq: number,
  probeSeq: number,
): boolean {
  switch (placement) {
    case 'any':
      return true
    case 'after_probe':
      return seq > probeSeq
    case 'before_probe':
      return seq < probeSeq
    default:
      return assertNever(placement, 'AnonControlPlacement')
  }
}
