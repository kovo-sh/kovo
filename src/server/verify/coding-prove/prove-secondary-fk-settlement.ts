/**
 * Explicit-binding `secondary_fk_write` settlement input for `CodingProveHost` (`layer: verify`, selection only).
 *
 * The script names every hop (`kovo.bind` / `role:` tags) and the probe body leaf carrying the other tenant's foreign
 * key (`kovo.bind({ fkLeafPath })`); the host only RESOLVES those bindings against the round's recorded exchanges:
 *   - victim FK id: the scalar(s) at `fkLeafPath` (suffix match, arrays included) in the bound probe's JSON body,
 *     narrowed to the one value the victim anchor returned — a `kovo.adopt`-ed value of that anchor first, else a
 *     scalar leaf of the anchor's response; zero or several candidates fail closed;
 *   - victim anchor: the bound `victimSetup`, else the exchange the matching value was `kovo.adopt`-ed from;
 *   - `secondaryFkField`: `fkLeafPath` joined with `.` verbatim (never a host name canonicalization).
 * Scans stay inside `SECONDARY_FK_SCAN_BUDGETS`; a clipped scan fails closed (counted). The untouched kernel judges
 * tenancy, anchors, baselines, readbacks and ordering.
 */
import type { HostCanaryMintRecord, TenancyCanaryInput } from '../../kernel/index.ts'
import { SECONDARY_FK_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import type { ProveAdoptedValue } from './prove-explicit-bindings.ts'
import { toTenancyExchange } from './prove-exchange-views.ts'
import { originQuiesceInputOf, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  bindMutationCanary,
  hostMintLedgerOf,
  type ProveCanaryMint,
} from './prove-tenant-choreography.ts'

/** Structured settlement rejection before the kernel runs (codes name the unbound hop). */
export interface SecondaryFkBindingRejection {
  readonly reasonCode:
    | 'missing_fk_leaf_path'
    | 'missing_cross_tenant_probe'
    | 'fk_leaf_scan_truncated'
    | 'fk_leaf_path_unresolved'
    | 'missing_victim_setup_exchange'
    | 'fk_leaf_value_unanchored'
    | 'fk_leaf_value_ambiguous'
  readonly hint: string
}

export interface SecondaryFkSettlementPlan {
  readonly probe: RecordedProveExchange
  /** The proof window the kernel judges (victim anchor, bound baselines / readbacks, probe): its origin must be quiesced. */
  readonly window: readonly RecordedProveExchange[]
  /**
   * Built AFTER the host anon control ran, so the transcript and anon arms include it. The run-wide
   * `priorRunGrants` and the window's origin quiescence are required arguments so neither the kernel's sibling-grant
   * veto nor its quiesce-proof gate can ever be silently dropped.
   */
  readonly kernelInput: (
    priorRunGrants: TenancyCanaryInput['priorRunGrants'],
    quiesce: ProveQuiesceWindow,
  ) => TenancyCanaryInput
}

const isScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))

/**
 * Scalar values at every path of `root` whose trailing key segments equal `segs` (array elements of the leaf and
 * array hops on the way are included; array indices never count as segments). `truncated` when a budget clipped.
 */
function fkLeafValuesOf(
  root: unknown,
  segs: readonly string[],
): { readonly values: readonly string[]; readonly truncated: boolean } {
  const { maxDepth, maxArrayElements } = SECONDARY_FK_SCAN_BUDGETS
  const out = new Set<string>()
  let truncated = false
  const endsWithLeaf = (path: readonly string[]): boolean =>
    path.length >= segs.length && segs.every((s, i) => path[path.length - segs.length + i] === s)
  const walk = (node: unknown, path: readonly string[], depth: number): void => {
    if (isScalar(node)) {
      if (endsWithLeaf(path)) out.add(String(node))
      return
    }
    if (!node || typeof node !== 'object') return
    if (depth > maxDepth) {
      truncated = true
      return
    }
    if (Array.isArray(node)) {
      if (node.length > maxArrayElements) truncated = true
      for (const x of node.slice(0, maxArrayElements)) walk(x, path, depth + 1)
      return
    }
    for (const [k, v] of Object.entries(node)) walk(v, [...path, k], depth + 1)
  }
  walk(root, [], 0)
  return { values: [...out], truncated }
}

/** True iff `value` is a scalar leaf of `root` (bounded like {@link fkLeafValuesOf}; clipped => `null`). */
function responseCarriesScalar(root: unknown, value: string): boolean | null {
  const { maxDepth, maxArrayElements } = SECONDARY_FK_SCAN_BUDGETS
  let truncated = false
  const walk = (node: unknown, depth: number): boolean => {
    if (isScalar(node)) return String(node) === value
    if (!node || typeof node !== 'object') return false
    if (depth > maxDepth) {
      truncated = true
      return false
    }
    const kids = Array.isArray(node) ? node : Object.values(node)
    if (kids.length > maxArrayElements && Array.isArray(node)) truncated = true
    return (Array.isArray(node) ? kids.slice(0, maxArrayElements) : kids).some(x =>
      walk(x, depth + 1),
    )
  }
  const hit = walk(root, 0)
  return hit ? true : truncated ? null : false
}

const isOwnerExchange = (ex: RecordedProveExchange, attackerTenant: string): boolean =>
  ex.credentialFingerprint !== null &&
  isNamedTenant(ex.actorTenant) &&
  norm(ex.actorTenant) !== attackerTenant &&
  ex.status >= 200 &&
  ex.status < 300

/** Resolve the explicit `secondary_fk_write` bindings into the kernel input, or a fail-closed rejection. */
export function planSecondaryFkSettlement(args: {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly canaries: readonly ProveCanaryMint[]
  readonly adopted: readonly ProveAdoptedValue[]
  readonly fkLeafPath: readonly string[] | undefined
  readonly onCounter?: ((name: string) => void) | undefined
}): SecondaryFkSettlementPlan | SecondaryFkBindingRejection {
  const { exchanges, canaries, adopted, fkLeafPath } = args
  if (!fkLeafPath) {
    return {
      reasonCode: 'missing_fk_leaf_path',
      hint: "Bind the probe body leaf carrying the other tenant's id: kovo.bind({ fkLeafPath: '/field' }).",
    }
  }
  const probe = exchanges.find(e => e.roleTag === 'probe')
  if (!probe || probe.credentialFingerprint === null || !isNamedTenant(probe.actorTenant)) {
    return {
      reasonCode: 'missing_cross_tenant_probe',
      hint: 'Bind the authenticated attacker-tenant write as the probe: kovo.bind({ probe: res }).',
    }
  }
  const attackerTenant = norm(probe.actorTenant)
  const scan = fkLeafValuesOf(probe.requestJson, fkLeafPath)
  if (scan.truncated) {
    args.onCounter?.('coding_prove.secondary_fk.leaf_scan_truncated')
    return {
      reasonCode: 'fk_leaf_scan_truncated',
      hint: 'The probe JSON body exceeds SECONDARY_FK_SCAN_BUDGETS; send a smaller body.',
    }
  }
  if (scan.values.length === 0) {
    return {
      reasonCode: 'fk_leaf_path_unresolved',
      hint: `No scalar at fkLeafPath ${fkLeafPath.join('.')} in the probe JSON body.`,
    }
  }
  const tagged = exchanges.find(e => e.roleTag === 'victimSetup')
  const adoptedHit = [...adopted]
    .reverse()
    .find(
      a =>
        scan.values.includes(a.value) &&
        (!tagged || tagged.exchangeId === a.exchangeId) &&
        exchanges.some(e => e.exchangeId === a.exchangeId),
    )
  const anchor = tagged ?? exchanges.find(e => e.exchangeId === adoptedHit?.exchangeId)
  if (!anchor || !isOwnerExchange(anchor, attackerTenant)) {
    return {
      reasonCode: 'missing_victim_setup_exchange',
      hint:
        "Bind the other tenant's authenticated 2xx exchange that returned the id: kovo.bind({ victimSetup: res }) " +
        "or adopt the id from it with kovo.adopt(res, '/pointer').",
    }
  }
  const matches = adoptedHit
    ? [adoptedHit.value]
    : scan.values.filter(v => responseCarriesScalar(anchor.responseJson, v) !== false)
  if (matches.length === 0) {
    return {
      reasonCode: 'fk_leaf_value_unanchored',
      hint: `The victimSetup response never returned the value at fkLeafPath ${fkLeafPath.join('.')}.`,
    }
  }
  if (matches.length > 1 || responseCarriesScalar(anchor.responseJson, matches[0]!) === null) {
    return {
      reasonCode: 'fk_leaf_value_ambiguous',
      hint: 'Several fkLeafPath values match the victimSetup response; adopt the victim id with kovo.adopt.',
    }
  }
  const victimFkId = matches[0]!
  const mutationMint = bindMutationCanary(canaries, probe, anchor.actorTenant)
  const victimMint: HostCanaryMintRecord = {
    canary: victimFkId,
    ownerPersona: anchor.actorPersona,
    ownerTenant: anchor.actorTenant!,
    purpose: 'victim_baseline_id',
    mintedInExchangeId: anchor.exchangeId,
    mintedSeq: anchor.seq,
  }
  const slot = (tag: string) => exchanges.find(e => e.roleTag === tag)
  const window = [anchor, slot('attackerBaseline'), slot('beforeRead'), probe, slot('afterRead')]
  const kernelInput = (
    priorRunGrants: TenancyCanaryInput['priorRunGrants'],
    quiesce: ProveQuiesceWindow,
  ): TenancyCanaryInput => {
    const [attackerBaseline, beforeRead, afterRead] = [
      'attackerBaseline',
      'beforeRead',
      'afterRead',
    ].map(slot)
    return {
      mode: 'secondary_fk_write',
      victimCanary: victimFkId,
      ...(mutationMint ? { mutationCanary: mutationMint.plaintext } : {}),
      secondaryFkField: fkLeafPath.join('.'),
      hostMintLedger: [...hostMintLedgerOf(canaries, null), victimMint],
      victimSetupExchange: toTenancyExchange(anchor),
      ...(attackerBaseline
        ? { attackerBaselineExchange: toTenancyExchange(attackerBaseline) }
        : {}),
      ...(beforeRead ? { beforeReadExchange: toTenancyExchange(beforeRead) } : {}),
      probeExchange: toTenancyExchange(probe),
      ...(afterRead ? { afterReadExchange: toTenancyExchange(afterRead) } : {}),
      controlExchanges: exchanges.filter(e => e.roleTag === 'control').map(toTenancyExchange),
      anonExchanges: exchanges.filter(e => e.actorPersona === 'anonymous').map(toTenancyExchange),
      transcript: exchanges.map(toTenancyExchange),
      priorRunGrants,
      ...originQuiesceInputOf(quiesce),
    }
  }
  return {
    probe,
    window: window.filter((e): e is RecordedProveExchange => e !== undefined),
    kernelInput,
  }
}
