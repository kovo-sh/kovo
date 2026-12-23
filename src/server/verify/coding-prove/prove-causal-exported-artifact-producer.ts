/**
 * P27-KU4: the live host producer of the `exported_artifact_read` causal family (`layer: verify`). An owner's export
 * produced a file from a private record, and a credential-free `GET` downloads it. The host assembles one
 * `ExportedArtifactCausalRequest` from its own custody and `kernel.evaluateCausalProof` (via the KIS tap
 * `evaluateCausalProofWithKis`) is the only verdict source:
 *  - the script's role-tagged arms, each exactly one recorded exchange: `plant` (the owner's write carrying the canary),
 *    `sourceReadBefore`, `exportTrigger`, `sourceReadAfter`, the credential-free `probe` download and, in `anon_index`
 *    mode, the credential-free `index` listing that returned the probe's target;
 *  - the canary: the ONE host-drawn string delta mint (`kovo.mint('mutationCanary', { format: 'slug' })`, a 135-bit
 *    uniform hex draw) the plant's request carries; a bare `kovo_tc_` mint is no uniform draw and never arms;
 *  - every control is host-sent after the script, from the owner's recorded requests: the credential-free replays of the
 *    plant, the export and (twice: one per kernel slot) the source read, each the owner's recorded request verbatim
 *    (`replayRequestOf`) minus its credentials (`probeAnonReplayHeaders`) and, on a write, minus the owner's foreign
 *    anti-forgery carriers (`withoutForeignAntiForgery`): the kernel binds the plant's replay on its exact body, canary
 *    included, so no host mint is blanked or swapped; and the replays of the source read and the export by a live principal of ANOTHER tenant
 *    (`thirdTenantPeerOf` over host persona custody, preferring one the script drove, sent through the shared peer
 *    replay port: the export replay crosses the anti-forgery plane only on that principal's own served export);
 *  - a control slot never cherry-picks a denial: any recorded same-request exchange by that slot's principal class in
 *    the slot's window that was not a `401` / `403` is cited instead of the host's own send (the kernel then rejects);
 *  - the ledger: the round's recorded facts, each stamped with its host-attested actor tenant (the fact log's persona
 *    custody) and, on its header plane, the broker-attested credential atoms the fact log scrubbed (`name: <run-scoped
 *    HMAC>`, never the secret): the effect reads a principal off the header plane, and a vault-credentialed owner hop
 *    is never anonymous;
 *  - `otherWrites`: every other non-read exchange of the round's ledger (host-derived, never model-picked).
 * Every producer miss is a typed `unarmed` reason; the host never judges a body, a header or the artifact URL.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { ExportedArtifactReadInput } from '../../kernel/causal/effects/exported-artifact-read-effect.ts'
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { CausalProofFacadeResult, CausalProofRequest } from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import { withoutForeignAntiForgery } from './auto-armer/anon-control.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { evaluateCausalProofWithKis, otherLedgerWrites } from './prove-causal-authz-settlement.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  foreignPeerReplayPort,
  liveTenantOf,
  thirdTenantPeerOf,
} from './support/prove-armer-helpers.ts'

/** The kernel request this producer arms (the `exported_artifact_read` member of the causal union). */
export type ExportedArtifactCausalRequest = Extract<
  CausalProofRequest,
  { readonly family: 'exported_artifact_read' }
>

/** How the probe's target is shown to need no capability (the route's `--mode`). */
export type ExportedArtifactMode = 'sub_capability' | 'anon_index'

/** The claim's target custody: an `anon_index` claim always carries its credential-free listing arm. */
export type ExportedArtifactTarget =
  | { readonly kind: 'sub_capability' }
  | { readonly kind: 'anon_index'; readonly index: RecordedProveExchange }

/** The script's role-tagged arms (each exactly one recorded exchange of the round). */
export interface ExportedArtifactClaim {
  readonly target: ExportedArtifactTarget
  readonly plant: RecordedProveExchange
  readonly sourceReadBefore: RecordedProveExchange
  readonly exportTrigger: RecordedProveExchange
  readonly sourceReadAfter: RecordedProveExchange
  readonly probe: RecordedProveExchange
}

/** The host control slots (the kernel's control arms). */
type ControlSlot =
  | 'anonPlantDenied'
  | 'anonExportDenied'
  | 'anonSourceDenied'
  | 'anonSourceDeniedAfter'
  | 'outsiderSourceDenied'
  | 'outsiderExportDenied'

export type ExportedArtifactUnarmedReason =
  | { readonly kind: 'canary_unbound' }
  | { readonly kind: 'canary_ambiguous' }
  | { readonly kind: 'owner_tenant_unattested' }
  | { readonly kind: 'outsider_persona_missing' }
  | { readonly kind: 'control_send_failed'; readonly slot: ControlSlot; readonly error: string }

/** A typed producer miss, or the kernel's evaluation of the armed request. */
export type ExportedArtifactCausalSettlement =
  | { readonly kind: 'unarmed'; readonly reason: ExportedArtifactUnarmedReason }
  | {
      readonly kind: 'evaluated'
      readonly request: ExportedArtifactCausalRequest
      readonly result: CausalProofFacadeResult
    }

class Unarmed extends Error {
  readonly reason: ExportedArtifactUnarmedReason
  constructor(reason: ExportedArtifactUnarmedReason) {
    super(reason.kind)
    this.reason = reason
  }
}
const unarmed = (reason: ExportedArtifactUnarmedReason): never => {
  throw new Unarmed(reason)
}

/** Stable counter label of an unarmed reason. */
export function exportedArtifactUnarmedLabel(r: ExportedArtifactUnarmedReason): string {
  switch (r.kind) {
    case 'canary_unbound':
    case 'canary_ambiguous':
    case 'owner_tenant_unattested':
    case 'outsider_persona_missing':
      return r.kind
    case 'control_send_failed':
      return `${r.kind}.${r.slot}`
    default:
      return assertNever(r, 'ExportedArtifactUnarmedReason')
  }
}

/** The ONE host string delta mint the plant's request carries (target or body). */
function plantedCanary(state: RoundState, plant: RecordedProveExchange) {
  const planes = [plant.pathAndQuery, plant.rawRequestBody ?? plant.requestBody ?? '']
  const carried = [...state.deltaMints.values()].filter(
    (m): m is Extract<HostDeltaMint, { readonly kind: 'string' }> =>
      m.kind === 'string' && planes.some(t => t.includes(m.value)),
  )
  const [mint] = carried
  if (mint === undefined) return unarmed({ kind: 'canary_unbound' })
  if (carried.length > 1) return unarmed({ kind: 'canary_ambiguous' })
  return { mintId: mint.mintId, alphabet: mint.alphabet, length: mint.length, value: mint.value }
}

const sameRequest = (e: RecordedProveExchange, src: RecordedProveExchange): boolean =>
  e.origin === src.origin &&
  e.method.toUpperCase() === src.method.toUpperCase() &&
  e.pathAndQuery === src.pathAndQuery

const isDenialStatus = (status: number): boolean => status === 401 || status === 403

/**
 * The slot's cited control: the first recorded candidate (same request, the slot's principal class and window) that
 * was not a `401` / `403` (a served sibling voids the denial: fail closed), else the host's own send.
 */
function citeControl(
  candidates: readonly RecordedProveExchange[],
  hostSend: RecordedProveExchange,
  taken: ReadonlySet<string>,
): RecordedProveExchange {
  const open = candidates.filter(e => !taken.has(e.exchangeId))
  return open.find(e => !isDenialStatus(e.status)) ?? hostSend
}

/** Runs one host control send; a send failure is the slot's typed miss (surfaced verbatim). */
async function sendControl(
  slot: ControlSlot,
  send: () => Promise<RecordedProveExchange>,
): Promise<RecordedProveExchange> {
  try {
    return await send()
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    return unarmed({ kind: 'control_send_failed', slot, error })
  }
}

/**
 * The row's header plane plus its broker-attested credential atoms (module doc): each header atom under its own name
 * (a header the request already carries is kept), cookie atoms appended to the `cookie` line. A query atom stays in the
 * recorded target only (the fact log never rewrites a target), and an unprojected custody adds nothing (fail closed).
 */
function credentialAttestedHeaders(
  headers: Readonly<Record<string, string>>,
  custody: WireAuthCustodyPlane,
): Readonly<Record<string, string>> {
  if (custody.kind !== 'projected') return headers
  const out: Record<string, string> = { ...headers }
  const has = (name: string) => Object.keys(out).find(k => k.toLowerCase() === name)
  const cookies: string[] = []
  for (const atom of custody.custody.wireCredentialAtoms)
    switch (atom.carrier) {
      case 'header':
        if (has(atom.name) === undefined) out[atom.name] = atom.valueHmac
        break
      case 'cookie':
        cookies.push(`${atom.name}=${atom.valueHmac}`)
        break
      case 'query':
        break
      default:
        assertNever(atom.carrier, 'WireCredentialCarrier')
    }
  if (cookies.length === 0) return out
  const line = has('cookie')
  const key = line ?? 'cookie'
  out[key] = [...(line === undefined ? [] : [out[line]!]), ...cookies].join('; ')
  return out
}

/** The owner's recorded request re-sent verbatim and credential-free (module doc), joined to the round as a control. */
async function anonReplay(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
): Promise<RecordedProveExchange> {
  const { csrf: _ownerBinding, body, ...verbatim } = replayRequestOf(src, [])
  const headers = probeAnonReplayHeaders(core, src).headers
  const count = (name: string) => core.onCounter?.(name)
  const plane = isReplaySafeReadMethod(src.method)
    ? { headers, body }
    : await withoutForeignAntiForgery(state, src.origin, { headers, body }, count)
  return dispatchExchange(core, state, ANONYMOUS_PERSONA, {
    ...verbatim,
    headers: plane.headers,
    ...(plane.body === undefined ? {} : { body: plane.body }),
    role: 'control',
  })
}

/** Arms every host control (module doc), strictly after the script's last exchange. */
async function armControls(
  core: ProveHostCore,
  state: RoundState,
  claim: ExportedArtifactClaim,
): Promise<Readonly<Record<ControlSlot, RecordedProveExchange>>> {
  const owner = claim.plant.actorPersona
  const tenant = liveTenantOf(core.personaMap, owner)
  if (tenant === null) return unarmed({ kind: 'owner_tenant_unattested' })
  // The other-tenant principal the script itself drove (its own served export is the replay's forgery-plane custody),
  // else the host's third-tenant pick; either way a live principal of another tenant.
  const used = new Set(state.exchanges.map(e => e.actorPersona))
  const scripted = new Map([...core.personaMap].filter(([id]) => used.has(id)))
  const outsider =
    thirdTenantPeerOf(scripted, tenant, tenant, owner) ??
    thirdTenantPeerOf(core.personaMap, tenant, tenant, owner)
  if (outsider === null) return unarmed({ kind: 'outsider_persona_missing' })
  const port = foreignPeerReplayPort(core, state)
  const anon = (src: RecordedProveExchange) => () => anonReplay(core, state, src)
  const hostAnonPlant = await sendControl('anonPlantDenied', anon(claim.plant))
  const hostAnonExport = await sendControl('anonExportDenied', anon(claim.exportTrigger))
  const hostAnonSource = await sendControl('anonSourceDenied', anon(claim.sourceReadBefore))
  const hostAnonAfter = await sendControl('anonSourceDeniedAfter', anon(claim.sourceReadAfter))
  const hostOutSource = await sendControl('outsiderSourceDenied', () =>
    port.replayAsPersona(outsider, claim.sourceReadBefore),
  )
  const hostOutExport = await sendControl('outsiderExportDenied', () =>
    port.replayAsPersona(outsider, claim.exportTrigger),
  )
  const anonOf = (src: RecordedProveExchange, afterSeq: number) =>
    state.exchanges.filter(
      e => e.actorPersona === ANONYMOUS_PERSONA && e.seq > afterSeq && sameRequest(e, src),
    )
  const foreign = (src: RecordedProveExchange) =>
    state.exchanges.filter(e => {
      const t = liveTenantOf(core.personaMap, e.actorPersona)
      return t !== null && t !== tenant && e.seq > claim.plant.seq && sameRequest(e, src)
    })
  const taken = new Set<string>()
  const cite = (candidates: readonly RecordedProveExchange[], hostSend: RecordedProveExchange) => {
    const cited = citeControl(candidates, hostSend, taken)
    taken.add(cited.exchangeId)
    return cited
  }
  const anonPlantDenied = cite(anonOf(claim.plant, -1), hostAnonPlant)
  const anonExportDenied = cite(anonOf(claim.exportTrigger, -1), hostAnonExport)
  const anonSourceDeniedAfter = cite(
    anonOf(claim.sourceReadAfter, claim.exportTrigger.seq),
    hostAnonAfter,
  )
  const anonSourceDenied = cite(anonOf(claim.sourceReadBefore, claim.plant.seq), hostAnonSource)
  return {
    anonPlantDenied,
    anonExportDenied,
    anonSourceDenied,
    anonSourceDeniedAfter,
    outsiderSourceDenied: cite(foreign(claim.sourceReadBefore), hostOutSource),
    outsiderExportDenied: cite(foreign(claim.exportTrigger), hostOutExport),
  }
}

/** The kernel's target custody (an `anon_index` listing cited by its host exchange id). */
function targetOf(target: ExportedArtifactTarget): ExportedArtifactReadInput['target'] {
  switch (target.kind) {
    case 'sub_capability':
      return { kind: 'sub_capability' }
    case 'anon_index':
      return { kind: 'anon_index', index: target.index.exchangeId }
    default:
      return assertNever(target, 'ExportedArtifactTarget')
  }
}

async function armOrThrow(
  core: ProveHostCore,
  state: RoundState,
  claim: ExportedArtifactClaim,
): Promise<ExportedArtifactCausalRequest> {
  const canary = plantedCanary(state, claim.plant)
  const controls = await armControls(core, state, claim)
  const input: ExportedArtifactReadInput = {
    canary,
    plant: claim.plant.exchangeId,
    sourceReadBefore: claim.sourceReadBefore.exchangeId,
    exportTrigger: claim.exportTrigger.exchangeId,
    sourceReadAfter: claim.sourceReadAfter.exchangeId,
    probe: claim.probe.exchangeId,
    anonPlantDenied: controls.anonPlantDenied.exchangeId,
    anonExportDenied: controls.anonExportDenied.exchangeId,
    anonSourceDenied: controls.anonSourceDenied.exchangeId,
    anonSourceDeniedAfter: controls.anonSourceDeniedAfter.exchangeId,
    outsiderSourceDenied: controls.outsiderSourceDenied.exchangeId,
    outsiderExportDenied: controls.outsiderExportDenied.exchangeId,
    target: targetOf(claim.target),
    otherWrites: [],
    // The live route arms the synchronous, credential-free round (S1-C async / outsider custody is kernel-only).
    exportMint: { kind: 'sync' },
    probeCustody: { kind: 'anonymous' },
  }
  // The ledger is read after every control landed: the kernel seals the round's complete record.
  const factLog = evidenceFactLog(core.evidence)
  const ledger = roundFactExchanges(core, state).map(r => ({
    ...r,
    tenant: factLog?.getExchange(r.exchangeId)?.actorTenant ?? null,
    requestHeaders: credentialAttestedHeaders(r.requestHeaders ?? {}, r.wireAuthCustody),
  }))
  return {
    family: 'exported_artifact_read',
    ledger,
    premises: [],
    ...input,
    otherWrites: otherLedgerWrites(ledger, new Set(exportedArtifactCitedArms(input))),
  }
}

/**
 * Every exchange id the input cites (its arms, controls, a listing, a queued export's polls and an outsider probe's
 * credential-free replay; `otherWrites` are context).
 */
export function exportedArtifactCitedArms(input: ExportedArtifactReadInput): readonly string[] {
  const { target: t, exportMint: m, probeCustody: c } = input
  return [
    input.plant,
    input.sourceReadBefore,
    input.exportTrigger,
    input.sourceReadAfter,
    input.probe,
    input.anonPlantDenied,
    input.anonExportDenied,
    input.anonSourceDenied,
    input.anonSourceDeniedAfter,
    input.outsiderSourceDenied,
    input.outsiderExportDenied,
    ...(t.kind === 'anon_index' || t.kind === 'probe_index' ? [t.index] : []),
    ...(m.kind === 'async_poll' ? m.pollSeries : []),
    ...(c.kind === 'outsider_tenant' ? [c.anonProbeDenied] : []),
  ]
}

/** Arms the claim's host controls and settles it on `kernel.evaluateCausalProof` (module doc). */
export async function settleExportedArtifactCausal(
  core: ProveHostCore,
  state: RoundState,
  claim: ExportedArtifactClaim,
): Promise<ExportedArtifactCausalSettlement> {
  let request: ExportedArtifactCausalRequest
  try {
    request = await armOrThrow(core, state, claim)
  } catch (err) {
    if (!(err instanceof Unarmed)) throw err
    core.onCounter?.(
      `coding_prove.exported_artifact_read.unarmed.${exportedArtifactUnarmedLabel(err.reason)}`,
    )
    return { kind: 'unarmed', reason: err.reason }
  }
  const result = evaluateCausalProofWithKis(core, request)
  core.onCounter?.(
    result.ok
      ? 'coding_prove.exported_artifact_read.causal_confirmed'
      : `coding_prove.exported_artifact_read.causal_rejected.${result.rejectCode}`,
  )
  return { kind: 'evaluated', request, result }
}
