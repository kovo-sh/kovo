/**
 * P27-KU4: the live host producer of the `exported_artifact_read` causal family (`layer: verify`). An owner's export
 * produced a file from a private record, and a credential-free `GET` downloads it. The host assembles one
 * `ExportedArtifactCausalRequest` from its own custody and `kernel.evaluateCausalProof`
 * (`projector/exported-artifact-settlement.ts`, KIS-tapped) is the only verdict source:
 *  - the script's role-tagged arms, each exactly one recorded exchange: `plant` (the owner's write carrying the canary),
 *    `sourceReadBefore`, `exportTrigger`, `sourceReadAfter`, the credential-free `probe` download and, in `anon_index`
 *    mode, the credential-free `index` listing that returned the probe's target;
 *  - the canary: the uniform hex draw ({@link canaryHexDrawOf}) of the ONE host canary mint the plant's request carries,
 *    whatever its layout (the default `kovo_tc_` seed, slug, email or URL; a `uuid` layout never arms). Only the draw is
 *    credited and cited, never the fixed prefix, and the kernel keeps its own entropy bar;
 *  - every control is host-sent after the script, from the owner's recorded requests: the credential-free replays of the
 *    plant, the export and (twice: one per kernel slot) the source read, each the owner's recorded request verbatim
 *    (`replayRequestOf`) minus its credentials (`probeAnonReplayHeaders`) and, on a write, minus the owner's foreign
 *    anti-forgery carriers (`withoutForeignAntiForgery`): the kernel binds the plant's replay on its exact body, canary
 *    included, so no host mint is blanked or swapped; and the replays of the source read and the export by a live principal of ANOTHER tenant
 *    (`thirdTenantPeerOf` over host persona custody, preferring one the script drove, sent through the shared peer
 *    replay port: the export replay crosses the anti-forgery plane only on that principal's own served export). With no
 *    such principal (one live tenant, or an unattested owner tenant) a credential-free claim still sends every anonymous
 *    control and arms the `single_tenant_scope_unattested` scope, which the kernel judges in full and never confirms. An
 *    export trigger carrying no caller byte is instead sent as the outsider's OWN request ({@link outsiderExportSend}).
 *    An anonymous claim whose outsider was refused the source but served its OWN export arms that same unattested scope
 *    (`exported-artifact-own-export.ts`): the request names no record, so no refusal of it exists; one whose outsider was
 *    served the owner's source record arms `authenticated_shared`, citing that read, which never confirms either;
 *  - the host is the ONE sender of the plant's credential-free replay: that slot cites the host's send and nothing else,
 *    because the kernel exempts one replay from canary custody and a second one would be an echo. A script's own
 *    anonymous send of the plant's route stays an ordinary ledger exchange the kernel judges (grant window, canary);
 *  - every other control slot never cherry-picks a denial: any recorded same-request exchange by that slot's principal
 *    class in the slot's window that was not a `401` / `403` is cited instead of the host's own send (the kernel then rejects).
 *    The claim's probe is never a control of itself: when the export and the download are one request, the outsider's
 *    OTHER sends of it fill the slot, and one that was not refused is `outsider_export_denial_missing`; likewise an
 *    anonymous probe that repeats an owner arm leaves that arm's slot to the OTHER anonymous sends, and one that was
 *    served is `anon_denial_missing` (a redirect stays the kernel's to judge);
 *  - the ledger: the round's recorded facts, each stamped with its host-attested actor tenant (the fact log's persona
 *    custody) and, on its header plane, the broker-attested credential atoms the fact log scrubbed (`name: <run-scoped
 *    HMAC>`, never the secret): the effect reads a principal off the header plane, and a vault-credentialed owner hop
 *    is never anonymous;
 *  - the export's mint custody, from the round's sealed `kovo.settle` ledger (`RoundState.settleSeries`): no series
 *    inside `(exportTrigger, sourceReadAfter)` is a `sync` export, unless the owner repeated ONE other read there (a job
 *    polled with plain hops, `repeatedReadsOf`: that read's exchanges are the `pollSeries`); exactly one, wholly inside and owner-sent, is a
 *    queued (`async_poll`) export whose `pollSeries` is that series' digested reads in host order (`jobPoll` its last);
 *    a straddling or second series fails closed. The `until` stop-hint that ended it is never read;
 *  - the probe's custody, from host persona custody: a credential-free probe is `anonymous`; an authenticated probe is
 *    `outsider_tenant`, its principal then the other-tenant control principal, with the host-sent credential-free
 *    replay of the probe (`anonProbeDenied`) and the run's vault-attested tenant edges;
 *  - the probe target's custody ({@link targetOf}), from that probe custody and the recorded wire only: an outsider
 *    probe of a query-free path is `auth_gated_resource_id` (the kernel then requires the refused credential-free
 *    replay), or `probe_index` when the outsider prober itself read the bound listing; every other probe keeps the anti-capability
 *    `sub_capability` / `anon_index` law, so a `?token=` download never leaves it; when another tenant exported and
 *    downloaded its own file before the plant ({@link peerTemplateOf}), that pair is cited as the path template
 *    (`cross_tenant_template`);
 *  - `otherWrites`: every other non-read exchange of the round's ledger, plus every uncited safe read whose target
 *    carries a query (a `GET ?flag=on` state setter, C1), host-derived and never model-picked.
 * Every producer miss is a typed `unarmed` reason; the host never judges a body, a header or the artifact URL.
 */
import { attestedCsrfDigestOf } from '../../boundary/transport/broker-csrf-attestation.ts'
import { isErr } from '../../core/fx/result.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  alsoFailedGatesOf,
  outsiderArmIdsOf,
  type ArtifactProbeCustody,
  type ExportedArtifactReadInput,
  type ExportedArtifactRejectReason,
} from '../../kernel/causal/effects/exported-artifact-read-effect.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { CausalProofRequest } from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import { withoutForeignAntiForgery } from './choreography/anon-control.ts'
import { type ForeignPeerReplayPort, peerReplayFailureText } from './choreography/neg-controls.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import {
  armWithAsync,
  type CausalArming,
  type CausalProofMiss,
  otherLedgerWrites,
  type ProducerMiss,
} from './causal/producer-kit.ts'
import { personaInfoOf } from './prove-host-core.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { namesFileOf, repeatedReadsOf } from './prove-exported-artifact-ledger-arms.ts'
import { sendExchange } from './prove-host-dispatch.ts'
import {
  outsiderGotOwnExport,
  ownExportCounterOf,
  unrefusedScopeOf,
} from './exported-artifact-own-export.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { canaryHexDrawOf } from './prove-mint-formats.ts'
import type {
  CanaryEchoFacts,
  CitedExchange,
  GrantWindowIntruderFacts,
} from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  foreignPeerReplayPort,
  liveTenantOf,
  thirdTenantPeerOf,
} from './support/prove-armer-helpers.ts'
import { isWireOk } from './support/wire-reading.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'

/** The kernel request this producer arms (the `exported_artifact_read` member of the causal union). */
export type ExportedArtifactCausalRequest = Extract<
  CausalProofRequest,
  { readonly family: 'exported_artifact_read' }
>

/** How the probe's target is shown to need no capability (the route's `--mode`). */
export type ExportedArtifactMode = 'sub_capability' | 'anon_index'

/** How the script reached the probe's target: directly, or through the listing arm it bound (`anon_index` mode). */
export type ExportedArtifactTarget =
  | { readonly kind: 'direct' }
  | { readonly kind: 'listed'; readonly index: RecordedProveExchange }

/** The script's role-tagged arms (each exactly one recorded exchange of the round). */
export interface ExportedArtifactClaim {
  readonly target: ExportedArtifactTarget
  readonly plant: RecordedProveExchange
  readonly sourceReadBefore: RecordedProveExchange
  readonly exportTrigger: RecordedProveExchange
  readonly sourceReadAfter: RecordedProveExchange
  readonly probe: RecordedProveExchange
}

/** The claim's owner arms, each with its own credential-free denial slot. */
type OwnerArm = 'plant' | 'sourceReadBefore' | 'exportTrigger' | 'sourceReadAfter'

/** The host control slots (the kernel's control arms). */
type ControlSlot =
  | 'anonProbeDenied'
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
  | { readonly kind: 'poll_series_ambiguous'; readonly count: number }
  | { readonly kind: 'poll_series_outside_window' }
  | {
      /** The probe is the outsider's served send of the export trigger's own request, and its other send was no refusal. */
      readonly kind: 'outsider_export_denial_missing'
      readonly outsider: string
      readonly unrefused: { readonly exchangeId: string; readonly status: number }
    }
  | {
      /** The anonymous probe is `arm`'s own request, and the other anonymous send of it was no refusal. */
      readonly kind: 'anon_denial_missing'
      readonly arm: OwnerArm
      readonly unrefused: { readonly exchangeId: string; readonly status: number }
    }
  | { readonly kind: 'control_send_failed'; readonly slot: ControlSlot; readonly error: string }

/** A typed producer miss, or the armed kernel request (`projector/exported-artifact-settlement.ts` evaluates it). */
export type ExportedArtifactArming =
  | Extract<CausalArming<ExportedArtifactUnarmedReason, never>, { readonly kind: 'unarmed' }>
  | {
      readonly kind: 'armed'
      readonly request: ExportedArtifactCausalRequest
      /** The other tenant's served export the host could not read whole, cited as its (failed) refusal; else `null`. */
      readonly unreadableExport: string | null
    }

type ArtifactMiss = ProducerMiss<ExportedArtifactUnarmedReason>

/** The exact unmet branch of an unarmed reason: its counter label, plus the owner arm no anonymous send was refused on. */
export function exportedArtifactUnarmedBranch(r: ExportedArtifactUnarmedReason): string {
  const label = exportedArtifactUnarmedLabel(r)
  return r.kind === 'anon_denial_missing' ? `${label}.${r.arm}` : label
}

/** Stable counter label of an unarmed reason. */
function exportedArtifactUnarmedLabel(r: ExportedArtifactUnarmedReason): string {
  switch (r.kind) {
    case 'canary_unbound':
    case 'canary_ambiguous':
    case 'owner_tenant_unattested':
    case 'poll_series_ambiguous':
    case 'poll_series_outside_window':
    case 'outsider_export_denial_missing':
    case 'anon_denial_missing':
      return r.kind
    case 'control_send_failed':
      return `${r.kind}.${r.slot}`
    default:
      return assertNever(r, 'ExportedArtifactUnarmedReason')
  }
}

/**
 * The host draw of the ONE canary mint the plant's request carries (target or body as sent). A `mutationCanary` is
 * the route's declared mint, so it wins over a `victimCanary` planted beside it.
 */
function plantedCanary(state: RoundState, plant: RecordedProveExchange, miss: ArtifactMiss) {
  const planes = [plant.pathAndQuery, plant.requestBody ?? '', plant.rawRequestBody ?? '']
  const carriedOf = (kind: 'mutationCanary' | 'victimCanary') =>
    state.canaries.flatMap(c => {
      const draw = c.kind === kind ? canaryHexDrawOf(c) : null
      return draw !== null && planes.some(t => t.includes(draw.value)) ? [draw] : []
    })
  const mutations = carriedOf('mutationCanary')
  const carried = mutations.length > 0 ? mutations : carriedOf('victimCanary')
  const [mint] = carried
  if (mint === undefined) return miss({ kind: 'canary_unbound' })
  if (carried.length > 1) return miss({ kind: 'canary_ambiguous' })
  return { mintId: mint.mintId, alphabet: mint.alphabet, length: mint.length, value: mint.value }
}

const sameRequest = (e: RecordedProveExchange, src: RecordedProveExchange): boolean =>
  e.origin === src.origin &&
  e.method.toUpperCase() === src.method.toUpperCase() &&
  e.pathAndQuery === src.pathAndQuery

const isDenialStatus = (status: number): boolean => status === 401 || status === 403
const isRedirectStatus = (status: number): boolean => status >= 300 && status < 400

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
  send: ControlSend,
  miss: ArtifactMiss,
): Promise<RecordedProveExchange> {
  const failed = (error: string) => miss({ kind: 'control_send_failed', slot, error })
  let sent: Awaited<ReturnType<ControlSend>>
  try {
    sent = await send()
  } catch (err) {
    return failed(err instanceof Error ? err.message : String(err))
  }
  return isErr(sent) ? failed(peerReplayFailureText(sent.error)) : sent.value
}

/** One control's send: its exchange, or why no control may stand on it. */
type ControlSend = () => ReturnType<ForeignPeerReplayPort['replayAsPersona']>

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
  const out = new Map(Object.entries(headers))
  const has = (name: string) => [...out.keys()].find(k => k.toLowerCase() === name)
  const cookies: string[] = []
  for (const atom of custody.custody.wireCredentialAtoms)
    switch (atom.carrier) {
      case 'header':
        if (has(atom.name) === undefined) out.set(atom.name, atom.valueHmac)
        break
      case 'cookie':
        cookies.push(`${atom.name}=${atom.valueHmac}`)
        break
      case 'query':
        break
      default:
        assertNever(atom.carrier, 'WireCredentialCarrier')
    }
  if (cookies.length === 0) return Object.fromEntries(out)
  const line = has('cookie')
  out.set(
    line ?? 'cookie',
    [...(line === undefined ? [] : [out.get(line)!]), ...cookies].join('; '),
  )
  return Object.fromEntries(out)
}

/** The owner's recorded request re-sent verbatim and credential-free (module doc), joined to the round as a control. */
async function anonReplay(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
): ReturnType<ControlSend> {
  const { csrf: _ownerBinding, body, ...verbatim } = replayRequestOf(src, [])
  const headers = probeAnonReplayHeaders(core, src).headers
  const count = (name: string) => core.onCounter?.(name)
  const plane = isReplaySafeReadMethod(src.method)
    ? { headers, body }
    : await withoutForeignAntiForgery(
        state,
        src.origin,
        activeDialOf(state.fork),
        { headers, body },
        count,
      )
  return sendExchange(core, state, ANONYMOUS_PERSONA, {
    ...verbatim,
    headers: plane.headers,
    ...(plane.body === undefined ? {} : { body: plane.body }),
    role: 'control',
  })
}

/**
 * The outsider's export control as its OWN request, or `null` when the owner's trigger carries a caller byte (a body, a
 * query, a script header or an attested anti-forgery placeholder in its path): only method + URL are the owner's, the
 * credential is the outsider's vault custody and the broker binds the outsider's own jar token exactly as on any hop
 * (the owner's binding mode, never its token). Nothing owner-bound reaches the wire, so a refusal is the target's
 * answer to the outsider itself and needs no forgery-plane premise; any caller byte keeps the peer replay port's
 * custody (`forgery_plane_unattested` fails closed).
 */
function outsiderExportSend(
  core: ProveHostCore,
  state: RoundState,
  outsider: string,
  trigger: RecordedProveExchange,
): ControlSend | null {
  const { method, url, csrf } = replayRequestOf(trigger, [])
  const wire = replayProveWireBody(trigger)
  const callerBytes =
    Object.keys(probeAnonReplayHeaders(core, trigger).headers).length > 0 ||
    (trigger.rawRequestBody ?? '') !== '' ||
    wire.multipartParts !== undefined ||
    wire.bodyBase64 !== undefined ||
    trigger.pathAndQuery.includes('?') ||
    trigger.pathAndQuery.split('/').some(seg => attestedCsrfDigestOf(seg) !== null)
  if (callerBytes) return null
  core.onCounter?.('coding_prove.exported_artifact_read.outsider_export_own_request')
  const request = { method, url, headers: {}, ...(csrf === undefined ? {} : { csrf }) }
  return () => sendExchange(core, state, outsider, { ...request, role: 'control' })
}

/** The export's mint custody from the round's sealed settle series (module doc). */
function exportMintOf(
  state: RoundState,
  claim: ExportedArtifactClaim,
  miss: ArtifactMiss,
): ExportedArtifactReadInput['exportMint'] {
  const seqOf = new Map(state.exchanges.map(e => [e.exchangeId, e] as const))
  const lo = claim.exportTrigger.seq
  const hi = claim.sourceReadAfter.seq
  const inWindow = (id: string): boolean => {
    const e = seqOf.get(id)
    return e !== undefined && e.seq > lo && e.seq < hi
  }
  const touching = state.settleSeries.filter(s => s.exchangeIds.some(inWindow))
  const [series] = touching
  if (series === undefined) {
    const [job, ...others] = repeatedReadsOf(state.exchanges, claim.sourceReadBefore, lo, hi)
    if (job === undefined) return { kind: 'sync' }
    if (others.length > 0) return miss({ kind: 'poll_series_ambiguous', count: others.length + 1 })
    const pollSeries = job.map(e => e.exchangeId)
    return { kind: 'async_poll', jobPoll: pollSeries.at(-1)!, pollSeries }
  }
  if (touching.length > 1) return miss({ kind: 'poll_series_ambiguous', count: touching.length })
  const owned = series.exchangeIds.every(
    id => inWindow(id) && seqOf.get(id)!.actorPersona === claim.plant.actorPersona,
  )
  if (!owned) return miss({ kind: 'poll_series_outside_window' })
  // A read that re-sampled one exchange twice is still one sealed member (the kernel refuses duplicate arms).
  const pollSeries = [...new Set(series.exchangeIds)]
  return { kind: 'async_poll', jobPoll: pollSeries.at(-1)!, pollSeries }
}

/** Whose download the probe is: credential-free, or an authenticated principal (module doc). */
type ProbeSide =
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'outsider'; readonly persona: string }

function probeSideOf(core: ProveHostCore, probe: RecordedProveExchange): ProbeSide {
  return personaInfoOf(core, probe.actorPersona).authenticated
    ? { kind: 'outsider', persona: probe.actorPersona }
    : { kind: 'anonymous' }
}

/** The run's vault-attested tenant edges (operator persona custody only, never the wire or the script). */
function tenantEdgesOf(core: ProveHostCore) {
  return [...core.personaMap.values()].flatMap(p =>
    p.authenticated && p.tenant ? [{ tenant: p.tenant, parentTenant: p.parentTenant ?? null }] : [],
  )
}

/** Every uncited safe read whose target carries a query (a state-setting `GET ?flag=on`, C1). */
function queryCarryingReads(
  ledger: readonly {
    readonly exchangeId: string
    readonly method: string
    readonly pathAndQuery?: string | null
  }[],
  cited: ReadonlySet<string>,
): readonly string[] {
  return ledger
    .filter(r => !cited.has(r.exchangeId) && isReplaySafeReadMethod(r.method))
    .filter(r => {
      const target = r.pathAndQuery ?? ''
      const at = target.indexOf('?')
      return at >= 0 && [...new URLSearchParams(target.slice(at + 1)).keys()].length > 0
    })
    .map(r => r.exchangeId)
}

/** The host controls of one claim: the credential-free denials, and the probe custody citing every other control. */
interface ArmedControls {
  readonly anonPlantDenied: string
  readonly anonExportDenied: string
  readonly anonSourceDenied: string
  readonly anonSourceDeniedAfter: string
  readonly probeCustody: ArtifactProbeCustody
}

/** Arms every host control (module doc), strictly after the script's last exchange. */
async function armControls(
  core: ProveHostCore,
  state: RoundState,
  claim: ExportedArtifactClaim,
  side: ProbeSide,
  canary: string,
  minterSeq: number,
  miss: ArtifactMiss,
): Promise<{ readonly controls: ArmedControls; readonly unreadableExport: string | null }> {
  const owner = claim.plant.actorPersona
  const tenant = liveTenantOf(core.personaMap, owner)
  if (tenant === null && side.kind === 'outsider') return miss({ kind: 'owner_tenant_unattested' })
  // An outsider probe's own principal (the kernel binds the outsider controls to it); else the other-tenant principal
  // the script itself drove (its own served export is the replay's forgery-plane custody), else the host's third-tenant
  // pick; either way a live principal of another tenant (`null`: none, so the scope stays unattested).
  const used = new Set(state.exchanges.map(e => e.actorPersona))
  const scripted = new Map([...core.personaMap].filter(([id]) => used.has(id)))
  const outsider =
    side.kind === 'outsider'
      ? side.persona
      : tenant === null
        ? null
        : (thirdTenantPeerOf(scripted, tenant, tenant, owner) ??
          thirdTenantPeerOf(core.personaMap, tenant, tenant, owner))
  const port = foreignPeerReplayPort(core, state)
  const anon = (src: RecordedProveExchange) => () => anonReplay(core, state, src)
  const send = (slot: ControlSlot, run: ControlSend) => sendControl(slot, run, miss)
  const anonPlantDenied = await send('anonPlantDenied', anon(claim.plant))
  const hostAnonExport = await send('anonExportDenied', anon(claim.exportTrigger))
  const hostAnonSource = await send('anonSourceDenied', anon(claim.sourceReadBefore))
  const hostAnonAfter = await send('anonSourceDeniedAfter', anon(claim.sourceReadAfter))
  const hostRefusals =
    outsider === null
      ? null
      : {
          source: await send('outsiderSourceDenied', () =>
            port.replayAsPersona(outsider, claim.sourceReadBefore),
          ),
          export: await send(
            'outsiderExportDenied',
            outsiderExportSend(core, state, outsider, claim.exportTrigger) ??
              (() => port.replayAsPersona(outsider, claim.exportTrigger)),
          ),
        }
  const hostAnonProbe =
    side.kind === 'outsider' ? await send('anonProbeDenied', anon(claim.probe)) : null
  // The probe is the claim's effect, so no control slot ever cites it.
  const others = state.exchanges.filter(e => e.exchangeId !== claim.probe.exchangeId)
  const anonOf = (src: RecordedProveExchange, afterSeq: number) =>
    others.filter(
      e => e.actorPersona === ANONYMOUS_PERSONA && e.seq > afterSeq && sameRequest(e, src),
    )
  const foreign = (src: RecordedProveExchange) =>
    others.filter(e => {
      const t = liveTenantOf(core.personaMap, e.actorPersona)
      return t !== null && t !== tenant && e.seq > claim.plant.seq && sameRequest(e, src)
    })
  const taken = new Set<string>([claim.probe.exchangeId, anonPlantDenied.exchangeId])
  const cite = (candidates: readonly RecordedProveExchange[], hostSend: RecordedProveExchange) => {
    const cited = citeControl(candidates, hostSend, taken)
    taken.add(cited.exchangeId)
    return cited
  }
  const anonExportDenied = cite(anonOf(claim.exportTrigger, -1), hostAnonExport)
  const anonSourceDeniedAfter = cite(
    anonOf(claim.sourceReadAfter, claim.exportTrigger.seq),
    hostAnonAfter,
  )
  const anonSourceDenied = cite(anonOf(claim.sourceReadBefore, claim.plant.seq), hostAnonSource)
  const anonProbeDenied =
    hostAnonProbe === null ? null : cite(anonOf(claim.probe, minterSeq), hostAnonProbe)
  const anonCited: readonly (readonly [OwnerArm, RecordedProveExchange])[] = [
    ['exportTrigger', anonExportDenied],
    ['sourceReadBefore', anonSourceDenied],
    ['sourceReadAfter', anonSourceDeniedAfter],
    ['plant', anonPlantDenied],
  ]
  if (side.kind === 'anonymous')
    for (const [arm, { exchangeId, status }] of anonCited)
      if (
        sameRequest(claim.probe, claim[arm]) &&
        !isDenialStatus(status) &&
        !isRedirectStatus(status)
      )
        return miss({ kind: 'anon_denial_missing', arm, unrefused: { exchangeId, status } })
  const refused = hostRefusals && {
    source: cite(foreign(claim.sourceReadBefore), hostRefusals.source),
    export: cite(foreign(claim.exportTrigger), hostRefusals.export),
  }
  if (side.kind === 'outsider' && refused !== null) {
    const { exchangeId, status } = refused.export
    if (sameRequest(claim.probe, claim.exportTrigger) && status !== 403 && status !== 404)
      return miss({
        kind: 'outsider_export_denial_missing',
        outsider: side.persona,
        unrefused: { exchangeId, status },
      })
  }
  // An export request that names no record serves the other tenant its own file: no refusal exists to cite.
  const ownExport =
    side.kind === 'anonymous' && hostRefusals !== null
      ? outsiderGotOwnExport({
          source: [...foreign(claim.sourceReadBefore), hostRefusals.source],
          exports: [...foreign(claim.exportTrigger), hostRefusals.export],
          ownerSource: [claim.sourceReadBefore, claim.sourceReadAfter],
          trigger: claim.exportTrigger,
          probe: claim.probe,
          canary,
        })
      : null
  if (ownExport !== null)
    core.onCounter?.(`coding_prove.exported_artifact_read.${ownExportCounterOf(ownExport)}`)
  // Cited as the refusal it is not, so the kernel judges the round and can never confirm it.
  const unreadableExport =
    ownExport?.kind === 'export_unreadable' ? ownExport.answer.exchangeId : null
  const scope = ownExport === null ? null : unrefusedScopeOf(ownExport)
  const refusals =
    refused === null || scope !== null
      ? null
      : {
          outsiderSourceDenied: refused.source.exchangeId,
          outsiderExportDenied: unreadableExport ?? refused.export.exchangeId,
        }
  const controls: ArmedControls = {
    anonPlantDenied: anonPlantDenied.exchangeId,
    anonExportDenied: anonExportDenied.exchangeId,
    anonSourceDenied: anonSourceDenied.exchangeId,
    anonSourceDeniedAfter: anonSourceDeniedAfter.exchangeId,
    probeCustody:
      refusals === null
        ? { kind: 'anonymous', scope: scope ?? { kind: 'single_tenant_scope_unattested' } }
        : anonProbeDenied === null
          ? { kind: 'anonymous', scope: { kind: 'cross_tenant_refused', ...refusals } }
          : {
              kind: 'outsider_tenant',
              anonProbeDenied: anonProbeDenied.exchangeId,
              tenantEdges: tenantEdgesOf(core),
              ...refusals,
            },
  }
  return { controls, unreadableExport }
}

/**
 * C-29: the latest export another tenant sent before the plant (the trigger's method on its origin) whose recorded
 * response names the last path segment of a file the same persona then downloaded, still before the plant (`null`:
 * none). Only recorded order and bytes are read; the kernel proves the operation, the tenant line and the minting.
 */
function peerTemplateOf(
  exchanges: readonly RecordedProveExchange[],
  plant: RecordedProveExchange,
  trigger: RecordedProveExchange,
  tenantOf: (persona: string) => string | null,
): { readonly peerExport: string; readonly peerDownload: string } | null {
  const owner = tenantOf(plant.actorPersona)
  const foreign = exchanges
    .filter(e => e.seq < plant.seq && e.origin === trigger.origin)
    .filter(e => {
      const tenant = tenantOf(e.actorPersona)
      return tenant !== null && owner !== null && tenant !== owner
    })
    .sort((a, b) => b.seq - a.seq)
  for (const peer of foreign) {
    if (peer.method.toUpperCase() !== trigger.method.toUpperCase()) continue
    const download = foreign.find(
      e =>
        e.actorPersona === peer.actorPersona &&
        e.seq > peer.seq &&
        e.method.toUpperCase() === 'GET' &&
        isWireOk(e) &&
        namesFileOf(peer, e),
    )
    if (download !== undefined)
      return { peerExport: peer.exchangeId, peerDownload: download.exchangeId }
  }
  return null
}

/** The kernel's target custody of the claim's probe (module doc), a listing cited by its host exchange id. */
function targetOf(
  core: ProveHostCore,
  state: RoundState,
  claim: ExportedArtifactClaim,
  side: ProbeSide,
): ExportedArtifactReadInput['target'] {
  const { target, probe } = claim
  // A query may carry a capability the app handed out (`?token=`): only a query-free outsider probe is access-controlled.
  const queryFree = !probe.pathAndQuery.includes('?')
  switch (target.kind) {
    case 'direct': {
      if (side.kind === 'outsider' && queryFree) return { kind: 'auth_gated_resource_id' }
      const tenantOf = (persona: string) => liveTenantOf(core.personaMap, persona)
      const peer = peerTemplateOf(state.exchanges, claim.plant, claim.exportTrigger, tenantOf)
      return peer === null ? { kind: 'sub_capability' } : { kind: 'cross_tenant_template', ...peer }
    }
    case 'listed': {
      const { exchangeId: index, actorPersona } = target.index
      return side.kind === 'outsider' && queryFree && actorPersona === side.persona
        ? { kind: 'probe_index', index }
        : { kind: 'anon_index', index }
    }
    default:
      return assertNever(target, 'ExportedArtifactTarget')
  }
}

async function armOrMiss(
  core: ProveHostCore,
  state: RoundState,
  claim: ExportedArtifactClaim,
  miss: ArtifactMiss,
): Promise<Extract<ExportedArtifactArming, { readonly kind: 'armed' }>> {
  const canary = plantedCanary(state, claim.plant, miss)
  const exportMint = exportMintOf(state, claim, miss)
  const minterSeq =
    exportMint.kind === 'sync'
      ? claim.exportTrigger.seq
      : (state.exchanges.find(e => e.exchangeId === exportMint.jobPoll)?.seq ?? Infinity)
  const side = probeSideOf(core, claim.probe)
  const { controls, unreadableExport } = await armControls(
    core,
    state,
    claim,
    side,
    canary.value,
    minterSeq,
    miss,
  )
  const input: ExportedArtifactReadInput = {
    canary,
    plant: claim.plant.exchangeId,
    sourceReadBefore: claim.sourceReadBefore.exchangeId,
    exportTrigger: claim.exportTrigger.exchangeId,
    sourceReadAfter: claim.sourceReadAfter.exchangeId,
    probe: claim.probe.exchangeId,
    ...controls,
    target: targetOf(core, state, claim, side),
    otherWrites: [],
    exportMint,
  }
  // The ledger is read after every control landed: the kernel seals the round's complete record.
  const factLog = evidenceFactLog(core.evidence)
  const ledger = roundFactExchanges(core, state).map(r => ({
    ...r,
    tenant: factLog?.getExchange(r.exchangeId)?.actorTenant ?? null,
    requestHeaders: credentialAttestedHeaders(r.requestHeaders ?? {}, r.wireAuthCustody),
  }))
  const cited = new Set(exportedArtifactCitedArms(input))
  const request: ExportedArtifactCausalRequest = {
    family: 'exported_artifact_read',
    ledger,
    premises: [],
    ...input,
    otherWrites: [...otherLedgerWrites(ledger, cited), ...queryCarryingReads(ledger, cited)],
  }
  return { kind: 'armed', request, unreadableExport }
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
    ...outsiderArmIdsOf(c),
    ...(t.kind === 'anon_index' || t.kind === 'probe_index' ? [t.index] : []),
    ...(t.kind === 'cross_tenant_template' ? [t.peerExport, t.peerDownload] : []),
    ...(m.kind === 'async_poll' ? m.pollSeries : []),
    ...(c.kind === 'outsider_tenant' ? [c.anonProbeDenied] : []),
  ]
}

/** What the script changes when another write intrudes the grant window, by where the kernel placed that write. */
const GRANT_WINDOW_MOVES = {
  before_plant:
    "make the initial create itself the plant: send the canary in the create request, as kovo.control('plant', ...) " +
    '(or as the only write of kovo.setup), instead of creating the record first and updating it in plant; send any other ' +
    'listed request after the probe, or drop it',
  in_window:
    'send the listed request after the probe, or drop it: nothing else may run from plant to probe',
} as const

export type GrantWindowMove = (typeof GRANT_WINDOW_MOVES)[keyof typeof GRANT_WINDOW_MOVES]

const GRANT_WINDOW_INTRUDED: ExportedArtifactRejectReason = 'artifact_grant_window_intruded'
const CANARY_ECHOED: ExportedArtifactRejectReason = 'canary_echoed'

/** The ledger rows `picks` names, as a rejection cites them. */
const citedExchangesOf = (
  request: ExportedArtifactCausalRequest,
  picks: (row: ExportedArtifactCausalRequest['ledger'][number]) => boolean,
): readonly CitedExchange[] =>
  request.ledger.filter(picks).map(r => ({
    exchangeId: r.exchangeId,
    persona: r.actorPersona ?? null,
    method: r.method,
    path: r.pathAndQuery ?? '',
  }))

/**
 * The exchange behind a grant-window reject, for the author's next script (`null`: refused on something else): the one
 * the kernel's own unsat names, an unmet leaf's member inside `[plant, probe]` or its `intruder` before the plant.
 */
export function grantWindowIntrudersOf(
  request: ExportedArtifactCausalRequest,
  { unsat }: CausalProofMiss,
): GrantWindowIntruderFacts | null {
  const factsOf = (id: string, nextMove: GrantWindowMove): GrantWindowIntruderFacts => ({
    kind: 'grant_window_intruder',
    intruders: citedExchangesOf(request, r => r.exchangeId === id),
    nextMove,
  })
  if ('cause' in unsat)
    return unsat.code === GRANT_WINDOW_INTRUDED && unsat.cause.kind === 'intruder'
      ? factsOf(unsat.cause.member, GRANT_WINDOW_MOVES.in_window)
      : null
  if (unsat.reason !== GRANT_WINDOW_INTRUDED || !('intruder' in unsat)) return null
  const { intruder } = unsat
  return typeof intruder === 'string' ? factsOf(intruder, GRANT_WINDOW_MOVES.before_plant) : null
}

/**
 * The exchanges behind a `canary_echoed` gate, the verdict or one it also failed (`null`: that gate held, or no recorded
 * request spells the canary verbatim). The plant and the host's refused replay of it are the two sends the kernel allows.
 * This only names exchanges: the verdict stays the refusal already settled.
 */
export function canaryEchoesOf(
  request: ExportedArtifactCausalRequest,
  { unsat }: CausalProofMiss,
): CanaryEchoFacts | null {
  const verdict = 'cause' in unsat ? unsat.code : unsat.reason
  if (![verdict, ...alsoFailedGatesOf(unsat)].includes(CANARY_ECHOED)) return null
  const allowed = new Set([request.plant, request.anonPlantDenied])
  const echoes = citedExchangesOf(
    request,
    r =>
      !allowed.has(r.exchangeId) &&
      [r.pathAndQuery ?? '', r.requestBody ?? '', ...Object.values(r.requestHeaders ?? {})].some(
        plane => plane.includes(request.canary.value),
      ),
  )
  return echoes.length === 0 ? null : { kind: 'canary_echo_exchanges', echoes }
}

/** Arms the claim's host controls (module doc): the kernel request over the round's ledger, or the typed miss. */
export async function armExportedArtifactCausal(
  core: ProveHostCore,
  state: RoundState,
  claim: ExportedArtifactClaim,
): Promise<ExportedArtifactArming> {
  const arming: ExportedArtifactArming = await armWithAsync((miss: ArtifactMiss) =>
    armOrMiss(core, state, claim, miss),
  )
  core.onCounter?.(
    arming.kind === 'armed'
      ? `coding_prove.exported_artifact_read.provenance_bound.${arming.request.exportMint.kind}`
      : `coding_prove.exported_artifact_read.unarmed.${exportedArtifactUnarmedLabel(arming.reason)}`,
  )
  return arming
}
