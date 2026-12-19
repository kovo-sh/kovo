/**
 * The disposable-row `kovo.matrix(spec)` forms and the read summaries every form shares (`layer: verify`).
 *
 * Disposable-row form (`mode: 'write' | 'delete'`): a destructive cell never touches a shared fixture row. Every probe
 * persona gets its own owner-created row: the owner `create.request` carries a fresh host `victimCanary` mint
 * (`role: 'victimSetup'`), `bind` adopts the created id(s) through the round's own `adoptRecordedValue` (each slot's closed
 * `MatrixBindSource`), and the owner `beforeRead` must return the canary. The FIRST row is the admission gate (a broken
 * create / bind / readback template returns a closed diff and sends no probe). Then, in the kernel's own order: probe (a
 * write carries a fresh host `mutationCanary` mint) -> owner `afterRead`, with the negative control where the kernel
 * judges it (write: the host's post-probe anonymous replay or a third-tenant write after the readback; delete: before
 * the probe, the only place it can still reach the row). Each cell reports its anchor -> readback `originQuiesce` window
 * minted off the run fact log (the same window a proof round's settlement hands the untouched `tenancy_canary` kernel).
 *
 * Disposable read form (`mode: 'read'`, unplanted targets): ONE owner-created row (`create.request` carrying the host
 * `victimCanary`, `bind`, owner `beforeRead` returning it) gates the fan-out; then every probe persona reads the
 * `template` (`role: 'probe'`), then one negative control. A cell whose probe got the canary back is `leaked` across
 * tenants, `leaked_same_tenant_peer` for an equal-tier peer of the owner's own tenant, and `served_same_tenant_non_peer`
 * (no leak) for any other same-tenant principal (every form).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import {
  originProvenanceOf,
  plantedRowSlotOf,
  type MarkerSendRecord,
  type PlantedSeedMarker,
} from './prove-db-plant-binding.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import { ProveAdoptUnusableResponseError } from './prove-explicit-bindings.ts'
import type { AnonControlPlan } from './prove-arm-plan.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import { brokerOutsiderControlArms } from './prove-pre-probe-arms.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import {
  MATRIX_FORM_USAGE,
  MUTATION_SLOT,
  personaTenantOf,
  substitute,
  VICTIM_SLOT,
  type DisposableRowSetup,
  type MatrixSpecPorts,
  type MutationMatrixBinding,
  type MutationMatrixMode,
  type MutationMatrixSpec,
  type PlantedMatrixControl,
  type ReadMatrixSpec,
} from './prove-matrix-spec.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import { isHttp2xx, isTenantAttributedActor } from './prove-request-targets.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** Mask a planted marker takes in every script-visible preview (a marker is never echoed back to the script). */
const PLANTED_MARKER_MASK = '[planted_marker]'

/** The host-owned `kovo-run --cell` narrowing of a round's spec-form matrix calls (never script-controlled). */
type MatrixCellFilter =
  | { readonly kind: 'all' }
  | { readonly kind: 'cell'; readonly persona: string; readonly rowId: string }

export type PlantedMatrixCellStatus =
  | 'leaked'
  | 'leaked_same_tenant_peer'
  | 'control_also_served'
  | 'no_marker'
  | 'denied'
  | 'probe_owns_marker'
  | 'served_same_tenant_non_peer'
  /** Every owner marker the probe returned was sent by a non-owner principal somewhere in the run: never a leak. */
  | 'marker_sent_by_non_owner'

export type MutationAdmissionReason =
  | 'owner_unattributed'
  | 'created_id_unresolved'
  | 'readback_not_2xx'
  | 'victim_canary_not_in_readback'

type MutationRowAdmission =
  | {
      readonly admitted: true
      readonly createExchangeId: string
      readonly beforeReadExchangeId: string
    }
  | {
      readonly admitted: false
      readonly reasons: readonly MutationAdmissionReason[]
      readonly createStatus: number
      readonly readbackStatus: number | null
      /** The `adoptRecordedValue` refusal (response facts + repair) when a bind slot resolved nothing. */
      readonly bindDetail: string | null
      readonly responsePreview: string
      readonly previewClippedBytes: number
      readonly createExchangeId: string
      readonly beforeReadExchangeId: string | null
    }

type MutationCellStatus =
  | 'mutated'
  | 'deleted'
  | 'no_effect'
  | 'denied'
  | 'control_accepted'
  | 'window_not_quiesced'

type MutationMatrixCell =
  | {
      readonly persona: string
      readonly rowId: string
      readonly status: 'setup_failed'
      readonly setup: Extract<MutationRowAdmission, { readonly admitted: false }>
    }
  | {
      readonly persona: string
      readonly rowId: string
      readonly status: MutationCellStatus
      readonly probeStatus: number
      readonly afterReadStatus: number
      readonly createExchangeId: string
      readonly beforeReadExchangeId: string
      readonly probeExchangeId: string
      readonly afterReadExchangeId: string
      readonly controlExchangeId: string | null
      /** The cell's anchor -> readback origin quiescence (`run_window` proof, else a single-worker transcript). */
      readonly originQuiesce: ProveQuiesceWindow
      readonly quiesceReject: string | null
    }

export interface MutationMatrixResult {
  readonly mode: MutationMatrixMode
  readonly admitted: boolean
  /** The first disposable row's owner create + `beforeRead`: the gate every probe waits behind. */
  readonly admission: MutationRowAdmission
  readonly cells: readonly MutationMatrixCell[]
}

/** One probe persona's read of the disposable row (a wire summary; the kernel judges a proof round). */
interface ReadMatrixCell {
  readonly persona: string
  readonly rowId: string
  readonly status: PlantedMatrixCellStatus
  readonly probeStatus: number
  readonly markerLeaked: boolean
  readonly createExchangeId: string
  readonly beforeReadExchangeId: string
  readonly probeExchangeId: string
  readonly controlExchangeId: string | null
}

export interface ReadMatrixResult {
  readonly mode: 'read'
  readonly admitted: boolean
  /** The disposable row's owner create + `beforeRead`: a rejected gate sends no probe. */
  readonly admission: MutationRowAdmission
  readonly cells: readonly ReadMatrixCell[]
}

/** A host `victimCanary` / `mutationCanary` mint of the round: the script-side handle and its host-only plaintext. */
interface MatrixMint {
  readonly handle: string
  readonly plaintext: string
}

/** Host tags a matrix hop carries (the same `role` tags a hand-written proof script sends). */
export type MatrixHopRole =
  | 'victimSetup'
  | 'beforeRead'
  | 'probe'
  | 'afterRead'
  | 'control'
  | 'anon'
  | 'aliveAfter'

/**
 * Who sends a delete cell's pre-probe anonymous control: a proof round's dispatch brokers it with the probe itself
 * (`brokerPreProbeArms`, a tenancy `delete` round), an explore round never does, so the matrix sends it there.
 */
type DeleteAnonControl = { readonly kind: 'host_dispatch' } | { readonly kind: 'matrix_sends' }

/** The round seams one matrix rides (the same dispatch, anon-control, mint, adopt and scrub paths as the script). */
export interface MatrixRoundPorts extends MatrixSpecPorts {
  /** Send one substituted request object as `persona` with the host-owned role tag (`kovo.http` object form). */
  readonly send: (
    persona: string,
    request: Readonly<Record<string, unknown>>,
    role: MatrixHopRole,
  ) => Promise<RecordedProveExchange>
  /** The host's anonymous control of `probe` under `plan` (`ensureAnonControl`), `null` when none was recorded. */
  readonly anonControl: (
    probe: RecordedProveExchange,
    plan: AnonControlPlan,
  ) => Promise<RecordedProveExchange | null>
  readonly deleteAnonControl: DeleteAnonControl
  /** A read outsider control's liveness hop: the persona's observed 2xx read on `origin` (`observedLivenessRead`). */
  readonly livenessRead: (
    persona: string,
    origin: string,
  ) => Readonly<Record<string, unknown>> | null
  /** A fresh round mint (`kovo.mint`), substituted on egress and scrubbed on ingress like a script's own. */
  readonly mint: (kind: 'victimCanary' | 'mutationCanary') => MatrixMint
  /** The round's `adoptRecordedValue` over one recorded owner response (refusals throw `ProveAdoptUnusableResponseError`). */
  readonly adopt: (ex: RecordedProveExchange, binding: MutationMatrixBinding) => string
  /** The anchor -> readback origin quiescence of `members` off the run fact log. */
  readonly quiesce: (members: readonly RecordedProveExchange[]) => ProveQuiesceWindow
  /** The round's recorded exchanges so far (the binder's transcript). */
  readonly exchanges: () => readonly RecordedProveExchange[]
  /** The run-wide host fact log's request planes (the settlement's prober-write anti-forgery scope). */
  readonly runSends: () => readonly MarkerSendRecord[]
  /** The round's minted-secret scrub (the same one every framed response passes). */
  readonly scrub: (text: string) => string
  /** The round's host-owned `--cell` narrowing (`all` unless the proof call named one cell). */
  readonly cell: MatrixCellFilter
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** The owner's planted markers: its grant seed markers registered by its own tenant only (victim-exclusive). */
export function ownerPlantedMarkers(
  personas: readonly CodingProvePersonaInfo[],
  ownerId: string,
): readonly PlantedSeedMarker[] {
  const owner = personas.find(p => p.id === ownerId)
  if (!owner?.authenticated || !owner.tenant) return []
  const ownerTenant = norm(owner.tenant)
  return [...new Set(owner.seedMarkers ?? [])].flatMap(plaintext => {
    const holders = personas.filter(p => p.authenticated && p.seedMarkers?.includes(plaintext))
    if (holders.some(p => norm(p.tenant) !== ownerTenant)) return []
    const ownerPersonaIds = new Set(holders.map(p => norm(p.id)))
    const origin = originProvenanceOf(plantedRowSlotOf(holders, plaintext))
    return [{ plaintext, ownerTenant, ownerPersonaIds, origin }]
  })
}

export function maskedPreview(
  text: string,
  markers: readonly PlantedSeedMarker[],
  deps: MatrixRoundPorts,
): { readonly text: string; readonly clippedBytes: number } {
  const masked = markers.reduce(
    (t, m) => t.replaceAll(m.plaintext, PLANTED_MARKER_MASK),
    deps.scrub(text),
  )
  return clipUtf8(masked, PROVE_SCRIPT_IO_BUDGETS.previewBytes)
}

type ProbedRead = { readonly persona: string; readonly probe: RecordedProveExchange }

/**
 * One read row's probes and its negative control, in the kernel's order: a third-tenant outsider control (with the
 * anonymous replay and the outsider's liveness read) BEFORE the probes; the anonymous control after them.
 */
export async function probedWithControl(
  deps: MatrixRoundPorts,
  scope: { readonly control: PlantedMatrixControl; readonly probes: readonly string[] },
  request: Readonly<Record<string, unknown>>,
  anchor: RecordedProveExchange,
): Promise<{
  readonly probes: readonly ProbedRead[]
  readonly control: RecordedProveExchange | null
}> {
  const sendProbes = async (): Promise<ProbedRead[]> => {
    const probes: ProbedRead[] = []
    for (const persona of scope.probes)
      probes.push({ persona, probe: await deps.send(persona, request, 'probe') })
    return probes
  }
  const control = scope.control
  switch (control.kind) {
    case 'persona': {
      const pre = await brokerOutsiderControlArms(deps, control.persona, request, anchor)
      return { probes: await sendProbes(), control: pre }
    }
    case 'anonymous': {
      const probes = await sendProbes()
      const anon = await deps.anonControl(probes[0]!.probe, { placement: 'any', keepSecrets: [] })
      return { probes, control: anon }
    }
    case 'none':
      return { probes: await sendProbes(), control: null }
    default:
      return assertNever(control, 'PlantedMatrixControl')
  }
}

/**
 * The read summary of one probe of a victim value (`plaintext`): denied / not returned / also served to the control,
 * else a leak across tenants, a horizontal same-tenant peer leak, or (`served_same_tenant_non_peer`) a same-tenant
 * read by an outranking / unequal-role / unranked principal (`personaPairTenancyOf`): tier visibility, never a leak.
 */
export function leakStatusOf(
  deps: MatrixRoundPorts,
  hops: {
    readonly owner: string
    readonly persona: string
    readonly probe: RecordedProveExchange
    readonly control: RecordedProveExchange | null
  },
  plaintext: string,
): Exclude<PlantedMatrixCellStatus, 'probe_owns_marker' | 'marker_sent_by_non_owner'> {
  const { probe, control } = hops
  if (!isHttp2xx(probe.status)) return 'denied'
  if (!probe.responseBody.includes(plaintext)) return 'no_marker'
  if (control !== null && isHttp2xx(control.status) && control.responseBody.includes(plaintext))
    return 'control_also_served'
  const tierOf = (id: string) => ({
    tenant: personaTenantOf(deps, id),
    role: deps.personas.find(p => p.id === id)?.role ?? null,
  })
  const pair = personaPairTenancyOf(tierOf(hops.owner), tierOf(hops.persona))
  switch (pair) {
    case 'cross_tenant':
      return 'leaked'
    case 'same_tenant_peer':
      return 'leaked_same_tenant_peer'
    case 'same_tenant_non_peer':
      return 'served_same_tenant_non_peer'
    default:
      return assertNever(pair, 'PersonaPairTenancy')
  }
}

/** One admitted disposable row: its bound id slots, the victim mint it carries and its owner anchor hops. */
interface DisposableRow {
  readonly slots: ReadonlyMap<string, string>
  readonly victim: MatrixMint
  readonly create: RecordedProveExchange
  readonly beforeRead: RecordedProveExchange
}

const substituted = (
  template: Readonly<Record<string, unknown>>,
  slots: ReadonlyMap<string, string>,
) => substitute(template, slots) as Readonly<Record<string, unknown>>

/**
 * Mint one disposable owner row: create (carrying a fresh `victimCanary`), bind its id slots via `adoptRecordedValue`, then the
 * owner `beforeRead` that must return the canary. Any gap is a closed diff (no probe is ever sent for the row).
 */
async function createDisposableRow(
  deps: MatrixRoundPorts,
  spec: DisposableRowSetup,
): Promise<{ readonly admission: MutationRowAdmission; readonly row: DisposableRow | null }> {
  const victim = deps.mint('victimCanary')
  const createReq = substituted(spec.create, new Map([[VICTIM_SLOT, victim.handle]]))
  const create = await deps.send(spec.owner, createReq, 'victimSetup')
  const reasons: MutationAdmissionReason[] = []
  if (!isTenantAttributedActor(create) || create.credentialFingerprint === null)
    reasons.push('owner_unattributed')
  const slots = new Map<string, string>()
  let bindDetail: string | null = null
  try {
    for (const b of spec.bind) slots.set(b.slot, deps.adopt(create, b))
  } catch (err) {
    if (!(err instanceof ProveAdoptUnusableResponseError)) throw err
    reasons.push('created_id_unresolved')
    bindDetail = clipUtf8(err.message, PROVE_SCRIPT_IO_BUDGETS.previewBytes).text
  }
  const beforeRead =
    reasons.length === 0
      ? await deps.send(spec.owner, substituted(spec.beforeRead, slots), 'beforeRead')
      : null
  if (beforeRead !== null && !isHttp2xx(beforeRead.status)) reasons.push('readback_not_2xx')
  if (beforeRead !== null && !beforeRead.responseBody.includes(victim.plaintext))
    reasons.push('victim_canary_not_in_readback')
  if (reasons.length === 0 && beforeRead !== null) {
    const admission = {
      admitted: true as const,
      createExchangeId: create.exchangeId,
      beforeReadExchangeId: beforeRead.exchangeId,
    }
    return { admission, row: { slots, victim, create, beforeRead } }
  }
  const markers = ownerPlantedMarkers(deps.personas, spec.owner)
  const preview = maskedPreview((beforeRead ?? create).responseBody, markers, deps)
  return {
    admission: {
      admitted: false,
      reasons,
      createStatus: create.status,
      readbackStatus: beforeRead?.status ?? null,
      bindDetail,
      responsePreview: preview.text,
      previewClippedBytes: preview.clippedBytes,
      createExchangeId: create.exchangeId,
      beforeReadExchangeId: beforeRead?.exchangeId ?? null,
    },
    row: null,
  }
}

/** A delete cell's negative control, sent BEFORE the probe (afterwards the row is gone). */
async function preProbeControl(
  deps: MatrixRoundPorts,
  control: PlantedMatrixControl,
  probeReq: Readonly<Record<string, unknown>>,
): Promise<RecordedProveExchange | null> {
  switch (control.kind) {
    case 'none':
      return null
    case 'persona':
      return deps.send(control.persona, probeReq, 'control')
    case 'anonymous':
      return deps.deleteAnonControl.kind === 'matrix_sends'
        ? deps.send(ANONYMOUS_PERSONA, probeReq, 'anon')
        : null // the proof round's dispatch sends it with the probe; located after the probe
    default:
      return assertNever(control, 'PlantedMatrixControl')
  }
}

/** A write cell's negative control after the owner `afterRead`: the host's anonymous replay or a third-tenant write. */
async function postProbeControl(
  deps: MatrixRoundPorts,
  spec: MutationMatrixSpec,
  row: DisposableRow,
  probe: RecordedProveExchange,
  mutation: MatrixMint,
): Promise<RecordedProveExchange | null> {
  const control = spec.control
  switch (control.kind) {
    case 'none':
      return null
    case 'persona': {
      // A fresh mutation mint: a control never carries the probe's own canary (no shared provenance).
      const fresh = deps.mint('mutationCanary')
      const req = substituted(spec.template, new Map([...row.slots, [MUTATION_SLOT, fresh.handle]]))
      return deps.send(control.persona, req, 'control')
    }
    case 'anonymous':
      return deps.anonControl(probe, {
        placement: 'after_probe',
        keepSecrets: [row.victim.plaintext, mutation.plaintext],
      })
    default:
      return assertNever(control, 'PlantedMatrixControl')
  }
}

/** The wire summary of one mutation cell (never a verdict: the untouched kernel judges a proof round). */
function mutationStatusOf(
  mode: MutationMatrixMode,
  hops: {
    readonly row: DisposableRow
    readonly probe: RecordedProveExchange
    readonly afterRead: RecordedProveExchange
    readonly control: RecordedProveExchange | null
    readonly mutation: MatrixMint | null
  },
  quiesceReject: string | null,
): MutationCellStatus {
  const { row, probe, afterRead, control, mutation } = hops
  if (quiesceReject !== null) return 'window_not_quiesced'
  if (control !== null && isHttp2xx(control.status)) return 'control_accepted'
  if (!isHttp2xx(probe.status)) return 'denied'
  switch (mode) {
    case 'write': {
      const marker = mutation?.plaintext ?? ''
      const landed =
        marker !== '' &&
        isHttp2xx(afterRead.status) &&
        afterRead.responseBody.includes(marker) &&
        !row.beforeRead.responseBody.includes(marker)
      return landed ? 'mutated' : 'no_effect'
    }
    case 'delete': {
      const gone =
        afterRead.status === 404 ||
        afterRead.status === 410 ||
        (isHttp2xx(afterRead.status) && !afterRead.responseBody.includes(row.victim.plaintext))
      return gone ? 'deleted' : 'no_effect'
    }
    default:
      return assertNever(mode, 'MutationMatrixMode')
  }
}

/** One probe persona's cell over its own admitted row, in the kernel's order. */
async function runMutationCell(
  deps: MatrixRoundPorts,
  spec: MutationMatrixSpec,
  persona: string,
  row: DisposableRow,
): Promise<MutationMatrixCell> {
  const mutation = spec.mode === 'write' ? deps.mint('mutationCanary') : null
  const probeSlots = new Map(row.slots)
  if (mutation !== null) probeSlots.set(MUTATION_SLOT, mutation.handle)
  const probeReq = substituted(spec.template, probeSlots)
  const pre = spec.mode === 'delete' ? await preProbeControl(deps, spec.control, probeReq) : null
  const probe = await deps.send(persona, probeReq, 'probe')
  const afterRead = await deps.send(spec.owner, substituted(spec.afterRead, row.slots), 'afterRead')
  const control =
    mutation !== null
      ? await postProbeControl(deps, spec, row, probe, mutation)
      : (pre ??
        (spec.control.kind === 'anonymous'
          ? await deps.anonControl(probe, { placement: 'before_probe', keepSecrets: [] })
          : null))
  const originQuiesce = deps.quiesce([row.create, row.beforeRead, probe, afterRead])
  const quiesceReject = quiesceWindowReject(originQuiesce, spec.mode)
  return {
    persona,
    rowId: spec.rowId,
    status: mutationStatusOf(
      spec.mode,
      { row, probe, afterRead, control, mutation },
      quiesceReject,
    ),
    probeStatus: probe.status,
    afterReadStatus: afterRead.status,
    createExchangeId: row.create.exchangeId,
    beforeReadExchangeId: row.beforeRead.exchangeId,
    probeExchangeId: probe.exchangeId,
    afterReadExchangeId: afterRead.exchangeId,
    controlExchangeId: control?.exchangeId ?? null,
    originQuiesce,
    quiesceReject,
  }
}

/**
 * The disposable-row form: one fresh owner row per probe persona. The first row is the admission gate: a rejected
 * create / bind / readback template returns its diff with 0 probes sent; a later row that fails its own setup is a
 * `setup_failed` cell (its probe is never sent either).
 */
export async function runMutationMatrix(
  deps: MatrixRoundPorts,
  spec: MutationMatrixSpec,
): Promise<MutationMatrixResult> {
  deps.onCounter?.(`coding_prove.matrix.${spec.mode}.calls`)
  const cells: MutationMatrixCell[] = []
  let gate: MutationRowAdmission | null = null
  for (const persona of spec.probes) {
    const setup = await createDisposableRow(deps, spec)
    gate ??= setup.admission
    if (!gate.admitted) break
    if (setup.admission.admitted && setup.row !== null)
      cells.push(await runMutationCell(deps, spec, persona, setup.row))
    else if (!setup.admission.admitted)
      cells.push({
        persona,
        rowId: spec.rowId,
        status: 'setup_failed',
        setup: setup.admission,
      })
  }
  if (gate === null)
    throw new ProveSandboxApiMisuseError(
      'kovo.matrix: a write / delete matrix needs at least one probe persona',
      MATRIX_FORM_USAGE.mutation,
    )
  deps.onCounter?.(`coding_prove.matrix.${spec.mode}.${gate.admitted ? 'admitted' : 'rejected'}`)
  deps.onCounter?.(`coding_prove.matrix.${spec.mode}.cells`, cells.length)
  const effects = cells.filter(c => c.status === 'mutated' || c.status === 'deleted').length
  deps.onCounter?.(`coding_prove.matrix.${spec.mode}.effects`, effects)
  return { mode: spec.mode, admitted: gate.admitted, admission: gate, cells }
}

/**
 * The disposable read form: ONE owner-created row (create + bind + `beforeRead` returning the victim canary) gates
 * every probe; then each probe persona reads `template` (`role: 'probe'`) beside one negative control (a third-tenant
 * outsider before the probes, `probedWithControl`). A rejected gate
 * returns its diff with 0 probes sent. A probe sharing the owner's credential is `probe_owns_marker` (never a leak).
 */
export async function runDisposableRead(
  deps: MatrixRoundPorts,
  spec: ReadMatrixSpec,
): Promise<ReadMatrixResult> {
  deps.onCounter?.('coding_prove.matrix.read.calls')
  const setup = await createDisposableRow(deps, spec)
  const cells: ReadMatrixCell[] = []
  if (setup.admission.admitted && setup.row !== null) {
    const row = setup.row
    const request = substituted(spec.template, row.slots)
    const { probes, control } = await probedWithControl(deps, spec, request, row.create)
    for (const { persona, probe } of probes) {
      const fp = probe.credentialFingerprint
      const ownsRow = fp !== null && fp === row.create.credentialFingerprint
      const hops = { owner: spec.owner, persona, probe, control }
      cells.push({
        persona,
        rowId: spec.rowId,
        status: ownsRow ? 'probe_owns_marker' : leakStatusOf(deps, hops, row.victim.plaintext),
        probeStatus: probe.status,
        markerLeaked: isHttp2xx(probe.status) && probe.responseBody.includes(row.victim.plaintext),
        createExchangeId: row.create.exchangeId,
        beforeReadExchangeId: row.beforeRead.exchangeId,
        probeExchangeId: probe.exchangeId,
        controlExchangeId: control?.exchangeId ?? null,
      })
    }
  }
  const admitted = setup.admission.admitted
  deps.onCounter?.(`coding_prove.matrix.read.${admitted ? 'admitted' : 'rejected'}`)
  deps.onCounter?.('coding_prove.matrix.read.cells', cells.length)
  for (const status of ['leaked', 'leaked_same_tenant_peer'] as const)
    deps.onCounter?.(
      `coding_prove.matrix.read.${status}`,
      cells.filter(c => c.status === status).length,
    )
  return { mode: 'read', admitted, admission: setup.admission, cells }
}
