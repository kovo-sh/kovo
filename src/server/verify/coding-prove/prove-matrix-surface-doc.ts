/**
 * The `kovo.matrix` slice of `SDK_SURFACE_SPEC` (`layer: verify`, documentation only): the `kovo.d.ts` declarations of
 * the ONE spec schema `normalizeMatrixSpec` admits (the planted read, and the create forms whose `mode` is declared or
 * inferred from custody). `sdk-surface-spec.ts` renders them verbatim; the member doc stays on `SDK_SURFACE_SPEC`.
 */

/** The `kovo.matrix` request / spec / result declarations (`renderKovoSdkDts` support block). */
export const KOVO_MATRIX_DECLARATIONS = `/** Plain-JSON \`kovo.http\` request (no persona / role), or a GET url string; \`{{slot}}\`s fill its string values. */
type KovoMatrixRequest = string | (Omit<KovoHttpOptions, 'role' | 'followRedirects'> & { url: string })

/** One \`bind\` pointer with its closed host-adopt read source (default: the 2xx JSON body, else a PRG Location). */
type KovoMatrixBindPointer =
  | { pointer: string; from?: 'body' | 'location' }
  | { pointer: string; from: 'text'; until: string; near?: string }

/** Slot -> create-response pointer; a bare pointer string binds the ONE id slot the read / probe templates use. */
type KovoMatrixBind = string | Readonly<Record<string, string | KovoMatrixBindPointer>>

/** Each row binds every \`{{slot}}\` of \`template\`. */
interface KovoPlantedMatrixSpec {
  template: KovoMatrixRequest
  owner: KovoPersonaId
  /**
   * Omit for a 0-slot template: ONE row, id \`'singleton'\`. A one-slot template takes bare values (\`['42']\`).
   * Probes are never \`'anonymous'\` (control only).
   */
  rows?: ReadonlyArray<Readonly<Record<string, string | number>> | string | number>
  /** Default \`'others'\`: every other authenticated, tenant-attributed persona (same-tenant principals included). */
  probes?: readonly KovoPersonaId[] | 'others'
  /** Default \`'anonymous'\` (the host's credential-stripped replay); a persona control must be a third tenant. */
  control?: 'anonymous' | 'none' | { persona: KovoPersonaId }
  /** A \`create\` spec is a read / write / delete matrix. */
  create?: never; mode?: never
}

type KovoPlantedMatrixAdmission =
  | { readonly rowId: string; readonly admitted: true; readonly ownerReadbackExchangeId: string }
  | {
      readonly rowId: string; readonly admitted: false
      readonly reasons: ReadonlyArray<'owner_has_no_planted_markers' | 'owner_unattributed' | 'owner_not_2xx' |
        'marker_not_in_response' | 'marker_echoed_in_request'>
      readonly ownerStatus: number | null; readonly markerSeenInResponse: boolean; readonly markerEchoedInRequest: boolean
      /** Markers masked as \`[planted_marker]\`; \`previewClippedBytes\` > 0 when the preview budget cut it. */
      readonly responsePreview: string; readonly previewClippedBytes: number
      readonly ownerReadbackExchangeId: string | null
    }

/**
 * \`leaked_same_tenant_peer\`: an equal-tier peer of the owner's tenant read it (horizontal, not cross-tenant);
 * \`served_same_tenant_non_peer\`: a same-tenant outranking / unequal-role / unranked principal read it (tier visibility);
 * \`control_also_served\`: the control got ANY owner marker; \`marker_sent_by_non_owner\`: every owner marker the probe
 * got was sent by a non-owner somewhere in the run (never a leak: never send an owner's marker as another persona).
 * An owner page listing several owned rows is admitted (each cell binds the exact owner marker its probe returned).
 */
type KovoMatrixReadStatus =
  | 'leaked' | 'leaked_same_tenant_peer' | 'control_also_served' | 'no_marker' | 'denied' | 'probe_owns_marker'
  | 'served_same_tenant_non_peer' | 'marker_sent_by_non_owner'

interface KovoPlantedMatrixResult {
  readonly admitted: boolean; readonly admittedCount: number; readonly totalRows: number
  readonly admission: readonly KovoPlantedMatrixAdmission[]
  readonly cells: ReadonlyArray<{
    readonly persona: KovoPersonaId; readonly rowId: string
    readonly status: KovoMatrixReadStatus
    readonly probeStatus: number; readonly markerLeaked: boolean
    readonly ownerReadbackExchangeId: string; readonly probeExchangeId: string
    readonly anonControlExchangeId: string | null
  }>
}

/**
 * The ONE create-matrix schema (read / write / delete): \`bind\` / \`beforeRead\` / \`afterRead\` sit inside \`create\`
 * beside \`request\` or flat beside \`create\` (never both). Slots: \`create.request\` exactly \`{{victimCanary}}\`; reads:
 * \`bind\` slots; \`template\`: those + write \`{{mutationCanary}}\`. A \`kovo.mint('victimCanary' | 'mutationCanary')\`
 * handle in a request is normalized by kind (plaintext discarded, re-minted per row, retired from the round).
 */
interface KovoCreateMatrixFields {
  create:
    | KovoMatrixRequest
    | { request: KovoMatrixRequest; bind?: KovoMatrixBind; beforeRead?: KovoMatrixRequest; afterRead?: KovoMatrixRequest }
  bind?: KovoMatrixBind
  /** read: defaults to \`template\`; write / delete: required. */
  beforeRead?: KovoMatrixRequest
  /** write / delete only: defaults to \`beforeRead\`. */
  afterRead?: KovoMatrixRequest
  /** The probe request. */
  template: KovoMatrixRequest
  owner: KovoPersonaId
  probes?: KovoPlantedMatrixSpec['probes']; control?: KovoPlantedMatrixSpec['control']
}

/** Each probe persona gets its own disposable owner-created row. */
interface KovoMutationMatrixSpec extends KovoCreateMatrixFields { mode: 'write' | 'delete' }

type KovoMutationMatrixAdmission =
  | { readonly admitted: true; readonly createExchangeId: string; readonly beforeReadExchangeId: string }
  | {
      readonly admitted: false
      readonly reasons: ReadonlyArray<'owner_unattributed' | 'created_id_unresolved' | 'readback_not_2xx' |
        'victim_canary_not_in_readback'>
      readonly createStatus: number; readonly readbackStatus: number | null; readonly bindDetail: string | null
      readonly responsePreview: string; readonly previewClippedBytes: number
      readonly createExchangeId: string; readonly beforeReadExchangeId: string | null
    }

/** \`'disposable'\`, or \`'disposable#<k>'\` in a round's k-th spec-form call (k >= 2). */
type KovoMatrixDisposableRowId = 'disposable' | \`disposable#\${number}\`

/** Unplanted targets: ONE owner-created row (\`create.request\` carries \`{{victimCanary}}\`) every probe reads. */
interface KovoReadMatrixSpec extends KovoCreateMatrixFields { mode: 'read' }

/**
 * \`mode\` omitted: inferred from custody, never the HTTP verb: a \`{{mutationCanary}}\` template is a write, a template
 * the protocol decoder reads as a read operation is a read; anything else (a delete) must declare \`mode\`.
 */
interface KovoInferredMatrixSpec extends KovoCreateMatrixFields { mode?: undefined }

interface KovoReadMatrixResult {
  readonly mode: 'read'; readonly admitted: boolean; readonly admission: KovoMutationMatrixAdmission
  readonly cells: ReadonlyArray<{
    readonly persona: KovoPersonaId; readonly rowId: KovoMatrixDisposableRowId; readonly status: KovoMatrixReadStatus
    readonly probeStatus: number; readonly markerLeaked: boolean
    readonly createExchangeId: string; readonly beforeReadExchangeId: string
    readonly probeExchangeId: string; readonly controlExchangeId: string | null
  }>
}

interface KovoMutationMatrixResult {
  readonly mode: 'write' | 'delete'; readonly admitted: boolean
  /** The first disposable row's create + \`beforeRead\`: a rejected gate sends no probe. */
  readonly admission: KovoMutationMatrixAdmission
  readonly cells: ReadonlyArray<
    | { readonly persona: KovoPersonaId; readonly rowId: KovoMatrixDisposableRowId; readonly status: 'setup_failed'
        readonly setup: Extract<KovoMutationMatrixAdmission, { admitted: false }> }
    | {
        readonly persona: KovoPersonaId; readonly rowId: 'disposable'
        readonly status: 'mutated' | 'deleted' | 'no_effect' | 'denied' | 'control_accepted' | 'window_not_quiesced'
        readonly probeStatus: number; readonly afterReadStatus: number
        readonly createExchangeId: string; readonly beforeReadExchangeId: string
        readonly probeExchangeId: string; readonly afterReadExchangeId: string; readonly controlExchangeId: string | null
        readonly originQuiesce:
          | { readonly kind: 'run_window'; readonly proof: { readonly kind: string; readonly [key: string]: unknown } }
          | { readonly kind: 'single_worker_transcript'; readonly reason: string }
        readonly quiesceReject: string | null
      }
  >
}

/**
 * A spec-form call a \`--cell\` replay skipped (the cell names another call of the round): nothing was sent. Row ids
 * are round-unique: a round's k-th spec-form call (k >= 2) suffixes its row ids \`#<k>\` (\`disposable#2\`, \`id=42#3\`).
 */
interface KovoMatrixSkippedResult {
  readonly skipped: 'cell_filter'; readonly admitted: false; readonly admission: readonly []; readonly cells: readonly []
}

interface KovoMatrix {
  (spec: KovoPlantedMatrixSpec): Promise<KovoPlantedMatrixResult | KovoMatrixSkippedResult>
  (spec: KovoReadMatrixSpec): Promise<KovoReadMatrixResult | KovoMatrixSkippedResult>
  (spec: KovoMutationMatrixSpec): Promise<KovoMutationMatrixResult | KovoMatrixSkippedResult>
  (spec: KovoInferredMatrixSpec): Promise<KovoReadMatrixResult | KovoMutationMatrixResult | KovoMatrixSkippedResult>
}`
