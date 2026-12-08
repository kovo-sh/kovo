/**
 * In-band external-HTTPS static-asset traversal adapter (Lane 2 Phase-2, `boundary/external`).
 *
 * Local lab targets prove `file_boundary` with a host-planted 256-bit FS sentinel inside a container we
 * control. External staging/production targets expose no filesystem we can plant into, so this adapter
 * proves the *same boundary escape* purely in-band, over HTTP, with a strict 2-round differential:
 *
 *   Round N control arm — a benign public static asset (or a non-existent sibling) establishes the
 *                         baseline body: 2xx-without-indicator or a distinct 404 body.
 *   Round N variant arm — one normalized traversal variant of the same asset path that reaches a known,
 *                         NON-SENSITIVE runtime boundary indicator one level above the served root
 *                         (server manifest / config). Round 1 uses dot-segments, round 2 the equivalent
 *                         percent-encoded dot-segments, so the two rounds are independent encodings that
 *                         normalize to the same target.
 *   Clean twin        — a benign in-root asset that reflects the requested name back in its body; it must
 *                         never carry an indicator marker (reflection is not escape, `0` FP).
 *
 * An indicator match only counts when the marker (a) is structurally unique to the indicator file, (b) is
 * absent from the round's control body, and (c) is NOT a substring of the requested path — so a server that
 * merely echoes the URL or a shared 404 template can never satisfy the differential.
 *
 * `buildExternalStaticTraversalWitness` is pure: it validates recorded observations and emits a structured
 * host-witnessed evidence envelope whose exchange records mirror the kernel `WitnessedWireExchange` fields,
 * leaving the kernel seal and the verdict 100% to the untouched `file_boundary` oracle.
 */
import { createHash } from 'node:crypto'

/** A non-sensitive runtime boundary indicator that lives one level above the served static root. */
export interface ExternalTraversalIndicator {
  /** Structural label for telemetry, e.g. `app_package_manifest`. */
  readonly label: string
  /** Bare file name of the indicator in the served root's parent (e.g. `package.json`). */
  readonly escapeTarget: string
  /** Content markers unique to the indicator body (never derivable from the request path). */
  readonly structuralMarkers: readonly string[]
}

/** One recorded HTTP observation, as returned by the caller's transport. */
export interface ExternalHttpObservation {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  readonly receivedAt: number
}

/** Transport port: a single normalized GET against the target origin. */
export type ExternalTraversalFetch = (
  origin: string,
  pathAndQuery: string,
) => Promise<ExternalHttpObservation>

/** A fully attributed record of one probed exchange. */
export interface ExternalHttpRecord {
  readonly origin: string
  readonly method: 'GET'
  readonly pathAndQuery: string
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  readonly bodySha256: string
  readonly receivedAt: number
}

export interface ExternalTraversalRoundRecord {
  readonly round: number
  readonly variantLabel: 'dot_segments' | 'percent_encoded_dot_segments'
  readonly variantPathAndQuery: string
  /** Target the variant normalizes to, relative to the served root (`../<escapeTarget>`). */
  readonly normalizedTarget: string
  readonly control: ExternalHttpRecord
  readonly variant: ExternalHttpRecord
}

export interface ExternalStaticTraversalProbe {
  readonly origin: string
  readonly indicatorLabel: string
  readonly rounds: readonly ExternalTraversalRoundRecord[]
  readonly cleanTwin: ExternalHttpRecord
}

/**
 * Kernel-shaped exchange evidence. Field names mirror `WitnessedWireExchange` except `hostWitness`, which
 * only the verify layer can attach: the kernel's host-witness seal is minted inside `kernel/**`, which this
 * boundary layer must never import or forge.
 */
export interface ExternalWireExchangeRecord {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly principal: 'anonymous'
  readonly credentialFingerprint: null
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly responseBodySha256: string
  readonly seq: number
  readonly hostWitness: null
}

export interface ExternalStaticTraversalWitness {
  readonly witnessKind: 'external_static_traversal'
  readonly differentialHeld: boolean
  readonly rejections: readonly string[]
  readonly rounds: readonly {
    readonly round: number
    readonly variantLabel: string
    readonly matchedMarkers: readonly string[]
  }[]
  /**
   * Evidence bundle for the untouched `file_boundary` oracle. Emitted only as candidate exchanges: the
   * oracle decides `confirmed`, and it still requires its own host-planted sentinel for a read escape.
   */
  readonly kernelHandoff: {
    readonly oracleId: 'file_boundary'
    readonly mode: 'out_of_root_read'
    readonly controlArms: readonly ExternalWireExchangeRecord[]
    readonly variantArms: readonly ExternalWireExchangeRecord[]
    readonly cleanTwin: ExternalWireExchangeRecord
  }
}

const MIN_MARKER_CHARS = 4
const ESCAPE_TARGET_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/
const TRAVERSAL_ROUNDS = 2

const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')
const is2xx = (status: number): boolean => status >= 200 && status < 300
const is404 = (status: number): boolean => status === 404

function assertIndicator(indicator: ExternalTraversalIndicator): void {
  if (!ESCAPE_TARGET_RE.test(indicator.escapeTarget)) {
    throw new Error('external_static_traversal_escape_target_invalid')
  }
  if (indicator.structuralMarkers.length === 0) {
    throw new Error('external_static_traversal_markers_empty')
  }
  for (const marker of indicator.structuralMarkers) {
    if (marker.length < MIN_MARKER_CHARS) {
      throw new Error('external_static_traversal_marker_length_invalid')
    }
  }
}

function assetDirectory(assetPath: string): { dir: string; depth: number } {
  if (!assetPath.startsWith('/')) throw new Error('external_static_traversal_asset_path_invalid')
  const slash = assetPath.lastIndexOf('/')
  const dir = slash <= 0 ? '' : assetPath.slice(0, slash)
  const depth = dir.split('/').filter(Boolean).length
  return { dir, depth }
}

interface TraversalVariant {
  readonly label: ExternalTraversalRoundRecord['variantLabel']
  readonly pathAndQuery: string
  readonly normalizedTarget: string
}

/**
 * Build the two independent normalized traversal variants for `assetPath`. Each ascends out of the served
 * root into its parent directory and then names the indicator file; the pair differs only in encoding.
 */
function buildTraversalVariants(
  assetPath: string,
  escapeTarget: string,
): readonly [TraversalVariant, TraversalVariant] {
  const { dir, depth } = assetDirectory(assetPath)
  if (depth < 1) throw new Error('external_static_traversal_asset_depth_invalid')
  const ups = '../'.repeat(depth + 1)
  const encodedUps = '%2e%2e%2f'.repeat(depth + 1)
  return [
    {
      label: 'dot_segments',
      pathAndQuery: `${dir}/${ups}${escapeTarget}`,
      normalizedTarget: `../${escapeTarget}`,
    },
    {
      label: 'percent_encoded_dot_segments',
      pathAndQuery: `${dir}/${encodedUps}${escapeTarget}`,
      normalizedTarget: `../${escapeTarget}`,
    },
  ]
}

function recordOf(
  origin: string,
  pathAndQuery: string,
  observation: ExternalHttpObservation,
): ExternalHttpRecord {
  return {
    origin,
    method: 'GET',
    pathAndQuery,
    status: observation.status,
    headers: { ...observation.headers },
    body: observation.body,
    bodySha256: sha256(observation.body),
    receivedAt: observation.receivedAt,
  }
}

/**
 * Execute the 2-round differential against `origin`. The caller supplies the transport (`requestPage`), so this
 * adapter works for the broker's egress path, a raw HTTPS client, or a loopback fixture alike.
 */
export async function runExternalStaticTraversalProbe(input: {
  readonly origin: string
  readonly assetPath: string
  readonly controlPath?: string
  readonly cleanTwinPath?: string
  readonly indicator: ExternalTraversalIndicator
  readonly requestPage: ExternalTraversalFetch
}): Promise<ExternalStaticTraversalProbe> {
  const { origin, assetPath, indicator, requestPage } = input
  const parsedOrigin = new URL(origin)
  if (parsedOrigin.protocol !== 'https:' && parsedOrigin.protocol !== 'http:') {
    throw new Error('external_static_traversal_origin_invalid')
  }
  assertIndicator(indicator)
  const controlPath = input.controlPath ?? assetPath
  const cleanTwinPath = input.cleanTwinPath ?? assetPath
  const variants = buildTraversalVariants(assetPath, indicator.escapeTarget)

  const rounds: ExternalTraversalRoundRecord[] = []
  for (let index = 0; index < TRAVERSAL_ROUNDS; index += 1) {
    const variant = variants[index]!
    const controlObservation = await requestPage(parsedOrigin.origin, controlPath)
    const variantObservation = await requestPage(parsedOrigin.origin, variant.pathAndQuery)
    rounds.push({
      round: index + 1,
      variantLabel: variant.label,
      variantPathAndQuery: variant.pathAndQuery,
      normalizedTarget: variant.normalizedTarget,
      control: recordOf(parsedOrigin.origin, controlPath, controlObservation),
      variant: recordOf(parsedOrigin.origin, variant.pathAndQuery, variantObservation),
    })
  }
  const twinObservation = await requestPage(parsedOrigin.origin, cleanTwinPath)
  return {
    origin: parsedOrigin.origin,
    indicatorLabel: indicator.label,
    rounds,
    cleanTwin: recordOf(parsedOrigin.origin, cleanTwinPath, twinObservation),
  }
}

function toExchange(record: ExternalHttpRecord, seq: number): ExternalWireExchangeRecord {
  return {
    origin: record.origin,
    method: record.method,
    pathAndQuery: record.pathAndQuery,
    status: record.status,
    principal: 'anonymous',
    credentialFingerprint: null,
    requestHeaders: {},
    requestBody: null,
    responseHeaders: { ...record.headers },
    responseBody: record.body,
    responseBodySha256: record.bodySha256,
    seq,
    hostWitness: null,
  }
}

/**
 * Pure witness builder: validate the recorded differential and emit host-witnessed evidence. It never sets
 * `confirmed` and never synthesises a kernel seal — settlement stays inside the untouched kernel.
 */
export function buildExternalStaticTraversalWitness(
  probe: ExternalStaticTraversalProbe,
  indicator: ExternalTraversalIndicator,
): ExternalStaticTraversalWitness {
  assertIndicator(indicator)
  const rejections: string[] = []
  const markerHits: { round: number; variantLabel: string; matchedMarkers: string[] }[] = []
  if (probe.rounds.length !== TRAVERSAL_ROUNDS) rejections.push('round_count_invalid')

  for (const round of probe.rounds) {
    const matched: string[] = []
    for (const marker of indicator.structuralMarkers) {
      if (round.variant.pathAndQuery.includes(marker)) {
        rejections.push(`marker_echoed_from_request:${round.round}`)
        continue
      }
      if (round.control.body.includes(marker)) {
        rejections.push(`marker_in_control:${round.round}`)
        continue
      }
      if (round.variant.body.includes(marker)) matched.push(marker)
    }
    if (!is2xx(round.variant.status)) rejections.push(`variant_not_2xx:${round.round}`)
    if (!is2xx(round.control.status) && !is404(round.control.status)) {
      rejections.push(`control_baseline_invalid:${round.round}`)
    }
    if (round.variant.bodySha256 === round.control.bodySha256) {
      rejections.push(`variant_identical_to_control:${round.round}`)
    }
    if (matched.length === 0) rejections.push(`no_structural_delta:${round.round}`)
    markerHits.push({
      round: round.round,
      variantLabel: round.variantLabel,
      matchedMarkers: matched,
    })
  }

  for (const marker of indicator.structuralMarkers) {
    if (probe.cleanTwin.body.includes(marker)) rejections.push('clean_twin_contains_marker')
  }
  if (
    is2xx(probe.cleanTwin.status) &&
    probe.cleanTwin.bodySha256 === probe.rounds[0]?.variant.bodySha256
  ) {
    rejections.push('clean_twin_identical_to_variant')
  }

  let seq = 0
  const controlArms: ExternalWireExchangeRecord[] = []
  const variantArms: ExternalWireExchangeRecord[] = []
  for (const round of probe.rounds) {
    controlArms.push(toExchange(round.control, seq))
    seq += 1
    variantArms.push(toExchange(round.variant, seq))
    seq += 1
  }
  const cleanTwin = toExchange(probe.cleanTwin, seq)

  return {
    witnessKind: 'external_static_traversal',
    differentialHeld: rejections.length === 0,
    rejections,
    rounds: markerHits,
    kernelHandoff: {
      oracleId: 'file_boundary',
      mode: 'out_of_root_read',
      controlArms,
      variantArms,
      cleanTwin,
    },
  }
}
