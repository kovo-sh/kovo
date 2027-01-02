/**
 * FindingSink — the ONE confirmed-finding persistence seam (layer `verify`), shared by `agentic` and `--no-llm`.
 *
 * Every kernel-confirmed host receipt (`CodingProveHost` 2-round / single-hop settlements and kernel-confirmed composite
 * chains) is persisted by `FindingSink.confirm`, which (H2: the non-kernel `script_proof` / `matrix_tenancy` /
 * `corroborated` outcome kinds are deleted; a `kernel` outcome is the only representable confirm):
 *   1. binds the canonical endpoint attribution (endpoint-inventory row, redacted template, `method`, deterministic
 *      `fingerprintHash`, clean repo-relative `codeLocations`) — never a concrete minted id, never `endpoint: "/"`;
 *   3. writes the receipt artifact + inline-verified replay spec, then calls `Store.upsertChainFinding` exactly once,
 *      all (with the step-5 supersede) inside ONE store transaction: a failed write never orphans an artifact / spec;
 *   4. reports the route to the run coverage ledger and bumps ONE truthful `confirmedPersisted` counter only when a
 *      NEW confirmed row was created (repeat confirms and canonical-dedupe merges never re-count);
 *   5. supersedes every open C19 `verification_leads` row on the same `(run, origin, operationKey)`.
 * Confirmed-only: a non-`confirmed` finding copy is a fail-closed `InvariantError` (unverified candidates are leads).
 */
import { createHash } from 'node:crypto'
import {
  httpMethods,
  type CodeLocation,
  type Finding,
  type HttpMethod,
  type SecondaryEndpointAnchor,
} from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import {
  normalizeEndpointTemplate,
  normalizeOrigin,
  type MutationIdentity,
} from '../core/dedup/finding-fingerprint.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import {
  broughtFindingId,
  freshFindingId,
  isStoredUnderNewId,
  type NewFindingId,
  type StoredFindingId,
} from '../core/ids/finding-id.ts'
import {
  foldSecretSegments,
  projectRedactedPath,
  projectRedactedText,
} from '../core/redact/redact-path-projection.ts'
import { canonicalMethod } from '../core/http/method-semantics.ts'
import {
  mintOperationKey,
  withOperationSuffix,
  type CanonicalOperationKey,
} from '../protocol/operation-key.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import {
  InvariantError,
  type AgentScriptProofRecord,
  type Assignment,
  type Run,
  type Store,
} from '../store.ts'
import type { SeamTrace } from '../core/ports/run-graph.ts'
import { confirmedCvssOf, type ConfirmedSeverityInput } from './confirmed-finding-copy.ts'
import type { CompositeGradeInput } from './composite-grade.ts'
import { settlesStoredLead } from './leads/stored-lead-claims.ts'
import { confirmedFindingFingerprint, resolveConfirmedOpId } from './confirmed-finding-identity.ts'

export type ConfirmedOutcomeKind = 'kernel'

/**
 * Producer-owned finding copy; the sink owns id, origin, attribution, spec/evidence binding and scope revision.
 * `status` is the literal `'confirmed'`: the sink persists kernel-confirmed outcomes only.
 */
type ConfirmedFindingCopy = Omit<
  Finding,
  | 'id'
  | 'origin'
  | 'endpointId'
  | 'endpoint'
  | 'method'
  | 'fingerprintHash'
  | 'replaySpecId'
  | 'evidenceIds'
  | 'scopeRevision'
  | 'status'
> & { readonly status: 'confirmed' }

/** Receipt-derived proof identity handed to replay-spec builders that cite the persisted receipt artifact. */
interface ConfirmedProofBinding {
  readonly artifactId: string
  readonly receiptSha256: string
  readonly confirmedAt: number
}

interface ConfirmedOutcomeBase {
  /** Terminal route the finding is attributed to (`path` may carry a query; attribution strips it). */
  readonly origin: string
  readonly method: string
  readonly path: string
  /**
   * Multiplexed protocol opId (`gql:…`, `next-action:…`, `trpc:…`, `jsonrpc:…`, `msg:…`) of the confirmed operation.
   * Falls back to a protocol `#<opId>` suffix on `path`; REST outcomes omit it (keys stay byte-identical).
   */
  readonly opId?: string
  /** What the confirming rounds mutated, from host facts only: distinct inputs of one operation are distinct rows. */
  readonly mutation: MutationIdentity
  /** The unchanged pairs that chose the handler of `path` (`confirmedDispatchOf`); `''`: none. */
  readonly dispatch: string
  readonly vulnClass: string
  readonly sourceOrigins: readonly string[]
  readonly finding: ConfirmedFindingCopy
  /** Durable receipt artifact (JSON-serialized by the sink under a per-kind `<prefix>:<findingId>` key). */
  readonly artifact: { readonly title: string; readonly payload: unknown }
  readonly receipt: ReplayProofReceiptRow
  readonly replaySpec:
    | DeclarativeReplaySpec
    | ((proof: ConfirmedProofBinding) => DeclarativeReplaySpec)
  /** `kovo-run --parent-receipt` lineage: receipt ids of THIS run's confirmed findings (validated by the sink). */
  readonly parentReceiptIds?: readonly string[]
}

/**
 * Every kernel-confirmed outcome the host persists (host custody: its proof digest is the serialized-receipt digest).
 * A `kernel` outcome is one kernel-judged operation (no `composite`) or a kernel-confirmed composite chain (`receipt` =
 * its terminal custody row) that carries, and must carry, the host-fact `gradeComposite` input it is calibrated with.
 */
export type ConfirmedOutcome =
  | (ConfirmedOutcomeBase & {
      readonly kind: 'kernel'
      /** Pre-minted id (the confirm-veto judge records it before persistence); a fresh UUID otherwise. */
      readonly findingId?: string
    })
  | (ConfirmedOutcomeBase & {
      readonly kind: 'kernel'
      /** Pre-minted id (the confirm-veto judge records it before persistence); a fresh UUID otherwise. */
      readonly findingId?: string
      /** Host-fact grade input of the kernel-confirmed composite chain (never constants or worker prose). */
      readonly composite: CompositeGradeInput
    })

export interface ConfirmedFindingRef {
  /** The PERSISTED row id (canonical dedupe may merge into an earlier row). */
  readonly findingId: string
  /** True only when this confirm created a new finding row. */
  readonly created: boolean
}

interface FindingCoverageLedger {
  report(entry: {
    origin: string
    category: string
    status: 'reported'
    summary: string
    linkedFindingId: StoredFindingId
    route: string
    exchangeIds: string[]
  }): void
}

type FindingSinkStorage = Pick<
  Store,
  | 'addArtifact'
  | 'createReplaySpec'
  | 'upsertChainFinding'
  | 'queryFindings'
  | 'listEndpoints'
  | 'upsertEndpoint'
  | 'supersedeVerificationLeadByOperation'
  | 'transaction'
  | 'client'
  | 'createKisExchangeReader'
>

/** Run observers every confirm reports to; all required (no silent skip when a seam forgets one). */
export interface FindingSinkObservers {
  readonly coverage: FindingCoverageLedger
  /** Live run metrics the counter writes through to (`getMetrics()` / worker outcome text). */
  readonly metrics: { confirmedPersisted: number }
  /** Run seam trace: counts `finding.cvss_v31.calibrated` (snapshotted on `seam.session.closed`). */
  readonly trace: Pick<SeamTrace, 'count'>
  /** C19 W1: every confirmed operation suppresses the run's review leads on it (`RunSession` escrow). */
  readonly onConfirmedOperation: (
    origin: string,
    method: string,
    path: string,
    opId: string | undefined,
    vulnClass: string,
  ) => void
}

interface FindingSinkDeps {
  /** The run's wall clock: stamps the confirm's durable records. */
  readonly runtime: Pick<HostRuntime, 'wallNow'>
  readonly storage: FindingSinkStorage
  readonly run: Run
  readonly assignment: Assignment
  readonly secrets: readonly NamedSecret[]
  readonly observers: FindingSinkObservers
}

export interface FindingSink {
  confirm(outcome: ConfirmedOutcome): ConfirmedFindingRef
  readonly confirmedPersisted: number
}

const ARTIFACT_KEY_PREFIX: Readonly<Record<ConfirmedOutcomeKind, string>> = { kernel: 'v9-verify' }

/** The authoritative `HttpMethod` enum (`domain.httpMethods`); an unrecognized method attributes as `GET`. */
const VALID_METHODS: ReadonlySet<string> = new Set(httpMethods)
const toHttpMethod = (method: string): HttpMethod => {
  const canonical = canonicalMethod(method)
  return VALID_METHODS.has(canonical) ? (canonical as HttpMethod) : 'GET'
}
/** Rooted request path of a wire path-and-query: query / fragment stripped, segments kept verbatim (no id folding). */
const requestPathOf = (pathAndQuery: string): string => {
  const path = pathAndQuery.split('?', 1)[0]!.split('#', 1)[0]!
  return path === '' ? '/' : path.startsWith('/') ? path : `/${path}`
}
const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

/** `local/<hash>/` workspace-mount prefix (uploaded local repos mount as owner `local`, repo `<hash>`). */
const LOCAL_MOUNT_PREFIX_RE = /^local\/([^/]+)\/(?=.)/
const LEADING_REL_RE = /^(?:\.\/|\/)+/

/**
 * Repo-relative code location: strips a `local/<hash>/` mount prefix (re-homing it onto repo `local/<hash>`), an
 * `<owner>/<repo>/` prefix that repeats a qualified repo id, and leading `./` or `/`. Traversal or empty paths -> `null`.
 */
export function toRepoRelativeCodeLocation(loc: CodeLocation): CodeLocation | null {
  let repo = loc.repo.trim().replace(/^\/+|\/+$/g, '')
  let file = loc.file.trim().replace(/\\/g, '/').replace(LEADING_REL_RE, '')
  const local = LOCAL_MOUNT_PREFIX_RE.exec(file)
  if (local) {
    file = file.slice(local[0].length)
    if (!repo || repo === 'local' || repo === `local/${local[1]}`) repo = `local/${local[1]}`
  } else if (repo.includes('/') && file.startsWith(`${repo}/`)) file = file.slice(repo.length + 1)
  file = file.replace(LEADING_REL_RE, '')
  if (!repo || !file || file.split('/').some(seg => seg === '..')) return null
  return { ...loc, repo, file }
}

/** Page size for the run endpoint-inventory scan; the scan pages until exhausted (no silent truncation). */
const ENDPOINT_SCAN_PAGE = 500

/**
 * Resolve the run endpoint-inventory row of a confirmed terminal: an exact `(origin, method, pathTemplate)` row first,
 * then any row whose template shape matches the concrete path (`/surveys/:surveyId` ≡ `/surveys/<cuid>`), else register
 * a `surface_probe` row under the normalized template. Never returns without an endpoint id.
 */
function resolveFindingEndpoint(
  storage: Pick<Store, 'listEndpoints' | 'upsertEndpoint'>,
  run: Pick<Run, 'id' | 'scopeRevision'>,
  target: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly vulnClass: string
  },
): {
  readonly endpointId: string
  readonly method: HttpMethod
  readonly pathTemplate: string
} {
  const method = toHttpMethod(target.method)
  const path = requestPathOf(target.path)
  const origin = normalizeOrigin(target.origin)
  const shape = normalizeEndpointTemplate(path)
  let shapeMatch: { readonly id: string; readonly pathTemplate: string } | undefined
  for (let offset = 0; ; offset += ENDPOINT_SCAN_PAGE) {
    const page = storage.listEndpoints(run.id, {
      method,
      limit: ENDPOINT_SCAN_PAGE,
      offset,
    })
    for (const ep of page) {
      if (normalizeOrigin(ep.origin) !== origin) continue
      if (ep.pathTemplate === path) {
        return { endpointId: ep.id, method, pathTemplate: ep.pathTemplate }
      }
      if (!shapeMatch && normalizeEndpointTemplate(ep.pathTemplate) === shape) shapeMatch = ep
    }
    if (page.length < ENDPOINT_SCAN_PAGE) break
  }
  if (shapeMatch)
    return { endpointId: shapeMatch.id, method, pathTemplate: shapeMatch.pathTemplate }
  const row = storage.upsertEndpoint({
    runId: run.id,
    scopeRevision: run.scopeRevision,
    origin: target.origin,
    method,
    pathTemplate: normalizeEndpointTemplate(path, { preserveCase: true }),
    source: 'surface_probe',
    testedClasses: [target.vulnClass],
  })
  return { endpointId: row.id, method, pathTemplate: row.pathTemplate }
}

/** Canonical attribution fields persisted on the finding row JSON next to the `Finding` contract fields. */
interface FindingAttribution extends Pick<Finding, 'codeLocations'> {
  /** Canonical dedupe identity: confirms sharing it persist onto one row (also the lineage self-identity). */
  readonly fingerprintHash: string
  readonly endpointId: string
  /** The redacted template, with the pairs that chose its handler (`/index.php?action=a`). */
  readonly endpoint: string
  readonly method: HttpMethod
}

/**
 * Canonical endpoint attribution: endpoint-inventory row, redacted template, the producer's clean code locations (an
 * inventory row's own is a line of a spec document, never a function), and the `(origin, template, method, mutated input, cwe)` fingerprint
 * shared with dedup + SARIF partial fingerprints.
 */
function resolveFindingAttribution(
  deps: Pick<FindingSinkDeps, 'storage' | 'run' | 'secrets'>,
  outcome: ConfirmedOutcome,
): {
  readonly attribution: FindingAttribution
  /** Minted from the resolved inventory template (never a producer-supplied raw key). */
  readonly operationKey: CanonicalOperationKey
  readonly opId: string
} {
  const path = projectRedactedPath(outcome.path, deps.secrets)
  const resolved = resolveFindingEndpoint(deps.storage, deps.run, { ...outcome, path })
  const opId = resolveConfirmedOpId({ opId: outcome.opId, endpoint: outcome.path })
  // Multiplexed transports (one `/graphql`, one page receiving several Server Actions) key on the opId so distinct
  // confirmed operations never collapse or supersede each other's leads; REST keeps the legacy `METHOD path` key.
  const operationKey = mintOperationKey({
    method: resolved.method,
    endpoint: withOperationSuffix(resolved.pathTemplate, opId),
  })
  const endpoint = projectRedactedPath(resolved.pathTemplate, deps.secrets)
  const dispatch = redact(outcome.dispatch, deps.secrets)
  const { cwe, category } = outcome.finding
  const fingerprintHash = confirmedFindingFingerprint({
    origin: outcome.origin,
    cwe,
    category,
    endpoint,
    method: resolved.method,
    opId,
    dispatch,
    mutation: outcome.mutation,
  })
  const codeLocations = (outcome.finding.codeLocations ?? []).flatMap(
    loc => toRepoRelativeCodeLocation(loc) ?? [],
  )
  const attribution: FindingAttribution = {
    endpointId: resolved.endpointId,
    endpoint: dispatch === '' ? endpoint : projectRedactedPath(`${endpoint}?${dispatch}`),
    method: resolved.method,
    fingerprintHash,
    ...(codeLocations.length > 0 ? { codeLocations } : {}),
  }
  return { attribution, operationKey, opId }
}

/**
 * Persisted form of the producer's host-attested secondary endpoints: each endpoint folded to the same case-preserving
 * template as the primary attribution (query stripped) and secret-redacted; the method canonicalized.
 */
function normalizeSecondaryEndpoints(
  anchors: readonly SecondaryEndpointAnchor[] | undefined,
  secrets: readonly NamedSecret[],
): SecondaryEndpointAnchor[] {
  return (anchors ?? []).map(a => ({
    origin: normalizeOrigin(a.origin),
    method: canonicalMethod(a.method),
    // A registered secret keeps its own placeholder; a signed segment nobody registered reads `:id`.
    endpoint: redact(
      normalizeEndpointTemplate(foldSecretSegments(a.endpoint), { preserveCase: true }),
      secrets,
    ),
    role: a.role,
    exchangeId: a.exchangeId,
  }))
}

/**
 * C27-E01: attach the deterministic CVSS v3.1 vector/score of a confirmed outcome and calibrate its severity to the
 * CVSS band, through the SAME `confirmedCvssOf` producers read their band from. Inputs are host-verified only; only a
 * host-custody receipt's `secret_disclosed` event may raise the data class. An unmapped class keeps the producer severity uncalibrated.
 */
function calibrateFindingCvss(
  outcome: ConfirmedOutcome,
  trace: Pick<SeamTrace, 'count'>,
): ConfirmedFindingCopy {
  const cvss = confirmedCvssOf(severityInputOf(outcome))
  if (!cvss) return outcome.finding
  trace.count('finding.cvss_v31.calibrated')
  return {
    ...outcome.finding,
    severity: cvss.severity,
    cvssScore: cvss.score,
    cvssVector: cvss.vector,
    cvssComponents: cvss.components,
  }
}

/**
 * The grading arm of an outcome. A composite `kernel` outcome grades through its host-fact `gradeComposite` input
 * (never single-hop scoring of its terminal); every other outcome persists ONE confirmed operation's host-custody
 * receipt (built by host confirmers, never copied from worker claims) and grades `single_hop`, which may attest `PR:N`
 * and sensitive data.
 */
function severityInputOf(outcome: ConfirmedOutcome): ConfirmedSeverityInput {
  if ('composite' in outcome) return { kind: 'composite', composite: outcome.composite }
  const { vulnClass, method, receipt } = outcome
  return { kind: 'single_hop', vulnClass, method, receipt, hostCustody: true }
}

/**
 * Lineage of one confirm: every parent id must name a confirmed, non-superseded finding row of THIS run. The seam's
 * receipt id IS the persisted finding id, so receipt and finding ids resolve through the same run-scoped lookup. A
 * forged, unconfirmed or cross-run id fails closed (`invalid_parent_receipt`); lineage never feeds the kernel.
 */
function resolveParentFindingIds(
  storage: Pick<Store, 'queryFindings'>,
  runId: string,
  parentReceiptIds: readonly string[],
): readonly string[] {
  const wanted = [...new Set(parentReceiptIds)]
  if (wanted.length === 0) return []
  const found = new Set(
    storage.queryFindings(runId, { id: wanted, status: 'confirmed' }).map(f => f.id),
  )
  const unresolved = wanted.filter(id => !found.has(id))
  if (unresolved.length > 0) {
    throw new InvariantError(
      'invalid_parent_receipt',
      `invalid_parent_receipt: ${unresolved.length} parent receipt id(s) name no confirmed finding of this run.`,
    )
  }
  return wanted
}

/**
 * Acyclic, non-self lineage of one confirm (c82): a parent must be an upstream finding DISTINCT from the one this confirm
 * persists as. The canonical dedupe merges every confirm sharing a `fingerprintHash` onto one row, so a parent (or any
 * ancestor of it) carrying the confirm's own id or fingerprint IS this finding re-discovered: an edge to it would persist
 * a self or cyclic `parent_finding_ids` (the store's `chain_from_floor` distinct-key rule, applied before the write).
 * Walks the run's persisted lineage graph to exhaustion (visited set; exact-id lookups are never page-capped).
 */
function acyclicParentFindingIds(
  storage: Pick<Store, 'queryFindings'>,
  runId: string,
  self: { readonly findingId: string; readonly fingerprintHash: string },
  parents: readonly string[],
): readonly string[] {
  return parents.filter(parent => {
    const seen = new Set<string>([parent])
    let frontier = [parent]
    while (frontier.length > 0) {
      const rows = storage.queryFindings(runId, { id: frontier, includeSuperseded: true })
      const loops = rows.some(
        row => row.id === self.findingId || row.fingerprintHash === self.fingerprintHash,
      )
      if (loops) return false
      frontier = [...new Set(rows.flatMap(row => row.parentFindingIds ?? []))].filter(
        id => !seen.has(id),
      )
      for (const id of frontier) seen.add(id)
    }
    return true
  })
}

/** Build the run-bound sink every confirmer persists through (one per live seam / `--no-llm` sweep). */
export function createFindingSink(deps: FindingSinkDeps): FindingSink {
  const { runtime, storage, run, assignment, secrets, observers } = deps
  let confirmedPersisted = 0
  const count = (ref: ConfirmedFindingRef): void => {
    if (!ref.created) return
    confirmedPersisted += 1
    observers.metrics.confirmedPersisted += 1
  }
  const confirm = (outcome: ConfirmedOutcome): ConfirmedFindingRef => {
    // Runtime guard for untyped producers: anything but `confirmed` belongs in `verification_leads`, never here.
    const status: string = outcome.finding.status
    if (status !== 'confirmed') {
      throw new InvariantError(
        'invariant.finding_sink_confirmed_only',
        `FindingSink.confirm persists confirmed outcomes only (got status "${status}").`,
      )
    }
    const findingId =
      outcome.findingId === undefined ? freshFindingId() : broughtFindingId(outcome.findingId)
    const parentFindingIds = resolveParentFindingIds(
      storage,
      run.id,
      outcome.parentReceiptIds ?? [],
    )
    const calibrated = calibrateFindingCvss(outcome, observers.trace)
    // Artifact, replay spec, finding row and lead supersede commit as ONE IMMEDIATE transaction (the store retries a
    // BUSY BEGIN / COMMIT within its deadline): a failed write rolls back every sibling, never an orphan artifact / spec.
    // Observers fire only after COMMIT, so a rolled-back confirm never reports coverage or a confirmed operation.
    const { finding, persistedId, opId } = storage.transaction(() =>
      persistConfirmed(outcome, findingId, calibrated, parentFindingIds),
    )
    observers.coverage.report({
      origin: outcome.origin,
      category: finding.category ?? outcome.vulnClass,
      status: 'reported',
      summary: finding.title,
      linkedFindingId: persistedId,
      route: `${canonicalMethod(outcome.method)} ${projectRedactedPath(outcome.path.split('?', 1)[0]!, secrets)}`,
      exchangeIds: [...(finding.exchangeIds ?? [])],
    })
    observers.onConfirmedOperation(
      outcome.origin,
      // The receipt's own verb (`WS` for a conversation), which a resumed run reads this operation back from.
      outcome.receipt.receipt.target.method ?? outcome.method,
      outcome.path,
      opId || undefined,
      outcome.vulnClass,
    )
    const ref = { findingId: persistedId, created: isStoredUnderNewId(persistedId, findingId) }
    count(ref)
    return ref
  }
  /** The confirm's durable writes (run inside one store transaction by `confirm`). */
  const persistConfirmed = (
    outcome: ConfirmedOutcome,
    findingId: NewFindingId,
    calibrated: ConfirmedFindingCopy,
    parentFindingIds: readonly string[],
  ): { finding: Finding & FindingAttribution; persistedId: StoredFindingId; opId: string } => {
    const { attribution, operationKey, opId } = resolveFindingAttribution(deps, outcome)
    const lineageIds = acyclicParentFindingIds(
      storage,
      run.id,
      { findingId, fingerprintHash: attribution.fingerprintHash },
      parentFindingIds,
    )
    const artifact = storage.addArtifact(
      run,
      assignment,
      'replay',
      outcome.artifact.title,
      JSON.stringify(outcome.artifact.payload, null, 2),
      `${ARTIFACT_KEY_PREFIX[outcome.kind]}:${findingId}`,
      secrets,
    )
    const receiptSha256 = sha256Hex(JSON.stringify(outcome.receipt))
    const confirmedAt = runtime.wallNow()
    const proof: AgentScriptProofRecord = {
      replaySpecId: '',
      findingId,
      verdict: 'confirmed',
      runtime: 'ts',
      scriptSha256: receiptSha256,
      artifactId: artifact.id,
      receipt: outcome.receipt,
      createdAt: confirmedAt,
    }
    const spec =
      typeof outcome.replaySpec === 'function'
        ? outcome.replaySpec({ artifactId: artifact.id, receiptSha256, confirmedAt })
        : outcome.replaySpec
    const origins = [...new Set(outcome.sourceOrigins)]
    const specRow = storage.createReplaySpec(run, assignment, findingId, spec, origins, {
      initialAttemptCount: 1,
      verifiedInline: true,
      proof,
    })
    const { secondaryEndpoints: producedSecondary, ...copy } = calibrated
    const secondaryEndpoints = normalizeSecondaryEndpoints(producedSecondary, secrets)
    const finding: Finding & FindingAttribution = {
      ...copy,
      title: projectRedactedText(copy.title, secrets),
      reason: projectRedactedText(copy.reason, secrets),
      ...(secondaryEndpoints.length > 0 ? { secondaryEndpoints } : {}),
      id: findingId,
      origin: outcome.origin,
      ...attribution,
      replaySpecId: specRow.id,
      evidenceIds: [artifact.id],
      scopeRevision: run.scopeRevision,
    }
    const lowerOrigin = outcome.origin.toLowerCase()
    const asset =
      run.candidates?.find(c => c.origin.toLowerCase() === lowerOrigin) ??
      run.candidates?.find(c => run.approved?.includes(c.id)) ??
      run.candidates?.[0]
    const assetId = asset?.id ?? assignment.assetId ?? outcome.origin
    // Canonical attribution dedupes same (origin, template, method, input, cwe) terminals into one row: keep the PERSISTED id.
    // Validated lineage only: the store's provenance rules decide `chain_from_floor` (a floor parent, distinct key).
    const lineage = lineageIds.length > 0 ? { parentFindingIds: lineageIds } : {}
    const { id: persistedId } = storage.upsertChainFinding(
      run,
      assetId,
      finding,
      specRow.id,
      origins,
      lineage,
    )
    // BH16-04: the repository matches the minted key and its canonical lead form (`:id` params, `#<opId>` kept).
    // Only a lead this class settles: any other contract on the operation, or a script that came in another way, is still unproved.
    storage.supersedeVerificationLeadByOperation(
      run.id,
      outcome.origin,
      operationKey,
      persistedId,
      lead => settlesStoredLead(storage, run.id, outcome.vulnClass, lead),
    )
    return { finding, persistedId, opId }
  }
  return {
    confirm,
    get confirmedPersisted() {
      return confirmedPersisted
    },
  }
}
