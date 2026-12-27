/**
 * `signed_url_upload_policy` custody builder (`layer: verify`, synchronous, zero sends): the round's recorded 2xx
 * `role:'probe'` mint plus the host's white-box attestation of the named mint handler (over the run's mounted repo) ->
 * the untouched kernel `evaluateSignedUrlUploadPolicy`, through `judgeKernelWithKis`. Persona privilege is host-declared
 * and anonymity is the broker-observed wire provenance; an unattested handler or an unrecorded probe fails closed before
 * the kernel.
 */
import { assertNever } from '../../../../../shared/run-status.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import {
  createHostVerifiedExchangeWitness,
  type SignedUrlUploadPolicyInput,
} from '../../../../kernel/index.ts'
import type { SignedUrlHandlerWitness } from '../../../../kernel/oracles/signed-url-upload-policy.ts'
import { parseSignedCloudUrl } from '../../../../kernel/support/signed-url-parse.ts'
import {
  attestSignedUrlHandler,
  type MintedStorageBucket,
  mintedStorageBucketOf,
} from '../../../inline/signed-url-handler-witness.ts'
import type { ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { jsonDocumentLeaves } from '../../prove-claim-derivation.ts'
import { effectiveProveArgs } from '../../prove-explicit-bindings.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
  soleRoleArms,
} from '../../prove-oracle-routing.ts'
import { personaInfoOf } from '../../prove-persona-info.ts'
import { signedUrlMintPrivilege } from '../../prove-persona-privilege.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

declare const storageUrl: unique symbol
/** An https URL whose cloud-storage bucket `mintedStorageBucketOf` derived. Built only by {@link readStorageUrl}. */
type StorageUrl = string & { readonly [storageUrl]: true }
interface MintedUrlCandidate {
  readonly url: StorageUrl
  readonly object: Extract<MintedStorageBucket, { kind: 'derived' }>
}

/** The storage URLs a mint may have signed, or why the round names none. */
type MintedUrlRead =
  | {
      readonly kind: 'candidates'
      readonly all: readonly [MintedUrlCandidate, ...MintedUrlCandidate[]]
    }
  /** `kovo.args.mintedUrl` is set but is no cloud-storage URL (never replaced by a scanned one). */
  | { readonly kind: 'explicit_invalid'; readonly reason: string }
  | { readonly kind: 'absent'; readonly nonStorageHttps: number }
  /** The response was cut or never decoded, so a URL may sit where the host could not read. */
  | { readonly kind: 'response_unread' }

type StorageUrlRead =
  | { readonly kind: 'storage'; readonly candidate: MintedUrlCandidate }
  | { readonly kind: 'other'; readonly reason: string }

function readStorageUrl(raw: string): StorageUrlRead {
  const url = raw.trim()
  const minted = mintedStorageBucketOf(url)
  return minted.kind === 'derived'
    ? { kind: 'storage', candidate: { url: url as StorageUrl, object: minted } }
    : { kind: 'other', reason: minted.reason }
}

/**
 * Every distinct cloud-storage URL leaf of the mint response, in document order. A response the host could not read
 * whole names none, even when its readable part shows one: the unread part may hold the URL the mint signed.
 */
function scanStorageUrls(mint: RecordedProveExchange): MintedUrlRead {
  const undecoded = mint.responseJson === undefined && mint.responseBody.trim() !== ''
  if (undecoded || mint.binaryCustody?.truncated === true) return { kind: 'response_unread' }
  const found = new Map<string, MintedUrlCandidate>()
  let nonStorageHttps = 0
  for (const { value } of jsonDocumentLeaves(mint.responseJson)) {
    if (typeof value !== 'string' || !value.trim().startsWith('https://')) continue
    const read = readStorageUrl(value)
    if (read.kind === 'storage') found.set(read.candidate.url, read.candidate)
    else nonStorageHttps += 1
  }
  const [first, ...rest] = found.values()
  return first ? { kind: 'candidates', all: [first, ...rest] } : { kind: 'absent', nonStorageHttps }
}

/** The script-named minted URL, else the storage URLs the recorded mint response carries. */
function mintedUrlOf(named: unknown, mint: RecordedProveExchange): MintedUrlRead {
  if (named === undefined) return scanStorageUrls(mint)
  if (typeof named !== 'string')
    return { kind: 'explicit_invalid', reason: 'minted_url_not_a_string' }
  const read = readStorageUrl(named)
  return read.kind === 'storage'
    ? { kind: 'candidates', all: [read.candidate] }
    : { kind: 'explicit_invalid', reason: read.reason }
}

/**
 * A URL with no query carries no signature, so beside a signed URL of the same object it is that object's plain link,
 * never the minted one. A POST form's action names no object key, so it is never dropped here.
 */
function isPlainLinkOfSigned(
  { url, object }: MintedUrlCandidate,
  all: readonly MintedUrlCandidate[],
): boolean {
  if (new URL(url).search !== '') return false
  return all.some(other => {
    const signed = parseSignedCloudUrl(other.url)
    return (
      signed !== null &&
      signed.provider === object.provider &&
      signed.bucket === object.bucket &&
      signed.objectKey === object.objectKey
    )
  })
}

type MintedUrlChoice =
  | { readonly kind: 'sole'; readonly candidate: MintedUrlCandidate }
  | { readonly kind: 'none'; readonly reason: string }

/** The one URL to judge. Several are the script's to tell apart: the host never picks by position or field name. */
function soleMintedUrl(read: MintedUrlRead): MintedUrlChoice {
  const none = (reason: string): MintedUrlChoice => ({ kind: 'none', reason })
  switch (read.kind) {
    case 'candidates': {
      const [candidate, ...others] = read.all.filter(c => !isPlainLinkOfSigned(c, read.all))
      if (candidate && others.length === 0) return { kind: 'sole', candidate }
      const buckets = [...new Set(read.all.map(c => c.object.bucket))].join(', ')
      return none(
        `minted_url_ambiguous: the mint response carries ${read.all.length} cloud-storage URLs (bucket ${buckets}); ` +
          'pass the upload one as kovo.args.mintedUrl or kovo.bind({ params: { mintedUrl } })',
      )
    }
    case 'explicit_invalid':
      return none(`${read.reason}: kovo.args.mintedUrl is not a cloud-storage URL`)
    case 'absent':
      return none(
        read.nonStorageHttps > 0
          ? `minted_url_absent: none of the response's ${read.nonStorageHttps} https URLs is a cloud-storage URL`
          : 'minted_url_absent',
      )
    case 'response_unread':
      return none(
        'minted_url_response_unread: the mint response was cut or is no decodable document',
      )
    default:
      return assertNever(read, 'minted URL read')
  }
}

/**
 * The script names only WHICH handler (`kovo.args.handler` = `{ handlerFile, handlerSymbol }`); the host derives the
 * minted bucket from the wire URL (the kernel's own parse) and attests it as a static literal of that handler over the
 * run's mounted repo. No mounted repo or a failed attestation yields no witness: the settlement fails closed.
 */
function attestSignedUrlHandlerOf(core: ProveHostCore, raw: unknown, mintedUrl: MintedUrlRead) {
  const gap = (reason: string) => ({ attested: false, gap: 'custody', reason }) as const
  if (core.sourceRepo.kind !== 'mounted') return gap(`no_source_repo:${core.sourceRepo.reason}`)
  if (!isPlainRecord(raw) || typeof raw.handlerFile !== 'string') return gap('handler_ref_missing')
  const minted = soleMintedUrl(mintedUrl)
  if (minted.kind === 'none') return gap(minted.reason)
  const { url, object } = minted.candidate
  const ref = `${raw.handlerFile}#${typeof raw.handlerSymbol === 'string' ? raw.handlerSymbol : ''}`
  const attestation = attestSignedUrlHandler(core.sourceRepo.repoRoot, ref, object.bucket)
  return attestation.attested ? { ...attestation, mintedUrl: url } : attestation
}

/** The string-valued own fields of a plain record (accumulated in a Map: a wire key never hits a prototype setter). */
function stringRecordOf(raw: unknown): Readonly<Record<string, string>> | undefined {
  if (!isPlainRecord(raw)) return undefined
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string') out.set(k, v)
  }
  return Object.fromEntries(out)
}

/** The kernel input over the white-box handler + recorded 2xx mint -> the untouched kernel -> its verdict, relayed. */
export const settle = ({
  core,
  state,
  input,
}: ProjectorSettlementContext): RoundExecutionResult => {
  const pathTemplate = inferPathTemplate(input, state)
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const slot = soleRoleArms(state.exchanges, contracts, ['probe'])
  if (slot.kind === 'ambiguous')
    return rejectedSettlement(pathTemplate, slot.code, slot.why, 'signed_url_upload_policy')
  const { probe } = slot.arms
  if (!probe) {
    return withRejectFacts(
      rejectedSettlement(
        pathTemplate,
        'missing_probe_exchange',
        'Send the upload-URL mint request as the kovo.diff probe arm (or kovo.bind({ probe: res })).',
        'signed_url_upload_policy',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', { probe }),
    )
  }
  if (core.evidence.kind === 'recorded' && !core.evidence.recordedIds.has(probe.exchangeId)) {
    return rejectedSettlement(
      normalizePathTemplate(probe.path),
      'evidence_not_in_fact_log',
      'The signed-URL mint probe must be recorded in the host fact log.',
      'evidence_not_in_fact_log',
    )
  }
  const args = effectiveProveArgs(state.bindings)
  const attestation = attestSignedUrlHandlerOf(
    core,
    args['handler'],
    mintedUrlOf(args.mintedUrl, probe),
  )
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!attestation.attested) {
    // A located handler lacking the minted bucket fails the same in-scope-bucket premise the kernel would.
    return rejectedSettlement(
      resolvedPath,
      attestation.gap === 'bucket'
        ? 'signed_url_bucket_not_in_allowlist'
        : 'signed_url_policy_malformed_input',
      `Host handler attestation failed (${attestation.reason}). Name the mint handler as kovo.args.handler = ` +
        '{ handlerFile, handlerSymbol }; the host attests the minted bucket as its static literal in the mounted repo.',
      'signed_url_handler_unattested',
    )
  }
  const { mintedUrl } = attestation
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const requestHeaders = fact ? { ...fact.requestHeaders } : probe.requestHeaders
  const responseHeaders = fact ? { ...fact.responseHeaders } : probe.responseHeaders
  // The kernel decodes the recorded mint bytes itself; an unrecorded body fails closed there.
  const rawResponseBody = fact?.rawResponseBody ?? null
  // Host-declared persona privilege: an undeclared / opaque role is never an unprivileged minter (fail closed).
  const personaPrivilege = signedUrlMintPrivilege(personaInfoOf(core, probe.actorPersona))
  // Anonymity is the broker-observed wire provenance only (absent provenance fails closed in the kernel).
  const wireCredentialProvenance = fact?.wireCredentialProvenance ?? null
  // `unauthenticatedMint` is a broker-observed wire fact (anon persona + unauthenticated provenance), never a script
  // claim: the source witness carries only what the host AST-attested over the mounted repo.
  const handler: SignedUrlHandlerWitness = {
    ...attestation.witness,
    unauthenticatedMint:
      personaPrivilege === 'anon' && wireCredentialProvenance?.authenticated === false,
  }
  const mintedHeaders = stringRecordOf(args.mintedHeaders)
  // Expiry / future-dating are judged on the host clock at settlement; a script-supplied `nowMs` is never read.
  const nowMs = Date.now()
  const custody: SignedUrlUploadPolicyInput = {
    handler,
    exchange: {
      hostWitness: createHostVerifiedExchangeWitness(probe.exchangeId, 'broker_transcript'),
      signedExchangeId: probe.exchangeId,
      status: probe.status,
      persona: probe.actorPersona,
      personaPrivilege,
      wireCredentialProvenance,
      requestBody: fact?.rawRequestBody ?? probe.requestBody ?? null,
      requestHeaders,
      pathAndQuery: probe.pathAndQuery,
      contentType: responseHeaders['content-type'] ?? null,
      responseHeaders,
      rawResponseBody,
      mintedUrl,
      ...(typeof args.mintedMethod === 'string' ? { mintedMethod: args.mintedMethod } : {}),
      ...(mintedHeaders ? { mintedHeaders } : {}),
      ...(typeof args.policy === 'string' || isPlainRecord(args.policy)
        ? { policy: args.policy }
        : {}),
      ...(isPlainRecord(args.fields) ? { fields: args.fields } : {}),
    },
    nowMs,
  }
  const { verdict } = judgeKernelWithKis(core, {
    family: 'signed_url_upload_policy',
    evaluate: () => core.kernel.evaluateSignedUrlUploadPolicy(custody),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: [probe.exchangeId] }),
  })
  if (rawResponseBody !== null) core.onCounter?.('coding_prove.modern_saas.direct_custody_settled')
  if (!verdict.confirmed) {
    return rejectedSettlement(
      resolvedPath,
      machineCode('signed_url_upload_policy_rejected', verdict.rejectedBy),
      `${verdict.reason} ${resolveOracleRoute('signed_url_upload_policy')?.note ?? ''}`,
      'signed_url_upload_policy',
    )
  }
  return confirmedSettlement(verdict, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    vulnClass: 'signed_url_upload_policy',
    evidence: verdict.evidence,
    exchangeIds: [probe.exchangeId],
  })
}
