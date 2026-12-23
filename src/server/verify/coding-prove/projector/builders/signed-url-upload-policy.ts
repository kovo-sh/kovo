/**
 * `signed_url_upload_policy` custody builder (`layer: verify`, synchronous, zero sends): the round's recorded 2xx `role:'probe'` mint plus the
 * host's white-box attestation of the named mint handler (over the run's mounted repo) -> the untouched kernel
 * `evaluateSignedUrlUploadPolicy`. Persona privilege is host-declared and anonymity is the broker-observed wire
 * provenance; an unattested handler or an unrecorded probe fails closed before the kernel.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import {
  createHostVerifiedExchangeWitness,
  type BoundKernel,
  type SignedUrlUploadPolicyInput,
} from '../../../../kernel/index.ts'
import type { SignedUrlHandlerWitness } from '../../../../kernel/oracles/signed-url-upload-policy.ts'
import {
  attestSignedUrlHandler,
  mintedStorageBucketOf,
} from '../../../inline/signed-url-handler-witness.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { effectiveProveArgs } from '../../prove-explicit-bindings.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import {
  firstRoleArm,
  oracleModeContractsOf,
  resolveOracleRoute,
} from '../../prove-oracle-routing.ts'
import { personaInfoOf } from '../../prove-persona-info.ts'
import { signedUrlMintPrivilege } from '../../prove-persona-privilege.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { settleThroughProjector, type LiveCustody } from '../live-settlement.ts'

type SignedUrlCustody = LiveCustody<
  SignedUrlUploadPolicyInput,
  ReturnType<BoundKernel['evaluateSignedUrlUploadPolicy']>
>

export const settle: ProjectorSettle = settleThroughProjector('signed_url_upload_policy', custodyOf)

const rejected = (result: RoundExecutionResult): SignedUrlCustody => ({ kind: 'rejected', result })

const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function firstHttpsUrlLeaf(node: unknown, depth = 0): string | null {
  if (depth > 6 || node == null) return null
  if (typeof node === 'string') return node.trim().startsWith('https://') ? node.trim() : null
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = firstHttpsUrlLeaf(item, depth + 1)
      if (hit) return hit
    }
    return null
  }
  if (typeof node === 'object') {
    for (const val of Object.values(node as Record<string, unknown>)) {
      const hit = firstHttpsUrlLeaf(val, depth + 1)
      if (hit) return hit
    }
  }
  return null
}

/**
 * The script names only WHICH handler (`kovo.args.handler` = `{ handlerFile, handlerSymbol }`); the host derives the
 * minted bucket from the wire URL (the kernel's own parse) and attests it as a static literal of that handler over the
 * run's mounted repo. No mounted repo or a failed attestation yields no witness: the settlement fails closed.
 */
function attestSignedUrlHandlerOf(core: ProveHostCore, raw: unknown, mintedUrl: string) {
  const gap = (reason: string) => ({ attested: false, gap: 'custody', reason }) as const
  if (core.sourceRepo.kind !== 'mounted') return gap(`no_source_repo:${core.sourceRepo.reason}`)
  if (!isPlainRecord(raw) || typeof raw.handlerFile !== 'string') return gap('handler_ref_missing')
  const minted = mintedStorageBucketOf(mintedUrl)
  if (minted.kind === 'underivable') return gap(minted.reason)
  const ref = `${raw.handlerFile}#${typeof raw.handlerSymbol === 'string' ? raw.handlerSymbol : ''}`
  return attestSignedUrlHandler(core.sourceRepo.repoRoot, ref, minted.bucket)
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

/** The kernel input over the white-box handler + recorded 2xx mint, and the relay of its verdict. */
function custodyOf({ core, state, input }: ProjectorSettlementContext): SignedUrlCustody {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const probe = firstRoleArm(
    state.exchanges,
    oracleModeContractsOf(input.oracle, input.mode),
    'probe',
  )
  if (!probe) {
    return rejected(
      withRejectFacts(
        rejectedSettlement(
          pathTemplate,
          'missing_probe_exchange',
          'Send the upload-URL mint request as the kovo.diff probe arm (or kovo.bind({ probe: res })).',
          'signed_url_upload_policy',
        ),
        roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', { probe }),
      ),
    )
  }
  if (core.evidence.kind === 'recorded' && !core.evidence.recordedIds.has(probe.exchangeId)) {
    return rejected(
      rejectedSettlement(
        normalizePathTemplate(probe.path),
        'evidence_not_in_fact_log',
        'The signed-URL mint probe must be recorded in the host fact log.',
        'evidence_not_in_fact_log',
      ),
    )
  }
  const args = effectiveProveArgs(state.bindings)
  const mintedUrl =
    typeof args.mintedUrl === 'string'
      ? args.mintedUrl
      : (firstHttpsUrlLeaf(probe.responseJson) ?? '')
  const attestation = attestSignedUrlHandlerOf(core, args['handler'], mintedUrl)
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!attestation.attested) {
    // A located handler lacking the minted bucket fails the same in-scope-bucket premise the kernel would.
    return rejected(
      rejectedSettlement(
        resolvedPath,
        attestation.gap === 'bucket'
          ? 'signed_url_bucket_not_in_allowlist'
          : 'signed_url_policy_malformed_input',
        `Host handler attestation failed (${attestation.reason}). Name the mint handler as kovo.args.handler = ` +
          '{ handlerFile, handlerSymbol }; the host attests the minted bucket as its static literal in the mounted repo.',
        'signed_url_handler_unattested',
      ),
    )
  }
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const requestHeaders = fact ? { ...fact.requestHeaders } : probe.requestHeaders
  const responseHeaders = fact ? { ...fact.responseHeaders } : probe.responseHeaders
  const responseJson = isPlainRecord(probe.responseJson) ? probe.responseJson : {}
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
      responseJson,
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
  return {
    kind: 'sealed',
    custody,
    relay: verdict => {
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
    },
  }
}
