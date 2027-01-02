/**
 * ExchangeRecorder — the ONE canonical `broker_exchanges` row shape (layer `verify`).
 *
 * Every live broker hop (v9 agentic transport, `run_experiment` / `verify_claim` arms, the `--no-llm` matrix sweep,
 * orchestration broker callbacks) and every kernel replay-transcript exchange cited by a confirmed receipt persists
 * through `recordWireExchange`, so the row always carries the same normalized fields: requested-persona fallback,
 * the C10 alias-invariant `credentialFingerprint` (broker `principalCredentialFingerprint`), copied headers,
 * finite status / latency, pre-scrub `secretMatches`, write-time body + header redaction (`Store.recordExchange`), and
 * the byte-exact binary response body the broker preserved (`rawResponseBodyBase64`, so an archived ZIP / XLSX / PDF still
 * parses), whether the response was kept whole (`extent`, from the broker's required `bodyTruncated`), and the broker's
 * redacted request-body projection (`reqBody`) persisted as the row's `reqBodyArtifactId` blob.
 * Storage stamps every row with the store-global monotonic `wireSeq`; hops that attest C47 multi-worker attribution
 * (`workerId`, `authGeneration`, `leaseMode`, `lockWaitMs`, `originMutationEpoch`) and the state universe the hop ran
 * against (`forkId`: a lab fork, or the live target) pass it through `attribution`; a broker exchange's
 * `originQuiesce` stamp (lease mode, mutation epoch, barrier wait) is folded in automatically.
 */
import {
  capturedBodyText,
  projectResponseBodyCustody,
  readCompleteBrokerBody,
} from '../boundary/transport/broker-response-custody.ts'
import type { BrokerExchangeResult } from '../boundary/transport/broker-types.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { assertNever } from '../../shared/run-status.ts'
import { sentHeaderFields } from '../core/http/header-planes.ts'
import type { CapturedResponseExtent } from '../core/http/sealed-stored-body.ts'
import type { Run, Store, StorePart } from '../store.ts'

/** A wire exchange as the broker returned it, or a host replay-transcript row projected onto the same fields. */
export type WireExchange = Pick<
  BrokerExchangeResult,
  'origin' | 'method' | 'pathAndQuery' | 'status' | 'body' | 'bodyTruncated'
> &
  Partial<
    Pick<
      BrokerExchangeResult,
      | 'finalOrigin'
      | 'redirectOrigins'
      | 'personaHandle'
      | 'mediaType'
      | 'reqHeaders'
      | 'respHeaders'
      | 'durationMs'
      | 'secretMatches'
      | 'principalCredentialFingerprint'
      | 'originQuiesce'
      | 'reqBody'
      | 'rawResponseBodyBase64'
    >
  >

interface RecordWireExchangeInput {
  readonly run: Pick<Run, 'id' | 'scopeRevision'>
  readonly assignmentId: string
  readonly exchange: WireExchange
  readonly secrets: readonly NamedSecret[]
  /** Principal the caller asked the broker to act as; attributed only when the broker reported no persona. */
  readonly requestedPersona?: string | null
  /** Attested worker / auth-generation / probe-lease / fork attribution of the hop (persisted beside the run `wireSeq`). */
  readonly attribution?: Parameters<Store['recordExchange']>[0]['attribution']
}

/** What of the response body the row keeps: its text, a binary one's bytes (`null`: none), and whether that is all of it. */
interface KeptResponse {
  readonly body: string
  readonly binaryBody: Uint8Array | null
  readonly extent: CapturedResponseExtent
}

/**
 * The preserved or secret-masked bytes of a binary response body, or its text. The recorder may hold more run secrets than
 * the broker did, so the bytes pass the one binary custody check again under them: a further hit is masked in place, and
 * bytes it cannot mask (an archive) are archived as the redacted text instead. That text is a lossy decoding, so it is
 * `cut`, as the broker's own is.
 */
function keptResponseOf(ex: WireExchange, secrets: readonly NamedSecret[]): KeptResponse {
  const captured = readCompleteBrokerBody(ex)
  const body = capturedBodyText(captured)
  const extent = captured.kind === 'complete' ? 'whole' : 'cut'
  if (ex.rawResponseBodyBase64 === undefined) return { body, binaryBody: null, extent }
  const bytes = Buffer.from(ex.rawResponseBodyBase64, 'base64')
  const rawBody = bytes.toString('utf8')
  const custody = projectResponseBodyCustody(bytes, {
    rawBody,
    safeBody: redact(rawBody, secrets),
    effectiveSecrets: secrets,
    canaries: [],
    clipped: false, // the broker already masked a secret its ceiling cut
  })
  switch (custody.outcome) {
    case 'preserved':
    case 'masked':
      return { body, binaryBody: Buffer.from(custody.rawResponseBodyBase64, 'base64'), extent }
    case 'utf8':
      return { body, binaryBody: null, extent }
    case 'secret_scrubbed':
      return { body, binaryBody: null, extent: 'cut' }
    default:
      return assertNever(custody)
  }
}

/** Persist one wire exchange under the canonical row shape and return its host exchange id. */
export function recordWireExchange(
  storage: StorePart<'recordExchange'>,
  input: RecordWireExchangeInput,
): { readonly id: string } {
  const ex = input.exchange
  const status = Number.isFinite(ex.status) ? ex.status : 0
  const durationMs = Number.isFinite(ex.durationMs)
    ? Math.max(0, Math.round(ex.durationMs ?? 0))
    : 0
  const { body, binaryBody, extent } = keptResponseOf(ex, input.secrets)
  const saved = storage.recordExchange({
    runId: input.run.id,
    assignmentId: input.assignmentId,
    scopeRevision: input.run.scopeRevision,
    origin: ex.origin,
    finalOrigin: ex.finalOrigin ?? ex.origin,
    redirectOrigins: [...(ex.redirectOrigins ?? [])],
    method: ex.method.toUpperCase(),
    pathAndQuery: ex.pathAndQuery,
    personaHandle: ex.personaHandle ?? input.requestedPersona ?? null,
    status,
    mediaType: ex.mediaType ?? '',
    reqHeaders: ex.reqHeaders ? sentHeaderFields(ex.reqHeaders) : {},
    respHeaders: { ...ex.respHeaders },
    body,
    extent,
    ...(binaryBody === null ? {} : { binaryBody }),
    durationMs,
    // C10 principal-disjointness: alias-invariant (the persona-salted `credentialFingerprint` stays on custody meta).
    credentialFingerprint: ex.principalCredentialFingerprint ?? null,
    ...(ex.secretMatches ? { secretMatches: ex.secretMatches } : {}),
    // Redacted request-body projection -> `req_body_artifact_id` (evidence only; never a confirmation-kernel input).
    reqBody: ex.reqBody ?? null,
    // The broker's origin quiesce stamp is attested hop attribution; caller-attested fields (worker, auth gen) win.
    ...(input.attribution || ex.originQuiesce
      ? { attribution: { ...ex.originQuiesce, ...input.attribution } }
      : {}),
    secrets: input.secrets,
  })
  return { id: saved.id }
}
