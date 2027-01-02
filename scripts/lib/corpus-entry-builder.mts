/**
 * Corpus case -> kernel transcript entries: the one adapter from a `tests/parity/corpus/*.json` case to the entries the
 * receipt verifiers read. Every broker-attested wire fact a corpus exchange declares is forwarded, and a custody-bearing
 * exchange never regains the persona credential header the broker stripped: dropping either makes a rejecting clean twin
 * look like a header-authenticated replay. `tests/kernel-tp-invariance-fuzzer.test.ts` holds the resulting verdicts to
 * the signatures pinned by `tests/kernel-parity-pin.test.ts` (`tests/parity/pin-signatures/*.json`).
 */
import { signHostRecord, type HostTranscriptEntry } from '../../src/server/composite-receipt.ts'
import type {
  HostWireAuthCustody,
  WireCsrfBinding,
} from '../../src/server/core/ports/kernel-host-ports.ts'
import type { ImpactStep, RoleName } from '../../src/server/oracle-invariants.ts'
import type { ReceiptTranscriptEntry } from '../../src/server/proof-receipt.ts'

export const REPLAY_ORIGIN = 'http://127.0.0.1:4410'
export const BASE_TS = 1_700_000_000_000

export interface CorpusPersona {
  handle: string
  roleLabel: string
  role: RoleName
  tenant: string
  auth: string
  headerName: string
  headerValue: string
}
export interface CorpusExchange {
  id: string
  arm: 'control' | 'probe' | 'setup' | 'cleanup'
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  mediaType?: string
  responseHeaders: Record<string, string>
  body?: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
  originOverride?: string
  actorRoleLabel?: string
  startedAtOffsetMs?: number
  endedAtOffsetMs?: number
  /** Run-wide host order of the exchange (`HydratableEntry.runSentOrder`), signed onto the composite entry. */
  runSentOrder?: number
  runDoneOrder?: number
  emittedCapabilities?: string[]
  consumedCapabilities?: string[]
  cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
  replayAttempt?: HostTranscriptEntry['replayAttempt']
  wireCredentialProvenance?: ReceiptTranscriptEntry['wireCredentialProvenance']
  /** Broker custody the prove host seals on this exchange; its persona credential header is then scrubbed (C104a). */
  wireAuthCustody?: HostWireAuthCustody
  /** The broker CSRF binder's sealed pre-redaction wire binding (names only), as the host fact log projects it. */
  csrfWireBinding?: WireCsrfBinding
  /** Host attestation of the binary / ZIP upload bytes this exchange sent. */
  binaryUploadCanariesCarried?: ReceiptTranscriptEntry['binaryUploadCanariesCarried']
  /** Request values the host recorded injecting (sha256 hex; a consumed capability's minted value). */
  injectedRequestDigests?: string[]
  /**
   * The host-stamped persona: `null` is a persona-less send whose principal the host tracks only through the capability
   * it consumed (the live `actorPersona` of a capability-derived probe); absent = the persona or capability-ref fold.
   */
  actorPersona?: null
  hostSeq?: number
}
/** The part of a corpus case the entry builders read. */
interface CorpusTranscript {
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
}

const parseJson = (b: string | undefined): unknown => {
  if (b === undefined) return undefined
  try {
    return JSON.parse(b) as unknown
  } catch {
    return undefined // a non-JSON wire body carries no `json` plane (same as the parity pin)
  }
}

function impactStep(
  ex: CorpusExchange,
  p: CorpusPersona | undefined,
  capActor: string | null,
): ImpactStep {
  const json = parseJson(ex.body)
  return {
    id: ex.id,
    arm: ex.arm,
    method: ex.method,
    route: ex.pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    actor: {
      handle: p?.handle ?? capActor,
      role: p?.role ?? null,
      tenant: p?.tenant ?? null,
      auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as ImpactStep['actor']['auth'],
      sameSite: null,
    },
    ...(json !== undefined ? { json } : {}),
    body: ex.body,
    ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
    requestHeaders: {
      // A custody-bearing hop records the caller's own headers: the broker-injected persona credential is stripped.
      ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}),
      ...(ex.requestHeaders ?? {}),
    },
    responseHeaders: ex.responseHeaders,
  }
}

/** The broker-attested wire facts of an exchange: every entry kind forwards exactly this set. */
type BrokerWireFacts = Pick<
  CorpusExchange,
  'wireCredentialProvenance' | 'wireAuthCustody' | 'csrfWireBinding' | 'binaryUploadCanariesCarried'
>
function brokerWireFacts(ex: CorpusExchange): BrokerWireFacts {
  return {
    ...(ex.wireCredentialProvenance
      ? { wireCredentialProvenance: ex.wireCredentialProvenance }
      : {}),
    ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
    ...(ex.csrfWireBinding ? { csrfWireBinding: ex.csrfWireBinding } : {}),
    ...(ex.binaryUploadCanariesCarried
      ? { binaryUploadCanariesCarried: ex.binaryUploadCanariesCarried }
      : {}),
  }
}

/** Host-signed transcript entries of a composite case. */
export function compositeEntries(
  c: CorpusTranscript,
  hostClocks: boolean,
  capHandle: string | null,
  signingKey: string,
): HostTranscriptEntry[] {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  let ts = BASE_TS
  return c.exchanges.map((ex, i) => {
    ts = hostClocks ? BASE_TS + (ex.startedAtOffsetMs ?? 0) : ts + 250
    const clock = hostClocks ? { startedAt: ts, endedAt: BASE_TS + (ex.endedAtOffsetMs ?? 0) } : {}
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const emitted =
      ex.emittedCapabilities ?? (capHandle && ex.id === 'hop1_ex' ? [capHandle] : undefined)
    const consumed =
      ex.consumedCapabilities ?? (capHandle && ex.id === 'hop2_prb' ? [capHandle] : undefined)
    const capActor = !p && consumed?.length ? consumed[0]! : null
    const base: HostTranscriptEntry = {
      exchangeId: ex.id,
      step: impactStep(ex, p, capActor),
      seq: i + 1,
      origin: ex.originOverride ?? REPLAY_ORIGIN,
      timestampMs: ts,
      actorPersona: ex.actorPersona === null ? null : (p?.handle ?? capActor),
      actorRoleLabel:
        ex.actorRoleLabel !== undefined ? ex.actorRoleLabel || null : (p?.roleLabel ?? null),
      cleanSession: true,
      ...(emitted?.length ? { emittedCapabilities: emitted } : {}),
      ...(consumed?.length ? { consumedCapabilities: consumed } : {}),
      ...(ex.cryptoAttestations ? { cryptoAttestations: ex.cryptoAttestations } : {}),
      ...(ex.replayAttempt ? { replayAttempt: ex.replayAttempt } : {}),
      ...brokerWireFacts(ex),
      ...(ex.injectedRequestDigests?.length
        ? { injectedRequestDigests: ex.injectedRequestDigests }
        : {}),
      ...clock,
      ...(ex.runSentOrder !== undefined ? { runSentOrder: ex.runSentOrder } : {}),
      ...(ex.runDoneOrder !== undefined ? { runDoneOrder: ex.runDoneOrder } : {}),
    }
    return { ...base, hostSignature: signHostRecord(base, signingKey) }
  })
}

/** Transcript entries of a proof-receipt case. */
export function proofReceiptEntries(
  c: CorpusTranscript,
): (ReceiptTranscriptEntry & BrokerWireFacts)[] {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  return c.exchanges.map((ex, idx) => ({
    exchangeId: ex.id,
    seq: ex.hostSeq ?? idx + 1,
    origin: ex.originOverride ?? REPLAY_ORIGIN,
    timestampMs: BASE_TS + idx * 100,
    ...brokerWireFacts(ex),
    step: impactStep(ex, ex.persona ? byHandle.get(ex.persona) : undefined, null),
  }))
}
