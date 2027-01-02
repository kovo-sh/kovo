/**
 * Clean-twin `cryptographic_scope_replay` corpus seeds (pure read of the parity corpus, no seam pool): every TP composite
 * case of that oracle family whose transcript the terminal oracle registry still confirms, as unsigned host entries the
 * judge signs. Family CQ (`clean-twin-mutators-r305-cq-same-resource-forwarded-link-a531203f3fa8.mts`) rewrites them in
 * its scoped lane.
 */
import { signHostRecord, type HostTranscriptEntry } from '../../src/server/composite-receipt.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../../src/server/terminal-oracle-registry.ts'
import type { ImpactStep } from '../../src/server/kernel/ir/oracle-invariants-types.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import {
  CRYPTO_SCOPE_ORACLE,
  type CryptoScopeEntry,
  type CryptoScopeRound,
} from './clean-twin-mutators-r305-cq-same-resource-forwarded-link-a531203f3fa8.mts'
import { isRec, parseObject, type Rec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const CRYPTO_SCOPE_KEY = `"family": "${CRYPTO_SCOPE_ORACLE}"`
const SIGNING_KEY = 'clean-twin-crypto-scope-lane-signing-key'
const ORIGIN = 'http://127.0.0.1:4410'

export function judgeCryptoScopeRound(round: CryptoScopeRound): FuzzVerdict {
  const entries = round.entries.map(e => {
    const entry: HostTranscriptEntry = { ...e, hostSignature: '' }
    return { ...entry, hostSignature: signHostRecord(entry, SIGNING_KEY) }
  })
  const v = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    { kind: 'v8_family', family: CRYPTO_SCOPE_ORACLE, rawInput: { ...round.arms } },
    { signingKey: SIGNING_KEY },
  )
  return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.reason }
}

function entryOf(x: Rec, seq: number, personas: readonly Rec[]): CryptoScopeEntry {
  const p = personas.find(q => q.handle === x.persona)
  const path = String(x.pathAndQuery)
  return {
    exchangeId: String(x.id),
    seq,
    timestampMs: seq,
    actorPersona: p === undefined ? null : String(p.handle),
    cleanSession: true,
    origin: ORIGIN,
    step: {
      id: x.id,
      arm: x.arm,
      method: String(x.method),
      status: x.status,
      actor: {
        handle: p?.handle ?? null,
        role: p?.role ?? null,
        tenant: p?.tenant ?? null,
        auth: p?.auth ?? 'unknown',
        sameSite: null,
      },
      route: path.split('?')[0],
      pathAndQuery: path,
      requestHeaders: p === undefined ? {} : { [String(p.headerName)]: String(p.headerValue) },
      responseHeaders: x.responseHeaders,
      body: x.body,
      json: parseObject(x.body) ?? undefined,
    } as ImpactStep,
  }
}

/** The confirming TP round of one parsed corpus case (none when the case is no such composite). */
export function cryptoScopeSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || parsed.side !== 'tp' || !isRec(parsed.composite)) return []
  const claim = parsed.composite.v8OracleInput
  if (!isRec(claim) || claim.family !== CRYPTO_SCOPE_ORACLE || !isRec(claim.rawInput)) return []
  if (!Array.isArray(parsed.exchanges) || !Array.isArray(parsed.personas)) return []
  const personas = parsed.personas.filter(isRec)
  const { tamperedSignatureControl, sourceValidIssuance, replayedAcceptance } = claim.rawInput
  const input: CryptoScopeRound = {
    arms: {
      tamperedSignatureControl: String(tamperedSignatureControl),
      sourceValidIssuance: String(sourceValidIssuance),
      replayedAcceptance: String(replayedAcceptance),
    },
    entries: parsed.exchanges.filter(isRec).map((x, i) => entryOf(x, i + 1, personas)),
  }
  if (!judgeCryptoScopeRound(input).confirmed) return []
  const subject = { kind: 'oracle_input', oracle: CRYPTO_SCOPE_ORACLE, input } as const
  return [{ fixture: `tests/parity/corpus/${file}#composite`, subject }]
}
