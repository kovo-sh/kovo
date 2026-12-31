/**
 * LKD W1a: a wire-only `auth_bypass` parity-corpus case, replayed on the causal adapter that settles the route
 * (`auth-bypass-causal-adapter.ts`) over its own recorded exchanges. An FP takes this route only when its recorded
 * `-tp` / `-twin-tp` twin, or the TP it names, confirms on the same adapter; any other case keeps its receipt replay.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { stepRequestBody } from '../../src/server/core/receipts/recorded-request-body.ts'
import {
  settleAuthBypassLedger,
  type AuthBypassCausalVerdict,
} from '../../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { AuthBypassMintedReachWitness } from '../../src/server/kernel/causal/adapters/auth-bypass-minted-reach.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { KernelHandleUniverse } from '../../src/server/kernel/primitives/obligation-types.ts'
import type { PinCaseVerdict } from './parity-universal-impact-pin.ts'

export interface AuthBypassPinCase {
  readonly id: string
  readonly side: string
  /** The id of the TP this FP is told from, when that case is not its `-tp` / `-twin-tp` namesake. */
  readonly recordedTwin?: string
  readonly personas: readonly {
    readonly handle: string
    readonly tenant?: string | null
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly proofReceipt?: { readonly vulnClass?: string }
  /** The host's word on a token the probe minted. No receipt records one, so such a case is always judged here. */
  readonly mintedReach?: readonly AuthBypassMintedReachWitness[]
  readonly exchanges: readonly {
    readonly id: string
    readonly arm: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona?: string | null
    readonly status: number | null
    readonly body: string
    readonly hostSeq?: number
    readonly originOverride?: string
    /** The universe the host attests the exchange reached (absent: `unattested`). */
    readonly stateUniverse?: KernelHandleUniverse
    /** The exchange is the rest of the run, uncited by the round. */
    readonly outsideRound?: true
    readonly requestJson?: unknown
    readonly wireAuthCustody?: RawFactExchangeInput['wireAuthCustody']
    readonly requestHeaders?: Record<string, string>
    readonly responseHeaders: Record<string, string>
  }[]
}

/** A hop's place as the prove host stamps it: the recorded hops ran one after the other. */
const hostPlace = (seq: number) => ({ seq, sentOrder: seq * 2, doneOrder: seq * 2 + 1 })

/** The adapter's verdict on a case's recorded exchanges. */
export function judgeRecordedAuthBypass(
  c: AuthBypassPinCase,
  origin: string,
): AuthBypassCausalVerdict {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const idsOf = (arm: string) => c.exchanges.filter(e => e.arm === arm).map(e => e.id)
  const isPrior = new Set(c.exchanges.filter(e => e.outsideRound).map(e => e.id))
  const facts = c.exchanges.map((e, i) => {
    const p = e.persona ? byHandle.get(e.persona) : undefined
    return {
      exchangeId: e.id,
      ...hostPlace(e.hostSeq ?? i + 1),
      origin: e.originOverride ?? origin,
      method: e.method,
      pathAndQuery: e.pathAndQuery,
      status: e.status,
      actorPersona: p?.handle ?? 'anonymous',
      tenant: p?.tenant ?? null,
      attestedAuthHeaders: p ? [p.headerName.toLowerCase()] : null,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      // The wire text the record renders to losslessly; a lossy record stays pre-parsed, which the seal never reads.
      requestBody: stepRequestBody({ step: { requestJson: e.requestJson } }),
      requestJson: e.requestJson,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(e.wireAuthCustody ? { wireAuthCustody: e.wireAuthCustody } : {}),
    }
  })
  const priorRun = facts.filter(f => isPrior.has(f.exchangeId))
  return settleAuthBypassLedger({
    targetOrigin: origin,
    priorRun,
    keptAnswers: new Map(priorRun.map(f => [f.exchangeId, f.responseBody])),
    keptRequests: new Map(
      priorRun.flatMap(f => (f.requestBody === null ? [] : [[f.exchangeId, f.requestBody]])),
    ),
    universes: new Map(c.exchanges.map(e => [e.id, e.stateUniverse ?? { kind: 'unattested' }])),
    canaries: [],
    mintedReach: c.mintedReach ?? [],
    controls: idsOf('control'),
    probes: idsOf('probe'),
    ledger: facts.filter(f => !isPrior.has(f.exchangeId)),
  })
}

function twinOf(
  { id, recordedTwin }: AuthBypassPinCase,
  corpusDir: string,
): AuthBypassPinCase | null {
  if (!id.endsWith('-fp')) return null
  const stem = id.slice(0, -'-fp'.length)
  const file = (recordedTwin === undefined ? [`${stem}-tp`, `${stem}-twin-tp`] : [recordedTwin])
    .map(twin => join(corpusDir, `${twin}.json`))
    .find(path => existsSync(path))
  return file === undefined ? null : (JSON.parse(readFileSync(file, 'utf8')) as AuthBypassPinCase)
}

/** The case's verdict on the adapter, when it still tells the FP from its recorded twin; else `null`. */
export function authBypassPinVerdict(
  c: AuthBypassPinCase,
  origin: string,
  corpusDir: string,
): PinCaseVerdict | null {
  if (c.side !== 'fp' || c.proofReceipt?.vulnClass !== 'auth_bypass') return null
  const v = judgeRecordedAuthBypass(c, origin)
  if (c.mintedReach === undefined) {
    const twin = twinOf(c, corpusDir)
    if (twin === null || !judgeRecordedAuthBypass(twin, origin).confirmed || v.confirmed)
      return null
  }
  if (v.confirmed) return { confirmed: true, reason: 'auth_bypass', signature: 'confirmed' }
  return {
    confirmed: false,
    reason: v.reason,
    signature: `auth_bypass_causal/${v.rejectedBy}`,
  }
}
