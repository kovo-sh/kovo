/**
 * One prove round's mutable state (`layer: verify`): mint ledgers, recorded exchanges, deferred cleanups,
 * and the pure helpers that read it (custody mints, secret blanking / scrubbing, round results).
 */
import type { ProofScriptErrorClass, ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type { HostMintedBooleanPair } from '../../kernel/support/boolean-pair.ts'
import type {
  HostMintedBooleanPairChallenge,
  HostMintedExpressionChallenge,
  HostMintedOracle,
} from '../../proof-receipt.ts'
import type { ExternalStaticTraversalWitness } from '../../boundary/external/index.ts'
import type { ProveCustodyMint } from './prove-exchange-custody.ts'
import type { ProveRoundBindings } from './prove-explicit-bindings.ts'
import type { ProveMintKind as CatalogProveMintKind } from './prove-dialects-catalog.ts'
import type { ProveCanaryMint } from './prove-tenant-choreography.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { ProveOobMint } from './prove-host-ports.ts'
import { machineCode } from './prove-terminal-evidence.ts'
import type { ProveConsoleBuffer } from './prove-console.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { ExploreStateError } from './prove-explore.ts'
import { ProveSandboxApiMisuseError, type ProveScriptNote } from './prove-sandbox-api.ts'
import type { BooleanOperandsMintRecord } from './prove-byte-parity.ts'
import { ProveWsRequestError } from './prove-ws-external.ts'

export type ProveMintKind = CatalogProveMintKind | 'booleanOperands'

interface MintEntry {
  readonly handle: string
  readonly kind:
    | ProveMintKind
    | 'mathBenign'
    | 'booleanBase'
    | 'booleanTrue'
    | 'booleanFalse'
    | 'booleanOperandA'
    | 'booleanOperandEqual'
    | 'booleanOperandUnequal'
  readonly plaintext: string
}

export interface MathMintRecord {
  readonly id: string
  readonly exprHandle: string
  readonly benignHandle: string
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
  readonly benignLiteral: string
  readonly openDelim: string
  readonly closeDelim: string
  readonly challenge: HostMintedExpressionChallenge
}

export interface BooleanMintRecord {
  readonly challengeId: string
  readonly baseHandle: string
  readonly trueHandle: string
  readonly falseHandle: string
  readonly pair: HostMintedBooleanPair
  readonly challenge: HostMintedBooleanPairChallenge
}

export interface RoundState {
  /** `0` = explore round: isolated ephemeral mint oracle, zero custody stamps, per-hop route-family leases. */
  readonly round: 0 | 1 | 2
  readonly explore: boolean
  /** Proof rounds: the process host oracle `verifyFinding` checks; explore: a private, unverifiable instance. */
  readonly oracle: HostMintedOracle
  readonly mints: Map<string, MintEntry>
  readonly canaries: ProveCanaryMint[]
  readonly mathChallenges: MathMintRecord[]
  readonly booleanPairs: BooleanMintRecord[]
  readonly booleanOperands: BooleanOperandsMintRecord[]
  readonly exchanges: RecordedRoundExchange[]
  readonly deferred: Array<() => unknown>
  readonly traversals: ExternalStaticTraversalWitness[]
  /** Real broker OOB canaries minted this proof round (explore rounds mint none). */
  readonly oobMints: ProveOobMint[]
  seq: number
  /** Script signal: aborted on timeout or when the script phase ends; NEVER re-armed (host phases own theirs). */
  readonly signal: AbortSignal
  /** `kovo.note` diagnostics, surfaced on non-confirmed verdicts. */
  readonly notes: Map<string, ProveScriptNote>
  /** Buffered, bounded sandbox `console.*` output (never host stdout / stderr). */
  readonly console: ProveConsoleBuffer
  /** Round-isolated transport jar key: a round's `Set-Cookie` rides only that round's later sends. */
  readonly session: string
  /** `kovo.bind` / `kovo.adopt` explicit settlement bindings (round-scoped). */
  readonly bindings: ProveRoundBindings
}

export interface RoundExecutionResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly errorClass?: ProofScriptErrorClass | undefined
  readonly hint?: string | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
  readonly errorLine?: number | undefined
}

/** Structured reason of a typed host error raised inside a round (`undefined` for plain script errors). */
export function hostReasonCodeOf(err: unknown): string | undefined {
  if (err instanceof ProveHttpTransportError || err instanceof ProveSandboxApiMisuseError) {
    return err.reasonCode
  }
  if (err instanceof ProveWsRequestError) return `ws_${err.code}`
  if (err instanceof ExploreStateError) return err.reasonCode
  return undefined
}

const BOOLEAN_ARM_OF = {
  booleanBase: 'baseline',
  booleanTrue: 'true',
  booleanFalse: 'false',
} as const

/** The custody-bearing host mints (boolean arms, arithmetic challenges) a dispatched request carries. */
export function custodyMintsOf(
  state: RoundState,
  handles: ReadonlySet<string>,
): ProveCustodyMint[] {
  const out: ProveCustodyMint[] = []
  for (const handle of handles) {
    const kind = state.mints.get(handle)?.kind
    if (kind === 'mathChallenge') {
      const mc = state.mathChallenges.find(m => m.exprHandle === handle)
      if (mc) out.push({ kind: 'expression', challenge: mc.challenge })
    } else if (kind === 'booleanBase' || kind === 'booleanTrue' || kind === 'booleanFalse') {
      const bp = state.booleanPairs.find(b =>
        [b.baseHandle, b.trueHandle, b.falseHandle].includes(handle),
      )
      if (bp) out.push({ kind: 'boolean', arm: BOOLEAN_ARM_OF[kind], challenge: bp.challenge })
    }
  }
  return out
}

/** `body` with every host-minted plaintext (canaries, arms, challenges) replaced by an empty string. */
export function blankMintedSecrets(
  body: string | undefined,
  state: RoundState,
  keep?: string,
): string | undefined {
  if (body === undefined) return undefined
  const secrets = [...state.mints.values()]
    .map(m => m.plaintext)
    .filter(p => p.length >= 4 && p !== keep)
  return secrets.reduce((out, secret) => out.split(secret).join(''), body)
}

export function scrubMintedSecretsFromBody(body: unknown, state: RoundState): string {
  if (typeof body !== 'string') return ''
  let out = body
  for (const entry of state.mints.values()) {
    if (entry.plaintext.length >= 4 && out.includes(entry.plaintext)) {
      out = out.split(entry.plaintext).join(entry.handle)
    }
  }
  for (const mc of state.mathChallenges) {
    if (mc.expected.length >= 4 && out.includes(mc.expected)) {
      out = out.split(mc.expected).join(`[MINT_RESULT:${mc.id}]`)
    }
    if (out.includes(mc.expr)) {
      out = out.split(mc.expr).join(mc.exprHandle)
    }
  }
  return out
}

/** A tenancy kernel verdict as a round result (rejections carry the kernel's machine code + reason). */
export function tenancyVerdictResult(
  verdict: ReturnType<BoundKernel['evaluateTenancyCanary']>,
  probePath: string,
  exchanges: readonly RecordedRoundExchange[],
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(probePath)
  if (!verdict.confirmed) {
    const code = machineCode('tenancy_canary_rejected', verdict.rejectedBy)
    return {
      confirmed: false,
      pathTemplate,
      failedStage: code,
      reasonCode: code,
      hint: verdict.reason,
    }
  }
  return {
    confirmed: verdict.confirmed,
    pathTemplate,
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    receipt: {
      oracle: verdict.oracleId,
      mode: verdict.mode,
      operationKey: verdict.operationKey,
      evidence: verdict.evidence,
      exchangeIds: exchanges.map(e => e.exchangeId),
    },
  }
}

export function inferPathTemplate(
  input: ProofScriptInput,
  exchanges: readonly RecordedRoundExchange[],
): string | undefined {
  const raw =
    input.targetPath ??
    exchanges.find(e => e.roleTag === 'probe')?.path ??
    exchanges[exchanges.length - 1]?.path
  return raw ? normalizePathTemplate(raw) : undefined
}
