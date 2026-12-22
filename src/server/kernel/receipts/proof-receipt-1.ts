import { randomBytes, randomInt, randomUUID } from 'node:crypto'
import { z } from 'zod'
import {
  NonceLedger,
  hashNoncePayload,
  stampMatchesChallengeId,
  type NonceBinding,
  type NonceStamp,
} from '../../nonce-ledger.ts'
import {
  buildBooleanPairChallengeBase,
  verifyHostBooleanPairShape,
} from '../../proof-kernel/boolean-differential.ts'
import type {
  BooleanPairArm,
  BooleanPairStyle,
  HostMintedBooleanPairChallengeBase,
  HostStampedBooleanPairBase,
  SqlBooleanBreakout,
} from '../ir/proof-receipt-types.ts'
import { kernelOriginSchema } from '../support/conversion-guards.ts'

export const receiptIdSchema = z.string().trim().min(1).max(128)

export const proofReceiptSchema = z.object({
  /** Machine-readable class (bola, ssrf, xxe, blind_sqli, xss_stored, ...). */
  vulnClass: z.string().trim().min(1).max(64),
  target: z.object({
    origin: kernelOriginSchema,
    method: z
      .string()
      .trim()
      .regex(/^[A-Z]{1,10}$/)
      .optional(),
    pathAndQuery: z.string().trim().min(1).max(4096).optional(),
    param: z.string().trim().min(1).max(128).optional(),
  }),
  exchangeIds: z.array(receiptIdSchema).max(32).default([]),
  oobEventIds: z.array(receiptIdSchema).max(16).default([]),
  browserTraceIds: z.array(receiptIdSchema).max(16).default([]),
  claimedDelta: z.string().trim().min(1).max(1200),
  /** Declared impact-oracle events, checked against the known set (never evidence by itself). */
  oracleEvents: z.array(z.string().trim().min(1).max(48)).max(8).optional(),
  requiredRole: z.enum(['viewer', 'member', 'admin', 'owner']).optional(),
  resourceTenant: z.string().trim().min(1).max(64).optional(),
  expectControlDenied: z.boolean().optional(),
  /** Non-secret credential value shapes asserted by the proof (re-tested against the bodies). */
  proofPatterns: z.array(z.string().trim().min(4).max(200)).max(4).optional(),
  /** When the injected value reached the target; a callback before this is not causal. */
  injectedAtMs: z.number().int().nonnegative().optional(),
  /** Optional conserved-balance hints for `conserved_balance` receipts (always verified against host JSON). */
  conservedBalance: z
    .object({
      balanceField: z.string().trim().min(1).max(64).optional(),
      capField: z.string().trim().min(1).max(64).optional(),
      unitDebit: z.number().positive().optional(),
    })
    .optional(),
})
export type ProofReceipt = z.output<typeof proofReceiptSchema>

export type ExpressionConstructFamily = 'ssti' | 'cmdi' | 'sqli' | 'expression'

export interface HostMintedExpressionChallenge {
  readonly challengeId: string
  readonly family: ExpressionConstructFamily
  readonly operandA: number
  readonly operandB: number
  readonly operator: '*' | '+'
  readonly expectedOutput: string
  readonly expressionSyntax: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export type TimingConstructFamily = 'sqli' | 'nosqli' | 'cmdi' | 'timing'

export interface HostMintedTimingChallenge {
  readonly challengeId: string
  readonly family: TimingConstructFamily
  readonly delayMs: number
  readonly controlDelayMs: 0
  readonly delayToken: string
  readonly controlToken: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export interface HostMintedRedirectCanary {
  readonly canaryId: string
  readonly host: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export type { BooleanPairArm, BooleanPairStyle }

export interface HostMintedBooleanPairChallenge extends HostMintedBooleanPairChallengeBase {
  readonly nonceStamp?: NonceStamp
}

/**
 * R4-C-1: Per-exchange host-stamped boolean-pair binding.
 * Stamped by the host on baseline/true/false exchanges at send time so `verifyReceipt()`
 * enforces host-minted equal-length, same-character-multiset predicate pairs and rejects
 * worker-chosen boolean triangles on both `boolean` and `status_differential` rules.
 */
export interface HostStampedBooleanPair extends HostStampedBooleanPairBase {
  readonly nonceStamp?: NonceStamp
}

const expressionPayloadDigest = (c: Omit<HostMintedExpressionChallenge, 'nonceStamp'>) =>
  hashNoncePayload({
    challengeId: c.challengeId,
    family: c.family,
    operandA: c.operandA,
    operandB: c.operandB,
    operator: c.operator,
    expectedOutput: c.expectedOutput,
    expressionSyntax: c.expressionSyntax,
    mintedAtMs: c.mintedAtMs,
  })
const timingPayloadDigest = (c: Omit<HostMintedTimingChallenge, 'nonceStamp'>) =>
  hashNoncePayload({
    challengeId: c.challengeId,
    family: c.family,
    delayMs: c.delayMs,
    controlDelayMs: c.controlDelayMs,
    delayToken: c.delayToken,
    controlToken: c.controlToken,
    mintedAtMs: c.mintedAtMs,
  })
const redirectPayloadDigest = (c: Omit<HostMintedRedirectCanary, 'nonceStamp'>) =>
  hashNoncePayload({ canaryId: c.canaryId, host: c.host, mintedAtMs: c.mintedAtMs })
const booleanPairPayloadDigest = (c: Omit<HostMintedBooleanPairChallenge, 'nonceStamp'>) =>
  hashNoncePayload({
    challengeId: c.challengeId,
    baseValue: c.baseValue,
    style: c.style,
    ...(c.sqlBreakout !== undefined ? { sqlBreakout: c.sqlBreakout } : {}),
    ...(c.param !== undefined ? { param: c.param } : {}),
    trueSuffix: c.trueSuffix,
    falseSuffix: c.falseSuffix,
    trueValue: c.trueValue,
    falseValue: c.falseValue,
    mintedAtMs: c.mintedAtMs,
  })

/** Host expression operand draw `[min, end)`: 8 digits, `(end - 1)^2 < 2^53` (exact in every numeric target). */
const EXPRESSION_OPERAND_MIN = 10_000_000
const EXPRESSION_OPERAND_END = 90_000_000

/**
 * HostMintedOracle: host-owned randomized oracle state on a per-run HMAC `NonceLedger`
 * (`R3-16`, Move A Part 3a: R2-C-6, H-15, R2-H-13; R4-C-1 host-minted boolean pairs).
 */
export class HostMintedOracle {
  readonly ledger: NonceLedger
  private readonly expressionChallenges = new Map<string, HostMintedExpressionChallenge>()
  private readonly recentExpressionOutputs = new Set<string>()
  private readonly timingChallenges = new Map<string, HostMintedTimingChallenge>()
  private readonly redirectCanaries = new Map<string, HostMintedRedirectCanary>()
  private readonly booleanPairs = new Map<string, HostMintedBooleanPairChallenge>()

  constructor(ledger?: NonceLedger) {
    this.ledger = ledger ?? new NonceLedger()
  }
  citeChallenge(stampIdOrStamp: string | NonceStamp): boolean {
    return this.ledger.citeStamp(stampIdOrStamp)
  }
  private capMap<K, V>(map: Map<K, V>): void {
    if (map.size > 512) {
      const oldest = map.keys().next().value
      if (oldest !== undefined) map.delete(oldest)
    }
  }

  mintExpressionChallenge(
    family: ExpressionConstructFamily = 'ssti',
    operator: '*' | '+' = '*',
    binding?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): HostMintedExpressionChallenge {
    const runId = typeof binding?.runId === 'string' ? binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintExpressionChallenge requires a host runId.')
    let operandA = 0,
      operandB = 0,
      expectedOutput = ''
    // 8-digit operands (inside the `algebraic_eval` 6-9 digit band): every product stays below 2^53, so a 64-bit
    // integer or IEEE-754 double target evaluates it exactly (a wider draw would overflow and never answer).
    for (let i = 0; i < 32; i++) {
      operandA = randomInt(EXPRESSION_OPERAND_MIN, EXPRESSION_OPERAND_END)
      operandB = randomInt(EXPRESSION_OPERAND_MIN, EXPRESSION_OPERAND_END)
      if (operandA === operandB)
        operandB = operandA === EXPRESSION_OPERAND_END - 1 ? EXPRESSION_OPERAND_MIN : operandA + 1
      const o = (expectedOutput = String(
        operator === '+' ? operandA + operandB : operandA * operandB,
      ))
      if (
        o.length > 5 &&
        !o.includes(`${operandA}`) &&
        !o.includes(`${operandB}`) &&
        !this.recentExpressionOutputs.has(o)
      )
        break
    }
    this.recentExpressionOutputs.add(expectedOutput)
    if (this.recentExpressionOutputs.size > 512) {
      const oldest = this.recentExpressionOutputs.values().next().value
      if (oldest !== undefined) this.recentExpressionOutputs.delete(oldest)
    }
    const challengeId = `expr_${randomUUID()}`,
      mintedAtMs = 0
    const base = {
      challengeId,
      family,
      operandA,
      operandB,
      operator,
      expectedOutput,
      expressionSyntax: `${operandA}${operator}${operandB}`,
      mintedAtMs,
    }
    const nonceStamp = this.ledger.mintStamp({ ...binding, runId, oracleId: 'expression' }, base, {
      stampId: challengeId,
      mintedAtMs,
    })
    const challenge: HostMintedExpressionChallenge = Object.freeze({ ...base, nonceStamp })
    this.expressionChallenges.set(challengeId, challenge)
    this.capMap(this.expressionChallenges)
    return challenge
  }

  bindExpressionChallenge(
    challenge: HostMintedExpressionChallenge,
    binding: Partial<Omit<NonceBinding, 'runId' | 'oracleId'>>,
    suffix?: string,
  ): HostMintedExpressionChallenge {
    const bound = challenge.nonceStamp
      ? this.ledger.bindStamp(challenge.nonceStamp, binding, suffix)
      : null
    return bound ? Object.freeze({ ...challenge, nonceStamp: bound }) : challenge
  }

  getExpressionChallenge(
    challengeId: string,
    expectedRunId?: string,
  ): HostMintedExpressionChallenge | undefined {
    return (
      this.expressionChallenges.get(challengeId) ??
      this.ledger.getVerifiedPayload<HostMintedExpressionChallenge>(challengeId, expectedRunId) ??
      undefined
    )
  }

  verifyExpressionChallenge(
    challenge: HostMintedExpressionChallenge | null | undefined,
    expected?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): HostMintedExpressionChallenge | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !challenge || typeof challenge.challengeId !== 'string') return null
    const stampCandidate = challenge.nonceStamp
    const stored =
      this.expressionChallenges.get(challenge.challengeId) ??
      (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, challenge.challengeId)
        ? this.ledger.getVerifiedPayload<HostMintedExpressionChallenge>(
            stampCandidate.stampId,
            runId,
          )
        : null)
    if (!stored || stored.challengeId !== challenge.challengeId) return null
    const stamp = stampCandidate ?? stored.nonceStamp
    if (!stamp || !stampMatchesChallengeId(stamp.stampId, challenge.challengeId)) return null
    const payloadDigest = expressionPayloadDigest(stored)
    if (
      !this.ledger.verifyStamp(stamp, { ...expected, runId, oracleId: 'expression', payloadDigest })
    )
      return null
    const expectedOut =
      stored.operator === '+'
        ? String(stored.operandA + stored.operandB)
        : String(stored.operandA * stored.operandB)
    return stored.family === challenge.family &&
      stored.operandA === challenge.operandA &&
      stored.operandB === challenge.operandB &&
      stored.operator === challenge.operator &&
      stored.expectedOutput === expectedOut &&
      challenge.expectedOutput === expectedOut &&
      stored.mintedAtMs === challenge.mintedAtMs
      ? stored
      : null
  }

  mintTimingChallenge(
    family: TimingConstructFamily = 'sqli',
    delayMs = 2_000,
    tokens?: { delayToken?: string; controlToken?: string },
    binding?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): HostMintedTimingChallenge {
    const runId = typeof binding?.runId === 'string' ? binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintTimingChallenge requires a host runId.')
    const safeDelayMs = Math.max(1_000, Math.min(Math.round(delayMs), 15_000)),
      delaySec = Math.max(1, Math.round(safeDelayMs / 1000))
    const defaultDelayToken =
      family === 'sqli'
        ? `SLEEP(${delaySec})`
        : family === 'cmdi'
          ? `sleep ${delaySec}`
          : family === 'nosqli'
            ? `sleep(${safeDelayMs})`
            : `delay=${safeDelayMs}`
    const defaultControlToken =
      family === 'sqli'
        ? 'SLEEP(0)'
        : family === 'cmdi'
          ? 'sleep 0'
          : family === 'nosqli'
            ? 'sleep(0)'
            : 'delay=0'
    const challengeId = `time_${randomUUID()}`,
      mintedAtMs = 0
    const base = {
      challengeId,
      family,
      delayMs: safeDelayMs,
      controlDelayMs: 0 as const,
      delayToken: tokens?.delayToken?.trim() || defaultDelayToken,
      controlToken: tokens?.controlToken?.trim() || defaultControlToken,
      mintedAtMs,
    }
    const nonceStamp = this.ledger.mintStamp({ ...binding, runId, oracleId: 'timing' }, base, {
      stampId: challengeId,
      mintedAtMs,
    })
    const challenge: HostMintedTimingChallenge = Object.freeze({ ...base, nonceStamp })
    this.timingChallenges.set(challengeId, challenge)
    this.capMap(this.timingChallenges)
    return challenge
  }

  stampTimingChallengeArm(
    challenge: HostMintedTimingChallenge,
    armRole: 'control' | 'probe',
    binding?: Partial<Omit<NonceBinding, 'runId' | 'oracleId' | 'armRole'>>,
  ): HostMintedTimingChallenge {
    const suffix = binding?.exchangeId ? binding.exchangeId : `arm_${armRole}`
    const armStamp = challenge.nonceStamp
      ? this.ledger.bindStamp(challenge.nonceStamp, { ...binding, armRole }, suffix)
      : null
    return armStamp ? Object.freeze({ ...challenge, nonceStamp: armStamp }) : challenge
  }

  getTimingChallenge(
    challengeId: string,
    expectedRunId?: string,
  ): HostMintedTimingChallenge | undefined {
    return (
      this.timingChallenges.get(challengeId) ??
      this.ledger.getVerifiedPayload<HostMintedTimingChallenge>(challengeId, expectedRunId) ??
      undefined
    )
  }

  verifyTimingChallenge(
    challenge: HostMintedTimingChallenge | null | undefined,
    expected?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): HostMintedTimingChallenge | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !challenge || typeof challenge.challengeId !== 'string') return null
    const stampCandidate = challenge.nonceStamp
    const stored =
      this.timingChallenges.get(challenge.challengeId) ??
      (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, challenge.challengeId)
        ? this.ledger.getVerifiedPayload<HostMintedTimingChallenge>(stampCandidate.stampId, runId)
        : null)
    if (!stored || stored.challengeId !== challenge.challengeId) return null
    const stamp = stampCandidate ?? stored.nonceStamp
    if (!stamp || !stampMatchesChallengeId(stamp.stampId, challenge.challengeId)) return null
    const payloadDigest = timingPayloadDigest(stored)
    if (!this.ledger.verifyStamp(stamp, { ...expected, runId, oracleId: 'timing', payloadDigest }))
      return null
    return stored.family === challenge.family &&
      stored.delayMs === challenge.delayMs &&
      stored.controlDelayMs === 0 &&
      challenge.controlDelayMs === 0 &&
      stored.delayToken === challenge.delayToken &&
      stored.controlToken === challenge.controlToken &&
      stored.mintedAtMs === challenge.mintedAtMs
      ? stored
      : null
  }

  mintRedirectCanary(
    baseDomain = 'canary.kovo.invalid',
    binding?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): HostMintedRedirectCanary {
    const runId = typeof binding?.runId === 'string' ? binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintRedirectCanary requires a host runId.')
    const cleanBase =
      baseDomain
        .trim()
        .toLowerCase()
        .replace(/^\.+|\.+$/g, '') || 'canary.kovo.invalid'
    const host = `redir-${randomBytes(6).toString('hex')}.${cleanBase}`,
      canaryId = `redir_${randomUUID()}`,
      mintedAtMs = 0
    const base = { canaryId, host, mintedAtMs }
    const nonceStamp = this.ledger.mintStamp({ ...binding, runId, oracleId: 'redirect' }, base, {
      stampId: canaryId,
      mintedAtMs,
    })
    const canary: HostMintedRedirectCanary = Object.freeze({ ...base, nonceStamp })
    this.redirectCanaries.set(host, canary)
    this.capMap(this.redirectCanaries)
    return canary
  }

  bindRedirectCanaryToExchange(
    canary: HostMintedRedirectCanary,
    exchangeId: string,
    extra?: {
      origin?: string | null
      method?: string | null
      route?: string | null
      param?: string | null
    },
  ): HostMintedRedirectCanary {
    const childStamp = canary.nonceStamp
      ? this.ledger.bindStampToExchange(canary.nonceStamp, exchangeId, 'probe', extra)
      : null
    if (!childStamp) return canary
    const bound: HostMintedRedirectCanary = Object.freeze({ ...canary, nonceStamp: childStamp })
    this.redirectCanaries.set(bound.host, bound)
    return bound
  }

  isMintedRedirectHost(
    host: string | null | undefined,
    expected?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): boolean {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !host) return false
    const canary = this.redirectCanaries.get(host.trim().toLowerCase())
    if (!canary?.nonceStamp || !stampMatchesChallengeId(canary.nonceStamp.stampId, canary.canaryId))
      return false
    return (
      this.ledger.verifyStamp(canary.nonceStamp, {
        ...expected,
        runId,
        oracleId: 'redirect',
        payloadDigest: redirectPayloadDigest(canary),
      }) !== null
    )
  }

  verifyRedirectCanary(
    canary: HostMintedRedirectCanary | null | undefined,
    expected?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): HostMintedRedirectCanary | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !canary || typeof canary.canaryId !== 'string' || typeof canary.host !== 'string')
      return null
    const stampCandidate = canary.nonceStamp
    const stored =
      this.redirectCanaries.get(canary.host.trim().toLowerCase()) ??
      (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, canary.canaryId)
        ? this.ledger.getVerifiedPayload<HostMintedRedirectCanary>(stampCandidate.stampId, runId)
        : null)
    if (
      !stored ||
      stored.canaryId !== canary.canaryId ||
      stored.host !== canary.host ||
      stored.mintedAtMs !== canary.mintedAtMs
    )
      return null
    const stamp = stampCandidate ?? stored.nonceStamp
    if (!stamp || !stampMatchesChallengeId(stamp.stampId, canary.canaryId)) return null
    return this.ledger.verifyStamp(stamp, {
      ...expected,
      runId,
      oracleId: 'redirect',
      payloadDigest: redirectPayloadDigest(stored),
    })
      ? stored
      : null
  }

  mintBooleanPair(
    baseValue: string,
    options: {
      style?: BooleanPairStyle
      sqlBreakout?: SqlBooleanBreakout
      param?: string | null
      deterministicKey?: string
      binding?: Partial<Omit<NonceBinding, 'oracleId'>>
    } = {},
  ): HostMintedBooleanPairChallenge {
    if (typeof baseValue !== 'string' || baseValue.trim().length === 0)
      throw new Error(
        'mintBooleanPair requires a non-empty baseValue (empty-base standalone predicates are forbidden).',
      )
    const runId = typeof options.binding?.runId === 'string' ? options.binding.runId.trim() : ''
    if (!runId) throw new Error('HostMintedOracle.mintBooleanPair requires a host runId.')
    const base = buildBooleanPairChallengeBase(baseValue, options)
    const nonceStamp = this.ledger.mintStamp(
      { param: options.param ?? null, ...options.binding, runId, oracleId: 'boolean' },
      base,
      { stampId: base.challengeId, mintedAtMs: base.mintedAtMs },
    )
    const pair: HostMintedBooleanPairChallenge = Object.freeze({ ...base, nonceStamp })
    this.booleanPairs.set(base.challengeId, pair)
    this.capMap(this.booleanPairs)
    return pair
  }

  stampBooleanPairArm(
    challenge: HostMintedBooleanPairChallenge,
    arm: BooleanPairArm,
    binding?: Partial<Omit<NonceBinding, 'runId' | 'oracleId' | 'armRole'>>,
  ): HostStampedBooleanPair {
    const mintedValue =
      arm === 'baseline'
        ? challenge.baseValue
        : arm === 'true'
          ? challenge.trueValue
          : challenge.falseValue
    const armStamp = challenge.nonceStamp
      ? (this.ledger.bindStamp(
          challenge.nonceStamp,
          { ...binding, armRole: arm },
          binding?.exchangeId ?? `arm_${arm}`,
        ) ?? challenge.nonceStamp)
      : undefined
    return Object.freeze({
      challengeId: challenge.challengeId,
      arm,
      mintedValue,
      baseValue: challenge.baseValue,
      trueValue: challenge.trueValue,
      falseValue: challenge.falseValue,
      ...(challenge.param !== undefined ? { param: challenge.param } : {}),
      style: challenge.style,
      ...(challenge.sqlBreakout !== undefined ? { sqlBreakout: challenge.sqlBreakout } : {}),
      ...(armStamp ? { nonceStamp: armStamp } : {}),
    })
  }

  getBooleanPair(
    challengeId: string,
    expectedRunId?: string,
  ): HostMintedBooleanPairChallenge | undefined {
    return (
      this.booleanPairs.get(challengeId) ??
      this.ledger.getVerifiedPayload<HostMintedBooleanPairChallenge>(challengeId, expectedRunId) ??
      undefined
    )
  }

  verifyBooleanPair(
    stamp: HostStampedBooleanPair | null | undefined,
    expected?: Partial<Omit<NonceBinding, 'oracleId'>>,
  ): HostMintedBooleanPairChallenge | null {
    const runId = typeof expected?.runId === 'string' ? expected.runId.trim() : ''
    if (!runId || !stamp || typeof stamp.challengeId !== 'string') return null
    const stampCandidate = stamp.nonceStamp
    const stored =
      this.booleanPairs.get(stamp.challengeId) ??
      (stampCandidate && stampMatchesChallengeId(stampCandidate.stampId, stamp.challengeId)
        ? this.ledger.getVerifiedPayload<HostMintedBooleanPairChallenge>(
            stampCandidate.stampId,
            runId,
          )
        : null)
    if (!stored || stored.challengeId !== stamp.challengeId) return null
    const nonceStamp = stampCandidate ?? stored.nonceStamp
    if (!nonceStamp || !stampMatchesChallengeId(nonceStamp.stampId, stamp.challengeId)) return null
    const payloadDigest = booleanPairPayloadDigest(stored)
    if (
      !this.ledger.verifyStamp(nonceStamp, {
        ...expected,
        runId,
        oracleId: 'boolean',
        payloadDigest,
      })
    )
      return null
    if (!verifyHostBooleanPairShape(stored).ok) return null
    if (
      !stored.trueValue.startsWith(stored.baseValue) ||
      !stored.falseValue.startsWith(stored.baseValue)
    )
      return null
    if (
      stamp.baseValue !== stored.baseValue ||
      stamp.trueValue !== stored.trueValue ||
      stamp.falseValue !== stored.falseValue
    )
      return null
    if (stamp.arm !== 'baseline' && stamp.arm !== 'true' && stamp.arm !== 'false') return null
    const expectedValue =
      stamp.arm === 'baseline'
        ? stored.baseValue
        : stamp.arm === 'true'
          ? stored.trueValue
          : stored.falseValue
    if (
      stamp.mintedValue !== expectedValue ||
      (stored.param && stamp.param && stored.param !== stamp.param)
    )
      return null
    return stored
  }
}

export const defaultHostMintedOracle = new HostMintedOracle()
