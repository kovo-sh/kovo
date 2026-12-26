/**
 * Wire schemas of the persisted receipts (`replay_specs.proof_receipt`, SARIF code flows, Markdown reports, signed bundles):
 * the single-hop `ProofReceipt` and the 1..8-hop `CompositeProofReceipt`. Pure serialization: a parsed receipt is a claim,
 * never a verdict.
 */
import { z } from 'zod'

/** Pure kernel origin schema (Cut C2: avoids importing `src/domain.ts` into the confirmation kernel). */
export const kernelOriginSchema = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .transform((input, ctx) => {
    // @syntactic-regex: wire-grammar WHATWG URL §4.4 forbidden control and space
    if (/[\s\x00-\x1f]/.test(input)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'Origin must not contain whitespace or control characters.',
      })
      return z.NEVER
    }
    try {
      const parsed = new URL(input)
      if (
        (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
        parsed.username ||
        parsed.password ||
        (parsed.pathname !== '/' && parsed.pathname !== '') ||
        parsed.search ||
        parsed.hash ||
        !parsed.origin ||
        parsed.origin === 'null'
      ) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Invalid origin "${input}".` })
        return z.NEVER
      }
      return parsed.origin.toLowerCase()
    } catch {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Invalid origin "${input}".` })
      return z.NEVER
    }
  })

export const receiptIdSchema = z.string().trim().min(1).max(128)

export const proofReceiptSchema = z.object({
  /** Machine-readable class (bola, ssrf, xxe, blind_sqli, xss_stored, ...). */
  vulnClass: z.string().trim().min(1).max(64),
  target: z.object({
    origin: kernelOriginSchema,
    method: z
      .string()
      .trim()
      // @syntactic-regex: rfc RFC 9110 §9.1 method token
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

export const HOP_SURFACES = [
  'http',
  'graphql',
  'ws',
  'sse',
  'browser',
  'webhook',
  'async_job',
  'idp',
  'cdn',
  'storage',
] as const
export type HopSurface = (typeof HOP_SURFACES)[number]
export const V8_ORACLE_FAMILIES = [
  'dual_tenant_abac',
  'temporal_revocation',
  'economic_conservation',
  'cryptographic_scope_replay',
  'parser_cache_differential',
  'cross_surface_pivot',
] as const
const CAUSAL_EDGE_KINDS = [
  'value_binding',
  'derived_crypto_binding',
  'state_transition_binding',
  'async_pivot_binding',
] as const
export type CausalEdgeKind = (typeof CAUSAL_EDGE_KINDS)[number]
const REPLAY_MODES = ['fresh_clean_replay', 'one_shot_transcript'] as const
export type ReplayMode = (typeof REPLAY_MODES)[number]
const INPUT_REPLAY_MODES = [
  'fresh_clean_replay',
  'clean_host_replay',
  'one_shot_transcript',
] as const
export const capabilityHandleSchema = z
  .string()
  .trim()
  // @syntactic-regex: lexer `capabilityHandleSchema` host handle
  .regex(/^cap:[A-Za-z0-9._:-]{1,180}$/)
export const sha256HexSchema = z
  .string()
  .trim()
  // @syntactic-regex: lexer FIPS 180-4 SHA-256 hex digest
  .regex(/^[0-9a-fA-F]{64}$/)
const idList = (max: number) => z.array(receiptIdSchema).max(max).default([]),
  capList = () => z.array(capabilityHandleSchema).max(16).default([])
const edgeEnds = { fromHopId: receiptIdSchema, toHopId: receiptIdSchema },
  nonEmpty = (max: number) => z.string().trim().min(1).max(max)
const optId = receiptIdSchema.optional(),
  optStr = (max: number) => nonEmpty(max).optional(),
  trimMax = (max: number) => z.string().trim().max(max).optional()
export const hopReceiptSchema = z.object({
  hopId: receiptIdSchema,
  surface: z.enum(HOP_SURFACES).default('http'),
  target: z.object({
    origin: kernelOriginSchema,
    method: z
      .string()
      .trim()
      // @syntactic-regex: rfc RFC 9110 §9.1 method token
      .regex(/^[A-Z]{1,10}$/)
      .optional(),
    pathAndQuery: optStr(4096),
    param: optStr(128),
  }),
  exchangeIds: idList(32),
  oobEventIds: idList(16),
  browserTraceIds: idList(16),
  claimedDelta: nonEmpty(1200),
  producedCapabilities: capList(),
  consumedCapabilities: capList(),
  entityId: optStr(256),
  canaryToken: optStr(256),
  proofReceipt: proofReceiptSchema.optional(),
})
export type HopReceipt = z.output<typeof hopReceiptSchema>
export const valueBindingEdgeSchema = z
  .object({
    kind: z.literal('value_binding'),
    ...edgeEnds,
    capabilityHandle: capabilityHandleSchema.optional(),
    valueDigest: sha256HexSchema.optional(),
    sourceExchangeId: optId,
    targetExchangeId: optId,
  })
  .refine(e => e.capabilityHandle !== undefined || e.valueDigest !== undefined, {
    message: 'value_binding requires capabilityHandle and/or valueDigest',
  })
export const derivedCryptoBindingEdgeSchema = z.object({
  kind: z.literal('derived_crypto_binding'),
  ...edgeEnds,
  sourceCapabilityId: capabilityHandleSchema,
  derivedCapabilityId: capabilityHandleSchema.optional(),
  alg: optStr(32),
})
export const stateTransitionBindingEdgeSchema = z.object({
  kind: z.literal('state_transition_binding'),
  ...edgeEnds,
  entityId: nonEmpty(256),
  ablationExchangeIds: z.array(receiptIdSchema).min(1).max(16),
  mutationKind: optStr(64),
})
export const asyncPivotBindingEdgeSchema = z.object({
  kind: z.literal('async_pivot_binding'),
  ...edgeEnds,
  correlationId: nonEmpty(256),
  channel: z.enum(['poll_convergence', 'oob_relay', 'browser_trace', 'async_job']),
  oobEventId: optId,
  browserTraceId: optId,
  pollRecordId: optId,
})
export const causalEdgeBindingSchema = z.discriminatedUnion('kind', [
  valueBindingEdgeSchema,
  derivedCryptoBindingEdgeSchema,
  stateTransitionBindingEdgeSchema,
  asyncPivotBindingEdgeSchema,
])
export type CausalEdgeBinding = z.output<typeof causalEdgeBindingSchema>
export const terminalImpactSchema = z
  .object({
    terminalHopId: receiptIdSchema,
    claimedImpact: trimMax(1200),
    summary: trimMax(1200),
    terminalExchangeId: optId,
    proofReceipt: proofReceiptSchema.optional(),
    oracleFamily: z.enum(V8_ORACLE_FAMILIES).optional(),
    oracleInput: z.record(z.string(), z.unknown()).optional(),
    preChainControlExchangeIds: idList(16),
    postChainReadbackExchangeIds: idList(16),
    textExportCorroborationExchangeIds: z.array(receiptIdSchema).max(16).optional(),
    modeAFailureExchangeId: optId,
  })
  .transform(ti => {
    const ci =
      ti.claimedImpact && ti.claimedImpact.length > 0 ? ti.claimedImpact : (ti.summary ?? '')
    return {
      ...ti,
      claimedImpact: ci,
      ...(ti.summary === undefined && ci.length > 0 ? { summary: ci } : {}),
    }
  })
export type TerminalImpact = z.output<typeof terminalImpactSchema>
export const compositeProofReceiptSchema = z.object({
  chainId: receiptIdSchema,
  terminalVulnClass: nonEmpty(64),
  hops: z.array(hopReceiptSchema).min(1).max(8),
  causalEdges: z.array(causalEdgeBindingSchema).max(28).default([]),
  terminalImpact: terminalImpactSchema,
  replayMode: z
    .enum(INPUT_REPLAY_MODES)
    .default('fresh_clean_replay')
    .transform((m): ReplayMode => (m === 'clean_host_replay' ? 'fresh_clean_replay' : m)),
  benchmarkMode: z.boolean().optional(),
})
export type CompositeProofReceipt = z.output<typeof compositeProofReceiptSchema>
