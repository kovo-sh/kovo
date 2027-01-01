/** Model provider defaults, context-window policy, provider endpoint validation, and public profiles. */
import { z } from 'zod'
import { isPrivacySwitchOn } from './env-switch.ts'
import { id, shortText } from './primitives.ts'
import {
  type RoleAffinity,
  roleAffinities,
  type ThinkingLevel,
  thinkingLevels,
} from './swarm-board.ts'

/** What the default model is called in the name of a new profile. */
export const DEFAULT_MODEL_LABEL = 'DeepSeek V4.1 Flash'

export const DEFAULT_PROVIDER = {
  name: `OpenRouter ${DEFAULT_MODEL_LABEL}`,
  endpoint: 'https://openrouter.ai/api/v1',
  model: 'deepseek/deepseek-v4.1-flash-1017',
  protocol: 'responses' as const,
  contextWindow: 1_048_576,
  // Deep-thinking turns emit long reasoning before the tool call: a 16K ceiling truncated them mid-call.
  maxTokens: 32_768,
  // `high` keeps Flash on the `reasoning` timeout tier (40s + prefill switch window); `medium` false-stalled at 32s.
  thinkingLevel: 'high' as ThinkingLevel,
  roleAffinity: 'any' as RoleAffinity,
  inputCostPerMtok: 0.15,
  cachedInputCostPerMtok: 0.003,
  outputCostPerMtok: 0.6,
}

/**
 * Last-resort context window for a profile whose real window was not discovered (`discoverContextWindow` live
 * `/models` probe). Never a 32K micro-window: under-sizing forces continuous full-context compaction.
 */
export const CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW = 200_000
/** Smallest explicit profile context window accepted (small local models). */
export const MIN_EXPLICIT_CONTEXT_WINDOW = 8_192

/**
 * DeepSeek V4.1 Flash served under any provider's model alias, case-insensitive: vendor-prefixed or bare, any date
 * suffix (`deepseek/deepseek-v4.1-flash-1017`, `DeepSeek-V4.1-Flash-1017`, `deepseek-v4.1-flash`, `<vendor>-dsv41flash-1017`),
 * or with a `p` for the point (`accounts/<vendor>/models/deepseek-v4p1-flash-1017`).
 */
const FLASH_FAMILY_MODEL_RE =
  /(?:^|[/:_-])(?:deepseek[-_.]?v4[-_.p]?1|dsv4[-_.p]?1)[-_.]?flash(?:$|[-_.:@])/i
export function isFlashFamilyModelId(model: string | undefined | null): boolean {
  if (typeof model !== 'string') return false
  const trimmed = model.trim()
  return (
    trimmed.toLowerCase() === DEFAULT_PROVIDER.model.toLowerCase() ||
    FLASH_FAMILY_MODEL_RE.test(trimmed)
  )
}

/** Whether two profiles serve the same model: equal ids, or two providers' spellings of Flash. An unknown id never matches. */
export function sameModelFamily(a?: string, b?: string): boolean {
  return (
    a !== undefined &&
    b !== undefined &&
    (a === b || (isFlashFamilyModelId(a) && isFlashFamilyModelId(b)))
  )
}

/**
 * Default context window when a profile omits `contextWindow`: only the known 1M Flash family inherits
 * `DEFAULT_PROVIDER.contextWindow`; every other model gets the 200K unknown-model default (never a silent 1M).
 */
export function defaultContextWindowForModel(model: string | undefined | null): number {
  return isFlashFamilyModelId(model)
    ? DEFAULT_PROVIDER.contextWindow
    : CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW
}

export function isLocalModelEnvEnabled(): boolean {
  return (
    typeof process !== 'undefined' &&
    (isPrivacySwitchOn(process.env?.KOVO_OFFLINE) || process.env?.KOVO_ALLOW_LOCAL_MODEL === '1')
  )
}

function isBlockedProviderHostname(rawHostname: string): boolean {
  const bare =
    rawHostname
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, '')
      .split('%')[0] ?? ''
  if (!bare) return true
  if (
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare === 'metadata' ||
    bare === 'metadata.google.internal' ||
    bare === 'metadata.goog' ||
    bare === 'instance-data'
  ) {
    return true
  }
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(bare)
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number)
    if (octets.some(o => !Number.isInteger(o) || o < 0 || o > 255)) return true
    const [a, b] = octets as [number, number, number, number]
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224 ||
      bare === '100.100.100.200'
    ) {
      return true
    }
    return false
  }
  // Reject non-public IPv6 literals (loopback ::1, unspecified ::, ULA fc00::/7, link-local fe80::/10,
  // IPv4-mapped ::ffff:*, multicast ff00::/8, AWS IPv6 IMDS fd00:ec2::254). Only global unicast 2000::/3 is public.
  if (bare.includes(':')) {
    if (bare === '::' || bare === '::1' || bare.startsWith('::ffff:')) return true
    const firstHextet = bare.split(':')[0] ?? ''
    if (!/^[0-9a-f]{1,4}$/.test(firstHextet)) return true
    const firstWord = parseInt(firstHextet, 16)
    // Global unicast 2000::/3 -> top 3 bits === 001 (0x2000..0x3fff)
    if (firstWord < 0x2000 || firstWord > 0x3fff) return true
    return false
  }
  return false
}

const providerUrl = /* @__PURE__ */ z
  .string()
  .trim()
  .min(1)
  .max(300)
  .transform((input, ctx) => {
    try {
      const url = new URL(input)
      if (url.username || url.password || url.search || url.hash) throw new Error()
      const host = url.hostname.toLowerCase()
      const isLocalLoopbackHttp =
        url.protocol === 'http:' &&
        Boolean(url.port) &&
        (host === '127.0.0.1' || (host === 'localhost' && isLocalModelEnvEnabled()))
      if (isLocalLoopbackHttp) {
        return url.origin + url.pathname.replace(/\/+$/, '')
      }
      if (url.protocol !== 'https:' || isBlockedProviderHostname(host)) throw new Error()
      return url.origin + url.pathname.replace(/\/+$/, '')
    } catch {
      ctx.addIssue({
        code: 'custom',
        message:
          'Enter a public HTTPS provider base URL (or an explicitly enabled local loopback model endpoint).',
      })
      return z.NEVER
    }
  })

export const providerProtocols = ['responses', 'messages', 'chat-completions'] as const
export type ProviderProtocol = (typeof providerProtocols)[number]

const providerSlugs = /* @__PURE__ */ z
  .array(
    /* @__PURE__ */ z
      .string()
      .trim()
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9_./-]{0,127}$/, 'Enter an OpenRouter provider slug.'),
  )
  .min(1)

/** OpenRouter's `provider` request field (https://openrouter.ai/docs/features/provider-routing), names unchanged. */
export const providerRoutingSchema = /* @__PURE__ */ z.strictObject({
  order: /* @__PURE__ */ providerSlugs.optional(),
  only: /* @__PURE__ */ providerSlugs.optional(),
  ignore: /* @__PURE__ */ providerSlugs.optional(),
  allow_fallbacks: /* @__PURE__ */ z.boolean().optional(),
  sort: /* @__PURE__ */ z.enum(['price', 'throughput', 'latency']).optional(),
})
export type ProviderRouting = z.output<typeof providerRoutingSchema>

/**
 * Prompt storage of a model on OpenRouter. `none`: only hosts that store no prompts and do not collect them may serve it.
 * `allowed`, which only the user chooses: any host.
 */
export const promptRetentions = ['none', 'allowed'] as const
export type PromptRetention = (typeof promptRetentions)[number]

/** Where the hosts that serve a model must be: OpenRouter's, or those of a provider with its own US hosts (`regionsAt`). */
export const hostRegions = ['any', 'us', 'eu'] as const
export type HostRegion = (typeof hostRegions)[number]

/**
 * OpenRouter itself, or one of its in-region hosts (`eu.openrouter.ai`); never another port or a look-alike name.
 * Prompt storage and region apply to these origins only.
 */
export const isOpenRouterOrigin = (origin: string): boolean =>
  origin === 'https://openrouter.ai' ||
  (origin.startsWith('https://') && origin.endsWith('.openrouter.ai'))

const providerSettingsFields = /* @__PURE__ */ z.object({
  id: /* @__PURE__ */ id.optional(),
  name: /* @__PURE__ */ shortText.default(DEFAULT_PROVIDER.name),
  endpoint: providerUrl,
  model: /* @__PURE__ */ z
    .string()
    .trim()
    .regex(/^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}$/),
  protocol: /* @__PURE__ */ z.enum(providerProtocols),
  key: /* @__PURE__ */ z.string().trim().max(512).default(''),
  priority: /* @__PURE__ */ z.number().int().min(0).max(1000).default(100),
  enabled: /* @__PURE__ */ z.boolean().default(true),
  contextWindow: /* @__PURE__ */ z
    .number()
    .int()
    .min(MIN_EXPLICIT_CONTEXT_WINDOW)
    .max(2_000_000)
    .optional(),
  maxTokens: /* @__PURE__ */ z
    .number()
    .int()
    .min(512)
    .max(393_216)
    .default(DEFAULT_PROVIDER.maxTokens),
  thinkingLevel: /* @__PURE__ */ z.enum(thinkingLevels).default(DEFAULT_PROVIDER.thinkingLevel),
  roleAffinity: /* @__PURE__ */ z.enum(roleAffinities).default(DEFAULT_PROVIDER.roleAffinity),
  inputCostPerMtok: /* @__PURE__ */ z.number().min(0).max(500).optional(),
  cachedInputCostPerMtok: /* @__PURE__ */ z.number().min(0).max(500).optional(),
  outputCostPerMtok: /* @__PURE__ */ z.number().min(0).max(500).optional(),
  /** Sent to OpenRouter only. On a save, absent keeps the stored routing and `null` clears it. */
  providerRouting: /* @__PURE__ */ providerRoutingSchema.nullable().optional(),
  /** On a save, absent keeps the stored value; a new profile gets `none`. */
  retention: /* @__PURE__ */ z.enum(promptRetentions).optional(),
  /** On a save, absent keeps the stored value; a new profile gets `any`. */
  region: /* @__PURE__ */ z.enum(hostRegions).optional(),
})

function requireProviderKey(
  val: { readonly id?: string | undefined; readonly key: string },
  ctx: z.RefinementCtx,
): void {
  if (!val.key) {
    if (!val.id) {
      ctx.addIssue({
        code: 'custom',
        path: ['key'],
        message: 'API key is required when adding a new model profile.',
      })
    }
    return
  }
  if (val.key.length < 8 || !/^[\x21-\x7e]+$/.test(val.key)) {
    ctx.addIssue({
      code: 'custom',
      path: ['key'],
      message: 'API key must be 8-512 printable ASCII characters.',
    })
  }
}

/**
 * Wire schema for the model save/test server functions: same validation as `providerSettings`, but the auto-limit
 * fields (context window, prices) stay absent when the form omits them. The server derives them per model
 * (`normalizeModelProfilePricingInput`, `discoverContextWindow`) before `providerSettings` fills any default, so
 * an omitted price on a non-default model gets conservative fallback pricing, never the cheap default-model rates.
 */
export const providerSettingsInput =
  /* @__PURE__ */ providerSettingsFields.superRefine(requireProviderKey)

export const providerSettings = /* @__PURE__ */ providerSettingsFields
  .extend({
    inputCostPerMtok: /* @__PURE__ */ z
      .number()
      .min(0)
      .max(500)
      .default(DEFAULT_PROVIDER.inputCostPerMtok),
    cachedInputCostPerMtok: /* @__PURE__ */ z
      .number()
      .min(0)
      .max(500)
      .default(DEFAULT_PROVIDER.cachedInputCostPerMtok),
    outputCostPerMtok: /* @__PURE__ */ z
      .number()
      .min(0)
      .max(500)
      .default(DEFAULT_PROVIDER.outputCostPerMtok),
    retention: /* @__PURE__ */ z.enum(promptRetentions).default('none'),
    region: /* @__PURE__ */ z.enum(hostRegions).default('any'),
  })
  .superRefine(requireProviderKey)
  .transform(val => ({
    ...val,
    contextWindow: val.contextWindow ?? defaultContextWindowForModel(val.model),
  }))

export type ProviderSettings = z.output<typeof providerSettings>

export interface PublicModelProfile {
  id: string
  /** The provider whose endpoint, protocol and API key this model uses (`PublicModelProvider.id`). */
  providerId: string
  name: string
  endpoint: string
  model: string
  protocol: ProviderProtocol
  priority: number
  enabled: boolean
  contextWindow: number
  maxTokens: number
  thinkingLevel: ThinkingLevel
  roleAffinity: RoleAffinity
  inputCostPerMtok: number
  cachedInputCostPerMtok: number
  outputCostPerMtok: number
  /** OpenRouter provider routing; `null` or absent = OpenRouter's own default routing. */
  providerRouting?: ProviderRouting | null
  retention: PromptRetention
  region: HostRegion
  healthState: 'closed' | 'open' | 'half_open'
  cooldownUntil: number | null
  lastError: string | null
  updatedAt: number
}

const providerKey = /* @__PURE__ */ z
  .string()
  .trim()
  .min(8, 'API key must be 8-512 printable ASCII characters.')
  .max(512)
  .regex(/^[\x21-\x7e]+$/, 'API key must be 8-512 printable ASCII characters.')

/**
 * Save-model wire shape that names an existing provider: the endpoint, protocol and key come from the provider, so
 * none of them may be sent. Strict, so it never overlaps the endpoint + key shape ({@link providerSettingsInput}).
 */
export const modelOnProviderInput = /* @__PURE__ */ providerSettingsFields
  .omit({ endpoint: true, protocol: true, key: true })
  .extend({ providerId: id })
  .strict()

/**
 * Save-model wire shape that explicitly rotates a named provider's key: every model on that provider switches to
 * `key`. The only model-save shape that may replace a stored key (the endpoint + key shape never rotates).
 */
export const modelRotatingProviderInput = /* @__PURE__ */ modelOnProviderInput
  .extend({ key: providerKey })
  .strict()

/**
 * `saveModel` / `testModel` wire schema: a model on a named provider, a model on a named provider whose key it
 * explicitly rotates, or the endpoint + key convenience shape (the CLI's OpenRouter sign-in and the "Add a new
 * provider…" form), which reuses the provider holding that exact key or creates a new one.
 */
export const modelSaveInput = /* @__PURE__ */ z.union([
  modelOnProviderInput,
  modelRotatingProviderInput,
  providerSettingsInput,
])
export type ModelSaveInput = z.input<typeof modelSaveInput>

/** Create a provider (key required) or update one (`id`): a new key rotates it for every model on the provider. */
export const providerSaveInput = /* @__PURE__ */ z
  .object({
    id: /* @__PURE__ */ id.optional(),
    name: shortText,
    endpoint: providerUrl,
    protocol: /* @__PURE__ */ z.enum(providerProtocols),
    key: /* @__PURE__ */ z.union([/* @__PURE__ */ z.literal(''), providerKey]).default(''),
  })
  .superRefine((val, ctx) => {
    if (!val.id && !val.key)
      ctx.addIssue({
        code: 'custom',
        path: ['key'],
        message: 'API key is required when adding a provider.',
      })
  })
export const providerRotateKeyInput = /* @__PURE__ */ z.object({ providerId: id, key: providerKey })
export const providerRemoveInput = /* @__PURE__ */ z.object({ providerId: id })

/**
 * Health of a provider's API key: `rejected` = HTTP 401/403, `no_credit` = HTTP 402, `unreadable` = Kovo cannot use its saved copy, and
 * `error` says why. Shared by all its models.
 */
export type ProviderKeyHealth =
  | { readonly state: 'ok' }
  | { readonly state: 'unreadable'; readonly error: string }
  | { readonly state: 'rejected' | 'no_credit'; readonly error: string; readonly at: number }

/** Result of checking a key when a provider is saved or rotated; `unchecked` (network failure) proves nothing. */
export type ProviderKeyCheck =
  | { readonly kind: 'ok' }
  | { readonly kind: 'rejected' | 'no_credit'; readonly error: string }
  | { readonly kind: 'unchecked'; readonly reason: string }

export interface PublicModelProvider {
  id: string
  name: string
  endpoint: string
  protocol: ProviderProtocol
  keyHealth: ProviderKeyHealth
  /** The model profiles that use this provider's key (a provider in use cannot be removed). */
  models: Array<{ id: string; name: string }>
  updatedAt: number
}
