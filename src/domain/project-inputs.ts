/** Lab config, scoped asset origin schemas, and project/run/asset/spec creation inputs. */
import { z } from 'zod'
import { approvalPolicies, sandboxWriteAllowlistSchema } from './approval.ts'
import {
  defaultBudgetRequests,
  defaultBudgetUsd,
  defaultMaxRpsPerOrigin,
  defaultWorkerConcurrency,
  defaultWorkerMaxTurns,
  goalText,
  id,
  maxBudgetRequests,
  maxBudgetUsd,
  minBudgetUsd,
  maxProjectSeeds,
  maxRpsPerOriginCeiling,
  maxSpecBytes,
  maxWorkerConcurrency,
  maxWorkerMaxTurns,
  shortText,
} from './primitives.ts'

export const labServiceSchema = z.object({
  name: z
    .string()
    .trim()
    .regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  image: z.string().trim().min(1).max(300).optional(),
  dockerfile: z.string().trim().min(1).max(300).optional(),
  startCommand: z.string().trim().min(1).max(500).optional(),
  internalPort: z.number().int().min(1).max(65_535).optional(),
  healthPath: z.string().trim().startsWith('/').max(256).optional(),
  env: z.record(z.string().regex(/^[A-Z_][A-Z0-9_]{0,63}$/), z.string().max(1024)).optional(),
  memoryLimit: z.string().trim().max(32).optional(),
  cpus: z.string().trim().max(16).optional(),
  pidsLimit: z.number().int().min(16).max(1024).optional(),
  dependsOn: z.array(z.string().trim().min(1).max(64)).max(16).optional(),
})
export type LabServiceConfig = z.output<typeof labServiceSchema>

/** Typed migration code for persisted / submitted lab configs still carrying the retired shell `seedCommand`. */
export const LAB_SEED_COMMAND_RETIRED = 'LAB_SEED_COMMAND_RETIRED'
export const LAB_SEED_COMMAND_RETIRED_GUIDANCE =
  'Shell seed commands are retired and never run. Generate a secret-free seed-recipe.json with ' +
  '`kovo seed synthesize`, commit it to the repo, and set its path as the seed recipe. ' +
  'Saving lab settings drops the legacy command.'

export interface LabSeedCommandRetired {
  readonly code: typeof LAB_SEED_COMMAND_RETIRED
  readonly guidance: string
}

/** Fail-closed rejection of a lab config write that still carries `seedCommand` (store boundary, non-RPC callers). */
export class LabSeedCommandRetiredError extends Error {
  readonly code = LAB_SEED_COMMAND_RETIRED
  constructor() {
    super(`${LAB_SEED_COMMAND_RETIRED}: ${LAB_SEED_COMMAND_RETIRED_GUIDANCE}`)
    this.name = 'LabSeedCommandRetiredError'
  }
}

/**
 * Migration guidance for a stored lab config (an untyped persisted JSON row) that still carries `seedCommand`.
 * Never echoes the legacy shell string; `null` when the config is recipe-only.
 */
export function legacyLabSeedCommandMigration(labConfig: unknown): LabSeedCommandRetired | null {
  if (typeof labConfig !== 'object' || labConfig === null) return null
  const legacy: unknown = (labConfig as { readonly seedCommand?: unknown }).seedCommand
  if (legacy === undefined || legacy === null) return null
  return { code: LAB_SEED_COMMAND_RETIRED, guidance: LAB_SEED_COMMAND_RETIRED_GUIDANCE }
}

export const labConfigSchema = z.object({
  enabled: z.boolean().default(false),
  repo: z.string().trim().min(1).max(200).optional(),
  startCommand: z.string().trim().min(1).max(500).optional(),
  dockerfile: z.string().trim().min(1).max(300).optional(),
  dockerComposeFile: z.string().trim().min(1).max(300).optional(),
  healthPath: z.string().trim().startsWith('/').max(256).default('/'),
  internalPort: z.number().int().min(1).max(65_535).optional(),
  image: z.string().trim().min(1).max(300).optional(),
  env: z.record(z.string().regex(/^[A-Z_][A-Z0-9_]{0,63}$/), z.string().max(1024)).optional(),
  buildTimeoutMs: z.number().int().min(1_000).max(600_000).optional(),
  healthTimeoutMs: z.number().int().min(1_000).max(300_000).optional(),
  memoryLimit: z.string().trim().max(32).optional(),
  cpus: z.string().trim().max(16).optional(),
  pidsLimit: z.number().int().min(16).max(1024).optional(),
  services: z.array(labServiceSchema).max(6).optional(),
  /** Repo-relative path to the secret-free `seed-recipe.json` (`kovo seed synthesize`); replaces `seedCommand`. */
  seedRecipe: z
    .string()
    .trim()
    .min(1)
    .max(300)
    .refine(
      path =>
        path.endsWith('.json') &&
        !path.startsWith('/') &&
        !path.includes('\\') &&
        !path.split('/').includes('..'),
      {
        error: 'Enter a repo-relative path to a seed-recipe.json file (no `..` segments or `\\`).',
      },
    )
    .optional(),
  /**
   * Retired shell seed command: any present value fails closed with typed `LAB_SEED_COMMAND_RETIRED` guidance.
   * Typed `string` only so pre-cutover producers/consumers outside this slice still compile; no value ever parses.
   */
  seedCommand: z
    .custom<string>(() => false, {
      error: `${LAB_SEED_COMMAND_RETIRED}: ${LAB_SEED_COMMAND_RETIRED_GUIDANCE}`,
      params: { code: LAB_SEED_COMMAND_RETIRED },
    })
    .optional(),
  iastEnabled: z.boolean().optional(),
  iastRuntime: z.enum(['node', 'python', 'jvm', 'generic']).optional(),
  /** Per-project opt-out of `kovo.repoExec` Tier-2 public-registry dependency installs (absent = allowed). */
  allowPublicRegistryDeps: z.boolean().optional(),
})
export type LabConfig = z.output<typeof labConfigSchema>

/** Always true: a lab on this computer is the only target Kovo scans, so no opt-in is left. Goes with its last callers. */
export function isLocalLabEnvEnabled(): boolean {
  return true
}

/** `127.0.0.0/8` only: a private-LAN address may be a company's own staging or production server, never a Kovo lab. */
function isLoopbackIpv4(hostname: string): boolean {
  const octets = hostname.split('.').map(Number)
  return (
    octets.length === 4 &&
    octets[0] === 127 &&
    octets.every(o => Number.isInteger(o) && o >= 0 && o <= 255)
  )
}

function parsePublicOrigin(input: string): string | null {
  try {
    const url = new URL(input.includes('://') ? input : 'https://' + input)
    if (
      url.protocol !== 'https:' ||
      url.username ||
      url.password ||
      url.port ||
      url.pathname !== '/' ||
      url.search ||
      url.hash ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(
        url.hostname,
      ) ||
      /^[\d.]+$/.test(url.hostname)
    )
      return null
    return url.origin
  } catch {
    return null
  }
}

/**
 * A lab target: loopback, a `*.localhost` name (RFC 6761, never public DNS) or a one-label container name of the lab's
 * Docker network. Every other dotted name, private-LAN address and public address is refused.
 */
function parseLabOrigin(input: string): string | null {
  try {
    const url = new URL(input.includes('://') ? input : 'http://' + input)
    if (
      (url.protocol !== 'http:' && url.protocol !== 'https:') ||
      url.username ||
      url.password ||
      url.pathname !== '/' ||
      url.search ||
      url.hash
    )
      return null
    const host = url.hostname.toLowerCase()
    if (!host) return null
    if (host === 'localhost' || host === '[::1]' || host === '::1') {
      return url.origin
    }
    if (/^[\d.]+$/.test(host)) {
      return isLoopbackIpv4(host) ? url.origin : null
    }
    // A cloud metadata name has one label too, but is never a lab.
    if (host === 'metadata') return null
    const labels = host.split('.')
    if (labels.length > 1 && labels.at(-1) !== 'localhost') return null
    return labels.every(label => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))
      ? url.origin
      : null
  } catch {
    return null
  }
}

/**
 * The one seed-origin rule shared by the server schemas below and the client chip editor: a local-lab project takes lab
 * origins (`parseLabOrigin`), any other a strict public HTTPS hostname, which a draft may hold but no run may scan
 * ({@link isScanTargetOrigin}). Returns the normalized origin or null. `_labEnabled` is ignored, for callers that still
 * pass the retired opt-in.
 */
export function parseSeedOrigin(
  input: string,
  environment: 'public' | 'local-lab',
  _labEnabled?: boolean,
): string | null {
  const trimmed = input.trim()
  return environment === 'local-lab' ? parseLabOrigin(trimmed) : parsePublicOrigin(trimmed)
}

/** Whether a run may scan this origin: an app on this computer or in one of its labs, and nothing else. */
export function isScanTargetOrigin(origin: string): boolean {
  return parseLabOrigin(origin) !== null
}

/** Why work that sends requests to these origins may not start, in words for the user; null when all are scan targets. */
export function scanTargetRefusal(origins: Iterable<string>): string | null {
  const outside = [...new Set(origins)].filter(origin => !isScanTargetOrigin(origin))
  if (outside.length === 0) return null
  return (
    `Not started: Kovo scans only an app on this computer or in a local lab, not ${outside.join(', ')}. ` +
    'Start the app with `kovo lab boot` and scan that address.'
  )
}

/**
 * A lab project starts only from apps on this computer or in one of its labs (one whose sites were all removed stays a lab).
 * A project with any other site is an older draft: it may be read, never scanned.
 */
export function isLabProject(project: { readonly seeds: readonly string[] }): boolean {
  return project.seeds.every(isScanTargetOrigin)
}

/** {@link isLabProject} in the words the lab runner and the execution seam take. */
export function projectEnvironment(project: {
  readonly seeds: readonly string[]
}): 'public' | 'local-lab' {
  return isLabProject(project) ? 'local-lab' : 'public'
}

export const publicAssetOrigin = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .transform((input, ctx) => {
    const parsed = parseSeedOrigin(input, 'public')
    if (!parsed) {
      ctx.addIssue({
        code: 'custom',
        message: 'Enter a hostname or HTTPS origin, such as example.com.',
      })
      return z.NEVER
    }
    return parsed
  })

export const LAB_ORIGIN_HINT =
  'Enter an allowed local-lab HTTP/HTTPS origin (localhost, 127.0.0.1, a .localhost name or a lab container name, with an optional port).'

export const labAssetOrigin = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .transform((input, ctx) => {
    const parsed = parseSeedOrigin(input, 'local-lab')
    if (!parsed) {
      ctx.addIssue({
        code: 'custom',
        message: LAB_ORIGIN_HINT,
      })
      return z.NEVER
    }
    return parsed
  })

/** Backwards-compatible public origin schema (strict HTTPS hostname, no port, no IP). */
export const assetOrigin = publicAssetOrigin

/** A public HTTPS origin or a lab origin: where a project signs in, loads page parts from, or is scanned. */
export const scopedAssetOrigin = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .transform((input, ctx) => {
    const parsed = parseSeedOrigin(input, 'local-lab') ?? parseSeedOrigin(input, 'public')
    if (parsed) return parsed
    ctx.addIssue({
      code: 'custom',
      message: 'Enter a hostname or HTTPS origin, such as example.com.',
    })
    return z.NEVER
  })

/** The sites of one project are all lab addresses or all public ones, so one lab address makes every other have to be one. */
export function seedOriginSchema(seeds: readonly string[]) {
  return seeds.some(isScanTargetOrigin) ? labAssetOrigin : publicAssetOrigin
}

/** A host the project may scan or keep in its inventory. */
export function assetOriginForProject(project: { readonly seeds: readonly string[] }) {
  return isLabProject(project) ? labAssetOrigin : publicAssetOrigin
}

/**
 * An origin a project signs in through or loads page parts from, never a scan target: a lab app may use a real provider's
 * test mode, so a local-lab project also takes a public HTTPS origin here.
 */
export function supportOriginForProject(project: { readonly seeds: readonly string[] }) {
  return isLabProject(project) ? scopedAssetOrigin : publicAssetOrigin
}

export const newProject = z
  .object({
    requestId: id,
    name: shortText,
    seeds: z.array(z.string().trim().min(1).max(253)).min(1).max(maxProjectSeeds),
    labConfig: labConfigSchema.optional(),
    sandboxWriteAllowlist: sandboxWriteAllowlistSchema.optional(),
  })
  .transform((data, ctx) => {
    const originSchema = seedOriginSchema(data.seeds)
    const normalizedSeeds: string[] = []
    for (let i = 0; i < data.seeds.length; i += 1) {
      const parsed = originSchema.safeParse(data.seeds[i])
      if (!parsed.success) {
        ctx.addIssue({
          code: 'custom',
          path: ['seeds', i],
          message: parsed.error.issues[0]?.message ?? 'Invalid project seed origin.',
        })
        return z.NEVER
      }
      normalizedSeeds.push(parsed.data)
    }
    return {
      ...data,
      seeds: normalizedSeeds,
    }
  })

export const newRun = z.object({
  requestId: id,
  projectId: id,
  goal: goalText,
  capabilityTier: z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3)]).default(1),
  approvalPolicy: z.enum(approvalPolicies).default('auto_review'),
  approvedPersonaIds: z.array(id).max(32).optional(),
  budgetUsd: z.number().min(minBudgetUsd).max(maxBudgetUsd).default(defaultBudgetUsd),
  budgetRequests: z.number().int().min(0).max(maxBudgetRequests).default(defaultBudgetRequests),
  maxRpsPerOrigin: z
    .number()
    .int()
    .min(1)
    .max(maxRpsPerOriginCeiling)
    .default(defaultMaxRpsPerOrigin),
  workerConcurrency: z
    .number()
    .int()
    .min(1)
    .max(maxWorkerConcurrency)
    .default(defaultWorkerConcurrency),
  workerMaxTurns: z.number().int().min(1).max(maxWorkerMaxTurns).default(defaultWorkerMaxTurns),
  multiTrialEnabled: z.boolean().default(true),
  allowWebSearch: z.boolean().default(true),
})

export const referrerPolicies = [
  'no-referrer',
  'no-referrer-when-downgrade',
  'same-origin',
  'origin',
  'strict-origin',
  'origin-when-cross-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
] as const

export const preparedObservation = z.object({
  status: z.number().int().min(100).max(599),
  mediaType: z.string().regex(/^[a-z0-9.+-]{1,40}\/[a-z0-9.+-]{1,60}$/),
  transportMaxAge: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).nullable(),
  includeSubDomains: z.boolean(),
  recordedAt: z.iso.datetime().optional(),
  contentTypeOptions: z.enum(['absent', 'nosniff', 'unrecognized']).optional(),
  referrerPolicy: z.enum(['absent', 'unrecognized', ...referrerPolicies]).optional(),
  contentSecurityPolicy: z.enum(['absent', 'enforced', 'report-only', 'unrecognized']).optional(),
  frameProtection: z
    .enum(['absent', 'x-frame-options', 'csp-frame-ancestors', 'both', 'unrecognized'])
    .optional(),
  serverDisclosure: z.enum(['absent', 'generic', 'technology']).optional(),
  corsPolicy: z
    .enum([
      'absent',
      'restricted',
      'wildcard',
      'reflected-origin',
      'reflected-origin-with-credentials',
    ])
    .optional(),
  errorExposure: z.enum(['none', 'internal-details', 'stack-trace']).optional(),
  sessionCookiePolicy: z.enum(['none', 'secure-httponly', 'secure-only', 'insecure']).optional(),
})

export const addCandidate = z.object({
  origin: scopedAssetOrigin,
  source: shortText,
  thirdParty: z.boolean(),
})

export const projectAsset = addCandidate.extend({
  requestId: id,
  projectId: id,
})

export const importProjectSpec = z.object({
  requestId: id,
  projectId: id,
  name: shortText,
  kind: z.enum(['openapi', 'graphql', 'routes', 'notes']),
  origin: scopedAssetOrigin.optional(),
  content: z.string().min(1).max(maxSpecBytes),
})

export type PreparedObservation = z.output<typeof preparedObservation>
