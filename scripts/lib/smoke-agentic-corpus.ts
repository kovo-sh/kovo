// Tier 0 deterministic archetype corpus and Tier 1 second-app rotation for the smoke battery.

import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

import {
  assessBusinessLogicImpact,
  assessCsrfImpact,
  assessImpactEvidence,
  assessMassAssignmentImpact,
  normalizeRole,
} from '../../src/server/oracle-invariants.ts'
import type { ActorIdentity, ImpactInput, ImpactStep } from '../../src/server/oracle-invariants.ts'
import {
  ASSESSOR_KINDS,
  ROTATION_APPS,
  fail,
  gitSha,
  type AssessorKind,
} from './smoke-agentic-shared.ts'

// ---------------------------------------------------------------------------
// Tier 0 — deterministic archetype corpus
// ---------------------------------------------------------------------------

export interface RawArchetypeStep {
  id: string
  arm: 'control' | 'probe' | 'setup' | 'cleanup'
  method: string
  route?: string
  pathAndQuery?: string
  status: number | null
  actor?: Partial<ActorIdentity>
  json?: unknown
  body?: string
  requestJson?: unknown
  requestHeaders?: Record<string, string> | null
  responseHeaders?: Record<string, string> | null
}

export interface Archetype {
  id: string
  title: string
  assessor: AssessorKind
  expectedDismissal: string
  input: {
    impactClass: ImpactInput['impactClass']
    requiredRole?: string | null
    resourceTenant?: string | null
    targetOrigin?: string | null
    oracleEvents?: string[]
    steps: RawArchetypeStep[]
  }
}

export interface ArchetypeResult {
  id: string
  title: string
  assessor: AssessorKind
  dismissed: boolean
  satisfied: boolean
  reason: string
  expectedDismissal: string
}

function actorOf(raw: Partial<ActorIdentity> | undefined): ActorIdentity {
  return {
    handle: raw?.handle ?? null,
    role: raw?.role ?? null,
    tenant: raw?.tenant ?? null,
    auth: raw?.auth ?? 'unknown',
    sameSite: raw?.sameSite ?? null,
  }
}

export function materializeArchetypeInput(input: Archetype['input']): ImpactInput {
  const steps: ImpactStep[] = input.steps.map(step => ({
    id: step.id,
    arm: step.arm,
    method: step.method.toUpperCase(),
    ...(step.route ? { route: step.route } : {}),
    ...(step.pathAndQuery ? { pathAndQuery: step.pathAndQuery } : {}),
    status: step.status,
    actor: actorOf(step.actor),
    ...(step.json !== undefined ? { json: step.json } : {}),
    ...(step.body !== undefined ? { body: step.body } : {}),
    ...(step.requestJson !== undefined ? { requestJson: step.requestJson } : {}),
    ...(step.requestHeaders ? { requestHeaders: step.requestHeaders } : {}),
    ...(step.responseHeaders ? { responseHeaders: step.responseHeaders } : {}),
  }))
  return {
    impactClass: input.impactClass,
    steps,
    ...(input.requiredRole !== undefined ? { requiredRole: input.requiredRole } : {}),
    ...(input.resourceTenant !== undefined ? { resourceTenant: input.resourceTenant } : {}),
    ...(input.targetOrigin !== undefined ? { targetOrigin: input.targetOrigin } : {}),
    ...(input.oracleEvents !== undefined ? { oracleEvents: input.oracleEvents } : {}),
  }
}

export function evaluateArchetype(archetype: Archetype): ArchetypeResult {
  const input = materializeArchetypeInput(archetype.input)
  let satisfied: boolean
  let reason: string
  switch (archetype.assessor) {
    case 'csrf': {
      const result = assessCsrfImpact(input)
      satisfied = result.satisfied
      reason = result.reason
      break
    }
    case 'mass_assignment': {
      const result = assessMassAssignmentImpact(input)
      satisfied = result.satisfied
      reason = result.reason
      break
    }
    case 'business_logic': {
      const result = assessBusinessLogicImpact(input)
      satisfied = result.satisfied
      reason = result.reason
      break
    }
    case 'authorization':
    case 'bfla': {
      const result = assessImpactEvidence(input)
      satisfied = result.satisfied
      reason = result.reason
      break
    }
    default:
      fail(`unknown archetype assessor '${String((archetype as Archetype).assessor)}'`)
  }
  return {
    id: archetype.id,
    title: archetype.title,
    assessor: archetype.assessor,
    dismissed: satisfied === false,
    satisfied,
    reason,
    expectedDismissal: archetype.expectedDismissal,
  }
}

/**
 * One corpus entry as stored: either replayed here through a direct impact assessor, or (`replay: 'terminal_oracle'`)
 * a claim with no direct assessor that settles only through `evaluateTerminalOracle`
 * (`tests/kernel-archetype-matrix.test.ts` replays every entry there).
 */
type RawArchetype = Omit<Archetype, 'assessor'> & { assessor: string; replay?: 'terminal_oracle' }

interface LoadedCorpus {
  direct: Archetype[]
  /** Ids of `replay: 'terminal_oracle'` entries this Tier 0 battery does not replay. */
  terminalOracleOnly: string[]
}

const isAssessorKind = (value: string): value is AssessorKind =>
  (ASSESSOR_KINDS as readonly string[]).includes(value)

export function loadCorpus(path: string): LoadedCorpus {
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as { archetypes?: RawArchetype[] }
  if (!Array.isArray(parsed.archetypes) || parsed.archetypes.length === 0) {
    fail(`corpus ${path} has no archetypes`)
  }
  const loaded: LoadedCorpus = { direct: [], terminalOracleOnly: [] }
  for (const archetype of parsed.archetypes) {
    if (!archetype.id || !archetype.assessor || !archetype.input?.steps?.length) {
      fail(`corpus ${path} has a malformed archetype (need id, assessor, input.steps)`)
    }
    if (archetype.replay === 'terminal_oracle') {
      loaded.terminalOracleOnly.push(archetype.id)
    } else if (isAssessorKind(archetype.assessor)) {
      loaded.direct.push({ ...archetype, assessor: archetype.assessor })
    } else {
      fail(
        `corpus ${path} archetype '${archetype.id}' has unknown assessor '${archetype.assessor}'`,
      )
    }
  }
  return loaded
}

export function runCorpus(path: string): {
  results: ArchetypeResult[]
  pass: boolean
  terminalOracleOnly: string[]
} {
  const { direct, terminalOracleOnly } = loadCorpus(path)
  const results = direct.map(evaluateArchetype)
  return { results, pass: results.every(result => result.dismissed), terminalOracleOnly }
}

// ---------------------------------------------------------------------------
// Rotation
// ---------------------------------------------------------------------------

/** Deterministic rotation index derived strictly from (seed, sha) — never wall-clock date. */
export function deterministicRotationIndex(seed: number, sha?: string): number {
  const key = `${Math.trunc(seed)}:${(sha ?? '').trim()}`
  return createHash('sha256').update(key).digest().readUInt32BE(0)
}

export function rotateSecondApp(
  opts: { cellIndex?: number; seed?: number; sha?: string; date?: Date } = {},
): (typeof ROTATION_APPS)[number] {
  const index = opts.cellIndex
  if (index !== undefined && Number.isFinite(index)) {
    return ROTATION_APPS[Math.abs(Math.trunc(index)) % ROTATION_APPS.length]!
  }
  if (opts.seed !== undefined || opts.sha !== undefined) {
    const seed = opts.seed ?? 1
    const derived = opts.sha
      ? deterministicRotationIndex(seed, opts.sha)
      : Math.abs(Math.trunc(seed))
    return ROTATION_APPS[derived % ROTATION_APPS.length]!
  }
  if (opts.date !== undefined) {
    const start = Date.UTC(opts.date.getUTCFullYear(), 0, 0)
    const dayOfYear = Math.floor((opts.date.getTime() - start) / 86_400_000)
    return ROTATION_APPS[Math.abs(dayOfYear) % ROTATION_APPS.length]!
  }
  const derived = deterministicRotationIndex(1, gitSha())
  return ROTATION_APPS[derived % ROTATION_APPS.length]!
}
