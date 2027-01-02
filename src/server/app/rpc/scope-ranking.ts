/**
 * Server-authoritative scope ranking for the run consent/review view (`runData`): which of a lab's hosts are
 * pre-selected, and the order they are listed in. The client never derives either on its own.
 */
import { isScanTargetOrigin } from '../../../domain/project-inputs.ts'
import type { EndpointSource, PersonaLoginConfig } from '../../../domain.ts'

export interface ServerScopeRanking {
  /** Every candidate id: seeds, then hosts a repo / spec declares, then other first-party hosts, then third-party. */
  rankedScopeAssetIds: string[]
  recommendedScopeAssetIds: string[]
  highSignalScopeAssetIds: string[]
}

/** Canonical `scheme://host[:port]` key so `https://a.example/`, `https://A.example` match. */
function scopeOriginKey(raw: string): string | null {
  try {
    const url = new URL(raw)
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
    return url.origin.toLowerCase().replace(/\.(?=(?::\d+)?$)/, '')
  } catch {
    return null
  }
}

const scopeOriginKeys = (origins: readonly string[]): Set<string> =>
  new Set(origins.map(scopeOriginKey).filter((key): key is string => key !== null))

/** Non-secret persona fields that name the hosts a bound test account starts on. */
export interface ScopePersonaOrigins {
  id: string
  originAllowlist?: readonly string[] | null
  loginConfig?: Pick<PersonaLoginConfig, 'loginUrl' | 'verifyOrigin'> | null
}

/**
 * Origins a bound persona starts on (`loginConfig.loginUrl`, `loginConfig.verifyOrigin`,
 * `originAllowlist`). Bound = listed in `approvedPersonaIds`, or every project persona when the
 * run has not bound any yet (consent phase). Third-party hosts among them are filtered later by
 * `computeServerScopeRanking`, which never pre-selects a third-party candidate for a persona.
 */
export function personaScopeOrigins(
  personas: readonly ScopePersonaOrigins[] | null | undefined,
  approvedPersonaIds: readonly string[] | null | undefined,
): string[] {
  const list = personas ?? []
  const approved = new Set(approvedPersonaIds ?? [])
  const bound = approved.size > 0 ? list.filter(p => approved.has(p.id)) : list
  const out = new Map<string, string>()
  for (const persona of bound) {
    const raw = [persona.loginConfig?.loginUrl, persona.loginConfig?.verifyOrigin, ...(persona.originAllowlist ?? [])]
    for (const value of raw) {
      if (!value) continue
      const key = scopeOriginKey(value)
      if (key && !out.has(key)) out.set(key, new URL(value).origin)
    }
  }
  return [...out.values()]
}

/** `EndpointSource` members a repo / spec declares. Exact enum members, never substrings of free-form operator text. */
const DECLARED_SURFACE_SOURCES: Readonly<Partial<Record<EndpointSource, true>>> = { openapi: true, graphql: true, repo_ast: true }

interface ScopeCandidate {
  id: string
  origin: string
  source?: string
  thirdParty: boolean
}

/**
 * Pre-selection: a confirmed scope revision is used verbatim. Before one exists, approved Inventory hosts and
 * first-party hosts a bound persona starts on are always selected; a project without a saved scope adds its other
 * first-party hosts that Kovo may scan: a stored host outside every lab (from the retired subdomain discovery, say) stays
 * unchecked.
 */
export function computeServerScopeRanking(
  run: { scopeRevision: number; approved: readonly string[]; candidates: readonly ScopeCandidate[] },
  project: {
    seeds: readonly string[]
    defaultScope: readonly string[]
    /** Bound persona starting origins (`personaScopeOrigins`); always pre-selected unless third-party. */
    personaOrigins?: readonly string[]
  },
): ServerScopeRanking {
  const seedKeys = scopeOriginKeys(project.seeds)
  const approvedKeys = scopeOriginKeys(project.defaultScope)
  const personaKeys = scopeOriginKeys(project.personaOrigins ?? [])

  const tierOf = (c: ScopeCandidate): number => {
    if (c.thirdParty) return 3
    const key = scopeOriginKey(c.origin)
    if (key !== null && seedKeys.has(key)) return 0
    return Object.hasOwn(DECLARED_SURFACE_SOURCES, c.source ?? '') ? 1 : 2
  }

  const pinned = run.candidates.filter(c => {
    const key = scopeOriginKey(c.origin)
    return key !== null && (approvedKeys.has(key) || (!c.thirdParty && personaKeys.has(key)))
  })
  const named = run.candidates.filter(c => !c.thirdParty && isScanTargetOrigin(c.origin))
  const idsOf = (candidates: readonly ScopeCandidate[]): string[] => [...new Set(candidates.map(c => c.id))]
  const highSignal = idsOf([...pinned, ...named])
  const fresh = project.defaultScope.length > 0 ? idsOf(pinned) : highSignal

  return {
    rankedScopeAssetIds: run.candidates.toSorted((a, b) => tierOf(a) - tierOf(b)).map(c => c.id),
    recommendedScopeAssetIds: run.scopeRevision > 0 ? [...run.approved] : fresh,
    highSignalScopeAssetIds: highSignal,
  }
}
