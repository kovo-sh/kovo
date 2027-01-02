/**
 * Persona origin-allowlist scope admission: every persona origin must fall within the project's scope anchors
 * (seeds, defaultScope, non-third-party project assets, or a first-party same-apex sibling). The services of a lab are no
 * siblings (`registrableApex`): an account gets the address of each only where the project lists it. Re-exported by `vault.ts`.
 */
import {
  isIpLiteralHost,
  isMultiTenantPublicSuffix,
  normalizeHostname,
  registrableApex,
} from '../../public-suffix.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

/** The addresses the project lists as its own: seeds, default scope and first-party assets. */
export function collectProjectScopeAnchorOrigins(storage: Store, projectId: string): Set<string> {
  const project = storage.project(projectId)
  const anchors = new Set<string>()
  const add = (raw: string | undefined) => {
    if (!raw) return
    const norm = normalizeScopeOrigin(raw)
    if (norm) anchors.add(norm)
  }
  for (const seed of project.seeds ?? []) add(seed)
  for (const origin of project.defaultScope ?? []) add(origin)
  for (const asset of storage.boundaryRows.projectAssetOrigins(project.id)) {
    if (!asset.thirdParty) add(asset.origin)
  }
  return anchors
}

function originMatchesScopeAnchors(candidateOrigin: string, anchors: ReadonlySet<string>): boolean {
  const normalized = normalizeScopeOrigin(candidateOrigin)
  if (!normalized) return false
  if (anchors.size === 0) return true
  if (anchors.has(normalized)) return true
  let candidateUrl: URL
  try {
    candidateUrl = new URL(normalized)
  } catch {
    return false
  }
  const candHost = normalizeHostname(candidateUrl.hostname)
  if (
    !candHost ||
    candHost === 'localhost' ||
    isIpLiteralHost(candHost) ||
    isMultiTenantPublicSuffix(candHost)
  ) {
    return false
  }
  const candApex = registrableApex(candHost)
  if (!candApex) return false
  const candPort = candidateUrl.port || (candidateUrl.protocol === 'https:' ? '443' : '80')
  for (const anchor of anchors) {
    try {
      const anchorUrl = new URL(anchor)
      if (anchorUrl.protocol !== candidateUrl.protocol) continue
      const anchorPort = anchorUrl.port || (anchorUrl.protocol === 'https:' ? '443' : '80')
      if (anchorPort !== candPort) continue
      const anchorHost = normalizeHostname(anchorUrl.hostname)
      if (
        !anchorHost ||
        anchorHost === 'localhost' ||
        isIpLiteralHost(anchorHost) ||
        isMultiTenantPublicSuffix(anchorHost)
      ) {
        continue
      }
      const anchorApex = registrableApex(anchorHost)
      if (anchorApex && anchorApex === candApex) return true
    } catch {
      continue
    }
  }
  return false
}

/**
 * R4-H-3: Validates that every persona `originAllowlist` entry (every auth kind, on create and update) falls within
 * the project's configured scope (seeds, defaultScope, non-third-party project assets, or first-party same-apex
 * sibling on non-multi-tenant hosts). A project with no scope anchors admits every valid origin.
 */
export function assertOriginsWithinProjectScope(
  storage: Store,
  projectId: string,
  origins: readonly string[],
): string[] {
  const anchors = collectProjectScopeAnchorOrigins(storage, projectId)
  const validated: string[] = []
  for (const raw of origins) {
    const normalized = normalizeScopeOrigin(raw)
    if (!normalized) {
      throw new Error(`Origin "${raw}" is not a valid HTTP(S) origin.`)
    }
    if (!originMatchesScopeAnchors(normalized, anchors)) {
      throw new Error(
        `Origin "${normalized}" is outside the project scope (seeds, default scope and first-party assets); ` +
          'add it to the project scope or remove it from the persona origin allowlist.',
      )
    }
    validated.push(normalized)
  }
  return validated
}
