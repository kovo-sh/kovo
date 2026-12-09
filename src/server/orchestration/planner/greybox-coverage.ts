/**
 * Universal LLM-gated grey-box coverage guidance, anti-spin continuation capping,
 * minted-capability read-only -> mutating terminal escalation, and code-audit closure guards.
 *
 * Strictly zero app/route hardcoding, zero `new RegExp(...)`, and strictly 0% effect under
 * `--no-llm` / `capabilityTier === 0` / white-box (`sourceMounted === true`).
 */
import { listMountedRepos, projectReposDir } from '../../remediation/github-repo-sync.ts'
import type { Run, Store } from '../../store.ts'

/** Disposition enum values that keep an audit lead open; any other recorded disposition fails closed. */
const CODE_AUDIT_OPEN_DISPOSITIONS = new Set(['open', 'suspected', 'suspect', 'unverified', 'pending', 'needs_verification', 'vulnerable'])

/**
 * True when a code-audit / policy-gap fact reports closure, refutation, or hardening (never promotable). Reads only
 * structured fields: closure booleans, or any recorded `status`/`verdict`/`outcome`/`resolution`/`disposition`
 * outside the open enum (closed, ruled_out, refuted, benign, free text, ... all fail closed).
 */
export function isClosedOrRefutedAuditFact(fact: { data: unknown }): boolean {
  const data = (fact.data && typeof fact.data === 'object' ? fact.data : {}) as Record<string, unknown>
  if (data.closed === true || data.ruledOut === true || data.vulnerable === false || data.confirmedSafe === true) return true
  for (const key of ['status', 'verdict', 'outcome', 'resolution', 'disposition']) {
    const value = data[key]
    const raw = typeof value === 'string' ? value.trim().toLowerCase().replaceAll('-', '_') : ''
    if (raw && !CODE_AUDIT_OPEN_DISPOSITIONS.has(raw)) return true
  }
  return false
}
/**
 * True when a run has mounted source repositories (or the caller states `explicitSourceMounted`). Assignments carry no
 * structured code-audit discriminator, and `phase === 'threat_model'` also covers every Phase-0 discovery worker, so
 * worker records never imply source context.
 */
export function hasActiveSourceAuditContext(storage: Store, run: Pick<Run, 'id' | 'projectId'>, explicitSourceMounted?: boolean): boolean {
  if (explicitSourceMounted !== undefined) return explicitSourceMounted
  try { return listMountedRepos(projectReposDir(storage.directory, run.projectId)).length > 0 } catch { return false }
}
