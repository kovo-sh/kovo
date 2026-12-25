/** Test inputs of the branded seam types, minted through the same single parsers production uses. */
import assert from 'node:assert/strict'
import {
  brandPhase2AbortSignal,
  type Phase2AbortSignal,
} from '../../src/server/core/lifecycle/phase-signals.ts'
import {
  parseRepoRelativePath,
  type RepoRelativePath,
} from '../../src/server/core/path/repo-relative-path.ts'
import {
  parseCanonicalOperationKey,
  type CanonicalOperationKey,
} from '../../src/server/core/url/lead-operation-key.ts'

export function operationKey(raw: string): CanonicalOperationKey {
  const key = parseCanonicalOperationKey(raw)
  assert.ok(key !== null, `'${raw}' is not METHOD /path`)
  return key
}

export function repoPath(raw: string): RepoRelativePath {
  const parsed = parseRepoRelativePath(raw)
  assert.ok(parsed.kind === 'ok', `'${raw}' is not a repo-relative path`)
  return parsed.path
}

/** A review signal nothing aborts. */
export const livePhase2Signal = (): Phase2AbortSignal =>
  brandPhase2AbortSignal(new AbortController().signal)
