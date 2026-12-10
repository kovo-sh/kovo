/**
 * The never-populated `CredentialProvenanceStore` (no production `registerDerived` caller) is no longer threaded
 * through the live egress / swarm seam or the plane-1 verify stage: none of those modules imports the store
 * (value or type). The `RunGraph` still owns the one per-run instance until the store itself is deleted.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const config = loadResolverConfig(root)
const STORE_MODULE = 'src/server/core/auth/credential-provenance.ts'
const UNTHREADED_SEAMS = [
  'src/server/engine/live-adapters.ts',
  'src/server/engine/live-egress.ts',
  'src/server/orchestration/run-session-plane1-verify.ts',
  'src/server/orchestration/run-session-pre-swarm.ts',
]

test('live egress, swarm seam, and plane-1 verify modules do not import the credential provenance store', () => {
  for (const file of UNTHREADED_SEAMS) {
    const edges = extractResolvedImports(file, config)
    assert.ok(edges.length > 0, `expected imports for ${file}`)
    const offenders = edges
      .filter(edge => edge.resolved === STORE_MODULE)
      .map(edge => edge.specifier)
    assert.deepEqual(offenders, [], `${file} still imports ${STORE_MODULE}`)
  }
})
