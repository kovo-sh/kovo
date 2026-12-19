/**
 * `ProofScriptInput.matrixCell` survives proof-artifact persistence and the Gate-6 retest (Rung 1, < 5s, no network).
 *
 * A proof confirmed with `kovo-run --from r<N> --cell <persona>@<rowId>` settled exactly ONE matrix probe. Its persisted
 * artifact must carry that cell through the storage round trip, and `retestProveScript` must replay the same cell: the
 * full persona x row fan-out is a different exchange set (`ambiguous_probe_tag` here), never the sealed proof. A stored
 * artifact without the key cannot prove which cells were confirmed and fails closed (`inconclusive`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  validatePersistedProveArtifact,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'

const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'carol', tenant: 't-c', role: 'member', authenticated: true, routingHeaders: {} },
])

const READ_MATRIX_SCRIPT =
  "await kovo.matrix({ mode: 'read', owner: 'alice', create: { request: { method: 'POST', url: '/items', " +
  "json: { title: '{{victimCanary}}' } }, bind: { id: '/id' }, beforeRead: { url: '/items/{{id}}' } }, " +
  "template: { url: '/items/{{id}}' } })"

const CELL = { persona: 'bob', rowId: 'disposable' } as const

/** An items app; `ownerOnly` = the clean twin (a non-owner read is 404). */
function itemsSend(ownerOnly: boolean): CodingProveHostOptions['send'] {
  const items = new Map<string, { owner: string; title: string }>()
  const json = (status: number, body: unknown) => ({
    status,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return async (persona, req) => {
    if (persona === 'anonymous') return json(401, { error: 'auth' })
    const path = new URL(req.url).pathname
    if (req.method === 'POST' && path === '/items') {
      const id = String(items.size + 1)
      const { title } = JSON.parse(String(req.body)) as { title: string }
      items.set(id, { owner: persona, title })
      return json(201, { id })
    }
    const item = items.get(path.split('/').at(-1) ?? '')
    if (!item || (ownerOnly && item.owner !== persona)) return json(404, {})
    return json(200, { title: item.title })
  }
}

/** Confirm on the vulnerable app, then persist + reload the artifact exactly as the seam / Gate-6 do. */
async function confirmedArtifact(
  extra: Partial<ProofScriptInput>,
): Promise<PersistedProveArtifact> {
  const proof: ProofScriptInput = {
    oracle: 'tenancy_canary',
    mode: 'read',
    script: READ_MATRIX_SCRIPT,
    hypothesis: 'cross-tenant item read',
    ...extra,
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'matrix-cell-artifact-confirm',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    send: itemsSend(false),
  })
  const outcome = await host.runProofScript(proof)
  assert.equal(outcome.confirmed, true, outcome.hint ?? '')
  const built = buildPersistedProveArtifact({
    proof,
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    createdAt: 1,
  })
  return validatePersistedProveArtifact(JSON.parse(proveArtifactStorageRow(built).artifactJson))
}

function retest(artifact: PersistedProveArtifact, ownerOnly: boolean) {
  const ports = proveHostTestPorts()
  return retestProveScript(artifact, {
    runId: `matrix-cell-artifact-retest-${ownerOnly ? 'clean' : 'vuln'}`,
    send: itemsSend(ownerOnly),
    personas: PERSONAS,
    evidence: ports.evidence,
    getRoleDenialWitnesses: ports.getRoleDenialWitnesses,
    kernel: ports.kernel,
    endSession: ports.endSession,
    sourceRepo: ports.sourceRepo,
    sendWebsocket: ports.sendWebsocket,
    positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' } as const,
  })
}

describe('prove artifact + Gate-6 retest keep the confirmed --cell', () => {
  test('the stored artifact carries the cell and the retest replays that one cell', async () => {
    const artifact = await confirmedArtifact({ matrixCell: CELL })
    assert.equal(artifact.replay, 'sealed')
    assert.deepEqual(artifact.matrixCell, CELL)
    const vuln = await retest(artifact, false)
    assert.equal(vuln.verdict, 'reproduced', vuln.reasonCode)
    assert.notEqual(vuln.settled?.reasonCode, 'ambiguous_probe_tag')
    // Clean twin (owner-only reads): the one-cell replay never reproduces.
    const clean = await retest(artifact, true)
    assert.notEqual(clean.verdict, 'reproduced')
  })

  test('dropping the cell replays the full fan-out, a different proof (ambiguous, never reproduced)', async () => {
    const artifact = await confirmedArtifact({ matrixCell: CELL })
    const fanOut = await retest({ ...artifact, matrixCell: null }, false)
    assert.notEqual(fanOut.verdict, 'reproduced')
    assert.equal(fanOut.settled?.reasonCode, 'ambiguous_probe_tag')
  })

  test('an artifact without the matrixCell key, or with a malformed cell, fails closed', async () => {
    const artifact = await confirmedArtifact({ matrixCell: CELL })
    const { matrixCell: _dropped, ...legacy } = artifact
    const missing = await retest(legacy as unknown as PersistedProveArtifact, false)
    assert.equal(missing.verdict, 'inconclusive')
    assert.equal(missing.reasonCode, 'prove_artifact_field_invalid')
    assert.equal(missing.settled, null)
    for (const bad of [
      { persona: 'bob' },
      { persona: '', rowId: 'x' },
      { ...CELL, extra: 1 },
      'bob@x',
    ]) {
      assert.throws(
        () => validatePersistedProveArtifact({ ...artifact, matrixCell: bad }),
        /prove_artifact_field_invalid: matrixCell/,
      )
    }
  })

  test('an unnarrowed proof persists matrixCell: null', async () => {
    const built = buildPersistedProveArtifact({
      proof: {
        oracle: 'tenancy_canary',
        mode: 'read',
        script: READ_MATRIX_SCRIPT,
        hypothesis: 'h',
      },
      targetOrigin: ORIGIN,
      personas: PERSONAS,
      createdAt: 1,
    })
    assert.equal(built.matrixCell, null)
    const stored = validatePersistedProveArtifact(
      JSON.parse(proveArtifactStorageRow(built).artifactJson),
    )
    assert.equal(stored.matrixCell, null)
  })
})
