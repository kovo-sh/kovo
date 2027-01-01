/**
 * Two documents of one run may declare the same operation, one of them with an input the host could not read. That mark must
 * reach `openapi-routes.jsonl` and the ledger from either of them (Rung 1, hermetic, `$0`): real document reader, turn-0
 * seeding, surface adapter and ledger.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  createSeamSurface,
  type OpenapiRouteRow,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'

const A = 'http://app-a.test'
const NOTES = '/api/notes'
/** `POST /api/notes` with one body field, `p`, of this schema. */
const specOf = (p: Readonly<Record<string, unknown>>, title = ''): string => {
  const schema = { type: 'object', properties: { p } }
  const post = { requestBody: { content: { 'application/json': { schema } } } }
  return JSON.stringify({ openapi: '3.0.3', info: { title }, paths: { [NOTES]: { post } } })
}
const TEXT = { type: 'string' }
const MISSING = { $ref: '#/components/schemas/Gone' }
const SPEC = { whole: specOf(TEXT), partial: specOf(MISSING) }
const rowsOf = (spec: string): readonly OpenapiRouteRow[] =>
  servedSpecRoutesOf(spec, 'openapi', { served: A, target: A }).rows.map(r => r.row)

const tempDir = (t: TestContext): string => {
  const root = mkdtempSync(join(tmpdir(), 'repeated-spec-row-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}
const adapterOf = (ledger: RunSurfaceLedger) =>
  new RunSurfaceAdapter({
    ...{ target: A, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'member', authenticated: true }],
  })

for (const [first, second, open] of [
  ['whole', 'partial', true],
  ['partial', 'whole', true],
  ['whole', 'whole', false],
] as const)
  for (const from of ['the repo', 'another stored document'] as const)
    it(`${first} in ${from}, then ${second}: the input check ${open ? 'stays open' : 'closes'}`, async t => {
      const root = tempDir(t)
      const [repo, shared] = [join(root, 'repo'), join(root, 'shared')]
      mkdirSync(repo)
      mkdirSync(shared)
      const inRepo = from === 'the repo'
      if (inRepo) writeFileSync(join(repo, 'openapi.json'), SPEC[first])
      const seam = createSeamSurface({
        ...{ timeline: UNRECORDED_TURN0, runtime: liveHostRuntime, origins: [A] },
        ...{ repoRoot: inRepo ? repo : null, externalReport: null },
        runtimeSpecRows: [...(inRepo ? [] : rowsOf(SPEC[first])), ...rowsOf(SPEC[second])],
        ...{ listTemplates: () => [], rolePairs: () => [], bump: () => {} },
      })
      await seam.seedSharedPlane(shared, new AbortController().signal)
      await seam.drainCodeGraph()
      const ledger = new RunSurfaceLedger()
      const adapter = adapterOf(ledger)
      adapter.seedDeclaredRoutes(planeOpenapiRoutesOf(shared))
      const out = ledger.recordProve({
        ...{ origin: A, method: 'POST', path: NOTES, oracle: 'xss_stored', persona: 'member' },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        probedInput: { kind: 'params', params: [{ plane: 'body', name: 'p' }] },
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
        reasonCode: 'public_operation_veto',
      })
      assert.equal(out.kind, 'recorded')
      const row = adapter.coverage().open_operations.find(r => r.pathTemplate === NOTES)
      assert.equal(row?.outstandingProofFamilies.includes('input_execution') === true, open)
    })

it('a served document adds the row that names the unread input, once', t => {
  const root = tempDir(t)
  const [exchangesDir, plane] = [join(root, 'exchanges'), join(root, 'shared')]
  mkdirSync(exchangesDir)
  const adapter = adapterOf(new RunSurfaceLedger())
  adapter.seedDeclaredRoutes(rowsOf(SPEC.whole))
  let n = 0
  const serve = (spec: string) => {
    const exchangeId = `r1-e${++n}`
    writeFileSync(join(exchangesDir, `${exchangeId}.body`), spec)
    const bodyDigest = createHash('sha256').update(spec).digest('hex')
    const artifact = `/kovo-scratch/exchanges/${exchangeId}`
    const archive = {
      ...{ origin: A, artifact: `${artifact}.body`, meta: `${artifact}.meta.json` },
      ...{ contentType: 'application/json', bodyBytes: spec.length, bodyDigest },
      bodyTruncated: false,
    }
    const exchange = {
      ...{ exchangeId, persona: 'member', method: 'GET', path: '/openapi.json', status: 200 },
      universe: { kind: 'canonical' as const },
      ...{ bytes: spec.length, preview: '', bodyDigest, foreignCanaryHits: [], archive },
    }
    adapter.foldServedSpecs({ exchanges: [exchange], exchangesDir, plane })
    return planeOpenapiRoutesOf(plane).map(r => r.paramRead)
  }
  assert.deepEqual(serve(SPEC.partial), ['partial'])
  assert.deepEqual(serve(specOf(MISSING, 'again')), ['partial'])
  assert.deepEqual(serve(specOf(TEXT, 'again')), ['partial'])
})
