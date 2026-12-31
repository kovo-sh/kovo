/** The ONE Phase-0 parameter write over a real store: the row it left, or `undefined` for a refused parameter. */
import assert from 'node:assert/strict'
import type { ParamLocation } from '../../src/domain.ts'
import { upsertSurfaceParam } from '../../src/server/discovery/providers/phase0/surface-classifier.ts'
import type { RealRunStore } from './real-run-store.ts'

const TARGET = { scopeRevision: 0, origin: 'http://app.test', method: 'GET' } as const
let endpoints = 0

/** Writes `name` onto a fresh endpoint of the seeded run `runId`. */
export function storedSurfaceParam(
  { store }: RealRunStore,
  runId: string,
  name: string,
  location: ParamLocation,
) {
  const pathTemplate = `/surface-${endpoints++}`
  const endpoint = store.upsertEndpoint({ ...TARGET, runId, pathTemplate, source: 'openapi' })
  const written = upsertSurfaceParam(store, {
    ...{ runId, endpointId: endpoint.id, name, location, source: 'test' },
  })
  const rows = store.listEndpointParams(runId, endpoint.id)
  assert.equal(rows.length, written ? 1 : 0, 'the reported verdict is what the store holds')
  return rows[0]
}
