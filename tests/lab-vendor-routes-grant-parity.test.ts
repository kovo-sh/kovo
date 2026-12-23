/**
 * pmr-34fdb57155b9: every production Grant builder carries the project's lab vendor routes. The non-agentic builder
 * (`Execution.buildGrant`: Phase-0 recon, inline verify, verify replay, retest) once left `labVendorRoutes` unset, so
 * its browsers treated a registered vendor host as off-grant while the agentic session (`buildV9Grant`) followed it.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { LabVendorRoutes } from '../src/domain.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import type { Assignment, Run } from '../src/server/store.ts'
import { Store } from '../src/server/store.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

const ROUTES: LabVendorRoutes = {
  kind: 'gate',
  proxy: { host: '172.30.7.254', port: 3128 },
  caPem: 'synthetic-ca (never parsed by the grant read)',
  hosts: [{ host: 'checkout.vendor-a.example', vendor: 'stripe', label: 'Vendor A' }],
}

type BuildGrant = (
  job: { assignment: Assignment; origins: Set<string>; controller: AbortController },
  run: Run,
  permitted: ReadonlySet<string>,
) => { grant: Grant }

test('Execution.buildGrant reads the lab vendor routes live, and only for a local-lab project', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lvr-grant-'))
  const storage = new Store(dir)
  const engine = new Execution(storage, { backend: new LocalJqBackend() })
  t.after(async () => {
    await stopExecution(engine as never)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const buildGrant = (engine as unknown as { buildGrant: BuildGrant }).buildGrant.bind(engine)
  const grantFor = async (environment: 'local-lab' | 'public') => {
    const setup = await setupApprovedRun(storage, { environment })
    storage.boundaryRows.setProjectLabVendorRoutes(setup.projectId, ROUTES)
    const run = storage.run(setup.runId)
    const origin = run.candidates[0]!.origin
    const worker = storage.makeWorker(
      run,
      'investigation',
      run.candidates[0]!,
      'lvr',
      'grant parity',
    )
    const { grant } = buildGrant(
      { assignment: worker, origins: new Set([origin]), controller: new AbortController() },
      run,
      new Set([origin]),
    )
    return { grant, projectId: setup.projectId }
  }

  const lab = await grantFor('local-lab')
  assert.deepEqual(
    lab.grant.labVendorRoutes,
    ROUTES,
    'a local-lab grant carries the registered routes',
  )
  // A mid-run `kovo lab boot` that fakes nothing clears the routes; the next visit sees it.
  storage.boundaryRows.setProjectLabVendorRoutes(lab.projectId, { kind: 'none' })
  assert.deepEqual(
    lab.grant.labVendorRoutes,
    { kind: 'none' },
    'routes are read live, not snapshotted',
  )

  const pub = await grantFor('public')
  assert.deepEqual(
    pub.grant.labVendorRoutes,
    { kind: 'none' },
    'a public project never has vendor routes',
  )
})
