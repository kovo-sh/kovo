/**
 * A local-lab project's faked vendor routes (`domain/lab-vendor-routes.ts`), registered by `kovo lab boot` on every
 * boot and read by the browsers that visit the project's lab (`boundary/egress/lab-vendor-route.ts`).
 *
 * - Registration: only a local-lab project has routes; the CA must parse as one CA certificate (never a key). A boot
 *   registers `none` when its lab fakes no vendor, so a previous boot's routes never outlive it.
 * - Reading: a project that is not local-lab never has routes, whatever its row holds.
 */
import { isLabProject } from '../../../domain/project-inputs.ts'
import { X509Certificate } from 'node:crypto'
import type { z } from 'zod'
import {
  isLabDataStore,
  type LabVendorRoutes,
  type registerLabVendorRoutesSchema,
} from '../../../domain.ts'
import type { BoundaryStore as Store, RealStore } from '../../core/ports/boundary-storage.ts'
import { uncoveredOriginsOf, type RunInventory } from '../../core/scope/uncovered-origins.ts'
import { forgetUndecidedChecks } from './persona-sign-in-check.ts'

const NO_ROUTES: LabVendorRoutes = Object.freeze({ kind: 'none' })

/** The CA certificate as one parsed CA, else a refusal naming why. */
function assertLabCa(caPem: string): void {
  let cert: X509Certificate
  try {
    cert = new X509Certificate(caPem)
  } catch {
    throw new Error('The lab CA certificate does not parse as an X.509 certificate.')
  }
  if (!cert.ca) throw new Error('The lab CA certificate is not a CA certificate.')
}

/**
 * `kovo lab boot`: replace the project's faked vendor routes, the outside hosts its lab lists and the places where it keeps its
 * data (only those of the expected form). Returns the routed host names. Every boot registers them, so this is also where the server learns of a new boot ({@link forgetUndecidedChecks}).
 */
export function registerLabVendorRoutes(
  storage: Store,
  input: z.output<typeof registerLabVendorRoutesSchema>,
): { id: string; hosts: string[] } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    if (!isLabProject(project)) {
      throw new Error(
        'Only a local-lab project (the project kovo lab boot registers) has faked vendor routes.',
      )
    }
    const routes: LabVendorRoutes = input.routes
    if (routes.kind === 'gate' && routes.caPem !== null) assertLabCa(routes.caPem)
    storage.boundaryRows.setProjectLabVendorRoutes(project.id, routes)
    storage.boundaryRows.setProjectLabListedHosts(project.id, input.listedHosts)
    const dataStores = input.dataStores.filter(isLabDataStore)
    storage.boundaryRows.setProjectLabDataStores(project.id, dataStores)
    forgetUndecidedChecks(storage, project.id)
    const hosts = routes.kind === 'gate' ? routes.hosts.map(h => h.host) : []
    storage.event(
      null,
      'project.lab_vendor_routes_registered',
      'Lab faked vendor routes registered.',
      {
        projectId: project.id,
        hosts,
        listedHosts: input.listedHosts,
        dataStores,
        dataStoresLeftOut: input.dataStores.length - dataStores.length,
      },
    )
    return { id: project.id, hosts }
  })
}

/** The project's routes: its registered ones for a local-lab project, `none` for any other project. */
export function projectLabVendorRoutes(
  storage: Pick<Store, 'project' | 'boundaryRows'> & RealStore,
  projectId: string,
): LabVendorRoutes {
  if (!isLabProject(storage.project(projectId))) return NO_ROUTES
  return storage.boundaryRows.projectLabVendorRoutes(projectId)
}

/** Where the project's lab keeps its data, as its last boot said; none for a project that is not local-lab. */
export function projectLabDataStores(
  storage: Pick<Store, 'project' | 'boundaryRows'> & RealStore,
  projectId: string,
): readonly string[] {
  if (!isLabProject(storage.project(projectId))) return []
  return storage.boundaryRows.projectLabDataStores(projectId)
}

/** The vendor of its route (`NEON.routes` in `packages/cli/src/lab-neon.mjs`). */
const NEON = 'neon'
/** Its library hands this header on, so an app's own address gives such answers too. */
const NEON_NOTE =
  'Answers with `x-neon-ret-request-id: kovo-lab-...` come from Better Auth, which the lab runs as Neon Auth, and not from the app.'

/** The lab's addresses outside the run, beside the stores and services it is told of: the run must not take them for missing. */
const uncoveredLines = (run: RunInventory): readonly string[] => {
  const origins = uncoveredOriginsOf(run)
  if (origins.length === 0) return []
  return [
    `Addresses of this project that this run does not cover: ${origins.join(', ')}. Kovo refuses every request to them, which does ` +
      'not say whether anything is there: report what needs them as not covered, not as missing.',
  ]
}

/** What a run is told of the project's lab: the services Kovo runs in it, as its last boot routed them, and what it does not cover. */
export function projectLabNotes(
  storage: Pick<Store, 'project' | 'boundaryRows'> & RealStore,
  run: RunInventory & { readonly projectId: string },
): readonly string[] {
  if (!isLabProject(storage.project(run.projectId))) return []
  const routes = projectLabVendorRoutes(storage, run.projectId)
  const hosts = routes.kind === 'gate' ? routes.hosts : []
  return [
    ...(hosts.some(({ vendor }) => vendor === NEON) ? [NEON_NOTE] : []),
    ...uncoveredLines(run),
  ]
}
