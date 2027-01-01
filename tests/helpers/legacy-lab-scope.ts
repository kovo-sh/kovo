/**
 * A lab project stored before lab origins had to be loopback or a lab name: its scope still holds `origin`, which no
 * call would save today. The layers below the validator must go on refusing such a host by themselves.
 */
import { eq } from 'drizzle-orm'
import { projects } from '../../src/server/storage/schema.ts'
import type { Store } from '../../src/server/store.ts'

export function storeLegacyLabScope(storage: Store, projectId: string, origin: string): void {
  const defaultScope = [...new Set([...storage.project(projectId).defaultScope, origin])]
  storage.db.update(projects).set({ defaultScope }).where(eq(projects.id, projectId)).run()
}

/** Makes the project a public one as stored, its plain-HTTP scope kept: a sign-in to it is then HTTPS-only. */
export function storeAsPublicProject(storage: Store, projectId: string): void {
  const seeds = ['https://app-a.example']
  storage.db.update(projects).set({ seeds }).where(eq(projects.id, projectId)).run()
}
