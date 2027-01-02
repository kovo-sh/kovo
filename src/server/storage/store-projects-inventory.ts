/**
 * `ProjectsRepository` layer: bulk inventory scope/removal.
 */
import { and, eq, inArray, type SQL } from 'drizzle-orm'
import { hiddenText } from '../core/redact/hidden-text.ts'
import * as tables from './schema.ts'
import { ProjectsRepositoryAssets } from './store-projects-assets.ts'

/** SQLite bound-parameter batch size for asset-id `IN (...)` lists (batching, never truncation). */
const SQLITE_ID_BATCH = 500

export abstract class ProjectsRepositoryInventory extends ProjectsRepositoryAssets {
  /** Batched `IN (...)` filter over the project's asset ids (batching only; every id is processed). */
  private assetIdBatches(projectId: string, ids: readonly string[]) {
    const batches: SQL[] = []
    for (let offset = 0; offset < ids.length; offset += SQLITE_ID_BATCH) {
      const batch = ids.slice(offset, offset + SQLITE_ID_BATCH)
      batches.push(
        and(
          eq(tables.projectAssets.projectId, projectId),
          inArray(tables.projectAssets.id, batch),
        )!,
      )
    }
    return batches
  }

  private matchProjectAssets(projectId: string, assetIds: readonly string[]) {
    const uniqueIds = [...new Set(assetIds.filter(Boolean))]
    const matched = this.assetIdBatches(projectId, uniqueIds).flatMap(where =>
      this.session.db.select().from(tables.projectAssets).where(where).all(),
    )
    const matchedIds = new Set(matched.map(a => a.id))
    return { matched, ignoredIds: uniqueIds.filter(assetId => !matchedIds.has(assetId)) }
  }

  bulkUpdateProjectAssetScope(input: {
    requestId: string
    projectId: string
    assetIds: string[]
    approveInDefaultScope?: boolean
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const { matched, ignoredIds } = this.matchProjectAssets(project.id, input.assetIds)
      if (matched.length === 0) {
        return {
          id: project.id,
          updatedCount: 0,
          updatedIds: [] as string[],
          ignoredIds,
          defaultScope: [...project.defaultScope],
        }
      }

      let nextDefaultScope = [...project.defaultScope]
      if (input.approveInDefaultScope !== undefined) {
        const matchedOrigins = new Set(matched.map(a => a.origin))
        nextDefaultScope = input.approveInDefaultScope
          ? [...new Set([...nextDefaultScope, ...matched.map(a => a.origin)])]
          : nextDefaultScope.filter(origin => !matchedOrigins.has(origin))
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: nextDefaultScope })
          .where(eq(tables.projects.id, project.id))
          .run()
      }

      const updatedIds = matched.map(a => a.id)
      const actionVerb =
        input.approveInDefaultScope === true
          ? 'Approved'
          : input.approveInDefaultScope === false
            ? 'Unapproved'
            : 'Updated scope settings for'
      this.session.event(
        null,
        'inventory.assets_scope_bulk_updated',
        hiddenText`${actionVerb} ${updatedIds.length} ${updatedIds.length === 1 ? 'host' : 'hosts'} in project scope.`,
        {
          projectId: project.id,
          updatedCount: updatedIds.length,
          ignoredCount: ignoredIds.length,
          ...(input.approveInDefaultScope !== undefined
            ? { approveInDefaultScope: input.approveInDefaultScope }
            : {}),
        },
      )
      return {
        id: project.id,
        updatedCount: updatedIds.length,
        updatedIds,
        ignoredIds,
        defaultScope: nextDefaultScope,
      }
    })
  }

  bulkRemoveProjectAssets(input: { requestId: string; projectId: string; assetIds: string[] }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const { matched, ignoredIds } = this.matchProjectAssets(project.id, input.assetIds)
      if (matched.length === 0) {
        return {
          id: project.id,
          removedCount: 0,
          removedIds: [] as string[],
          ignoredIds,
          defaultScope: [...project.defaultScope],
        }
      }

      const removedIds = matched.map(a => a.id)
      const removedOrigins = new Set(matched.map(a => a.origin))
      for (const where of this.assetIdBatches(project.id, removedIds)) {
        this.session.db.delete(tables.projectAssets).where(where).run()
      }

      const nextDefaultScope = project.defaultScope.filter(origin => !removedOrigins.has(origin))
      const nextSeeds = project.seeds.filter(origin => !removedOrigins.has(origin))
      if (
        nextDefaultScope.length !== project.defaultScope.length ||
        nextSeeds.length !== project.seeds.length
      ) {
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: nextDefaultScope, seeds: nextSeeds })
          .where(eq(tables.projects.id, project.id))
          .run()
      }

      this.session.event(
        null,
        'inventory.assets_bulk_deleted',
        hiddenText`Removed ${removedIds.length} ${removedIds.length === 1 ? 'host' : 'hosts'} from project inventory.`,
        {
          projectId: project.id,
          removedCount: removedIds.length,
          ignoredCount: ignoredIds.length,
        },
      )
      return {
        id: project.id,
        removedCount: removedIds.length,
        removedIds,
        ignoredIds,
        defaultScope: nextDefaultScope,
      }
    })
  }
}
