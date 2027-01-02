/**
 * `ProjectsRepository` layer: single project-asset (inventory host) add/scope/edit/clear/delete and
 * the `saveCandidate` upsert used by run candidates.
 */
import { randomUUID } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import type { z } from 'zod'
import { assetOriginForProject, shortText } from '../../domain.ts'
import type { Candidate, projectAsset } from '../../domain.ts'
import { hiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import { redact } from '../redact.ts'
import * as tables from './schema.ts'
import { ProjectsRepositorySettings } from './store-projects-settings.ts'

export abstract class ProjectsRepositoryAssets extends ProjectsRepositorySettings {
  protected requireProjectAsset(projectId: string, assetId: string) {
    const asset = this.session.db
      .select()
      .from(tables.projectAssets)
      .where(
        and(eq(tables.projectAssets.projectId, projectId), eq(tables.projectAssets.id, assetId)),
      )
      .get()
    if (!asset) throw new Error('Project asset not found.')
    return asset
  }

  addProjectAsset(input: z.output<typeof projectAsset>) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const origin = assetOriginForProject(project).parse(input.origin)
      const candidate = this.saveCandidate(project.id, { ...input, origin })
      // `addProjectAsset` is the operator's explicit Inventory → Add host action (discovery and
      // DNS import go through `saveCandidate` directly), so a first-party host the operator typed
      // in is approved into the project default scope — matching project seeds (createProject /
      // updateProject). Third-party hosts stay under Needs approval until explicitly toggled.
      const approved = !candidate.thirdParty
      if (approved && !project.defaultScope.includes(candidate.origin)) {
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: [...project.defaultScope, candidate.origin] })
          .where(eq(tables.projects.id, project.id))
          .run()
        this.session.event(
          null,
          'inventory.asset_scope_updated',
          hiddenText`Approved manually added host ${hideSecrets(candidate.origin, [])}.`,
          {
            projectId: project.id,
            assetId: candidate.id,
            origin: candidate.origin,
            thirdParty: candidate.thirdParty,
            approvedInDefaultScope: true,
          },
        )
      }
      return { id: candidate.id, approvedInDefaultScope: approved }
    })
  }

  updateProjectAssetScope(input: {
    requestId: string
    projectId: string
    assetId: string
    approveInDefaultScope?: boolean
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.requireProjectAsset(project.id, input.assetId)

      let nextDefaultScope = [...project.defaultScope]
      if (input.approveInDefaultScope !== undefined) {
        if (input.approveInDefaultScope) {
          if (!nextDefaultScope.includes(asset.origin)) nextDefaultScope.push(asset.origin)
        } else {
          nextDefaultScope = nextDefaultScope.filter(origin => origin !== asset.origin)
        }
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: nextDefaultScope })
          .where(eq(tables.projects.id, project.id))
          .run()
      }

      this.session.event(
        null,
        'inventory.asset_scope_updated',
        hiddenText`Updated scope settings for ${hideSecrets(asset.origin, [])}.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: asset.origin,
          thirdParty: asset.thirdParty,
          approvedInDefaultScope: nextDefaultScope.includes(asset.origin),
        },
      )
      return {
        id: asset.id,
        approvedInDefaultScope: nextDefaultScope.includes(asset.origin),
      }
    })
  }

  updateProjectAsset(input: {
    requestId: string
    projectId: string
    assetId: string
    origin?: string
    source?: string
    thirdParty?: boolean
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.requireProjectAsset(project.id, input.assetId)

      const nextOrigin =
        input.origin !== undefined && input.origin.trim() !== asset.origin
          ? assetOriginForProject(project).parse(input.origin)
          : asset.origin
      if (nextOrigin !== asset.origin) {
        const collision = this.session.db
          .select({ id: tables.projectAssets.id })
          .from(tables.projectAssets)
          .where(
            and(
              eq(tables.projectAssets.projectId, project.id),
              eq(tables.projectAssets.origin, nextOrigin),
            ),
          )
          .get()
        if (collision && collision.id !== asset.id) {
          throw new Error('A host with that origin already exists in this project.')
        }
      }

      const nextSource =
        input.source !== undefined ? redact(shortText.parse(input.source)) : asset.source
      const nextThirdParty =
        input.thirdParty !== undefined ? Boolean(input.thirdParty) : asset.thirdParty
      const nextAccessPolicy =
        asset.accessPolicy && nextOrigin !== asset.origin
          ? { ...asset.accessPolicy, origin: nextOrigin }
          : asset.accessPolicy

      this.session.db
        .update(tables.projectAssets)
        .set({
          origin: nextOrigin,
          source: nextSource,
          thirdParty: nextThirdParty,
          ...(nextAccessPolicy !== undefined ? { accessPolicy: nextAccessPolicy } : {}),
        })
        .where(eq(tables.projectAssets.id, asset.id))
        .run()

      if (nextOrigin !== asset.origin) {
        const nextDefaultScope = [
          ...new Set(project.defaultScope.map(o => (o === asset.origin ? nextOrigin : o))),
        ]
        const nextSeeds = [
          ...new Set(project.seeds.map(o => (o === asset.origin ? nextOrigin : o))),
        ]
        if (
          nextDefaultScope.length !== project.defaultScope.length ||
          nextSeeds.length !== project.seeds.length ||
          nextDefaultScope.some((o, i) => o !== project.defaultScope[i]) ||
          nextSeeds.some((o, i) => o !== project.seeds[i])
        ) {
          this.session.db
            .update(tables.projects)
            .set({ defaultScope: nextDefaultScope, seeds: nextSeeds })
            .where(eq(tables.projects.id, project.id))
            .run()
        }
      }

      this.session.event(
        null,
        'inventory.asset_updated',
        hiddenText`Updated host ${hideSecrets(nextOrigin, [])}.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: nextOrigin,
          source: nextSource,
          thirdParty: nextThirdParty,
        },
      )
      return {
        id: asset.id,
        origin: nextOrigin,
        source: nextSource,
        thirdParty: nextThirdParty,
      }
    })
  }

  clearProjectAssetAccessPolicy(input: { requestId: string; projectId: string; assetId: string }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.requireProjectAsset(project.id, input.assetId)

      this.session.db
        .update(tables.projectAssets)
        .set({ accessPolicy: null })
        .where(eq(tables.projectAssets.id, asset.id))
        .run()
      this.session.event(
        null,
        'inventory.access_policy_cleared',
        hiddenText`Cleared access policy for ${hideSecrets(asset.origin, [])}.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: asset.origin,
        },
      )
      return { id: asset.id, origin: asset.origin, cleared: asset.accessPolicy !== null }
    })
  }

  deleteProjectAsset(input: { requestId: string; projectId: string; assetId: string }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const asset = this.requireProjectAsset(project.id, input.assetId)

      this.session.db
        .delete(tables.projectAssets)
        .where(eq(tables.projectAssets.id, asset.id))
        .run()
      const nextDefaultScope = project.defaultScope.filter(origin => origin !== asset.origin)
      const nextSeeds = project.seeds.filter(origin => origin !== asset.origin)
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
        'inventory.asset_deleted',
        hiddenText`Removed host ${hideSecrets(asset.origin, [])} from project inventory.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: asset.origin,
        },
      )
      return { id: asset.id, origin: asset.origin }
    })
  }

  saveCandidate(projectId: string, input: Omit<Candidate, 'id'>, replace = true) {
    const candidate = {
      id: randomUUID(),
      projectId,
      origin: input.origin,
      source: redact(input.source),
      thirdParty: input.thirdParty,
    }
    const insert = this.session.db.insert(tables.projectAssets).values(candidate)
    if (replace)
      return insert
        .onConflictDoUpdate({
          target: [tables.projectAssets.projectId, tables.projectAssets.origin],
          set: {
            source: candidate.source,
            thirdParty: candidate.thirdParty,
          },
        })
        .returning()
        .get()
    insert.onConflictDoNothing().run()
    return this.session.db
      .select()
      .from(tables.projectAssets)
      .where(
        and(
          eq(tables.projectAssets.projectId, projectId),
          eq(tables.projectAssets.origin, input.origin),
        ),
      )
      .get()!
  }
}
