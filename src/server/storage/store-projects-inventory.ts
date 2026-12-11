/**
 * `ProjectsRepository` layer: bulk inventory scope/removal, passive DNS and access-policy import,
 * and the single authoritative discovery reclassification path.
 */
import { randomUUID } from 'node:crypto'
import { and, eq, inArray, type SQL } from 'drizzle-orm'
import type { z } from 'zod'
import type { importAccessPolicy } from '../../access-policy.ts'
import type { importDnsInventory } from '../../domain.ts'
import { parseDnsInventory } from '../../shared/passive-dns.ts'
import { redact } from '../redact.ts'
import * as tables from './schema.ts'
import {
  dnsSourceKey,
  isDiscoveryClassifiedAsset,
  type AssetClassificationInput,
  type AssetReclassificationResult,
} from './store-projects-classification.ts'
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
    includeSubdomains?: boolean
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

      if (input.includeSubdomains !== undefined) {
        const nextFlag = Boolean(input.includeSubdomains)
        const idsToEnable =
          nextFlag && project.environment === 'public'
            ? matched.filter(a => !a.thirdParty).map(a => a.id)
            : []
        const idsToDisable = nextFlag
          ? matched.filter(a => a.thirdParty || project.environment !== 'public').map(a => a.id)
          : matched.map(a => a.id)
        for (const [includeSubdomains, ids] of [
          [true, idsToEnable],
          [false, idsToDisable],
        ] as const) {
          for (const where of this.assetIdBatches(project.id, ids)) {
            this.session.db
              .update(tables.projectAssets)
              .set({ includeSubdomains })
              .where(where)
              .run()
          }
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
        `${actionVerb} ${updatedIds.length} ${updatedIds.length === 1 ? 'host' : 'hosts'} in project scope.`,
        {
          projectId: project.id,
          updatedCount: updatedIds.length,
          ignoredCount: ignoredIds.length,
          ...(input.approveInDefaultScope !== undefined
            ? { approveInDefaultScope: input.approveInDefaultScope }
            : {}),
          ...(input.includeSubdomains !== undefined
            ? { includeSubdomains: input.includeSubdomains }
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
        `Removed ${removedIds.length} ${removedIds.length === 1 ? 'host' : 'hosts'} from project inventory.`,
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

  importProjectDns(input: z.output<typeof importDnsInventory>) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const { zone, candidates } = parseDnsInventory(input.zone, input.document)
      let added = 0
      let reclassified = 0
      for (let offset = 0; offset < candidates.length; offset += 100) {
        const batch = candidates.slice(offset, offset + 100)
        const rows = batch.map(candidate => ({
          ...candidate,
          id: randomUUID(),
          projectId: project.id,
        }))
        const inserted = new Set(
          this.session.db
            .insert(tables.projectAssets)
            .values(rows)
            .onConflictDoNothing()
            .returning({ origin: tables.projectAssets.origin })
            .all()
            .map(row => row.origin),
        )
        added += inserted.size
        // Existing discovery-classified rows are refreshed from the fresh DNS evidence instead of
        // silently keeping a stale `third_party` / `dns_source` (operator-owned rows are skipped).
        for (const candidate of batch) {
          if (inserted.has(candidate.origin)) continue
          const result = this.reconcileAssetClassification(project.id, candidate.origin, {
            thirdParty: candidate.thirdParty,
            thirdPartyReason: candidate.thirdParty
              ? 'dns_export_external_cname'
              : 'dns_export_in_zone',
            dnsSource: candidate.dnsSource,
          })
          if (result.changed) reclassified += 1
        }
      }
      const existing = candidates.length - added
      this.session.event(null, 'inventory.dns_imported', 'Passive DNS inventory imported.', {
        projectId: project.id,
        actorId: this.session.workspace.actorId,
        zone,
        added,
        existing,
        reclassified,
      })
      return { id: project.id, added, existing, reclassified }
    })
  }

  importProjectAccessPolicy(input: z.output<typeof importAccessPolicy>) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const snapshot = input.snapshot
      const json = JSON.stringify(snapshot)
      if (redact(json) !== json)
        throw new Error('Use case, role, and capability labels without credentials.')
      const target = and(
        eq(tables.projectAssets.projectId, project.id),
        eq(tables.projectAssets.origin, snapshot.origin),
      )
      const asset = this.session.db
        .update(tables.projectAssets)
        .set({ accessPolicy: snapshot })
        .where(target)
        .returning({ id: tables.projectAssets.id })
        .get()
      if (!asset) throw new Error('Select a file for an existing project host.')
      this.session.event(
        null,
        'inventory.access_policy_imported',
        'Access policy records imported.',
        {
          projectId: project.id,
          assetId: asset.id,
          actorId: this.session.workspace.actorId,
          recordedAt: snapshot.recordedAt,
          expected: snapshot.expected.length,
          observed: snapshot.observed.length,
        },
      )
      return { id: asset.id, origin: snapshot.origin, cases: snapshot.expected.length }
    })
  }

  /**
   * Single authoritative path for refreshing an existing asset's automated classification when
   * discovery re-observes it (subdomain discovery, Phase-0 CT, passive DNS import).
   *
   * - Operator-owned rows (`!isDiscoveryClassifiedAsset`) are never touched.
   * - `false -> true` (now third-party): clears `include_subdomains` and removes the origin from the
   *   project `defaultScope` (never a project seed) so Scope Review stops pre-checking it.
   * - `true -> false` (previously mis-flagged hosting proxy): clears `third_party`; scope approval
   *   is left to the operator / canonical `admitDynamicOrigin` gate.
   * - A refreshed `dnsSource` with an unchanged verdict updates the evidence only.
   * Emits `asset.reclassified` (scoped to `runId` when given) on every change.
   */
  reconcileAssetClassification(
    projectId: string,
    origin: string,
    next: AssetClassificationInput,
    options: { runId?: string | null } = {},
  ): AssetReclassificationResult {
    return this.session.transaction(() => {
      const project = this.project(projectId)
      const asset = this.session.db
        .select()
        .from(tables.projectAssets)
        .where(
          and(
            eq(tables.projectAssets.projectId, project.id),
            eq(tables.projectAssets.origin, origin),
          ),
        )
        .get()
      if (!asset) return { changed: false, reason: 'not_found' }
      if (!isDiscoveryClassifiedAsset(asset) || project.seeds.includes(asset.origin)) {
        return {
          changed: false,
          reason: 'operator_owned',
          assetId: asset.id,
          prevThirdParty: asset.thirdParty,
        }
      }
      const prevThirdParty = Boolean(asset.thirdParty)
      const nextThirdParty = Boolean(next.thirdParty)
      const dnsSourceUpdated =
        next.dnsSource !== undefined &&
        dnsSourceKey(next.dnsSource) !== dnsSourceKey(asset.dnsSource)
      if (prevThirdParty === nextThirdParty && !dnsSourceUpdated) {
        return { changed: false, reason: 'unchanged', assetId: asset.id, prevThirdParty }
      }
      const includeSubdomains = nextThirdParty ? false : Boolean(asset.includeSubdomains)
      this.session.db
        .update(tables.projectAssets)
        .set({
          thirdParty: nextThirdParty,
          includeSubdomains,
          ...(dnsSourceUpdated ? { dnsSource: next.dnsSource ?? null } : {}),
        })
        .where(eq(tables.projectAssets.id, asset.id))
        .run()

      let removedFromDefaultScope = false
      if (!prevThirdParty && nextThirdParty && project.defaultScope.includes(asset.origin)) {
        this.session.db
          .update(tables.projects)
          .set({ defaultScope: project.defaultScope.filter(o => o !== asset.origin) })
          .where(eq(tables.projects.id, project.id))
          .run()
        removedFromDefaultScope = true
      }

      const verdictChanged = prevThirdParty !== nextThirdParty
      this.session.event(
        options.runId ?? null,
        'asset.reclassified',
        verdictChanged
          ? `Discovery reclassified ${asset.origin} as ${nextThirdParty ? 'third-party' : 'first-party'}.`
          : `Discovery refreshed DNS evidence for ${asset.origin}.`,
        {
          projectId: project.id,
          assetId: asset.id,
          origin: asset.origin,
          prevThirdParty,
          nextThirdParty,
          dnsSourceUpdated,
          includeSubdomains,
          removedFromDefaultScope,
          ...(next.thirdPartyReason
            ? { thirdPartyReason: redact(next.thirdPartyReason).slice(0, 160) }
            : {}),
          ...(next.classifierVersion
            ? { classifierVersion: redact(next.classifierVersion).slice(0, 64) }
            : {}),
        },
      )
      return {
        changed: true,
        assetId: asset.id,
        origin: asset.origin,
        prevThirdParty,
        nextThirdParty,
        dnsSourceUpdated,
        includeSubdomains,
        removedFromDefaultScope,
      }
    })
  }

  /**
   * Run-scoped wrapper used by every classifier-backed discovery caller (`suggestCandidateHost`
   * with DNS evidence, Phase-0 `applyDiscoveredSubdomainsToRun`): reconciles the project asset and
   * patches the matching `run.candidates` entry so Scope Review and `admitDynamicOrigin` see the
   * fresh `thirdParty` instead of the stale one. Run approval itself is left untouched.
   */
  reconcileRunCandidateClassification(
    runId: string,
    origin: string,
    next: AssetClassificationInput,
  ): AssetReclassificationResult {
    return this.session.transaction(
      () => {
        const run = this.session.requireRun(runId)
        const result = this.reconcileAssetClassification(
          run.projectId,
          origin,
          {
            thirdPartyReason: next.thirdParty
              ? 'discovery_third_party_dns'
              : 'discovery_first_party_dns',
            ...next,
          },
          { runId: run.id },
        )
        if (!result.changed || !run.candidates.some(candidate => candidate.origin === origin))
          return result
        const candidates = run.candidates.map(candidate =>
          candidate.origin === origin
            ? {
                ...candidate,
                thirdParty: result.nextThirdParty,
                includeSubdomains: result.includeSubdomains,
                ...(next.dnsSource !== undefined ? { dnsSource: next.dnsSource } : {}),
              }
            : candidate,
        )
        this.session.db
          .update(tables.runs)
          .set({ candidates })
          .where(
            and(eq(tables.runs.id, run.id), eq(tables.runs.workspaceId, this.session.workspace.id)),
          )
          .run()
        return result
      },
      { behavior: 'immediate' },
    )
  }
}
