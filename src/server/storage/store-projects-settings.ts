/**
 * `ProjectsRepository` layer: project create/update, and lab configuration.
 */
import { randomUUID } from 'node:crypto'
import { eq } from 'drizzle-orm'
import type { z } from 'zod'
import {
  isLabProject,
  labAssetOrigin,
  LabSeedCommandRetiredError,
  legacyLabSeedCommandMigration,
  maxProjectSeeds,
  seedOriginSchema,
  shortText,
} from '../../domain.ts'
import type { LabConfig, newProject } from '../../domain.ts'
import { hiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import { redact } from '../redact.ts'
import * as tables from './schema.ts'
import {
  LAB_ENV_VALUE_MASK,
  ProjectsRepositoryCore,
  toClientProject,
} from './store-projects-core.ts'

/** Replace masked env values with the stored value; a mask with nothing stored fails closed. */
function unmaskEnv(
  next: Record<string, string>,
  stored: Readonly<Record<string, string>> | undefined,
  owner: string,
): Record<string, string> {
  const env = new Map<string, string>()
  for (const [key, value] of Object.entries(next)) {
    if (value !== LAB_ENV_VALUE_MASK) {
      env.set(key, value)
      continue
    }
    const kept = stored && Object.hasOwn(stored, key) ? stored[key] : undefined
    if (kept === undefined) {
      throw new Error(`Environment variable "${key}"${owner} has no stored value; enter a value.`)
    }
    env.set(key, kept)
  }
  return Object.fromEntries(env)
}

/** Inverse of `toClientProject` on save: top-level env and per-service env (matched by service name). */
function unmaskLabConfigEnv(next: LabConfig | null, stored: LabConfig | null): LabConfig | null {
  if (!next) return next
  const storedServiceEnv = new Map((stored?.services ?? []).map(svc => [svc.name, svc.env]))
  return {
    ...next,
    ...(next.env ? { env: unmaskEnv(next.env, stored?.env, '') } : {}),
    ...(next.services
      ? {
          services: next.services.map(svc =>
            svc.env
              ? {
                  ...svc,
                  env: unmaskEnv(
                    svc.env,
                    storedServiceEnv.get(svc.name),
                    ` (service "${svc.name}")`,
                  ),
                }
              : svc,
          ),
        }
      : {}),
  }
}

export abstract class ProjectsRepositorySettings extends ProjectsRepositoryCore {
  createProject(input: z.output<typeof newProject>) {
    return this.session.operate(input, () => {
      if (legacyLabSeedCommandMigration(input.labConfig)) throw new LabSeedCommandRetiredError()
      const originValidator = seedOriginSchema(input.seeds)
      const validatedSeeds = [...new Set(input.seeds.map(seed => originValidator.parse(seed)))]
      const labConfig =
        isLabProject({ seeds: validatedSeeds }) && input.labConfig
          ? input.labConfig
          : input.labConfig?.enabled || input.labConfig?.iastEnabled
            ? (() => {
                throw new Error(
                  'Local-lab execution and IAST telemetry are forbidden on public projects.',
                )
              })()
            : null
      const project = this.session.db
        .insert(tables.projects)
        .values({
          id: randomUUID(),
          workspaceId: this.session.workspace.id,
          tenantId: this.session.tenantId ?? 'default',
          name: redact(input.name),
          seeds: validatedSeeds,
          defaultScope: validatedSeeds,
          labConfig,
          createdAt: Date.now(),
        })
        .returning()
        .get()
      this.session.db
        .insert(tables.projectAssets)
        .values(
          project.seeds.map(origin => ({
            id: randomUUID(),
            projectId: project.id,
            origin,
            source: 'Project seed',
            thirdParty: false,
          })),
        )
        .run()
      this.session.event(null, 'project.created', 'Project created.', {
        projectId: project.id,
      })
      return { id: project.id }
    })
  }

  updateProject(input: { requestId: string; projectId: string; name?: string; seeds?: string[] }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const nextName = input.name !== undefined ? redact(shortText.parse(input.name)) : project.name
      const rawSeeds = input.seeds ?? project.seeds
      if (rawSeeds.length === 0 || rawSeeds.length > maxProjectSeeds) {
        throw new Error(`Project must have between 1 and ${maxProjectSeeds} seed origins.`)
      }
      // A lab project never turns into one with public sites; an older project with public ones may become a lab.
      const originValidator = isLabProject(project) ? labAssetOrigin : seedOriginSchema(rawSeeds)
      const nextSeeds = [...new Set(rawSeeds.map(seed => originValidator.parse(seed)))]
      const prevSeeds = new Set(project.seeds)
      const nextSeedSet = new Set(nextSeeds)
      const removedSeeds = new Set(project.seeds.filter(seed => !nextSeedSet.has(seed)))
      const addedSeeds = nextSeeds.filter(seed => !prevSeeds.has(seed))

      const nextDefaultScope = [
        ...project.defaultScope.filter(origin => !removedSeeds.has(origin)),
        ...addedSeeds.filter(origin => !project.defaultScope.includes(origin)),
      ]

      this.session.db
        .update(tables.projects)
        .set({
          name: nextName,
          seeds: nextSeeds,
          defaultScope: nextDefaultScope,
        })
        .where(eq(tables.projects.id, project.id))
        .run()
      if (addedSeeds.length > 0) {
        this.session.db
          .insert(tables.projectAssets)
          .values(
            addedSeeds.map(origin => ({
              id: randomUUID(),
              projectId: project.id,
              origin,
              source: 'Project seed',
              thirdParty: false,
            })),
          )
          .onConflictDoNothing()
          .run()
      }

      this.session.event(
        null,
        'project.updated',
        hiddenText`Updated project ${hideSecrets(nextName, [])}.`,
        {
          projectId: project.id,
          name: nextName,
          seedsCount: nextSeeds.length,
        },
      )
      return {
        id: project.id,
        name: nextName,
        seeds: nextSeeds,
        defaultScope: nextDefaultScope,
      }
    })
  }

  updateProjectLabConfig(input: {
    requestId: string
    projectId: string
    labConfig: LabConfig | null
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      if (legacyLabSeedCommandMigration(input.labConfig)) throw new LabSeedCommandRetiredError()
      if (input.labConfig?.enabled || input.labConfig?.iastEnabled) {
        if (!isLabProject(project)) {
          throw new Error(
            'Local-lab app execution and IAST telemetry are forbidden on public projects.',
          )
        }
      }
      // Persisted legacy rows may still carry the retired shell `seedCommand`. It never runs: the saved config is
      // rebuilt from the validated (recipe-only) input, and the load surfaces typed migration guidance.
      const retired = legacyLabSeedCommandMigration(project.labConfig)
      if (retired) {
        this.session.event(
          null,
          'project.lab_seed_command_retired',
          hideSecrets(retired.guidance, []),
          {
            projectId: project.id,
            code: retired.code,
          },
        )
      }
      const nextConfig = isLabProject(project)
        ? unmaskLabConfigEnv(input.labConfig, project.labConfig)
        : null
      this.session.db
        .update(tables.projects)
        .set({ labConfig: nextConfig })
        .where(eq(tables.projects.id, project.id))
        .run()
      this.session.event(null, 'project.lab_config_updated', 'Project lab configuration updated.', {
        projectId: project.id,
        enabled: Boolean(nextConfig?.enabled),
      })
      // The idempotency record and the caller only ever see the masked config.
      return toClientProject({ id: project.id, labConfig: nextConfig })
    })
  }
}
