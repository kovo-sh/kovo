/**
 * `ProjectsRepository` layer: project create/update, lab configuration, and sandbox write allowlist.
 */
import { randomUUID } from 'node:crypto'
import { and, eq, inArray } from 'drizzle-orm'
import type { z } from 'zod'
import {
  assetOriginForEnvironment,
  isLocalLabEnvEnabled,
  isSameSandboxWriteRule,
  LabSeedCommandRetiredError,
  legacyLabSeedCommandMigration,
  maxProjectSeeds,
  sandboxWriteAllowlistSchema,
  shortText,
} from '../../domain.ts'
import type {
  ApprovedEndpointPattern,
  LabConfig,
  newProject,
  SandboxWriteRuleChange,
  SandboxWriteRuleKey,
} from '../../domain.ts'
import { assertNever } from '../../shared/run-status.ts'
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

/** Applies one rule edit to the stored list; an edit made against an outdated list fails instead of overwriting it. */
function applySandboxWriteRuleChange(
  stored: readonly ApprovedEndpointPattern[],
  change: SandboxWriteRuleChange,
  environment: Parameters<typeof assetOriginForEnvironment>[0],
): ApprovedEndpointPattern[] {
  const normalize = (rule: SandboxWriteRuleKey): SandboxWriteRuleKey => {
    const pathPattern = rule.pathPattern.trim()
    if (!pathPattern.startsWith('/')) {
      throw new Error('Allowlist path pattern must start with "/".')
    }
    return {
      origin: assetOriginForEnvironment(environment).parse(rule.origin),
      method: rule.method.trim().toUpperCase(),
      pathPattern,
    }
  }
  const requireStored = (target: SandboxWriteRuleKey): ApprovedEndpointPattern => {
    const found = stored.find(entry => isSameSandboxWriteRule(entry, target))
    if (!found) {
      throw new Error(
        'This write rule was changed or removed since the page loaded. Reload the page and try again.',
      )
    }
    return found
  }
  const requireUnused = (rule: SandboxWriteRuleKey, others: readonly ApprovedEndpointPattern[]) => {
    if (others.some(entry => isSameSandboxWriteRule(entry, rule))) {
      throw new Error(
        'This write rule is already approved. Reload the page to see the current rules.',
      )
    }
  }
  switch (change.kind) {
    case 'add': {
      const rule = normalize(change.rule)
      requireUnused(rule, stored)
      const next = [...stored, { ...rule, createdAt: Date.now() }]
      const checked = sandboxWriteAllowlistSchema.safeParse(next)
      if (!checked.success) {
        throw new Error(checked.error.issues[0]?.message ?? 'Invalid write rule.')
      }
      return next
    }
    case 'change': {
      const found = requireStored(change.target)
      const rule = normalize(change.rule)
      requireUnused(
        rule,
        stored.filter(entry => !isSameSandboxWriteRule(entry, change.target)),
      )
      // A legacy list may hold the same rule twice: the edit replaces every copy with one changed rule.
      return stored.flatMap(entry =>
        entry === found
          ? [{ ...entry, ...rule }]
          : isSameSandboxWriteRule(entry, change.target)
            ? []
            : [entry],
      )
    }
    case 'remove':
      requireStored(change.target)
      return stored.filter(entry => !isSameSandboxWriteRule(entry, change.target))
    default:
      return assertNever(change, 'SandboxWriteRuleChange')
  }
}

export abstract class ProjectsRepositorySettings extends ProjectsRepositoryCore {
  createProject(input: z.output<typeof newProject>) {
    return this.session.operate(input, () => {
      if (legacyLabSeedCommandMigration(input.labConfig)) throw new LabSeedCommandRetiredError()
      const environment = input.environment ?? 'public'
      const originValidator = assetOriginForEnvironment(environment)
      const validatedSeeds = [...new Set(input.seeds.map(seed => originValidator.parse(seed)))]
      const labConfig =
        environment === 'local-lab' && input.labConfig
          ? (input.labConfig.enabled || input.labConfig.iastEnabled) && !isLocalLabEnvEnabled()
            ? (() => {
                throw new Error('Enabling local-lab execution requires KOVO_ALLOW_LOCAL_LAB=1.')
              })()
            : input.labConfig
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
          environment,
          seeds: validatedSeeds,
          defaultScope: validatedSeeds,
          labConfig,
          sandboxWriteAllowlist: (input.sandboxWriteAllowlist ?? []).map(
            ({ source, scopeRevision, createdAt, ...pattern }): ApprovedEndpointPattern => ({
              ...pattern,
              ...(source !== undefined ? { source } : {}),
              ...(scopeRevision !== undefined ? { scopeRevision } : {}),
              ...(createdAt !== undefined ? { createdAt } : {}),
            }),
          ),
          createdAt: Date.now(),
        })
        .returning()
        .get()
      const includeSubdomains = environment === 'public' && Boolean(input.includeSubdomains)
      this.session.db
        .insert(tables.projectAssets)
        .values(
          project.seeds.map(origin => ({
            id: randomUUID(),
            projectId: project.id,
            origin,
            source: 'Project seed',
            thirdParty: false,
            includeSubdomains,
          })),
        )
        .run()
      this.session.event(null, 'project.created', 'Project created.', {
        projectId: project.id,
        environment: project.environment,
      })
      return { id: project.id }
    })
  }

  updateProject(input: {
    requestId: string
    projectId: string
    name?: string
    environment?: 'public' | 'local-lab'
    seeds?: string[]
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const nextName = input.name !== undefined ? redact(shortText.parse(input.name)) : project.name
      const nextEnvironment = input.environment ?? project.environment
      const rawSeeds = input.seeds ?? project.seeds
      if (rawSeeds.length === 0 || rawSeeds.length > maxProjectSeeds) {
        throw new Error(`Project must have between 1 and ${maxProjectSeeds} seed origins.`)
      }
      const originValidator = assetOriginForEnvironment(nextEnvironment)
      const nextSeeds = [...new Set(rawSeeds.map(seed => originValidator.parse(seed)))]
      const prevSeeds = new Set(project.seeds)
      const nextSeedSet = new Set(nextSeeds)
      const removedSeeds = new Set(project.seeds.filter(seed => !nextSeedSet.has(seed)))
      const addedSeeds = nextSeeds.filter(seed => !prevSeeds.has(seed))

      const nextDefaultScope = [
        ...project.defaultScope.filter(origin => !removedSeeds.has(origin)),
        ...addedSeeds.filter(origin => !project.defaultScope.includes(origin)),
      ]
      const nextLabConfig = nextEnvironment === 'local-lab' ? project.labConfig : null
      const environmentChanged = nextEnvironment !== project.environment
      // Removed lab-only seeds are dropped from inventory with the switch; anything else blocks it.
      const droppedLabSeeds =
        environmentChanged && nextEnvironment === 'public'
          ? this.assertScopeFitsPublic(project, nextDefaultScope, removedSeeds)
          : []

      this.session.db
        .update(tables.projects)
        .set({
          name: nextName,
          environment: nextEnvironment,
          seeds: nextSeeds,
          defaultScope: nextDefaultScope,
          labConfig: nextLabConfig,
        })
        .where(eq(tables.projects.id, project.id))
        .run()
      if (droppedLabSeeds.length > 0) {
        this.session.db
          .delete(tables.projectAssets)
          .where(
            and(
              eq(tables.projectAssets.projectId, project.id),
              inArray(tables.projectAssets.origin, droppedLabSeeds),
            ),
          )
          .run()
      }
      // Wildcard subdomain scope is a public-only grant (createProject/addProjectAsset invariant).
      if (environmentChanged && nextEnvironment !== 'public') {
        this.session.db
          .update(tables.projectAssets)
          .set({ includeSubdomains: false })
          .where(eq(tables.projectAssets.projectId, project.id))
          .run()
      }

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
              includeSubdomains: false,
            })),
          )
          .onConflictDoNothing()
          .run()
      }

      this.session.event(null, 'project.updated', `Updated project ${nextName}.`, {
        projectId: project.id,
        name: nextName,
        environment: nextEnvironment,
        seedsCount: nextSeeds.length,
      })
      return {
        id: project.id,
        name: nextName,
        environment: nextEnvironment,
        seeds: nextSeeds,
        defaultScope: nextDefaultScope,
      }
    })
  }

  /**
   * local-lab -> public re-validation (fail closed): every carried-over default-scope origin,
   * inventory host, and sandbox write-allowlist origin must parse as a public origin, so the
   * switch never keeps loopback/private/port grants on a public project. Returns the removed
   * seeds' non-public inventory origins, which the caller deletes with the switch.
   */
  private assertScopeFitsPublic(
    project: { id: string; sandboxWriteAllowlist: readonly ApprovedEndpointPattern[] },
    nextDefaultScope: readonly string[],
    removedSeeds: ReadonlySet<string>,
  ): string[] {
    const assetOrigins = this.session.db
      .select({ origin: tables.projectAssets.origin })
      .from(tables.projectAssets)
      .where(eq(tables.projectAssets.projectId, project.id))
      .all()
      .map(row => row.origin)
    const notPublic = (origin: string) =>
      !assetOriginForEnvironment('public').safeParse(origin).success
    const droppedLabSeeds = assetOrigins.filter(
      origin => removedSeeds.has(origin) && notPublic(origin),
    )
    const rejected = [
      ...new Set([
        ...nextDefaultScope,
        ...assetOrigins.filter(origin => !removedSeeds.has(origin)),
        ...project.sandboxWriteAllowlist.map(entry => entry.origin),
      ]),
    ].filter(notPublic)
    if (rejected.length > 0) {
      throw new Error(
        `Cannot switch project to public: remove ${rejected.length} incompatible ` +
          `scope/inventory/allowlist origin(s) first (${rejected.join(', ')}).`,
      )
    }
    return droppedLabSeeds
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
        if (project.environment !== 'local-lab') {
          throw new Error(
            'Local-lab app execution and IAST telemetry are forbidden on public projects.',
          )
        }
        if (!isLocalLabEnvEnabled()) {
          throw new Error(
            'Local-lab app execution and IAST telemetry require KOVO_ALLOW_LOCAL_LAB=1 on the server.',
          )
        }
      }
      // Persisted legacy rows may still carry the retired shell `seedCommand`. It never runs: the saved config is
      // rebuilt from the validated (recipe-only) input, and the load surfaces typed migration guidance.
      const retired = legacyLabSeedCommandMigration(project.labConfig)
      if (retired) {
        this.session.event(null, 'project.lab_seed_command_retired', retired.guidance, {
          projectId: project.id,
          code: retired.code,
        })
      }
      const nextConfig =
        project.environment === 'local-lab'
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

  updateProjectSandboxWriteAllowlist(input: {
    requestId: string
    projectId: string
    change: SandboxWriteRuleChange
  }) {
    return this.session.operate(input, () => {
      const project = this.project(input.projectId)
      const sandboxWriteAllowlist = applySandboxWriteRuleChange(
        project.sandboxWriteAllowlist,
        input.change,
        project.environment,
      )
      this.session.db
        .update(tables.projects)
        .set({ sandboxWriteAllowlist })
        .where(eq(tables.projects.id, project.id))
        .run()
      this.session.event(
        null,
        'project.sandbox_allowlist_updated',
        'Project sandbox write allowlist updated.',
        {
          projectId: project.id,
          count: sandboxWriteAllowlist.length,
        },
      )
      return { id: project.id, sandboxWriteAllowlist }
    })
  }
}
