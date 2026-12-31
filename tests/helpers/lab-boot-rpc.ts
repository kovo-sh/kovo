/**
 * What `kovo lab boot` calls to register its project, on the real store: each handler behind the validator `src/actions.ts`
 * gives it. Loaded inside the call, because a test sets `KOVO_DATA_DIR` first.
 */
import assert from 'node:assert/strict'
import { z } from 'zod'

export async function labBootRpc(): Promise<(name: string, data: unknown) => Promise<unknown>> {
  const domain = await import('../../src/domain.ts')
  const { createActionContext } = await import('../../src/server/app/action-context.ts')
  const { personasRpc } = await import('../../src/server/app/rpc/personas.ts')
  const { projectsRpc } = await import('../../src/server/app/rpc/projects.ts')
  const { id } = domain
  const handlers: Record<string, [{ parse: (data: unknown) => unknown }, unknown]> = {
    createProject: [domain.newProject, projectsRpc.createProject],
    addProjectAsset: [domain.projectAsset, projectsRpc.addProjectAsset],
    removeProjectAsset: [
      z.object({ requestId: id, projectId: id, assetId: id }),
      projectsRpc.removeProjectAsset,
    ],
    registerLabGateway: [domain.registerLabGatewaySchema, personasRpc.registerLabGateway],
  }
  return async (name, data) => {
    const ctx = createActionContext()
    if (name === 'workspaceData') return projectsRpc.workspaceData(ctx)
    if (name === 'projectData') return projectsRpc.projectData(ctx, data as { projectId: string })
    const [schema, handler] = handlers[name] ?? assert.fail(name)
    return (handler as (ctx: unknown, data: unknown) => unknown)(ctx, schema.parse(data))
  }
}
