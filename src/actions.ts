/**
 * TanStack Start server functions (thin RPC shims). Each export keeps its name, HTTP method, and
 * client-safe `.validator(...)` schema here; every `.handler(...)` delegates to the app-layer RPC module
 * in `src/server/app/rpc/**` with the default `ActionContext`. Handler-only imports are stripped from
 * the client bundle by the TanStack Start compiler.
 */
import { createServerFn } from '@tanstack/react-start'
import { getRequestUrl } from '@tanstack/react-start/server'
import { z } from 'zod'
import {
  createPersona,
  deletePersona,
  id,
  importDnsInventory,
  importProjectSpec,
  labConfigSchema,
  maxProjectSeeds,
  modelSaveInput,
  newProject,
  newRun,
  openRouterSignInTarget,
  payPersonaCheckoutSchema,
  personaLoginConfigSchema,
  personaVerifyRequestSchema,
  projectAsset,
  providerRemoveInput,
  providerRotateKeyInput,
  providerSaveInput,
  recordPersonaEntitlementSchema,
  registerLabGatewaySchema,
  registerLabSignInProviderSchema,
  registerLabVendorRoutesSchema,
  runCommand,
  sandboxWriteRuleChangeSchema,
  shortText,
  updatePersona as updatePersonaSchema,
} from './domain.ts'
import { actionContext } from './server/app/action-context.ts'
import { githubRpc } from './server/app/rpc/github.ts'
import { labRpc } from './server/app/rpc/lab.ts'
import { modelsRpc } from './server/app/rpc/models.ts'
import { personasRpc } from './server/app/rpc/personas.ts'
import { projectsRpc } from './server/app/rpc/projects.ts'
import { reportsRpc } from './server/app/rpc/reports.ts'
import { runProjectionRpc } from './server/app/rpc/run-projection.ts'
import { runsRpc } from './server/app/rpc/runs.ts'
import { scanWorkerRpc } from './server/app/rpc/scan-worker.ts'
import { peekKovoUpdateStatus } from './server/app/update-check.ts'

// `updateStatus` is a non-blocking peek at the cached GitHub release check (null while the cache is
// cold; a background refresh is kicked off), so the shell's root loader never waits on the network.
export const workspaceData = createServerFn({ method: 'GET' })
  .handler(() => ({ ...projectsRpc.workspaceData(actionContext()), updateStatus: peekKovoUpdateStatus() }))

// --- Model Profiles (Multi-Profile Failover Pool) ---

export const listModels = createServerFn({ method: 'GET' }).handler(() => modelsRpc.listModels())

export const testModel = createServerFn({ method: 'POST' }).validator(modelSaveInput)
  .handler(({ data }) => modelsRpc.testModel(actionContext(), data))

/** Starts one real scan worker, runs a trivial command in it and removes it (`kovo setup`, `kovo doctor`). */
export const checkScanWorker = createServerFn({ method: 'POST' })
  .handler(() => scanWorkerRpc.checkScanWorker(actionContext()))

export const saveModel = createServerFn({ method: 'POST' }).validator(modelSaveInput)
  .handler(({ data }) => modelsRpc.saveModel(actionContext(), data))

// --- Model providers (one API key per provider, shared by its models) ---

export const listProviders = createServerFn({ method: 'GET' }).handler(() => modelsRpc.listProviders(actionContext()))

export const saveProvider = createServerFn({ method: 'POST' }).validator(providerSaveInput)
  .handler(({ data }) => modelsRpc.saveProvider(actionContext(), data))

export const rotateProviderKey = createServerFn({ method: 'POST' }).validator(providerRotateKeyInput)
  .handler(({ data }) => modelsRpc.rotateProviderKey(actionContext(), data))

export const removeProvider = createServerFn({ method: 'POST' }).validator(providerRemoveInput)
  .handler(({ data }) => modelsRpc.removeProvider(actionContext(), data))

/** Opens an OpenRouter sign-in that comes back to the address this dashboard was opened under. */
export const startOpenRouterSignIn = createServerFn({ method: 'POST' }).validator(openRouterSignInTarget)
  .handler(({ data }) => modelsRpc.startOpenRouterSignIn(getRequestUrl().origin, data))

export const openRouterSignInProgress = createServerFn({ method: 'GET' })
  .validator(z.object({ signInId: id }))
  .handler(({ data }) => modelsRpc.openRouterSignInProgress(data))

/** How many hosts each choice of prompt storage and region leaves for a model (`profileId`: with that profile's routing). */
export const openRouterHostChoices = createServerFn({ method: 'GET' })
  .validator(z.object({ model: shortText, profileId: id.optional() }))
  .handler(({ data }) => modelsRpc.openRouterHostChoices(actionContext(), data))

export const toggleModelProfile = createServerFn({ method: 'POST' })
  .validator(z.object({ profileId: id, enabled: z.boolean() }))
  .handler(({ data }) => modelsRpc.toggleModelProfile(actionContext(), data))

export const removeModelProfile = createServerFn({ method: 'POST' })
  .validator(z.object({ profileId: id }))
  .handler(({ data }) => modelsRpc.removeModelProfile(data))

/** Ranked failover order (index 0 = Primary): every pool profile exactly once. */
const modelProfileOrder = z.object({
  order: z.array(id).min(1).max(100)
    .refine(ids => new Set(ids).size === ids.length, 'Each model profile may appear only once in the failover order.'),
})

export const setModelProfilePriorities = createServerFn({ method: 'POST' })
  .validator(modelProfileOrder)
  .handler(({ data }) => modelsRpc.setModelProfilePriorities(actionContext(), data))

// --- Projects, Assets, Specs, GitHub Sync & Personas ---

export const projectData = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id }))
  .handler(({ data }) => projectsRpc.projectData(actionContext(), data))

export const updateWorkspaceAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    workspaceId: id.optional(),
    name: shortText,
  }))
  .handler(({ data }) => projectsRpc.updateWorkspace(actionContext(), data))

export const createProject = createServerFn({ method: 'POST' }).validator(newProject)
  .handler(({ data }) => projectsRpc.createProject(actionContext(), data))

export const updateProjectAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    name: shortText.optional(),
    environment: z.enum(['public', 'local-lab']).optional(),
    seeds: z.array(z.string().trim().min(1).max(253)).min(1).max(maxProjectSeeds).optional(),
  }))
  .handler(({ data }) => projectsRpc.updateProject(actionContext(), data))

export const removeProject = createServerFn({ method: 'POST' })
  .validator(z.object({
    projectId: id,
    stopActive: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.removeProject(actionContext(), data))

export const addProjectAsset = createServerFn({ method: 'POST' }).validator(projectAsset)
  .handler(({ data }) => projectsRpc.addProjectAsset(actionContext(), data))

export const updateProjectAssetAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
    origin: z.string().trim().min(1).max(253).optional(),
    source: shortText.optional(),
    thirdParty: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.updateProjectAsset(actionContext(), data))

export const clearProjectAssetAccessPolicyAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
  }))
  .handler(({ data }) => projectsRpc.clearProjectAssetAccessPolicy(actionContext(), data))

export const removeProjectAsset = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
  }))
  .handler(({ data }) => projectsRpc.removeProjectAsset(actionContext(), data))

export const updateProjectAssetScope = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetId: id,
    includeSubdomains: z.boolean().optional(),
    approveInDefaultScope: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.updateProjectAssetScope(actionContext(), data))

export const bulkUpdateProjectAssetScopeAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetIds: z.array(id).min(1).max(2000),
    includeSubdomains: z.boolean().optional(),
    approveInDefaultScope: z.boolean().optional(),
  }))
  .handler(({ data }) => projectsRpc.bulkUpdateProjectAssetScope(actionContext(), data))

export const bulkRemoveProjectAssetsAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    assetIds: z.array(id).min(1).max(2000),
  }))
  .handler(({ data }) => projectsRpc.bulkRemoveProjectAssets(actionContext(), data))

export const importProjectDns = createServerFn({ method: 'POST' }).validator(importDnsInventory)
  .handler(({ data }) => projectsRpc.importProjectDns(actionContext(), data))

export const importSpec = createServerFn({ method: 'POST' }).validator(importProjectSpec)
  .handler(({ data }) => projectsRpc.importSpec(actionContext(), data))

export const removeProjectSpec = createServerFn({ method: 'POST' })
  .validator(z.object({ requestId: id, projectId: id, specId: id }))
  .handler(({ data }) => projectsRpc.removeProjectSpec(actionContext(), data))

export const getGithubStatus = createServerFn({ method: 'GET' })
  .handler(() => githubRpc.getGithubStatus(actionContext()))

export const startGithubDeviceFlowAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    clientId: z.string().trim().min(6, 'Enter a valid GitHub App Client ID.').max(128).optional(),
  }).optional())
  .handler(({ data }) => githubRpc.startDeviceFlow(actionContext(), data))

export const pollGithubDeviceFlowAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    flowId: z.string().trim().min(1).max(128),
  }))
  .handler(({ data }) => githubRpc.pollDeviceFlow(actionContext(), data))

export const cancelGithubDeviceFlowAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    flowId: z.string().trim().min(1).max(128),
  }))
  .handler(({ data }) => githubRpc.cancelDeviceFlow(actionContext(), data))

export const saveGithubToken = createServerFn({ method: 'POST' })
  .validator(z.object({
    token: z.string().trim().min(10, 'Enter a valid GitHub personal access token.').max(512),
  }))
  .handler(({ data }) => githubRpc.saveGithubToken(actionContext(), data))

export const clearGithubToken = createServerFn({ method: 'POST' })
  .handler(() => githubRpc.clearGithubToken(actionContext()))

export const listGithubRepositories = createServerFn({ method: 'GET' })
  .handler(() => githubRpc.listGithubRepositories(actionContext()))

export const syncGithubRepositories = createServerFn({ method: 'POST' })
  .validator(z.object({
    projectId: id,
    repos: z.array(z.string().trim().regex(/^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/)).min(1).max(20),
  }))
  .handler(({ data }) => githubRpc.syncGithubRepositories(actionContext(), data))

export const registerPersona = createServerFn({ method: 'POST' }).validator(createPersona)
  .handler(({ data }) => personasRpc.registerPersona(actionContext(), data))

export const updatePersona = createServerFn({ method: 'POST' }).validator(updatePersonaSchema)
  .handler(({ data }) => personasRpc.updatePersona(actionContext(), data))

export const removePersona = createServerFn({ method: 'POST' }).validator(deletePersona)
  .handler(({ data }) => personasRpc.removePersona(actionContext(), data))

/** `kovo lab boot`: the lab's sign-in identity provider, derived by the server from the vendor's publishable key. */
export const registerLabSignInProvider = createServerFn({ method: 'POST' }).validator(registerLabSignInProviderSchema)
  .handler(({ data }) => personasRpc.registerLabSignInProvider(actionContext(), data))

/** `kovo lab boot`: the lab's faked vendor routes (gate proxy, lab CA, hosts) for Kovo's browsers. */
export const registerLabVendorRoutes = createServerFn({ method: 'POST' }).validator(registerLabVendorRoutesSchema)
  .handler(({ data }) => personasRpc.registerLabVendorRoutes(actionContext(), data))

/** `kovo lab boot`: the lab's API gateway and the public client headers Kovo minted for it. */
export const registerLabGateway = createServerFn({ method: 'POST' }).validator(registerLabGatewaySchema)
  .handler(({ data }) => personasRpc.registerLabGateway(actionContext(), data))

/** `kovo lab down`, else the next `kovo lab boot`: the sessions of the project's accounts ended with the lab's data. */
export const forgetLabSessions = createServerFn({ method: 'POST' }).validator(z.object({ requestId: id, projectId: id }))
  .handler(({ data }) => personasRpc.forgetLabSessions(actionContext(), data))

/** `kovo persona subscribe`: the billing state of a lab account it subscribed in the lab's fake Stripe. */
export const recordPersonaEntitlement = createServerFn({ method: 'POST' }).validator(recordPersonaEntitlementSchema)
  .handler(({ data }) => personasRpc.recordPersonaEntitlement(actionContext(), data))

/** `kovo persona subscribe --checkout-path`: sign in as the persona and pay in the lab's fake Stripe Checkout. */
export const payPersonaCheckout = createServerFn({ method: 'POST' }).validator(payPersonaCheckoutSchema)
  .handler(({ data }) => personasRpc.payPersonaCheckout(actionContext(), data))

export const testPersonaAuthAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    projectId: id,
    personaId: id,
    origin: z.string().trim().min(1).max(253).optional(),
    path: personaLoginConfigSchema.shape.verifyPath.refine(
      value => value === undefined || (value.length > 0 && !/[\t\r\n\\]/.test(value)),
    ),
    request: personaVerifyRequestSchema.optional(),
    fresh: z.boolean().default(false),
  }).refine(v => v.path === undefined || v.request === undefined, 'Name a path or a request to check, not both.'))
  .handler(({ data }) => personasRpc.checkPersonaAuth(actionContext(), data))

/** How far the sign-in check of a persona is (`testPersonaAuthAction`), while it runs. */
export const personaCheckProgressAction = createServerFn({ method: 'GET' })
  .validator(z.object({ personaId: id }))
  .handler(({ data }) => personasRpc.checkPersonaProgress(actionContext(), data))

export const readWorkerSessionAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, workerId: id }))
  .handler(({ data }) => runsRpc.readRunWorkerSession(actionContext(), data))

// --- Runs, Commands, Exchanges, Artifacts & Reports ---

export const runData = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => runProjectionRpc.runData(actionContext(), data))

export const readRunEventsPage = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    beforeId: z.number().int().positive().optional(),
    afterId: z.number().int().nonnegative().optional(),
    limit: z.number().int().min(1).max(1000).optional(),
  }))
  .handler(({ data }) => runProjectionRpc.readRunEventsPage(actionContext(), data))

// Run workspace shell: the run switcher (every run in the workspace, newest first, with
// project names) and true totals for lists the run detail caps (exchanges, events).
export const runShellData = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => runProjectionRpc.runShellData(actionContext(), data))

export const createRun = createServerFn({ method: 'POST' }).validator(newRun)
  .handler(({ data }) => runsRpc.createRun(actionContext(), data))

export const removeRun = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    stopActive: z.boolean().optional(),
  }))
  .handler(({ data }) => runsRpc.removeRun(actionContext(), data))

export const commandRun = createServerFn({ method: 'POST' }).validator(runCommand)
  .handler(({ data }) => runsRpc.commandRun(actionContext(), data))

export const readArtifact = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, artifactId: id }))
  .handler(({ data }) => runsRpc.readArtifact(actionContext(), data))

// Read-only, jailed + scrubbed run-file inspector (`scratch/<runId>` / `artifacts/<runId>`); 4096 = PATH_MAX.
const runFsRequest = {
  projectId: id,
  runId: id,
  root: z.enum(['scratch', 'artifacts']),
  path: z.string().max(4096),
  offset: z.number().int().min(0).optional(),
}

export const listRunFilesAction = createServerFn({ method: 'GET' })
  .validator(z.object({ ...runFsRequest, limit: z.number().int().min(1).optional() }))
  .handler(({ data }) => runsRpc.listRunFiles(actionContext(), data))

export const readRunFileSliceAction = createServerFn({ method: 'GET' })
  .validator(z.object({ ...runFsRequest, limitBytes: z.number().int().min(1).optional() }))
  .handler(({ data }) => runsRpc.readRunFileSlice(actionContext(), data))

export const readExchange = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, exchangeId: id }))
  .handler(({ data }) => runsRpc.readExchange(actionContext(), data))

export const searchRunExchanges = createServerFn({ method: 'GET' })
  .validator(z.object({
    runId: id,
    query: z.string().max(300),
    origin: z.string().max(256).optional(),
    limit: z.number().int().min(1).max(100).optional(),
  }))
  .handler(({ data }) => runsRpc.searchRunExchanges(actionContext(), data))

export const downloadReportMarkdown = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, reportId: id }))
  .handler(({ data }) => reportsRpc.downloadReportMarkdown(actionContext(), data))

export const exportReportTextAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, reportId: id }))
  .handler(({ data }) => reportsRpc.exportReportText(actionContext(), data))

export const exportSarifAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, reportId: id.optional() }))
  .handler(({ data }) => reportsRpc.exportSarif(actionContext(), data))

export const findingReproductionsAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id, findingId: id.optional() }))
  .handler(({ data }) => reportsRpc.findingReproductions(actionContext(), data))

export const generatePatchAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    runId: id,
    findingId: id,
    repo: z.string().trim().min(1).max(200).optional(),
  }))
  .handler(({ data }) => reportsRpc.generatePatch(actionContext(), data))

export const updateProjectLabConfigAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    labConfig: labConfigSchema.nullable(),
  }))
  .handler(({ data }) => projectsRpc.updateProjectLabConfig(actionContext(), data))

export const updateProjectSandboxAllowlistAction = createServerFn({ method: 'POST' })
  .validator(z.object({
    requestId: id,
    projectId: id,
    change: sandboxWriteRuleChangeSchema,
  }))
  .handler(({ data }) => projectsRpc.updateProjectSandboxAllowlist(actionContext(), data))

export const startRunLabAction = createServerFn({ method: 'POST' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => labRpc.startRunLab(actionContext(), data))

export const stopRunLabAction = createServerFn({ method: 'POST' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => labRpc.stopRunLab(actionContext(), data))

export const checkRunLabHealthAction = createServerFn({ method: 'GET' })
  .validator(z.object({ runId: id }))
  .handler(({ data }) => labRpc.checkRunLabHealth(actionContext(), data))

/** `kovo lab mail`: the email the project's lab app sent, as the lab's mail catcher recorded it. */
export const readLabMail = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id, to: z.string().trim().min(1).max(320).nullable(), latest: z.boolean() }))
  .handler(({ data }) => labRpc.readLabMail(actionContext(), data))
