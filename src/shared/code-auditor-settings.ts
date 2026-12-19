/**
 * Client-safe schema for the persisted Dual-Role Code Auditor backend setting (Settings → Code Auditor backend).
 * Shared by the server-function validator (`src/actions-code-auditor.ts`) and the server-side parser of the stored
 * value (`src/server/app/rpc/models.ts`), so the UI, the RPC and the store can never drift.
 */
import { z } from 'zod'
import { id } from '../domain.ts'

const escalation = z.enum(['selective', 'all'])
export type CodeAuditorEscalationSetting = z.output<typeof escalation>

export const codeAuditorBackendSettings = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('default') }),
  z.object({ kind: z.literal('profile'), profileId: id, escalation }),
])
export type CodeAuditorBackendSettings = z.output<typeof codeAuditorBackendSettings>
export type CodeAuditorBackendKind = CodeAuditorBackendSettings['kind']

export const DEFAULT_CODE_AUDITOR_BACKEND_SETTINGS: CodeAuditorBackendSettings = { kind: 'default' }

/** What Settings renders: the saved backend. */
export interface CodeAuditorBackendState {
  readonly settings: CodeAuditorBackendSettings
}
