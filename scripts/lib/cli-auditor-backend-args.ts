/**
 * `kovo scan` Dual-Role Code Auditor flags (split from `scripts/cli.ts`): parse + validate the opt-in auditor backend.
 * No flag => the default single-model auditor. Misconfiguration (stray escalation, bad escalation, `--no-llm`) fails
 * before any SQLite / engine work.
 */
import {
  DEFAULT_CODE_AUDITOR_BACKEND,
  type CodeAuditorBackendConfig,
  type CodeAuditorEscalation,
} from '../../src/server/engine/code-auditor-backend.ts'

export const AUDITOR_BACKEND_HELP: readonly string[] = [
  '  --auditor-profile <id|name> Dual-role auditor: run Code Auditor missions on this model profile (hunters stay on',
  '                             the primary profile). Default: one model for everything',
  '  --auditor-escalation <e>   all (every mission + skeptic) | selective (Tier A/D missions + Gate-B skeptic only)',
  '                             on the auditor backend; failures always fall back to the primary model',
]

const FLAGS = ['--auditor-profile', '--auditor-escalation'] as const
type AuditorFlag = (typeof FLAGS)[number]
export type AuditorBackendFlags = Partial<Record<AuditorFlag, string>>

export const isAuditorBackendFlag = (arg: string): arg is AuditorFlag =>
  (FLAGS as readonly string[]).includes(arg)

/** Resolve the collected flags into the run's auditor backend. */
export function resolveAuditorBackendFlags(
  flags: AuditorBackendFlags,
  noLlm: boolean,
): CodeAuditorBackendConfig {
  const profile = flags['--auditor-profile']?.trim()
  const escalationRaw = flags['--auditor-escalation']
  if (!profile) {
    if (escalationRaw !== undefined)
      throw new Error('--auditor-escalation requires --auditor-profile.')
    return DEFAULT_CODE_AUDITOR_BACKEND
  }
  if (noLlm)
    throw new Error('Auditor backend flags drive the agentic Code Auditor; not with --no-llm.')
  if (escalationRaw !== undefined && escalationRaw !== 'all' && escalationRaw !== 'selective')
    throw new Error('--auditor-escalation must be all or selective.')
  const escalation = escalationRaw as CodeAuditorEscalation | undefined
  return { kind: 'profile', profileId: profile, ...(escalation ? { escalation } : {}) }
}
