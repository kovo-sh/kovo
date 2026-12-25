/**
 * dispatch-claude-auth: the typed AUTH_MISSING failure class of scripts/dispatch-worker.mjs.
 *
 * An unauthenticated `claude -p` (no OAuth login, no API key) does not fail at spawn: it emits a root `<synthetic>`
 * assistant frame plus an `is_error` result whose text is the CLI's login prompt (`Not logged in · Please run /login`).
 * The shared outcome fold (scripts/lib/dispatch-outcome.mts) reads that mix as a model downgrade -> exit 42 -> next-tier
 * escalation + a safety-stop ledger row. dispatch-worker checks `isClaudeAuthMissing` FIRST (before the transient
 * retry and the outcome fold) and exits AUTH_MISSING_EXIT_CODE with `status=auth-missing`: no retry, no handoff,
 * no ledger row; kovo-dispatch then alerts + re-places the same tier (`formatAuthMissingAlert`). Only an `is_error` result carrying the login prompt with `safety_stops = 0` is AUTH_MISSING (a
 * worker whose clean answer merely quotes the prompt, or a real safety stop, stays on the normal path).
 *
 * `claudeAuthWarning` is the lightweight pre-spawn readiness check (warning only, never blocks a dispatch): an
 * API key / auth token env, a cloud-provider switch, or the credentials file under the Claude config dir. macOS
 * keeps OAuth tokens in the keychain, so there an absent file is not evidence of a missing login (no warning).
 */
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

/** Summary status + registry action of an unauthenticated Claude session. */
export const AUTH_MISSING = 'auth-missing'
/** EX_NOPERM: never 42 (handoff) / 137 (oom), so run-batch / kovo-dispatch count it as a plain failure. */
export const AUTH_MISSING_EXIT_CODE = 77

/** True for a settled dispatch row / worker exit of an unauthenticated Claude session. */
export function isAuthMissingExit(exit: unknown): boolean {
  return exit === AUTH_MISSING_EXIT_CODE
}

/**
 * The loud kovo-dispatch operator alert for an AUTH_MISSING node (scripts/lib/kovo-dispatch-escalation.mts cools
 * the node for the dispatch run and retries the same tier on a healthy sibling before falling forward).
 */
export function formatAuthMissingAlert({ node, model }: { node: string; model: string }): string {
  return `[kovo-dispatch] AUTH_MISSING_ALERT node=${node} model=${model} action=relogin`
}

/**
 * The Claude CLI's own unauthenticated result text (`Not logged in · …`, `Invalid API key · Please run /login`), and
 * its expired-login result (`Failed to authenticate: OAuth session expired and could not be refreshed`, an
 * `is_error` result with subtype `success`): both need a re-login, never a content retry.
 */
const CLAUDE_LOGIN_PROMPT_RE =
  /\bnot logged in\b|\bplease run \/login\b|\bfailed to authenticate\b|\boauth (?:session|token) (?:has )?expired\b/i
/** Env that authenticates `claude -p` without an interactive login (presence only; values are never read). */
const CLAUDE_AUTH_ENV = Object.freeze([
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'CLAUDE_CODE_OAUTH_TOKEN',
  'CLAUDE_CODE_USE_BEDROCK',
  'CLAUDE_CODE_USE_VERTEX',
  'CLAUDE_CODE_USE_FOUNDRY',
])
const CREDENTIALS_FILE = '.credentials.json'

interface ClaudeRun {
  readonly state?: { readonly resultText?: unknown; readonly safetyStops?: unknown } | null
  readonly violation?: { readonly signals?: readonly { readonly kind?: unknown }[] } | null
}

/** True when the CLI's result frame is an `is_error` login prompt and no safety stop was reported. */
export function isClaudeAuthMissing({ state, violation }: ClaudeRun): boolean {
  if (typeof state?.resultText !== 'string' || Number(state.safetyStops ?? 0) !== 0) return false
  if (!(violation?.signals ?? []).some(s => s.kind === 'is_error')) return false
  return isClaudeLoginPrompt(state.resultText)
}

/** True when `text` carries the Claude CLI's own unauthenticated login prompt (post-merge review error class). */
export function isClaudeLoginPrompt(text: string): boolean {
  return CLAUDE_LOGIN_PROMPT_RE.test(text)
}

/** One stderr WARN line when no Claude credential is visible to the worker env, else null. */
export function claudeAuthWarning(
  env: NodeJS.ProcessEnv = process.env,
  {
    platform = process.platform,
    exists = existsSync,
  }: { platform?: string; exists?: (p: string) => boolean } = {},
): string | null {
  if (platform === 'darwin') return null
  if (CLAUDE_AUTH_ENV.some(k => String(env[k] ?? '').trim() !== '')) return null
  const configDir = env.CLAUDE_CONFIG_DIR?.trim() || join(env.HOME?.trim() || homedir(), '.claude')
  const credentials = join(configDir, CREDENTIALS_FILE)
  if (exists(credentials)) return null
  return (
    `[dispatch-worker] WARN claude auth: no ${credentials} and none of ${CLAUDE_AUTH_ENV.join(' / ')} set; ` +
    `an unauthenticated session exits ${AUTH_MISSING_EXIT_CODE} status=${AUTH_MISSING} (run \`claude /login\` on this node)`
  )
}

/**
 * `claudeAuthWarning`'s presence check as one POSIX sh condition, for a host probed over ssh: true unless that host
 * shows no credential (macOS keeps its token in the keychain, so there an absent file proves nothing).
 */
export const CLAUDE_LOGIN_PRESENT_SH =
  `{ [ "$(uname)" = Darwin ] || [ -n "${CLAUDE_AUTH_ENV.map(k => `\${${k}:-}`).join('')}" ] || ` +
  `[ -e "\${CLAUDE_CONFIG_DIR:-$HOME/.claude}/${CREDENTIALS_FILE}" ]; }`
