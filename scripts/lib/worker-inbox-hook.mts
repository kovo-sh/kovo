#!/usr/bin/env node
/**
 * worker-inbox-hook (WORKER-STEER-3: a): the ONE lifecycle-hook adapter that delivers operator steers from a worker's
 * `.kovo-inbox.jsonl` (scripts/lib/worker-inbox.mts) into Claude Code, Codex and AgY sessions, plus the per-session
 * hook wiring each dispatcher passes on its harness argv (no tracked config file is ever written into a worktree).
 *
 *   node scripts/lib/worker-inbox-hook.mts --inbox <path> --format <claude-post-tool|claude-stop|codex-post-tool|
 *        codex-stop|agy-pre-invocation|agy-stop>
 *
 * The hook ignores its stdin event (everything it needs is on argv). Fast path: inbox size == delivered cursor (or
 * no inbox) prints `{}` with zero parsing. Otherwise every complete unread line is taken exactly once (the cursor
 * advances under a lock before printing) and rendered as an append-only message, never touching earlier context:
 *   - steer / urgent: Claude + Codex PostToolUse `hookSpecificOutput.additionalContext`; Stop `decision:"block"` with
 *     the message as `reason` (the turn continues); AgY PreInvocation `injectSteps[].systemMessage`; AgY Stop
 *     `decision:"continue"`.
 *   - terminate: Claude + Codex `continue:false` + `stopReason`; AgY PreInvocation `errorMessage` +
 *     `terminationBehavior:"terminate"`; AgY Stop `{}` (the agent is already stopping).
 * Contracts verified against Claude Code 2.1.353, codex-cli 0.179.0 (embedded hook output schemas,
 * `additionalProperties: false`) and agy 1.6.1 (`exa.hooks_pb` PreInvocationHookResult / StopHookResult, strict
 * protojson: an unknown key drops the whole output, so every envelope here carries only proto field names).
 * A failure (corrupt cursor, lock busy) exits 1 with a stderr diagnostic and leaves the cursor untouched, so the next
 * hook boundary retries the same messages.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { shellQuote } from './pool-remote-run.mts'
import { type InboxLine, type UnreadInbox, inboxPathFor, takeUnread } from './worker-inbox.mts'

export const HOOK_FORMATS = [
  'claude-post-tool',
  'claude-stop',
  'codex-post-tool',
  'codex-stop',
  'agy-pre-invocation',
  'agy-stop',
] as const
export type HookFormat = (typeof HOOK_FORMATS)[number]

const isHookFormat = (v: unknown): v is HookFormat =>
  typeof v === 'string' && (HOOK_FORMATS as readonly string[]).includes(v)

function assertNever(v: never): never {
  throw new Error(`worker-inbox-hook: unhandled ${JSON.stringify(v)}`)
}

/** `[OPERATOR STEER @ <ts>]: <text>` / `[OPERATOR TERMINATE @ <ts>]: <text>`; an urgent steer leads with `URGENT:`. */
export function renderInboxLine(line: InboxLine): string {
  if (line.kind === 'malformed') return `[OPERATOR STEER (unparsed inbox line)]: ${line.raw}`
  const r = line.record
  switch (r.mode) {
    case 'steer':
      return `[OPERATOR STEER @ ${r.ts}]: ${r.text}`
    case 'urgent':
      return `[OPERATOR STEER @ ${r.ts}]: URGENT: act on this before any other work. ${r.text}`
    case 'terminate':
      return `[OPERATOR TERMINATE @ ${r.ts}]: ${r.text}`
    default:
      return assertNever(r.mode)
  }
}

type Delivery =
  | { readonly kind: 'none' }
  | { readonly kind: 'steer'; readonly text: string }
  | { readonly kind: 'terminate'; readonly text: string }

/** Every unread message in one append; any terminate record turns the whole batch into a terminate. */
function deliveryOf(unread: UnreadInbox): Delivery {
  if (unread.kind === 'empty') return { kind: 'none' }
  const text = unread.lines.map(renderInboxLine).join('\n\n')
  const terminate = unread.lines.some(l => l.kind === 'record' && l.record.mode === 'terminate')
  return terminate ? { kind: 'terminate', text } : { kind: 'steer', text }
}

/** The exact stdout object for `format` (`{}` = no-op in all three harnesses). */
export function formatHookOutput(format: HookFormat, unread: UnreadInbox): Record<string, unknown> {
  const d = deliveryOf(unread)
  if (d.kind === 'none') return {}
  switch (format) {
    case 'claude-post-tool':
    case 'codex-post-tool':
      return d.kind === 'terminate'
        ? { continue: false, stopReason: d.text }
        : { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: d.text } }
    case 'claude-stop':
    case 'codex-stop':
      return d.kind === 'terminate'
        ? { continue: false, stopReason: d.text }
        : { decision: 'block', reason: d.text }
    case 'agy-pre-invocation':
      return d.kind === 'terminate'
        ? {
            injectSteps: [{ errorMessage: { userMessage: d.text } }],
            terminationBehavior: 'terminate',
          }
        : { injectSteps: [{ systemMessage: { systemMessage: d.text } }], terminationBehavior: '' }
    case 'agy-stop':
      return d.kind === 'terminate' ? {} : { decision: 'continue', reason: d.text }
    default:
      return assertNever(format)
  }
}

/** One hook run: take the unread lines (cursor advanced) and render them for `format`. */
export function runInboxHook(inboxPath: string, format: HookFormat): string {
  return JSON.stringify(formatHookOutput(format, takeUnread(inboxPath)))
}

// ---------------------------------------------------------------------------------------------
// Per-session hook wiring (one builder per harness; the dispatchers splice these into their argv)
// ---------------------------------------------------------------------------------------------

export const WORKER_INBOX_HOOK_SCRIPT = fileURLToPath(import.meta.url)
/** Hook timeout (seconds) in every harness: the adapter is a stat + small read. */
const HOOK_TIMEOUT_SEC = 10

/** `<node> <this script> --inbox <inbox> --format <format>`, shell-quoted (every harness runs it via `sh -c`). */
export function inboxHookCommand(inboxPath: string, format: HookFormat): string {
  const argv = [
    process.execPath,
    WORKER_INBOX_HOOK_SCRIPT,
    '--inbox',
    inboxPath,
    '--format',
    format,
  ]
  return argv.map(shellQuote).join(' ')
}

/** Claude Code `--settings <json>` hooks (merged with the tracked project hooks; `--setting-sources` keeps it). */
export function claudeInboxHookArgs(worktree: string): string[] {
  const inbox = inboxPathFor(worktree)
  const cmd = (f: HookFormat) => [
    { type: 'command', command: inboxHookCommand(inbox, f), timeout: HOOK_TIMEOUT_SEC },
  ]
  const settings = {
    hooks: {
      PostToolUse: [{ matcher: '*', hooks: cmd('claude-post-tool') }],
      Stop: [{ hooks: cmd('claude-stop') }],
    },
  }
  return ['--settings', JSON.stringify(settings)]
}

/** TOML inline value for one Codex hook group list (JSON string escapes are valid TOML basic strings). */
function codexHookGroups(command: string): string {
  return `[{hooks=[{type="command",command=${JSON.stringify(command)},timeout=${HOOK_TIMEOUT_SEC}}]}]`
}

/**
 * Codex per-session hooks: `-c hooks.<Event>=[...]` (source `sessionFlags`; unknown keys are fatal there, so a typo
 * fails the spawn instead of silently dropping the hook) + `--dangerously-bypass-hook-trust` (session-flag hooks are
 * never persisted-trusted; this host vets the only hook command it passes).
 */
export function codexInboxHookArgs(worktree: string): string[] {
  const inbox = inboxPathFor(worktree)
  return [
    '--dangerously-bypass-hook-trust',
    '-c',
    `hooks.PostToolUse=${codexHookGroups(inboxHookCommand(inbox, 'codex-post-tool'))}`,
    '-c',
    `hooks.Stop=${codexHookGroups(inboxHookCommand(inbox, 'codex-stop'))}`,
  ]
}

export const AGY_HOOK_NAME = 'kovo-worker-inbox'

/** Writes `<hooksDir>/.agents/hooks.json` (agy's named-hook shape) and returns `--add-dir <hooksDir>`. */
export function agyInboxHookArgs(worktree: string, hooksDir: string): string[] {
  const inbox = inboxPathFor(worktree)
  const handler = (f: HookFormat) => [
    { type: 'command', command: inboxHookCommand(inbox, f), timeout: HOOK_TIMEOUT_SEC },
  ]
  const hooks = {
    [AGY_HOOK_NAME]: { PreInvocation: handler('agy-pre-invocation'), Stop: handler('agy-stop') },
  }
  const dir = join(hooksDir, '.agents')
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  writeFileSync(join(dir, 'hooks.json'), `${JSON.stringify(hooks, null, 2)}\n`, { mode: 0o600 })
  return ['--add-dir', hooksDir]
}

/**
 * AgY per-session hooks: agy reads hooks only from a customization root's `.agents/hooks.json` (`--settings`
 * rejects `hooks`), so `fn` runs with `--add-dir <dir>` argv over a fresh host-owned dir under the kovo tmp root,
 * OUTSIDE the worktree (nothing lands in the worker's checkout), removed when `fn` settles.
 */
export async function withAgyInboxHooks<T>(
  worktree: string,
  env: Readonly<Record<string, string | undefined>>,
  fn: (hookArgs: string[]) => Promise<T>,
): Promise<T> {
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-agy-hooks-'))
  try {
    return await fn(agyInboxHookArgs(worktree, dir))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export function parseHookArgv(argv: readonly string[]): { inbox: string; format: HookFormat } {
  let inbox: string | null = null
  let format: string | null = null
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--inbox') inbox = argv[++i] ?? null
    else if (a === '--format') format = argv[++i] ?? null
    else throw new Error(`unknown argument ${JSON.stringify(a)}`)
  }
  if (!inbox) throw new Error('--inbox <path> is required')
  if (!isHookFormat(format)) throw new Error(`--format must be one of ${HOOK_FORMATS.join('|')}`)
  return { inbox, format }
}

function main(): number {
  try {
    const { inbox, format } = parseHookArgv(process.argv.slice(2))
    process.stdout.write(`${runInboxHook(inbox, format)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`worker-inbox-hook: ${(err as Error).message}\n`)
    return 1
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) process.exitCode = main()
