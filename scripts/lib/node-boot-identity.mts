/**
 * Node boot identity for remote pool runs (pool-scheduler `runRemoteJob` / `runRemoteGate`).
 *
 * A pool node can power-cycle faster than the coordinator's ssh keepalive notices the dead session: the node is back
 * (sshd answers) by the time the post-start re-probe runs, so "the node answers" no longer proves "the node never
 * went away". The kernel's per-boot random UUID (`/proc/sys/kernel/random/boot_id`) does:
 *   - the remote preflight prints it, and writes `<boot_id> -` into the run's `kovo-remote-*` dir (`kovo-owner`);
 *   - the job / gate script overwrites that record with `<boot_id> <its own pid>` before it launches anything, and its
 *     EXIT trap writes the exit status (`kovo-exit`) first thing;
 *   - after a post-start ssh exit 255, `buildNodeIdentityProbeScript` reads the current boot id, the recorded owner's
 *     liveness and the exit record, and `classifyPostStartIdentity` turns them into `node_lost` (a changed boot id,
 *     or an owner that died without writing an exit record) or `job_exit` (the job's own 255 stands).
 * The same owner record lets remote-tmp-gc.mts prove a leaked `kovo-remote-*` dir dead (prior boot / dead owner).
 */
import { assertNever } from './merge-infra-verdict.mts'
import { shellQuote } from './pool-remote-run.mts'

/** Linux per-boot random UUID: changes on every boot, constant within one (macOS: `kern.bootsessionuuid`). */
export const BOOT_ID_PATH = '/proc/sys/kernel/random/boot_id'
/** `<boot_id> <pid|->` of a run's remote temp dir (`-` = preflight allocated it; no remote script owns it yet). */
export const REMOTE_OWNER_FILE = 'kovo-owner'
/** The remote script's exit status, written first thing by its EXIT trap. */
export const REMOTE_EXIT_FILE = 'kovo-exit'
/** Stdout line of `buildNodeIdentityProbeScript`. */
export const NODE_IDENTITY_MARKER = '__KOVO_NODE_IDENTITY__='

const BOOT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/** A canonical boot id, or null for anything else (`none`, empty, torn). */
export function parseBootId(raw: string | null | undefined): string | null {
  const v = String(raw ?? '').trim()
  return BOOT_ID_RE.test(v) ? v : null
}

/** macOS keeps the same kind of id (upper case) in a sysctl; a failed read prints nothing and fails. */
const MAC_BOOT_ID_SH =
  'u=$(PATH="$PATH:/usr/sbin" sysctl -n kern.bootsessionuuid 2>/dev/null) && [ -n "$u" ] && echo "$u" | tr A-F a-f'

/** POSIX sh command substitution printing the node's boot id (`none` when unreadable). */
export const BOOT_ID_SH = `$(cat ${BOOT_ID_PATH} 2>/dev/null || { ${MAC_BOOT_ID_SH}; } || echo none)`

/** Preflight fragment (`;`-joined): record `<boot_id> -` in the freshly allocated "$td" (needs "$bid"). */
export const PREFLIGHT_OWNER_RECORD_SH = `[ -n "$td" ] && printf '%s -\\n' "$bid" > "$td/${REMOTE_OWNER_FILE}"`

/** Remote script line (after REMOTE_TMP is set): this shell owns REMOTE_TMP from now on. */
export function remoteOwnerRecordLine(): string {
  return `printf '%s %s\\n' "${BOOT_ID_SH}" "$$" > "$REMOTE_TMP/${REMOTE_OWNER_FILE}"`
}

/** EXIT-trap line right after `rc=$?`: the exit record a post-start probe reads (best effort, never fatal). */
export function remoteExitRecordLine(): string {
  return `  printf '%s\\n' "$rc" > "$REMOTE_TMP/${REMOTE_EXIT_FILE}" 2>/dev/null || true`
}

/**
 * POSIX sh: print `__KOVO_NODE_IDENTITY__=<boot_id> <owner> <exit>` for `remoteTmp`, where owner is
 * `alive` / `dead` / `none` (no numeric pid recorded) / `gone` (the dir no longer exists: the EXIT trap removed it)
 * and exit is `rc:<n>` / `none` / `gone`.
 */
export function buildNodeIdentityProbeScript(remoteTmp: string): string {
  return [
    `t=${shellQuote(remoteTmp)}`,
    `b=${BOOT_ID_SH}`,
    'o=gone; e=gone',
    'if [ -d "$t" ]; then',
    '  o=none; e=none',
    `  if [ -f "$t/${REMOTE_EXIT_FILE}" ]; then e="rc:$(head -c 16 "$t/${REMOTE_EXIT_FILE}" | tr -dc 0-9)"; fi`,
    `  p=$(cut -d' ' -f2 "$t/${REMOTE_OWNER_FILE}" 2>/dev/null || true)`,
    '  case "$p" in',
    "    ''|*[!0-9]*) ;;",
    '    *) if [ -d "/proc/$p" ] || kill -0 "$p" 2>/dev/null; then o=alive; else o=dead; fi ;;',
    '  esac',
    'fi',
    `echo "${NODE_IDENTITY_MARKER}$b $o $e"`,
  ].join('\n')
}

/** What a reachable node says about a run's remote temp dir. */
export type NodeIdentity = {
  readonly bootId: string | null
  readonly owner: 'alive' | 'dead' | 'none' | 'gone'
  readonly exit:
    | { readonly kind: 'recorded'; readonly code: number }
    | { readonly kind: 'none' }
    | { readonly kind: 'gone' }
}

const OWNER_STATES = new Set<NodeIdentity['owner']>(['alive', 'dead', 'none', 'gone'])

/** Parse `buildNodeIdentityProbeScript` stdout (the last marker line); null when absent or malformed. */
export function parseNodeIdentity(stdout: string | null | undefined): NodeIdentity | null {
  const line = String(stdout ?? '')
    .split(/\r?\n/)
    .map(l => l.trim())
    .reverse()
    .find(l => l.startsWith(NODE_IDENTITY_MARKER))
  if (!line) return null
  const [boot, owner, exit, ...rest] = line.slice(NODE_IDENTITY_MARKER.length).split(' ')
  if (rest.length || !OWNER_STATES.has(owner as NodeIdentity['owner'])) return null
  const rc = /^rc:(\d+)$/.exec(exit ?? '')
  let parsedExit: NodeIdentity['exit']
  if (exit === 'none' || exit === 'gone') parsedExit = { kind: exit }
  else if (rc) parsedExit = { kind: 'recorded', code: Number(rc[1]) }
  else return null
  return { bootId: parseBootId(boot), owner: owner as NodeIdentity['owner'], exit: parsedExit }
}

/** Who owns a started job's ssh exit 255 on a node that answered the re-probe. */
export type IdentityAttribution =
  | { readonly kind: 'job_exit'; readonly why: string }
  | { readonly kind: 'node_lost'; readonly why: string }

/**
 * Attribute a post-start ssh 255 from a node that answered the re-probe. `preflightBootId` is the boot id the
 * preflight saw (null when it could not be read). A changed boot id is `node_lost` (the node rebooted under the job);
 * so is an owner shell that is dead on the same boot without an exit record (killed before its EXIT trap ran). An
 * exit record, a removed temp dir (the trap ran to completion), a live owner, or unreadable evidence leave the job's
 * own exit standing.
 */
export function classifyPostStartIdentity(
  preflightBootId: string | null,
  identity: NodeIdentity | null,
): IdentityAttribution {
  if (!identity) return { kind: 'job_exit', why: 'node identity unreadable' }
  if (preflightBootId && identity.bootId && preflightBootId !== identity.bootId) {
    return { kind: 'node_lost', why: `rebooted (boot_id ${preflightBootId} -> ${identity.bootId})` }
  }
  switch (identity.exit.kind) {
    case 'recorded':
      return { kind: 'job_exit', why: `exit record rc=${identity.exit.code}` }
    case 'gone':
      return { kind: 'job_exit', why: 'remote temp dir removed by the exit trap' }
    case 'none':
      return identity.owner === 'dead'
        ? { kind: 'node_lost', why: 'job owner pid dead with no exit record' }
        : { kind: 'job_exit', why: `owner ${identity.owner}, no exit record` }
    default:
      return assertNever(identity.exit)
  }
}
