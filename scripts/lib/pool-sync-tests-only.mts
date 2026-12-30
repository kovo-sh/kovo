/**
 * `testsOnly` nodes in kovo-pool-sync.mjs: machines that only run test files (Macs on macOS itself today).
 *
 * They get the guardian checkout and its root + worker dependencies, over the same secret-free bundle path as every
 * other node (sync-remote-main.mjs), so the machine needs no git remote and no login. `testsOnlyCtx` removes
 * everything else from the sync context (model profiles and keys, state files, worker image, foundry), so no flag can
 * send one. A missing checkout is created here, since pool-join.sh is not used for them.
 *
 * On macOS the operator's PATH (GNU tools, bash 5, node) is set in `.bash_profile`, which `ssh host cmd` never reads:
 * every remote command to a `darwin` node runs through a login bash that then starts the bash found on that PATH.
 *
 * Every command runs at the lowest CPU priority over the closed ssh session of tests-only-trust.mts: no environment value
 * or agent goes along, no file is read back, and what the machine prints loses its control characters.
 */
import { readFileSync } from 'node:fs'
import { REMOTE_PATH_PREFIX, remoteDirExpr } from './kovo-paths.mts'
import { loadPoolConfig } from './pool-registry.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import { shellQuote } from './pool-remote-run.mts'
import type { ExecCmd } from './pool-remote-run.mts'
import {
  closedExec,
  lowestPriority,
  lowestPriorityScript,
  sshSession,
  type SshSession,
  visibleText,
} from './tests-only-trust.mts'

const CHECKOUT_ENTER_SH = readFileSync(
  new URL('./remote-checkout-enter.sh', import.meta.url),
  'utf8',
).trimEnd()

interface RunResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}
interface SshOpts {
  readonly input?: string
  readonly keepalive?: boolean
  readonly session?: SshSession
}
type Ssh<N> = (node: N, script: string, opts?: SshOpts) => Promise<RunResult>
type Run = (cmd: string, args: readonly string[], opts?: object) => Promise<RunResult>
interface SyncCtx<N> {
  readonly sshBin: string
  readonly scpBin: string
  /** The coordinator's environment; only `sshSession`'s part of it reaches an ssh process of these nodes. */
  readonly sshEnv: NodeJS.ProcessEnv
  readonly run: Run
  readonly ssh: Ssh<N>
  readonly local: object
}

export type ChromiumCell =
  | { readonly state: 'ok'; readonly detail: null }
  | { readonly state: 'missing' | 'error' | 'skip'; readonly detail: string }

type RegistryIo = NonNullable<Parameters<typeof loadPoolConfig>[0]>

/**
 * The `testsOnly` entry a `--nodes name[=host]` target reaches, by name or ssh alias. A name the registry does not
 * list is also looked up among parked (`disabled`) entries: an ad-hoc alias of a test machine is still a test machine.
 */
export function testsOnlyEntry(
  registry: readonly PoolNodeConfig[],
  { name, host }: { readonly name: string; readonly host: string },
  io: Pick<RegistryIo, 'env' | 'readFile' | 'exists'>,
): PoolNodeConfig | null {
  const find = (nodes: readonly PoolNodeConfig[]) =>
    nodes.find(n => n.testsOnly === true && [n.name, n.host].some(x => x === name || x === host)) ??
    null
  const hit = find(registry)
  if (hit || registry.some(n => n.name === name)) return hit
  return find(
    loadPoolConfig({
      ...io,
      includeDisabled: true,
      includeBrokerNodes: true,
      includeTestsOnlyNodes: true,
      warn: () => {}, // the caller's own registry read already printed them
    }),
  )
}

const loginShell = (script: string): string =>
  `exec ${lowestPriority(`bash -lc 'exec bash -c "$1"' kovo-pool-sync ${shellQuote(script)}`)}`

/** The sync context of one `testsOnly` node: guardian and root deps only, closed ssh, and a login shell on macOS. */
export function testsOnlyCtx<N, C extends SyncCtx<N>>(
  node: { readonly os?: string },
  ctx: C,
): C & { readonly withImage: false } {
  const local = { ...ctx.local, foundry: null, creds: null, stateFiles: {}, image: null }
  const inShell =
    node.os === 'darwin' ? loginShell : (script: string) => `exec ${lowestPriorityScript(script)}`
  const session = sshSession({ kind: 'tests-only', asksCi: node.os === 'darwin' }, ctx.sshEnv)
  const closed = closedExec(ctx.run as ExecCmd, session, ctx)
  const printed = <R extends RunResult>(r: R): R => ({
    ...r,
    stdout: visibleText(r.stdout),
    stderr: visibleText(r.stderr),
  })
  const run: Run = async (cmd, args, opts) => {
    if (cmd !== ctx.sshBin && cmd !== ctx.scpBin) return ctx.run(cmd, args, opts)
    const script = args.at(-1)
    const wrap = cmd === ctx.sshBin && script !== undefined
    return printed(await closed(cmd, wrap ? [...args.slice(0, -1), inShell(script)] : args, opts))
  }
  const ssh: Ssh<N> = async (n, script, opts) =>
    printed(await ctx.ssh(n, inShell(script), { ...opts, session }))
  return { ...ctx, local, withImage: false as const, run, ssh }
}

/**
 * Create the checkout as an empty repo on `branch` (the bundle sync then fills it). Only a missing or empty directory
 * is initialized: one that holds other files, or that is or contains `$HOME`, is refused.
 */
export function buildCreateCheckoutScript({
  dir,
  branch,
}: {
  readonly dir: string
  readonly branch: string
}): string {
  const d = remoteDirExpr(dir)
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    CHECKOUT_ENTER_SH,
    `(umask 077; mkdir -p ${d}) || { echo CREATE=mkdir_failed; exit 0; }`,
    `rc=0; kovo_checkout_enter ${d} 2>/dev/null || rc=$?`,
    'if [ "$rc" = 4 ]; then',
    '  [ -z "$(ls -A)" ] || { echo CREATE=directory_not_empty; exit 0; }',
    `  git init -q -b ${shellQuote(branch)} && rc=0 && kovo_checkout_enter ${d} 2>/dev/null || rc=$?`,
    'fi',
    '[ "$rc" = 0 ] && echo CREATE=ok || echo "CREATE=${KOVO_CHECKOUT_ERR:-git_init_failed}"',
  ].join('\n')
}

/** Create the missing checkout; null on success, else the reason. */
export async function createCheckout<N extends { readonly repoDir: string }>(
  node: N,
  { ssh, branch }: { readonly ssh: Ssh<N>; readonly branch: string },
): Promise<string | null> {
  const r = await ssh(node, buildCreateCheckoutScript({ dir: node.repoDir, branch }))
  const result = /^CREATE=([\w-]+)$/m.exec(r.stdout)?.[1] ?? `exit_${r.code}`
  return result === 'ok' ? null : `create_${result}`
}

/**
 * Ask the checkout's own Playwright where its Chromium builds belong on this system (`--dry-run` downloads nothing),
 * then look for Playwright's completion marker in each: one `CHROMIUM_{OK,MISSING}=<dir name>` line per build.
 */
export function buildChromiumProbeScript(dir: string): string {
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `cd ${remoteDirExpr(dir)} || exit 3`,
    'out="$(node node_modules/playwright-core/cli.js install --dry-run chromium)" || exit 4',
    `printf '%s\\n' "$out" | sed -n 's/^ *Install location: *//p' | while IFS= read -r d; do`,
    '  case "${d##*/}" in chromium*) ;; *) continue ;; esac',
    '  if [ -f "$d/INSTALLATION_COMPLETE" ]; then echo "CHROMIUM_OK=${d##*/}"; else echo "CHROMIUM_MISSING=${d##*/}"; fi',
    'done',
  ].join('\n')
}

/** Is the Chromium of the installed Playwright there? Only asked once the checkout and its deps have converged. */
export async function probeChromium<N extends { readonly repoDir: string }>(
  node: N,
  { ssh, converged }: { readonly ssh: Ssh<N>; readonly converged: boolean },
): Promise<ChromiumCell> {
  if (!converged) return { state: 'skip', detail: 'guardian_not_converged' }
  const r = await ssh(node, buildChromiumProbeScript(node.repoDir))
  const named = (key: string) =>
    [...r.stdout.matchAll(new RegExp(`^CHROMIUM_${key}=(\\S+)$`, 'gm'))].map(m => m[1])
  if (r.code !== 0) return { state: 'error', detail: `probe_exit_${r.code}` }
  const missing = named('MISSING')
  if (missing.length) return { state: 'missing', detail: missing.join(',') }
  if (!named('OK').length) return { state: 'error', detail: 'no_install_location' }
  return { state: 'ok', detail: null }
}
