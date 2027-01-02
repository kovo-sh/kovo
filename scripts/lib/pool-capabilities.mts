/**
 * pool-capabilities: per-node capabilities a job can require on top of its cost profile (scripts/pool-scheduler.mjs).
 *
 * A job kind (scripts/lib/pool-profiles.mjs) is the predicted COST of a job; a job's worker BACKEND is orthogonal to
 * that cost (a codex `coding-worker` costs what a Claude one does) but only runs on a node that has the backend's CLI
 * + auth. `requiredCap` (pool-scheduler `selectNode` opts, run-batch job field, `pick --require-cap`) names that
 * capability; a node that does not advertise it is refused with `requires_<cap>` before headroom selection.
 *
 * `codex` ELIGIBILITY is the registry's per-node `codexAttested` (pool-registry; unset = `local` only), read through
 * `codexEligibleNodes`: the node holds its own hardware-key-attested Codex sign-in, which never leaves it
 * (pool-sync-creds refuses `~/.codex/**`). dispatch-codex `placeCodexJob` routes a codex job to the local node when it
 * is attested, else over SSH to an attested remote node, and fails closed (`CODEX_AUTH_MISSING`) when none is. The
 * local `hasCodex` probe is the CLI presence check, detected the way `resolveCodexBin` resolves the binary
 * dispatch-codex and kovo-steer spawn (`$KOVO_DISPATCH_CODEX_BIN`, the mise command wrapper, the mise shim, or `codex` on PATH).
 * `kvm` needs Linux, `/dev/kvm` readable AND writable by the probing user AND the `qemu-system-<arch>` of the node's own CPU
 * (x86_64 or aarch64) on PATH (a root-only device node or a host without qemu cannot run a VM gauntlet):
 * `localKvmAvailable` / REMOTE_KVM_PROBE_SH. macOS never has it: HVF on Apple Silicon is not enabled.
 * `podman` is the binary on PATH. The job checks its own runtime (rootless, images) and reports a fault, not a failure.
 *
 * `agy` is NOT a scheduler capability flag: agy placement is the agy-node-registry (scripts/lib/agy-node-registry.mts),
 * fed by agyProbeScript / parseAgyProbe below (version + signed-in + masked account, never token files).
 *
 * Zero dependencies.
 */
import { accessSync, constants as fsConstants, existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'

export const CODEX_CAPABILITY = 'codex'
const CODEX_BIN_ENV = 'KOVO_DISPATCH_CODEX_BIN'
const CLAUDE_BIN_ENV = 'KOVO_DISPATCH_CLAUDE_BIN'
const CODEX_MISE_WRAPPER_REL = '.local/share/mise/command-wrappers/bin/codex'
const CODEX_MISE_SHIM_REL = '.local/share/mise/shims/codex'

/** Capability name -> the probed node-state flag that advertises it (CAPS column order). */
const NODE_CAPABILITY_FLAGS = Object.freeze({
  claude: 'hasClaude',
  codex: 'hasCodex',
  docker: 'hasDocker',
  kvm: 'hasKvm',
  podman: 'hasPodman',
} as const)
export type NodeCapability = keyof typeof NODE_CAPABILITY_FLAGS

type NodeState = { name: string } & Partial<
  Record<(typeof NODE_CAPABILITY_FLAGS)[NodeCapability], boolean>
>

export const KVM_DEVICE = '/dev/kvm'
/** The QEMU that runs a KVM guest on each CPU, by `process.arch` and by what `uname -m` prints on Linux. */
const KVM_QEMU_BINS = [
  { nodeArch: 'x64', machine: 'x86_64', bin: 'qemu-system-x86_64' },
  { nodeArch: 'arm64', machine: 'aarch64', bin: 'qemu-system-aarch64' },
] as const

/** Remote probe fragment (POSIX sh): `k=1` when /dev/kvm is R/W for the probing user and its CPU's qemu resolves on PATH. */
export const REMOTE_KVM_PROBE_SH = [
  'k=0; case "$(uname -s)/$(uname -m)" in',
  ...KVM_QEMU_BINS.map(({ machine, bin }) => `Linux/${machine}) kq=${bin};;`),
  '*) kq="";; esac;',
  `[ -n "$kq" ] && [ -r ${KVM_DEVICE} ] && [ -w ${KVM_DEVICE} ] && command -v "$kq" >/dev/null 2>&1 && k=1`,
].join(' ')

/** Throws `ErrorClass` unless `cap` is a known node capability. */
export function assertNodeCapability(
  cap: string,
  ErrorClass: new (m: string) => Error = Error,
): NodeCapability {
  if (!Object.hasOwn(NODE_CAPABILITY_FLAGS, cap)) {
    throw new ErrorClass(
      `unknown node capability "${cap}" (known: ${Object.keys(NODE_CAPABILITY_FLAGS).join(', ')})`,
    )
  }
  return cap as NodeCapability
}

/** Capabilities a probed node advertises, in NODE_CAPABILITY_FLAGS order. */
export function nodeCapabilities(node: NodeState): NodeCapability[] {
  return (Object.keys(NODE_CAPABILITY_FLAGS) as NodeCapability[]).filter(
    c => node[NODE_CAPABILITY_FLAGS[c]] === true,
  )
}

/**
 * Split `nodes` into those that may provide `requiredCap` and `{ node, reason: requires_<cap> }` refusals. An offline
 * node (`online === false`: its probe failed, so it advertises nothing) has an UNKNOWN capability, not a missing one:
 * it stays a candidate and pool-headroom `admissionRefusal` refuses it as the transient `offline` (a
 * `nodes_unavailable` wait while every capable node is down), never the permanent `requires_<cap>`.
 */
export function partitionByCapability<T extends NodeState & { readonly online?: boolean }>(
  nodes: T[],
  requiredCap?: string | null,
) {
  if (!requiredCap) return { capable: nodes, rejected: [] as { node: string; reason: string }[] }
  const flag = NODE_CAPABILITY_FLAGS[assertNodeCapability(requiredCap)]
  const mayProvide = (n: T) => n[flag] === true || n.online === false
  const capable = nodes.filter(mayProvide)
  const rejected = nodes
    .filter(n => !mayProvide(n))
    .map(n => ({ node: n.name, reason: `requires_${requiredCap}` }))
  return { capable, rejected }
}

const canAccess = (path: string, mode: number) => {
  try {
    accessSync(path, mode)
    return true
  } catch {
    return false // absent / not permitted for this user: the candidate does not provide the capability
  }
}
const canExec = (path: string) => canAccess(path, fsConstants.X_OK)
const canReadWrite = (path: string) => canAccess(path, fsConstants.R_OK | fsConstants.W_OK)
const onPathWith = (env: NodeJS.ProcessEnv, exec: (path: string) => boolean, bin: string) =>
  String(env.PATH ?? '')
    .split(delimiter)
    .some(d => d && exec(join(d, bin)))

/** Local `hasKvm`: Linux, /dev/kvm R/W for this user AND its CPU's qemu executable on PATH (REMOTE_KVM_PROBE_SH parity). */
export function localKvmAvailable(
  env: NodeJS.ProcessEnv = process.env,
  {
    rw = canReadWrite,
    exec = canExec,
    platform = process.platform,
    arch = process.arch,
  }: {
    rw?: (path: string) => boolean
    exec?: (path: string) => boolean
    platform?: NodeJS.Platform
    arch?: string
  } = {},
): boolean {
  const qemu = KVM_QEMU_BINS.find(({ nodeArch }) => nodeArch === arch)
  if (platform !== 'linux' || qemu === undefined) return false
  return rw(KVM_DEVICE) && onPathWith(env, exec, qemu.bin)
}

/**
 * Local `hasClaude`: the binary dispatch-worker.mjs launches (KOVO_DISPATCH_CLAUDE_BIN, a path or a bare PATH name),
 * else `claude` on PATH. A PATH-only probe refused a node whose configured binary runs (exit 69, requires_claude).
 */
export function localClaudeAvailable(
  env: NodeJS.ProcessEnv = process.env,
  { exec = canExec }: { exec?: (path: string) => boolean } = {},
): boolean {
  const bin = env[CLAUDE_BIN_ENV]?.trim() || 'claude'
  return bin.includes('/') ? exec(bin) : onPathWith(env, exec, bin)
}

type CodexAttestable = { name: string; local: boolean; codexAttested?: boolean }

/**
 * Whether a registry node's own attested Codex sign-in admits codex jobs: the declared `codexAttested`, else (unset)
 * `local` only, so a registry that never mentions attestation keeps the CODEX-LOCAL-ONLY placement.
 */
export function isCodexAttested(node: CodexAttestable): boolean {
  return typeof node.codexAttested === 'boolean' ? node.codexAttested : node.local === true
}

/** Registry nodes (pool-registry `loadPoolConfig` output) eligible for codex jobs, in registry order. */
export function codexEligibleNodes<T extends CodexAttestable>(nodes: readonly T[]): T[] {
  return nodes.filter(isCodexAttested)
}

/**
 * codex binary to spawn: `$KOVO_DISPATCH_CODEX_BIN`, else the mise command wrapper, else the mise shim, else `codex`
 * on PATH (the candidates `localCodexAvailable` probes). Here, not in dispatch-codex.mjs, so a caller that only needs
 * the name (kovo-steer) never loads the dispatcher.
 */
export function resolveCodexBin(env: Readonly<Record<string, string | undefined>>): string {
  const fromEnv = env[CODEX_BIN_ENV]?.trim()
  if (fromEnv) return fromEnv
  const found = [CODEX_MISE_WRAPPER_REL, CODEX_MISE_SHIM_REL]
    .map(rel => join(homedir(), rel))
    .find(p => existsSync(p))
  return found ?? 'codex'
}

/** Local `hasCodex`: the same candidates `resolveCodexBin` spawns. */
export function localCodexAvailable(
  env: NodeJS.ProcessEnv = process.env,
  { home = homedir(), exec = canExec }: { home?: string; exec?: (path: string) => boolean } = {},
): boolean {
  const onPath = (bin: string) => onPathWith(env, exec, bin)
  const fromEnv = env[CODEX_BIN_ENV]?.trim()
  if (fromEnv) return fromEnv.includes('/') ? exec(fromEnv) : onPath(fromEnv)
  return (
    exec(join(home, CODEX_MISE_WRAPPER_REL)) ||
    exec(join(home, CODEX_MISE_SHIM_REL)) ||
    onPath('codex')
  )
}

// ---------------------------------------------------------------------------------------------
// agy (Gemini) capability: version + signed-in + masked account, through non-secret CLI probes only
// ---------------------------------------------------------------------------------------------

/**
 * AgY performs authentication on the node. The probe calls its public CLI and reads the usage snapshot.
 * The SSH response carries a masked account and projected Gemini buckets. The probe never opens credentials.
 */
export const AGY_PROBE_MARKER = 'KOVO_AGY_PROBE_V1'
/** The signed-in probe subcommand. A successful call without a sign-in error indicates an active sign-in. */
export const AGY_AUTH_STATUS_ARGV: readonly string[] = Object.freeze(['models'])
export const AGY_MISE_SHIM_PROBE_REL = '.local/share/mise/shims/agy'
const EMAIL_GREP = "grep -oE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+[.][A-Za-z]+' | head -n 1"
const EMAIL_MASK_SED = "sed -E 's/^([^@*]{1,2})[^@]*@/\\1***@/'"

const AGY_QUOTA_MAX_AGE_MS = 10 * 60_000

// Normalize the cache on the worker so arbitrary quota metadata stays there.
const GEMINI_QUOTA_JQ = String.raw`
def is_gemini: strings | test("gemini"; "i");
def gemini_buckets:
  [.groups[]? | select(.name | is_gemini) | .buckets[]?] as $grouped
  | if $grouped != [] then $grouped else [.buckets[]? | select(.group | is_gemini)] end;
def age:
  ((.fetchedAt // .updatedAt) | strings | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601?) as $at
  | now - $at;
def iso_time: strings | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$"));
select(.available != false and ($max_age == null or ((age // 0) | . >= 0 and . <= $max_age)))
| gemini_buckets
| map({remainingPct, resetAt: ((.resetAt | iso_time) // null)})
| map(select(.remainingPct | numbers | . >= 0 and . <= 100))
| select(length > 0)
| {groups: [{name: "Gemini Models", buckets: .}]}
`.trim()

/**
 * POSIX sh agy probe (the caller prefixes PATH). `stateDirExpr` is the node's state dir as a shell expression
 * (kovo-paths remoteDirExpr / a quoted local path). Prints AGY_PROBE_MARKER then `key=value` lines.
 */
export function agyProbeScript(stateDirExpr: string, requireFreshQuota = false): string {
  const maxAgeSeconds = AGY_QUOTA_MAX_AGE_MS / 1000
  const filter = `jq -ce --argjson max_age ${requireFreshQuota ? maxAgeSeconds : 'null'} '${GEMINI_QUOTA_JQ}'`
  return [
    `b=$(command -v agy 2>/dev/null || true)`,
    `if [ -z "$b" ] && [ -x "$HOME/${AGY_MISE_SHIM_PROBE_REL}" ]; then b="$HOME/${AGY_MISE_SHIM_PROBE_REL}"; fi`,
    'v=""; arc=127; acct=""',
    'if [ -n "$b" ]; then',
    `  v=$("$b" --version </dev/null 2>/dev/null | head -n 1 | tr -cd 'A-Za-z0-9._+ -')`,
    `  a=$("$b" ${AGY_AUTH_STATUS_ARGV.join(' ')} </dev/null 2>&1); arc=$?`,
    `  if [ "$arc" -eq 0 ] && printf '%s\\n' "$a" | grep -Fq 'Please sign in to view available models'; then arc=1; fi`,
    `  acct=$(printf '%s\\n' "$a" | ${EMAIL_GREP} | ${EMAIL_MASK_SED})`,
    '  a=""',
    'fi',
    `q=${stateDirExpr}/usage-quota.json`,
    `echo ${AGY_PROBE_MARKER}`,
    `printf 'installed=%s\\n' "$([ -n "$b" ] && echo 1 || echo 0)"`,
    `printf 'version=%s\\n' "$v"`,
    `printf 'auth_rc=%s\\n' "$arc"`,
    `printf 'account=%s\\n' "$acct"`,
    'if [ "$arc" -eq 0 ]; then',
    '  quota=""',
    '  if command -v jq >/dev/null 2>&1; then',
    '    if [ -r "$q" ] && [ -f "$q" ] && [ ! -L "$q" ]; then',
    ...(requireFreshQuota
      ? [
          `      if [ -n "$(find "$q" -newermt '${maxAgeSeconds} seconds ago' -print 2>/dev/null)" ]; then`,
          `        quota=$(${filter} "$q" 2>/dev/null) || quota=""`,
          '      fi',
        ]
      : [`      quota=$(${filter} "$q" 2>/dev/null) || quota=""`]),
    '    fi',
    '  else',
    '    echo "KOVO_AGY_USAGE_FAILED jq-unavailable" >&2',
    '  fi',
    `  if [ -n "$quota" ]; then printf 'quota=%s\\n' "$(printf '%s' "$quota" | base64 | tr -d '\\n')"; fi`,
    'fi',
  ].join('\n')
}

const EMAIL_RE = /^([^@\s*]{1,2})[^@\s]*@([A-Za-z0-9.-]+\.[A-Za-z]+)$/

/** `ab***@example.com` for an email (already-masked labels are stable); null for anything not email-shaped. */
export function maskAccountLabel(raw: unknown): string | null {
  const m = EMAIL_RE.exec(String(raw ?? '').trim())
  return m ? `${m[1]}***@${m[2]}` : null
}

export const isGeminiGroup = (group: unknown) => typeof group === 'string' && /gemini/i.test(group)
export function quotaPct(value: unknown): number | null {
  return typeof value === 'number' && value >= 0 && value <= 100 ? value : null
}

type QuotaBucket = { window?: unknown; remainingPct?: unknown; resetAt?: unknown; group?: unknown }

/**
 * Gemini remaining % of one usage snapshot (pool-disk-quota usage-quota.json schema: `groups[].buckets[]` or flat
 * `buckets[].group`): the tightest window of the Gemini group; a window whose `resetAt` passed reads 100. Null when
 * the snapshot carries no Gemini window (absent quota never ranks above a known one).
 */
export function geminiRemainingPct(doc: unknown, now = Date.now()): number | null {
  if (!doc || typeof doc !== 'object') return null
  const d = doc as { available?: boolean; groups?: unknown; buckets?: unknown }
  if (d.available === false) return null
  const groups = Array.isArray(d.groups)
    ? (d.groups as { name?: unknown; buckets?: unknown }[])
    : []
  const group = groups.find(g => isGeminiGroup(g?.name))
  const flat = Array.isArray(d.buckets)
    ? (d.buckets as QuotaBucket[]).filter(b => isGeminiGroup(b?.group))
    : []
  const buckets = Array.isArray(group?.buckets) ? (group.buckets as QuotaBucket[]) : flat
  const pcts = buckets.flatMap(b => {
    const pct = quotaPct(b?.remainingPct)
    if (pct === null) return []
    const expired = typeof b.resetAt === 'string' && Date.parse(b.resetAt) <= now
    return [expired ? 100 : pct]
  })
  return pcts.length ? Math.min(...pcts) : null
}

/** Pino's host snapshot uses flat quota windows and opaque pool account labels. */
export function geminiRemainingPctFromPinoHistory(
  doc: unknown,
  accountLabel: string,
  nodeName?: string,
  now = Date.now(),
): number | null {
  if (!doc || typeof doc !== 'object') return null
  const { nodeAccounts } = doc as { nodeAccounts?: unknown }
  if (!Array.isArray(nodeAccounts)) return null
  const entries = nodeAccounts as { account?: unknown; node?: unknown; windows?: unknown }[]
  const entry =
    entries.find(e => e?.account === accountLabel) ??
    entries.find(e => nodeName !== undefined && e?.node === nodeName && e.account === undefined)
  return geminiRemainingPct({ buckets: entry?.windows }, now)
}

export type AgyProbe = Readonly<{
  agyVersion: string | null
  signedIn: boolean
  /** Display-only masked email; the opaque grouping / pin label (`account`) is operator-owned (agy-node-registry). */
  accountMasked: string | null
  geminiRemainingPct: number | null
}>

/** Parse agyProbeScript output; null when the marker is missing (probe never ran / unparseable). */
export function parseAgyProbe(stdout: string, now = Date.now()): AgyProbe | null {
  const lines = String(stdout ?? '').split('\n')
  const at = lines.findIndex(l => l.trim() === AGY_PROBE_MARKER)
  if (at < 0) return null
  const kv = new Map(
    lines.slice(at + 1).flatMap(l => {
      const i = l.indexOf('=')
      return i > 0 ? [[l.slice(0, i).trim(), l.slice(i + 1).trim()] as const] : []
    }),
  )
  const installed = kv.get('installed') === '1'
  let quota: number | null = null
  const raw = kv.get('quota')
  if (raw) {
    try {
      quota = geminiRemainingPct(JSON.parse(Buffer.from(raw, 'base64').toString('utf8')), now)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
      quota = null // a torn / non-JSON snapshot carries no quota (ranked like an absent one)
    }
  }
  return {
    agyVersion: installed ? kv.get('version') || 'unknown' : null,
    signedIn: installed && kv.get('auth_rc') === '0',
    accountMasked: maskAccountLabel(kv.get('account')),
    geminiRemainingPct: quota,
  }
}
