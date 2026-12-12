/**
 * pool-capabilities: per-node capabilities a job can require on top of its cost profile (scripts/pool-scheduler.mjs).
 *
 * A job kind (scripts/lib/pool-profiles.mjs) is the predicted COST of a job; a job's worker BACKEND is orthogonal to
 * that cost (a codex `coding-worker` costs what a Claude one does) but only runs on a node that has the backend's CLI
 * + auth. `requiredCap` (pool-scheduler `selectNode` opts, run-batch job field, `pick --require-cap`) names that
 * capability; a node that does not advertise it is refused with `requires_<cap>` before headroom selection.
 *
 * `codex` is LOCAL-ONLY policy (CODEX-LOCAL-ONLY, scripts/lib/dispatch-codex.mjs): only the local node can advertise
 * it, detected the way dispatch-codex `resolveCodexBin` resolves the binary it spawns (`$KOVO_DISPATCH_CODEX_BIN`, the
 * mise command wrapper, the mise shim, or `codex` on PATH). Remote probes never set `hasCodex`.
 * `kvm` needs `/dev/kvm` readable AND writable by the probing user AND `qemu-system-x86_64` on PATH (a root-only
 * device node or a host without qemu cannot run a VM gauntlet): `localKvmAvailable` / REMOTE_KVM_PROBE_SH.
 *
 * `agy` is NOT a scheduler capability flag: agy placement is the agy-node-registry (scripts/lib/agy-node-registry.mts),
 * fed by agyProbeScript / parseAgyProbe below (version + signed-in + masked account, never token files).
 *
 * Zero dependencies.
 */
import { accessSync, constants as fsConstants } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'

export const CODEX_CAPABILITY = 'codex'
export const CODEX_BIN_ENV = 'KOVO_DISPATCH_CODEX_BIN'
export const CODEX_MISE_WRAPPER_REL = '.local/share/mise/command-wrappers/bin/codex'
export const CODEX_MISE_SHIM_REL = '.local/share/mise/shims/codex'

/** Capability name -> the probed node-state flag that advertises it (CAPS column order). */
const NODE_CAPABILITY_FLAGS = Object.freeze({
  claude: 'hasClaude',
  codex: 'hasCodex',
  docker: 'hasDocker',
  kvm: 'hasKvm',
} as const)
export type NodeCapability = keyof typeof NODE_CAPABILITY_FLAGS

type NodeState = { name: string } & Partial<
  Record<(typeof NODE_CAPABILITY_FLAGS)[NodeCapability], boolean>
>

export const KVM_DEVICE = '/dev/kvm'
export const KVM_QEMU_BIN = 'qemu-system-x86_64'

/** Remote probe fragment (POSIX sh): `k=1` when /dev/kvm is R/W for the probing user and qemu resolves on PATH. */
export const REMOTE_KVM_PROBE_SH = `k=0; [ -r ${KVM_DEVICE} ] && [ -w ${KVM_DEVICE} ] && command -v ${KVM_QEMU_BIN} >/dev/null 2>&1 && k=1`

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

/** Split `nodes` into those advertising `requiredCap` and `{ node, reason: requires_<cap> }` refusals. */
export function partitionByCapability<T extends NodeState>(
  nodes: T[],
  requiredCap?: string | null,
) {
  if (!requiredCap) return { capable: nodes, rejected: [] as { node: string; reason: string }[] }
  const flag = NODE_CAPABILITY_FLAGS[assertNodeCapability(requiredCap)]
  const capable = nodes.filter(n => n[flag] === true)
  const rejected = nodes
    .filter(n => n[flag] !== true)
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

/** Local `hasKvm`: /dev/kvm R/W for this user AND qemu-system-x86_64 executable on PATH (REMOTE_KVM_PROBE_SH parity). */
export function localKvmAvailable(
  env: NodeJS.ProcessEnv = process.env,
  {
    rw = canReadWrite,
    exec = canExec,
  }: { rw?: (path: string) => boolean; exec?: (path: string) => boolean } = {},
): boolean {
  return rw(KVM_DEVICE) && onPathWith(env, exec, KVM_QEMU_BIN)
}

/** Local `hasCodex`: the same candidates dispatch-codex `resolveCodexBin` spawns. */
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
 * agy CREDENTIAL CUSTODY: the probe runs `agy --version` and `agy auth status` and nothing else of agy's. It never
 * reads, copies or prints `~/.gemini/**`, OAuth JSONs or keyrings; the account email is masked on the node
 * (`ab***@example.com`) before it crosses ssh, and maskAccountLabel re-masks (and refuses anything not email-shaped)
 * on the coordinator. `usage-quota.json` (the node's usage snapshot, never a token file) is read for the Gemini
 * remaining % only (geminiRemainingPct); every other field is dropped on parse.
 */
export const AGY_PROBE_MARKER = 'KOVO_AGY_PROBE_V1'
/** The ONE signed-in probe subcommand (exit 0 = signed in); change it here if the agy CLI renames it. */
export const AGY_AUTH_STATUS_ARGV: readonly string[] = Object.freeze(['auth', 'status'])
export const AGY_MISE_SHIM_PROBE_REL = '.local/share/mise/shims/agy'
const EMAIL_GREP = "grep -oE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+[.][A-Za-z]+' | head -n 1"
const EMAIL_MASK_SED = "sed -E 's/^([^@*]{1,2})[^@]*@/\\1***@/'"

/**
 * POSIX sh agy probe (the caller prefixes PATH). `stateDirExpr` is the node's state dir as a shell expression
 * (kovo-paths remoteDirExpr / a quoted local path). Prints AGY_PROBE_MARKER then `key=value` lines.
 */
export function agyProbeScript(stateDirExpr: string): string {
  return [
    `b=$(command -v agy 2>/dev/null || true)`,
    `if [ -z "$b" ] && [ -x "$HOME/${AGY_MISE_SHIM_PROBE_REL}" ]; then b="$HOME/${AGY_MISE_SHIM_PROBE_REL}"; fi`,
    'v=""; arc=127; acct=""',
    'if [ -n "$b" ]; then',
    `  v=$("$b" --version </dev/null 2>/dev/null | head -n 1 | tr -cd 'A-Za-z0-9._+ -')`,
    `  a=$("$b" ${AGY_AUTH_STATUS_ARGV.join(' ')} </dev/null 2>&1); arc=$?`,
    `  acct=$(printf '%s\\n' "$a" | ${EMAIL_GREP} | ${EMAIL_MASK_SED})`,
    '  a=""',
    'fi',
    `q=${stateDirExpr}/usage-quota.json`,
    `echo ${AGY_PROBE_MARKER}`,
    `printf 'installed=%s\\n' "$([ -n "$b" ] && echo 1 || echo 0)"`,
    `printf 'version=%s\\n' "$v"`,
    `printf 'auth_rc=%s\\n' "$arc"`,
    `printf 'account=%s\\n' "$acct"`,
    `if [ -r "$q" ]; then printf 'quota=%s\\n' "$(base64 < "$q" | tr -d '\\n')"; fi`,
  ].join('\n')
}

const EMAIL_RE = /^([^@\s*]{1,2})[^@\s]*@([A-Za-z0-9.-]+\.[A-Za-z]+)$/

/** `ab***@example.com` for an email (already-masked labels are stable); null for anything not email-shaped. */
export function maskAccountLabel(raw: unknown): string | null {
  const m = EMAIL_RE.exec(String(raw ?? '').trim())
  return m ? `${m[1]}***@${m[2]}` : null
}

const GEMINI_GROUP_RE = /gemini/i
type QuotaBucket = { window?: unknown; remainingPct?: unknown; resetAt?: unknown; group?: unknown }

/**
 * Gemini remaining % of one usage snapshot (pool-disk-quota usage-quota.json schema: `groups[].buckets[]` or flat
 * `buckets[].group`): the tightest window of the Gemini group; a window whose `resetAt` passed reads 100. Null when
 * the snapshot carries no Gemini window (absent quota never ranks above a known one).
 */
export function geminiRemainingPct(doc: unknown, now = Date.now()): number | null {
  if (!doc || typeof doc !== 'object') return null
  const d = doc as { groups?: unknown; buckets?: unknown }
  const groups = Array.isArray(d.groups)
    ? (d.groups as { name?: unknown; buckets?: unknown }[])
    : []
  const group = groups.find(g => GEMINI_GROUP_RE.test(String(g?.name ?? '')))
  const flat = Array.isArray(d.buckets)
    ? (d.buckets as QuotaBucket[]).filter(b => GEMINI_GROUP_RE.test(String(b?.group ?? '')))
    : []
  const buckets = Array.isArray(group?.buckets) ? (group.buckets as QuotaBucket[]) : flat
  const pcts = buckets
    .filter(b => typeof b?.remainingPct === 'number' && Number.isFinite(b.remainingPct))
    .map(b => (Date.parse(String(b.resetAt ?? '')) <= now ? 100 : Number(b.remainingPct)))
  return pcts.length ? Math.min(...pcts) : null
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
