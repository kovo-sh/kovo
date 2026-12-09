/**
 * pool-registry: the compute-pool registry loader (`loadPoolConfig`) and its node validation, as a synchronous,
 * top-level-await-free leaf. scripts/pool-scheduler.mjs re-exports every symbol here; light consumers
 * (worker-memcap via dispatch-worker, warm-farm-topology) import this leaf directly so `require()`-loaded graphs never
 * pull in the scheduler's async module graph.
 *
 * Registry (first match wins): `KOVO_COMPUTE_POOL` (JSON `[...]` / `{"nodes": [...]}` or a comma list), then
 * `${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json`, then pool-profiles `DEFAULT_POOL`. Malformed input throws
 * `PoolConfigError` (never a silent fallback).
 */
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { DEFAULT_POOL } from './pool-profiles.mjs'

export class PoolConfigError extends Error {}

/** Pool node name / ssh host alias charset (scheduler node-name contract). */
export const NODE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const REMOTE_DIR_RE = /^(?:~\/|\/)[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/

/** Normalized registry entry. */
export interface PoolNodeConfig {
  name: string
  local: boolean
  host?: string
  interactive: boolean
  reserveCoresRatio?: number
  reserveRamGb?: number
  repoDir?: string
}
type Env = Record<string, string | undefined>

export function validateRemoteRepoDir(dir: unknown): string {
  if (typeof dir !== 'string' || !REMOTE_DIR_RE.test(dir) || dir.split('/').includes('..')) {
    throw new PoolConfigError(
      `invalid remote repo dir ${JSON.stringify(dir)} (must start with ~/ or / with safe path characters)`,
    )
  }
  return dir
}

function normalizeNode(entry: unknown, i: number): PoolNodeConfig {
  const raw = (typeof entry === 'string' ? { name: entry.trim() } : entry) as Record<
    string,
    unknown
  > | null
  if (
    !raw ||
    typeof raw !== 'object' ||
    typeof raw.name !== 'string' ||
    !NODE_NAME_RE.test(raw.name)
  ) {
    throw new PoolConfigError(
      `compute pool node #${i} has an invalid name ${JSON.stringify(raw?.name ?? entry)}`,
    )
  }
  const name = raw.name
  const local = name === 'local'
  const host = local ? undefined : (raw.host ?? name)
  if (!local && (typeof host !== 'string' || !NODE_NAME_RE.test(host))) {
    throw new PoolConfigError(
      `compute pool node "${name}" has an invalid ssh host alias ${JSON.stringify(host)}`,
    )
  }
  const ratio = raw.reserveCoresRatio
  if (ratio !== undefined && !(typeof ratio === 'number' && ratio >= 0 && ratio < 1)) {
    throw new PoolConfigError(`compute pool node "${name}": reserveCoresRatio must be in [0, 1)`)
  }
  const ram = raw.reserveRamGb
  if (ram !== undefined && !(typeof ram === 'number' && ram >= 0)) {
    throw new PoolConfigError(`compute pool node "${name}": reserveRamGb must be >= 0`)
  }
  const repoDir =
    !local && raw.repoDir !== undefined ? validateRemoteRepoDir(raw.repoDir) : undefined
  return {
    name,
    local,
    ...(typeof host === 'string' ? { host } : {}),
    interactive: typeof raw.interactive === 'boolean' ? raw.interactive : local,
    ...(ratio !== undefined ? { reserveCoresRatio: ratio as number } : {}),
    ...(ram !== undefined ? { reserveRamGb: ram as number } : {}),
    ...(repoDir ? { repoDir } : {}),
  }
}

function parsePoolSpec(text: string, source: string): PoolNodeConfig[] {
  const t = text.trim()
  let list: unknown
  if (t.startsWith('[') || t.startsWith('{')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(t)
    } catch (err) {
      throw new PoolConfigError(`${source}: invalid JSON (${(err as Error)?.message ?? err})`)
    }
    list = Array.isArray(parsed) ? parsed : (parsed as { nodes?: unknown } | null)?.nodes
    if (!Array.isArray(list))
      throw new PoolConfigError(`${source}: expected a JSON array or {"nodes": [...]}`)
  } else {
    list = t.split(/[\s,]+/).filter(Boolean)
  }
  const nodes = (list as unknown[])
    .filter(e => !(e && typeof e === 'object' && (e as { disabled?: unknown }).disabled === true))
    .map(normalizeNode)
  if (nodes.length === 0) throw new PoolConfigError(`${source}: the compute pool is empty`)
  const names = new Set<string>()
  for (const n of nodes) {
    if (names.has(n.name)) throw new PoolConfigError(`${source}: duplicate node "${n.name}"`)
    names.add(n.name)
  }
  return nodes
}

export function poolConfigPath(env: Env = process.env): string {
  return join(
    env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo'),
    'compute-pool.json',
  )
}

/** Resolve the pool registry: KOVO_COMPUTE_POOL, then compute-pool.json, then DEFAULT_POOL. */
export function loadPoolConfig({
  env = process.env,
  readFile = (p: string) => readFileSync(p, 'utf8'),
  exists = existsSync,
}: {
  env?: Env
  readFile?: (p: string) => string
  exists?: (p: string) => boolean
} = {}): PoolNodeConfig[] {
  if (env.KOVO_COMPUTE_POOL?.trim())
    return parsePoolSpec(env.KOVO_COMPUTE_POOL, 'KOVO_COMPUTE_POOL')
  const path = poolConfigPath(env)
  if (exists(path)) return parsePoolSpec(readFile(path), path)
  return DEFAULT_POOL.map(n => ({ ...n }))
}
