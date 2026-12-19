/**
 * Lab container engine resolution (`layer: runtime`, `kovo-db-plant --auto` without `--runtime`), engine-neutral: a
 * declared engine CLI (`KOVO_ORG_DOCKER_BIN` / `KOVO_DOCKER_BIN`), else the local endpoint (`DOCKER_HOST` / the CLI's
 * default socket, then the rootless Podman user socket) that answers `ps` with running containers, its engine
 * classified from its own `info` + `version` documents (`classifyContainerRuntime`), never from a binary name.
 */
import { release } from 'node:os'
import { posix } from 'node:path'
import { classifyContainerRuntime } from '../sandbox/container-runtime-profile.ts'
import { type LabContainerRuntime, labRuntimeEnv } from './lab-db-plant-startup.ts'

/** How the lab engine was chosen: the operator's flag / engine CLI env, or a probe of the local endpoints. */
export type LabRuntimeSource = 'flag' | 'engine_cli_env' | 'probe_classified' | 'probe_unclassified'

export type LabRuntimeResolution =
  | {
      readonly kind: 'resolved'
      readonly runtime: LabContainerRuntime
      /** The CLI env reaching the chosen endpoint (pass it to every engine argv of this lab). */
      readonly env: NodeJS.ProcessEnv
      readonly source: LabRuntimeSource
    }
  | { readonly kind: 'engine_error'; readonly detail: string }

/** What the operator declared: a `--runtime` flag, or nothing (auto-detect). */
export type LabRuntimeRequest =
  | { readonly kind: 'declared'; readonly runtime: LabContainerRuntime }
  | { readonly kind: 'auto' }

/** Runs one admitted lab engine argv under `env` (live: `runEngineArgv(argv, signal, 'lab', env)`). */
export type LabEngineRunner = (
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
) => Promise<string>

/** The engine a declared engine CLI names (its file name), or a usage error for any other CLI. */
function declaredEngineCli(env: NodeJS.ProcessEnv): LabContainerRuntime | null {
  const cli = (env.KOVO_ORG_DOCKER_BIN ?? env.KOVO_DOCKER_BIN ?? '').trim()
  if (cli === '') return null
  const name = posix.basename(cli)
  if (name === 'docker' || name === 'podman') return name
  throw new Error(
    `KOVO_ORG_DOCKER_BIN / KOVO_DOCKER_BIN must name a docker or podman CLI (got ${name})`,
  )
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

function jsonObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(raw.trim()) as unknown
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

/**
 * The lab engine endpoint: a declared runtime as is; otherwise the first local endpoint whose `ps` lists running
 * containers (else the first that answers at all), its engine read from its `info` / `version` documents. An endpoint
 * whose documents classify as neither engine keeps both compose label sets (`podman`: the label superset). No
 * answering endpoint is an `engine_error` naming every endpoint's failure.
 */
export async function resolveLabRuntime(
  request: LabRuntimeRequest,
  env: NodeJS.ProcessEnv,
  run: LabEngineRunner,
  signal: AbortSignal,
): Promise<LabRuntimeResolution> {
  if (request.kind === 'declared') {
    const runtime = request.runtime
    return { kind: 'resolved', runtime, env: labRuntimeEnv(runtime, env), source: 'flag' }
  }
  const declared = declaredEngineCli(env)
  if (declared !== null)
    return {
      kind: 'resolved',
      runtime: declared,
      env: labRuntimeEnv(declared, env),
      source: 'engine_cli_env',
    }
  const endpoints = (env.DOCKER_HOST ?? '') !== '' ? [env] : [env, labRuntimeEnv('podman', env)]
  const answered: { env: NodeJS.ProcessEnv; running: number }[] = []
  const failures: string[] = []
  for (const endpoint of endpoints) {
    try {
      const ids = (await run(['ps', '-q', '--no-trunc'], endpoint, signal)).split('\n')
      answered.push({ env: endpoint, running: ids.filter(id => id.trim() !== '').length })
    } catch (err) {
      signal.throwIfAborted()
      failures.push(`${endpoint.DOCKER_HOST ?? 'default endpoint'}: ${errText(err)}`)
    }
  }
  const chosen = answered.find(a => a.running > 0) ?? answered[0]
  if (chosen === undefined) return { kind: 'engine_error', detail: failures.join('; ') }
  const doc = async (verb: 'info' | 'version'): Promise<Record<string, unknown> | null> => {
    try {
      return jsonObject(await run([verb, '--format', '{{json .}}'], chosen.env, signal))
    } catch {
      signal.throwIfAborted()
      return null
    }
  }
  const info = await doc('info')
  const version = info === null ? null : await doc('version')
  const host = { platform: process.platform, kernelRelease: release() }
  const profile = classifyContainerRuntime(info, version, host)
  return profile === null
    ? { kind: 'resolved', runtime: 'podman', env: chosen.env, source: 'probe_unclassified' }
    : { kind: 'resolved', runtime: profile.engine, env: chosen.env, source: 'probe_classified' }
}
