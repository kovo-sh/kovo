// Docker preflights of `kovo up` / `kovo upgrade`, shared with `kovo doctor`: the engine API version and Chromium's sandbox.
import {
  SANDBOX_PROBE_ARGS, SANDBOX_PROBE_TIMEOUT_MS, checkHostUserns, judgeChromiumSandbox, readSandboxProbe, sandboxEngine,
} from './sandbox-userns.mjs'
import { compose, runStackDocker, stackRuntime } from './stack-engine.mjs'
import { CliError, isQuestion } from './util.mjs'
import { compareVersions } from './version.mjs'

// Worker scratch mounts use `volume-subpath` (Docker Engine 26.0 / API 1.45). Older engines reject the
// mount option at worker create time or silently ignore the subpath.
export const MIN_DOCKER_API_VERSION = '1.45'
const DOCKER_API_HINT = `Upgrade to Docker Engine 26.0+ (API ${MIN_DOCKER_API_VERSION}+, https://docs.docker.com/engine/install/): `
  + 'Kovo worker scratch mounts use volume-subpath, which older engines (e.g. Debian 12 docker.io 20.10) reject or ignore.'

/** Classify `docker version --format json` output against the Engine 26+ (API >= 1.45) requirement. */
export function evaluateDockerApiVersion(res) {
  let server
  try {
    server = JSON.parse(String(res.stdout ?? '')).Server
  } catch {
    server = undefined
  }
  const apiVersion = server?.ApiVersion
  if (typeof apiVersion !== 'string' || !/^\d+\.\d+$/.test(apiVersion)) {
    const why = String(res.stderr ?? '').trim().split('\n').at(-1) || `docker version exited ${res.code} without Server.ApiVersion`
    return { ok: false, detail: why.slice(0, 200), hint: 'Start the Docker daemon and make sure `docker version` reports a server.' }
  }
  const ok = compareVersions(apiVersion, MIN_DOCKER_API_VERSION) >= 0
  const detail = `Engine ${server.Version ?? 'unknown'} (API ${apiVersion}, need >= ${MIN_DOCKER_API_VERSION})`
  return { ok, detail, hint: DOCKER_API_HINT }
}

export async function checkDockerApiVersion(ctx, config) {
  const args = ['version', '--format', 'json']
  const result = config ? await runStackDocker(ctx, config, args) : await ctx.runner('docker', args, {})
  return evaluateDockerApiVersion(result)
}

/**
 * Can Chromium start its sandbox where Kovo runs it? Probes the running kovo container (`sandbox-userns.mjs`); on
 * native Linux the host sysctl explains a failure and fails on its own. A probe that cannot run is `unknown`, never a pass.
 * @returns {Promise<import('./sandbox-userns.mjs').SandboxCheck>}
 */
export async function checkChromiumSandbox(ctx, config) {
  let runtime
  try {
    runtime = await stackRuntime(ctx, config)
  } catch (error) {
    if (isQuestion(error)) throw error
    const probe = { kind: 'unknown', reason: `Kovo's engine is not running: ${error?.message ?? error}` }
    return judgeChromiumSandbox(probe, sandboxEngine(ctx.platform, 'unknown'), hostUserns(ctx, config.home))
  }
  const engine = sandboxEngine(ctx.platform, runtime.engine)
  const res = await compose(ctx, config, [...SANDBOX_PROBE_ARGS], { timeoutMs: SANDBOX_PROBE_TIMEOUT_MS })
  return judgeChromiumSandbox(readSandboxProbe(res), engine, engine.kind === 'native_linux' ? hostUserns(ctx, config.home) : null)
}

const hostUserns = (ctx, home) => (ctx.platform === 'linux' ? checkHostUserns(ctx, home) : null)

/** After `compose up`: a failed probe stops `kovo up` / `kovo upgrade` with its fix; returns the verdict otherwise. */
export async function assertChromiumSandbox(ctx, config) {
  const sandbox = await checkChromiumSandbox(ctx, config)
  if (sandbox.kind === 'fail') throw new CliError(`Kovo started, but ${sandbox.detail}.`, { hint: sandbox.hint })
  return sandbox
}

/** Fail-closed `kovo up` / `kovo upgrade` preflight shared with `kovo doctor`'s rows. */
export async function assertDockerPreflights(ctx, config) {
  for (const result of [await checkDockerApiVersion(ctx, config), checkHostUserns(ctx, config.home)]) {
    if (!result.ok) throw new CliError(`Docker preflight failed: ${result.detail}.`, { hint: result.hint })
  }
}
