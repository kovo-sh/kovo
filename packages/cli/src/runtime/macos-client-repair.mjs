// Repairing the docker client on a Mac whose engine answers (`macos.mjs`): Kovo's pinned programs are put in place, then the
// engine is probed again. The engine itself stays as it is.
import { availableClis, probeEngine } from './macos-engine.mjs'
import { blocked, hardwareArch, log } from './macos-host.mjs'
import { CLIENT_PLUGIN_IDS, CLIENT_PROGRAMS, replaceBroken } from './macos-programs.mjs'

/**
 * @typedef {import('./macos-host.mjs').Blocked} Blocked
 * @typedef {import('./macos-host.mjs').MacArch} MacArch
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-engine.mjs').NeedsProgram} NeedsProgram
 * @typedef {import('./macos-host.mjs').PinnedAsset} PinnedAsset
 * @typedef {import('./macos-host.mjs').Ready} Ready
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 */

/**
 * An engine answers but no client Kovo can run has a working buildx (where Kovo runs also: compose; on its own VM also: docker): install
 * Kovo's pinned plugins into Kovo's docker config dir, then probe again; the user's client now runs with `--config` = that dir and
 * the same `--host` endpoint. Ready only when `docker buildx version` runs, else blocked with the reason. The engine stays as it is.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @param {Record<MacArch, PinnedAsset[]>} assets @param {NeedsProgram} found
 * @param {import('./last-docker.mjs').LastDocker} last
 * @returns {Promise<Ready | Blocked>}
 */
export async function repairClient(ctx, paths, assets, found, last) {
  const { source, host } = found.endpoint
  const name = found.program === 'docker' ? 'docker' : `docker ${found.program}`
  const engine = last.kind === 'users' ? `Your Docker (${source})` : "Docker in Kovo's VM"
  const problem = found.program === 'buildx'
    ? '' : `${engine} works; what does not is the program \`${name}\` on this Mac (${found.why.replace(/\.$/, '')}). `
  log(ctx, `${source} (${host}): checking Kovo's pinned ${CLIENT_PROGRAMS[found.program]} in ${paths.root}`)
  const ids = found.program === 'docker' ? ['docker', ...CLIENT_PLUGIN_IDS] : CLIENT_PLUGIN_IDS
  // {@link probeEngine} asks docker, then compose, then buildx: what comes before the one that failed does run.
  const order = Object.keys(CLIENT_PROGRAMS)
  const unproven = order.slice(order.indexOf(found.program))
  const pinned = assets[await hardwareArch(ctx)]
  const suspects = pinned.filter(a => unproven.includes(a.id))
  const placed = await replaceBroken(ctx, paths, pinned.filter(a => ids.includes(a.id)), suspects)
  if (placed.kind === 'failed') return blocked(paths, `${problem}Installing ${name} for ${source} failed: ${placed.reason}.`)
  const names = placed.installed.map(a => CLIENT_PROGRAMS[a.id]).join(', ')
  const again = await probeEngine(ctx, paths, await availableClis(ctx, paths), last)
  switch (again.kind) {
    case 'ready':
      return again
    case 'needs_program': {
      const check = again.program === 'docker' ? 'docker info' : `docker ${again.program} version`
      const did = names === ''
        ? `Kovo installed nothing, because its files in ${paths.root} are the right ones, and`
        : `Kovo installed ${names} into ${paths.root}, but`
      return blocked(
        paths,
        `${problem}${did} \`${check}\` still fails through the docker client for ${again.endpoint.source} ` +
          `(${again.endpoint.host}): ${again.why}`,
      )
    }
    case 'none':
      return blocked(
        paths,
        `Docker at ${host} (${source}) stopped answering while Kovo ${names === '' ? `checked ${name}` : `installed ${names}`}.`,
      )
    default:
      throw new Error(`unknown engine probe ${JSON.stringify(again)}`)
  }
}
