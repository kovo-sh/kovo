// Which data folder does a Docker engine serve? Kovo starts its rootless dockerd on its data, and for a moment on an empty
// trial folder (`linux-engine-data.mjs`). Both answer on the same socket, and a trial whose `kovo` was killed goes on running:
// that an engine answers never says that it is the one with the data.
import { commandLineOrNull, isKovoEngine, linuxPaths, listDir, readOrNull, realPath, run } from './linux-host.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */
/** @typedef {{ pid: string, parent: string | null, folder: string }} EngineProcess */

/** The `--data-root` of a `/proc/<pid>/cmdline`, where a NUL ends each argument. */
const DATA_ROOT_ARG = /\0--data-root\0([^\0]+)/

/** Do both names lead to the same folder? @param {string} a @param {string} b */
export const sameFolder = (a, b) => realPath(a) === realPath(b)

/**
 * Is it a folder of Kovo's Docker other than its data: a trial, or data that was set aside?
 * @param {ReturnType<typeof linuxPaths>} p @param {string} folder
 */
export const isSideFolder = (p, folder) => realPath(folder).startsWith(`${p.root}/`) && !sameFolder(folder, p.dataRoot)

/**
 * Every live process of Kovo's engine. One that this user may not read (`/proc` can hide other users) is not Kovo's: its engine
 * runs as this user.
 * @param {RuntimeCtx} ctx @returns {Promise<{ pid: string, cmdline: string }[]>}
 */
async function kovoProcesses(ctx) {
  const p = linuxPaths(ctx.homedir)
  const pids = (await listDir(ctx, '/proc')).filter(name => /^\d+$/.test(name))
  const found = await Promise.all(pids.map(async pid => ({ pid, cmdline: await commandLineOrNull(ctx, pid) })))
  return found.flatMap(({ pid, cmdline }) => (cmdline !== null && isKovoEngine(p, cmdline) ? [{ pid, cmdline }] : []))
}

/** {@link kovoProcesses} that name a data folder. @param {RuntimeCtx} ctx @returns {Promise<EngineProcess[]>} */
export async function engineProcesses(ctx) {
  const found = await Promise.all((await kovoProcesses(ctx)).map(async ({ pid, cmdline }) => {
    const folder = DATA_ROOT_ARG.exec(cmdline)?.[1]
    if (folder === undefined) return []
    const stat = await readOrNull(ctx, `/proc/${pid}/stat`)
    // `comm` (field 2) may hold spaces and parentheses: the parent's pid is the second field after its last `)`.
    return [{ pid, parent: stat?.slice(stat.lastIndexOf(')') + 2).split(' ')[1] ?? null, folder }]
  }))
  return found.flat()
}

/** Does a live engine of Kovo's run on `folder`? @param {RuntimeCtx} ctx @param {string} folder */
export async function engineRunsOn(ctx, folder) {
  return (await engineProcesses(ctx)).some(engine => sameFolder(engine.folder, folder))
}

/** The outermost of these processes, which ends the ones it started. @param {EngineProcess[]} engines */
export const outermost = engines => engines.find(({ parent }) => !engines.some(({ pid }) => pid === parent))

/**
 * Throws when a live engine of Kovo's runs on `folder`: before every start of another one there.
 * @param {RuntimeCtx} ctx @param {string} folder
 */
export async function assertDataFree(ctx, folder) {
  const engine = outermost((await engineProcesses(ctx)).filter(one => sameFolder(one.folder, folder)))
  if (engine === undefined) return
  throw new Error(`an engine of Kovo's still runs on ${folder} (process ${engine.pid}), and a second one could ` +
    `damage that data. End it with \`kill ${engine.pid}\``)
}

/**
 * Does a container still run in an engine of Kovo's? containerd has a process of its own for each, which ends with it.
 * @param {RuntimeCtx} ctx
 */
export const containersRun = async ctx =>
  (await kovoProcesses(ctx)).some(({ cmdline }) => cmdline.split('\0')[0].includes('/containerd-shim'))

/**
 * Ask the engine behind this client for its data folder.
 * @param {RuntimeCtx} ctx @param {string[]} docker the client's argv prefix @param {Record<string, string | undefined>} env
 */
export const askFolder = (ctx, [cmd, ...base], env) => run(ctx, cmd, [...base, 'info', '--format', '{{.DockerRootDir}}'], env)

/**
 * The data folder of the engine that gave this answer: its own word, else the command line of Kovo's running engine. Null when
 * neither says it.
 * @param {RuntimeCtx} ctx @param {Awaited<ReturnType<typeof askFolder>>} info @returns {Promise<string | null>}
 */
export async function folderOf(ctx, info) {
  const said = info.stdout.trim()
  if (info.code === 0 && said.startsWith('/')) return said
  const p = linuxPaths(ctx.homedir)
  const engines = await engineProcesses(ctx)
  const recorded = (await readOrNull(ctx, p.pidfile))?.trim()
  const engine = engines.find(({ pid }) => pid === recorded) ?? engines.find(({ folder }) => isSideFolder(p, folder)) ?? engines[0]
  return engine?.folder ?? null
}

/** {@link folderOf} the engine that answers this client. @param {Parameters<typeof askFolder>} client */
export const answeringFolder = async (...client) => folderOf(client[0], await askFolder(...client))

/**
 * Does the engine behind this client serve another folder than `folder`? One that does not say is not accused.
 * @param {RuntimeCtx} ctx @param {string[]} docker @param {Record<string, string | undefined>} env @param {string} folder
 */
export async function servesAnother(ctx, docker, env, folder) {
  const served = await answeringFolder(ctx, docker, env)
  return served !== null && !sameFolder(served, folder)
}
