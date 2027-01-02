// What Kovo's server says about its scans; and a Kovo whose server does not answer, on a computer with the Docker of the test: a stand-in, or a real one.
import { refuseWhileScanning } from '../../packages/cli/src/active-scans.mjs'
import { resolveStackConfig } from '../../packages/cli/src/stack.mjs'
import { createContext } from '../../packages/cli/src/util.mjs'
import { encodePayload } from '../../packages/cli/src/wire.mjs'

export const COMMANDS = [
  { verb: 'upgrade', doing: 'upgrading', does: 'Upgrading restarts Kovo', keeps: true },
  { verb: 'go back', doing: 'going back', does: 'Going back stops Kovo', keeps: false },
]

/** A healthy server with these scans. @param {() => object} lists `openRuns`, or for one of v0.0.6 `recentRuns` alone */
export const serverWith = lists => async url => {
  const workspace = { projects: [], recentRuns: [], ...lists() }
  const text = JSON.stringify(encodePayload({ result: workspace }).t)
  return { status: 200, headers: {}, text: String(url).endsWith('/health') ? 'ok' : text }
}

export const noAnswer = code => async () => {
  throw Object.assign(new Error(code), { code })
}

/** A computer with this Docker; `request`: what the address of Kovo does. */
export function computer(home, project, docker, request = noAnswer('ECONNREFUSED')) {
  const argv = args => ['docker', ...args]
  let stdout = ''
  const ctx = createContext({
    ...{ env: { KOVO_COMPOSE_PROJECT: project }, homedir: home, platform: 'linux', request },
    ...{ runner: async (_command, args) => docker(args), stderr: () => {} },
    stdout: text => (stdout += text),
  })
  const publish = async () => ({ kind: 'ok' })
  const runtime = { kind: 'ready', engine: 'docker', dockerHost: null, publish }
  ctx.stackRuntime = { ...runtime, dockerArgv: argv, composeArgv: argv }
  return { ctx, config: resolveStackConfig(ctx, home), said: () => stdout }
}

/** The check that both commands make before they change anything. */
export function checks(home, project, docker, request) {
  const { ctx, config } = computer(home, project, docker, request)
  return COMMANDS.map(
    words => () => refuseWhileScanning(ctx, config, {}, { ...words, say: () => {} }),
  )
}

/** What Compose writes on the container of the server. */
export const labelsOf = (home, project) => ({
  'com.docker.compose.project': project,
  'com.docker.compose.service': 'kovo',
  'com.docker.compose.project.working_dir': home,
})
