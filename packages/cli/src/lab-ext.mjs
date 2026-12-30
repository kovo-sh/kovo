// The one definition of a lab's own fakes: the container `kovo-ext`, which every lab gets and which answers as the mail
// catcher (`mock-smtp:2525`), the sign-in provider (`http://mock-idp:8080`) and the webhook sink (`kovo-ext:8081`).
//
//   kovo lab boot   `labExtService` in the `compose up` override (`lab-egress.mjs` puts it on every lab network). It runs
//                   the Kovo server's own image (`scripts/lab-ext.ts`), keeps its records in Kovo's data volume, and
//                   lends them to a running scan (`lab-ext-state.mjs`).
//   benchmark seed  `labExtRunArgs` on the operator's network (`src/server/app/cli/seed-cli-ports.ts`). The seeding
//                   process holds the records, so the container runs only the network front.
//
// Nothing else may start a container under these names (`tests/lab-fakes-one-path.test.ts`). This file imports nothing of
// the CLI: the Kovo server image carries it on its own.
import { readFileSync } from 'node:fs'

/**
 * @typedef {{ type: 'volume', source: string, target: string, volume: { subpath: string } }
 *   | { type: 'bind', source: string, target: string, read_only: true }} ExtMount the fakes' folder: records and sockets
 * @typedef {{ image: string, pull_policy: 'never', init: true, read_only: true, cap_drop: string[],
 *   security_opt: string[], entrypoint: string[], environment: Record<string, string>, volumes: ExtMount[] }} ExtContainer
 */

export const LAB_EXT_SERVICE = 'kovo-ext'
/** The names every lab container reaches the fakes under. */
export const LAB_EXT_ALIASES = Object.freeze([LAB_EXT_SERVICE, 'mock-idp', 'mock-smtp'])
/** The one issuer of the lab's plain OpenID Connect provider (`LAB_OIDC_ISSUER` in `src/domain/lab-vendor-routes.ts`). */
export const LAB_OIDC_ISSUER = 'http://mock-idp:8080'
/** Each fake's port on the lab network, and its socket in the fakes' folder (`lab-external-host.ts` binds them). */
export const LAB_EXT_PIPES = Object.freeze([
  Object.freeze({ socket: 'oidc.sock', port: 8080 }),
  Object.freeze({ socket: 'http.sock', port: 8081 }),
  Object.freeze({ socket: 'smtp.sock', port: 2525 }),
])
/** The mail catcher as the ready envelope lists it among the lab's fakes (`VendorReport` in `lab-vendors.mjs`). */
export const LAB_MAIL_REPORT = Object.freeze({
  vendor: 'mail', use: 'fake', decidedBy: 'kovo', untested: [], routes: [],
  note: 'Email: Kovo mail catcher at mock-smtp:2525; `kovo lab mail --json` lists what the app sent',
})
/** Where the fakes' folder is mounted in the container. */
export const LAB_EXT_DIR = '/kovo-ext'

/**
 * What a helper container is started with: no rights, no writes but to its volumes, and the engine's own init as PID 1, because a bare
 * Node there ignores a signal it has no handler for, and hangs the teardown.
 */
export const HARDENED = Object.freeze({
  init: /** @type {const} */ (true), read_only: /** @type {const} */ (true), cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'],
})

/**
 * @param {{ image: string, entrypoint: string[], environment: Record<string, string>, folder: ExtMount }} run
 * @returns {ExtContainer}
 */
function container({ image, entrypoint, environment, folder }) {
  return {
    image,
    pull_policy: 'never',
    ...HARDENED,
    entrypoint,
    environment,
    volumes: [folder],
  }
}

/**
 * How often Docker checks the health of every service Kovo runs in a lab: each second until it is healthy, so nothing waits for it
 * longer than it must (without `start_interval`, Docker 29 first asks after 5 s), then rarely, because each check starts a program and
 * writes three of the 256 events Docker remembers. A helper that hangs is `unhealthy` after three failed checks, about 30 s.
 */
export const HELPER_HEALTH_TIMING = Object.freeze({ interval: '10s', timeout: '2s', start_period: '60s', start_interval: '1s' })

/**
 * The health check of a service on a Node image: its port accepts connections, and it opens that once it is ready.
 * @param {number} port
 */
export const listensOn = port => ({
  test: [
    'CMD', 'node', '-e',
    `process.getBuiltinModule('node:net').connect(${port},'127.0.0.1')` +
      ".on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))",
  ],
  ...HELPER_HEALTH_TIMING,
})

/**
 * The compose service of a booted lab. @param {{ image: string, volume: string, subpath: string, signIn: object | null }}
 * plan `volume`: the override's key of Kovo's data volume; `subpath`: the lab's folder in it; `signIn`:
 * `labIdpConfigSchema` on the server side, null when the lab file has none
 */
export function labExtService({ image, volume, subpath, signIn }) {
  return {
    ...container({
      image,
      entrypoint: ['node', '/app/scripts/lab-ext.ts'],
      // `$` doubled so compose interpolation keeps it literal.
      environment: { KOVO_LAB_EXT: JSON.stringify({ signIn }).replaceAll('$', '$$$$') },
      folder: { type: 'volume', source: volume, target: LAB_EXT_DIR, volume: { subpath } },
    }),
    healthcheck: listensOn(LAB_EXT_PIPES[0].port),
  }
}

/**
 * `docker run` arguments of the front alone, on one existing network, for a caller that serves the sockets in `dir`.
 * `hostArgs` turns the bind `--mount` spec of `dir` into the engine's `--user` / `--userns` / `--mount` arguments (the
 * server's `relayHostArgs`; this file imports nothing of it).
 * @param {{ image: string, name: string, network: string, dir: string, hostArgs: (bind: string) => string[],
 *   labels: Record<string, string> }} run
 * @returns {string[]}
 */
export function labExtRunArgs({ image, name, network, dir, hostArgs, labels }) {
  const front = { dir: LAB_EXT_DIR, bind: '0.0.0.0', pipes: LAB_EXT_PIPES, tls: null, missing: 'refuse' }
  const spec = container({
    image,
    entrypoint: ['node', '--input-type=module', '-e', readFileSync(new URL('../assets/lab-ext/front.mjs', import.meta.url), 'utf8')],
    environment: { KOVO_LAB_EXT_FRONT: JSON.stringify(front) },
    folder: { type: 'bind', source: dir, target: LAB_EXT_DIR, read_only: true },
  })
  return [
    'run', '-d', '--pull', spec.pull_policy, '--init', '--name', name, '--network', network,
    ...LAB_EXT_ALIASES.flatMap(alias => ['--network-alias', alias]),
    ...hostArgs(`type=bind,source=${dir},target=${LAB_EXT_DIR},readonly`), ...spec.cap_drop.flatMap(cap => ['--cap-drop', cap]),
    ...spec.security_opt.flatMap(opt => ['--security-opt', opt]), '--read-only', '--log-driver', 'none',
    '--memory', '128m', '--memory-swap', '128m', '--cpus', '0.5', '--pids-limit', '64',
    ...Object.entries(labels).flatMap(([key, value]) => ['--label', `${key}=${value}`]),
    ...Object.entries(spec.environment).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    '--', spec.image, ...spec.entrypoint,
  ]
}
