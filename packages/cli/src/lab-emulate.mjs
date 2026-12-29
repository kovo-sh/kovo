// Fail-closed check of a lab's Emulate sidecar (step 1 of the external-services ladder: vendor APIs such as Stripe or
// GitHub's REST API emulated offline). By default Emulate treats an unknown, stale or bogus token as the first seeded
// user, so a bogus bearer token can read another user's data with 200: a fabricated cross-account finding. Every
// service the sidecar runs must therefore come from a seed that sets `strict_scopes: true` (Stripe also `api_keys`).
// A seed flag is a claim, not proof (Emulate 0.15.0's Clerk has no strict mode at all; the Kovo compatibility layer
// Kovo builds in front of it gates Clerk's credentials against the seed), so once the lab is up Kovo sends each
// service a random credential it never seeded from its own container on the lab network (`probeEmulateCredentials`):
// a service that accepts it fails the boot, layer or not.
//
// Kovo writes the sidecar's build context itself (`prepareEmulateBuild`, `lab-emulate-layer.mjs`) before the repo is
// copied anywhere the engine reads it, whenever the lab has a seed.
//
// The CLI has no YAML parser, so the seed is JSON (Emulate reads `--seed` as YAML or JSON): `.kovo/emulate.config.json`,
// mounted read-only at the `--seed` path, is the one file Kovo checks and the one file Emulate reads. The command must
// name its services (`--service`: without it Emulate starts every service, unseeded) and listen on 0.0.0.0.
// Everything is read from the engine's normalized compose model, never from raw YAML.
import { createHash, randomBytes } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join, posix, win32 } from 'node:path'
import { sha256Hex, signatureV4 } from '../assets/emulate-compat/s3/signature.mjs'
import { locateLine } from './lab-compose-policy.mjs'
import { EMULATE_CONTEXT, writeEmulateBuildContext } from './lab-emulate-layer.mjs'
import { entryNetwork } from './lab-entry.mjs'
import {
  containerNetworks, lastLine, LAB_PROBE_ATTEMPT_TIMEOUT_MS, LAB_PROBE_PAUSE_MS, PROJECT_LABEL, serviceContainer, serviceRunning,
} from './lab-network.mjs'
import { ensureLabGitignore } from './lab-repo-config.mjs'
import { readWrittenJson } from './written-json.mjs'

/**
 * @typedef {import('./lab-compose-policy.mjs').LabViolation} LabViolation
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-entry.mjs').EntryNetwork} EntryNetwork
 * @typedef {'http' | 'slack'} EmulateRefusal how a service says no to a credential: `http` answers 401/403; `slack`
 *   is Slack's Web API, which answers HTTP 200 `{ ok: false, error: 'invalid_auth' }`
 * @typedef {{ kind: 'bearer', prefix: string } | { kind: 'required_bearer', prefix: string }
 *   | { kind: 'aws_signature', keyIdEnv: string }} ProbeCredential how a service takes its credential: a bearer key of the
 *   vendor's shape (`required_bearer`: the route is also asked with no key at all), or an AWS Signature V4 made with an
 *   access key whose id the sidecar's `keyIdEnv` variable holds
 * @typedef {{ method: 'GET' | 'POST', path: string, credential: ProbeCredential, refusal: EmulateRefusal,
 *   sidecarKeys: string[] }} EmulateProbeRoute `sidecarKeys`: the variables the sidecar needs, holding the keys Kovo
 *   mints for this fake (the service file's `vendor.fakeKeys`)
 * @typedef {EmulateProbeRoute & { composeService: string, network: EntryNetwork, service: string, port: number,
 *   env: Record<string, string> }} EmulateProbe one Emulate service to probe: `composeService` is the lab service
 *   running Emulate (`env` its environment), `service` the Emulate service name, `port` its pinned seed port
 * @typedef {{ violations: LabViolation[], probes: EmulateProbe[], services: string[] }} EmulateCheck `services`: every
 *   Emulate service name the lab's sidecars run (`--service`), sorted; `probes` is complete only when
 *   `violations` is empty
 * @typedef {{ service: string, tried: string, result: 'refused' | 'accepted' | 'unproven' }} CredentialCheck one made-up
 *   credential Kovo sent a fake, as the boot result reports it: `tried` says what and where (never the value);
 *   `unproven`: the answer, or no answer, is neither a refusal nor an acceptance
 * @typedef {{ checks: CredentialCheck[] } & ({ kind: 'refuses_bogus' }
 *   | { kind: 'failed' | 'unanswered', composeService: string, fixBy: 'compose_file' | 'kovo', hint: string })}
 *   EmulateProbeResult `failed`: a service answered, and not with a refusal; `unanswered`: it gave no HTTP answer, so its
 *   container may have stopped, and then why it stopped says more than `fixBy` and `hint` (`diagnoseStoppedFake`)
 */

/** Where the lab keeps Emulate's Dockerfile and seed, relative to the repo. */
const EMULATE_DIR = EMULATE_CONTEXT.split('/')
const SEED_FILE = ['.kovo', 'emulate.config.json']
const SEED_SHOWN = '.kovo/emulate.config.json'
/** The only top-level seed key that is not an Emulate service (named tokens). */
const SEED_TOKENS_KEY = 'tokens'
/**
 * The Emulate services Kovo allows, each with one route that needs a credential (read from emulate@0.15.0's sources).
 * A bearer `prefix` gives the random credential the vendor's key shape, so a service that only checks the shape cannot
 * pass; S3 is asked with a made-up access key, and with the lab's own key id signed with a made-up secret. Resend's
 * sending route is asked without a body, so even a fake that accepts the key sends nothing. A service missing here is
 * refused: Kovo never assumes it safe.
 * @type {Readonly<Record<string, EmulateProbeRoute>>}
 */
const EMULATE_PROBE_ROUTES = Object.freeze({
  aws: {
    method: 'GET', path: '/', credential: { kind: 'aws_signature', keyIdEnv: 'KOVO_S3_ACCESS_KEY_ID' }, refusal: 'http',
    sidecarKeys: ['KOVO_S3_ACCESS_KEY_ID', 'KOVO_S3_SECRET_ACCESS_KEY'],
  },
  clerk: { method: 'GET', path: '/v1/users', credential: { kind: 'bearer', prefix: 'sk_test_' }, refusal: 'http', sidecarKeys: [] },
  github: { method: 'GET', path: '/user', credential: { kind: 'bearer', prefix: 'ghp_' }, refusal: 'http', sidecarKeys: [] },
  resend: {
    method: 'POST', path: '/emails', credential: { kind: 'required_bearer', prefix: 're_' }, refusal: 'http',
    sidecarKeys: ['KOVO_RESEND_API_KEY'],
  },
  slack: { method: 'POST', path: '/api/auth.test', credential: { kind: 'bearer', prefix: 'xoxb-' }, refusal: 'slack', sidecarKeys: [] },
  stripe: { method: 'GET', path: '/v1/customers', credential: { kind: 'bearer', prefix: 'sk_test_' }, refusal: 'http', sidecarKeys: [] },
})
/**
 * `node -e` probe run inside the Kovo server container: one request with the bogus credential's headers, printing
 * `{ status, ok, error }` (`ok` / `error` from a JSON body, else null). Redirects are not followed.
 */
const PROBE_SCRIPT =
  'const[u,m,h,ms]=process.argv.slice(1);' +
  'fetch(u,{method:m,headers:JSON.parse(h),redirect:"manual",signal:AbortSignal.timeout(Number(ms))})' +
  '.then(async r=>{let b=null;try{b=await r.json()}catch{}' +
  'console.log(JSON.stringify({status:r.status,ok:typeof b?.ok==="boolean"?b.ok:null,' +
  'error:typeof b?.error==="string"?b.error:null}))},' +
  'e=>{console.error(String(e?.cause?.code??e?.name??e));process.exit(1)})'

const pathApi = p => (/^[A-Za-z]:[\\/]/.test(p) ? win32 : posix)
const sameEnginePath = (a, b) => {
  const api = pathApi(a)
  const fold = api === win32 ? s => s.toLowerCase() : s => s
  return typeof b === 'string' && pathApi(b) === api && fold(api.resolve(a)) === fold(api.resolve(b))
}

/**
 * The value after `flag` (`--flag value` or `--flag=value`) in a command, null when absent.
 * @param {string[]} command @param {string[]} names
 */
function flagValue(command, names) {
  for (const [i, arg] of command.entries()) {
    if (names.includes(arg)) return command[i + 1] ?? ''
    const eq = names.find(name => arg.startsWith(`${name}=`))
    if (eq !== undefined) return arg.slice(eq.length + 1)
  }
  return null
}

/** Whether engine path `p` is `dir` or lies inside it (same path flavour). */
const withinEnginePath = (dir, p) => {
  if (typeof p !== 'string' || pathApi(p) !== pathApi(dir)) return false
  const api = pathApi(dir)
  const fold = api === win32 ? s => s.toLowerCase() : s => s
  const rel = api.relative(fold(api.resolve(dir)), fold(api.resolve(p)))
  return rel === '' || (!rel.startsWith('..') && !api.isAbsolute(rel))
}

/** Whether an image reference names the Emulate image (`emulate`, `registry/org/emulate:tag`, `...@sha256:...`). */
const emulateImage = image => {
  if (typeof image !== 'string') return false
  const repo = image.split('@')[0].split('/').pop() ?? ''
  return repo.split(':')[0] === 'emulate'
}

/** The launcher tokens that run the package named next (`npx [-y] emulate`, `npm exec emulate`). */
const PACKAGE_RUNNERS = new Set(['npx', 'exec', '-y', '--yes'])

/**
 * Whether an argv (or a shell string inside it) runs the Emulate CLI: `emulate` (or `emulate@<version>`) is the
 * executable itself or the package a runner launches (`npx -y emulate@0.15.0 ...`), never an argument such as
 * `npm run emulate`.
 */
const runsEmulate = argv => {
  const tokens = (Array.isArray(argv) ? argv : []).flatMap(arg => String(arg).trim().split(/\s+/))
  return tokens.some((token, i) => {
    const base = posix.basename(token)
    const emulate = base === 'emulate' || base.startsWith('emulate@')
    return emulate && (i === 0 || PACKAGE_RUNNERS.has(posix.basename(tokens[i - 1])))
  })
}

/**
 * Whether a lab service runs Emulate, so its strict-scope seed and bogus-credential probe gate apply. Recognized by
 * every fact the compose model carries, never by its name alone: named `emulate`; built from `.kovo/emulate/` (its
 * context or its Dockerfile); bind-mounting the seed or anything under `.kovo/emulate/`; running the Emulate image; or
 * invoking the Emulate CLI in its entrypoint / command. A renamed or prebuilt sidecar never skips the gate.
 * @param {string} name @param {any} svc @param {{ emulateDir: string, seedPath: string }} paths
 */
function isEmulateSidecar(name, svc, { emulateDir, seedPath }) {
  if (name === 'emulate') return true
  const context = svc.build?.context
  if (withinEnginePath(emulateDir, context)) return true
  const dockerfile = svc.build?.dockerfile
  if (typeof context === 'string' && typeof dockerfile === 'string') {
    const api = pathApi(context)
    if (withinEnginePath(emulateDir, api.resolve(context, dockerfile))) return true
  }
  const binds = (Array.isArray(svc.volumes) ? svc.volumes : []).filter(v => v?.type === 'bind')
  if (binds.some(v => sameEnginePath(seedPath, v.source) || withinEnginePath(emulateDir, v.source))) return true
  return emulateImage(svc.image) || runsEmulate(svc.entrypoint) || runsEmulate(svc.command)
}

/** The lab services that run Emulate ({@link isEmulateSidecar}). @param {any} model @param {string} root the repo as the engine sees it */
export function emulateServices(model, root) {
  const paths = { emulateDir: pathApi(root).join(root, ...EMULATE_DIR), seedPath: pathApi(root).join(root, ...SEED_FILE) }
  return Object.keys(model?.services ?? {}).sort().filter(name => isEmulateSidecar(name, model.services[name] ?? {}, paths))
}

/**
 * Every Emulate problem in a normalized lab model, and the bogus-credential probe of each Emulate service it runs. A
 * service is an Emulate sidecar by any fact the compose model carries ({@link isEmulateSidecar}), never by its name
 * alone.
 * @param {any} model `docker compose config --format json` output
 * @param {{ root: string, hostRoot: string, text: string }} opts `root`: the repo as the engine sees it; `hostRoot`:
 *   the same repo on the host (where the seed is read); `text`: the original compose file (line pointers only)
 * @returns {EmulateCheck}
 */
export function checkEmulateLab(model, { root, hostRoot, text }) {
  /** @type {LabViolation[]} */
  const out = []
  /** @type {EmulateProbe[]} */
  const probes = []
  /** @type {Set<string>} */
  const emulated = new Set()
  const services = model?.services && typeof model.services === 'object' ? model.services : {}
  const seedPath = pathApi(root).join(root, ...SEED_FILE)
  for (const name of emulateServices(model, root)) {
    const svc = services[name] ?? {}
    const add = (key, problem, fix, tokens) =>
      out.push({ service: name, path: `services.${name}.${key}`, problem, fix, line: locateLine(text, ['services', name], tokens) })
    const command = Array.isArray(svc.command) ? svc.command.map(String) : []
    const host = flagValue(command, ['--host'])
    if (host !== '0.0.0.0')
      add('command', `runs Emulate listening on ${host ?? '127.0.0.1 (the default)'}`, 'Add `--host 0.0.0.0` to its command.', ['--host', 'command'])
    const listed = (flagValue(command, ['--service', '-s']) ?? '').split(',').map(s => s.trim()).filter(Boolean)
    for (const service of listed) emulated.add(service)
    if (listed.length === 0) {
      add(
        'command',
        'runs Emulate without `--service`, which starts every service unseeded',
        'Add `--service <only the services the app uses>` to its command.',
        ['--service', 'command'],
      )
    }
    for (const service of listed.filter(s => !Object.hasOwn(EMULATE_PROBE_ROUTES, s))) {
      add(
        'command',
        `runs Emulate's ${service}, which Kovo cannot check for accepting bogus credentials (it checks ` +
          `${Object.keys(EMULATE_PROBE_ROUTES).join(', ')})`,
        `Remove ${service} from \`--service\` and use the real ${service} in test mode, listed in .kovo/lab.json.`,
        [service, '--service', 'command'],
      )
    }
    const network = entryNetwork(model, name)
    if (network === null) {
      add(
        'networks',
        'is on no lab network, so Kovo cannot check that Emulate refuses bogus credentials',
        'Remove its `network_mode` / `networks` override.',
        ['network_mode', 'networks'],
      )
    }
    const seed = flagValue(command, ['--seed'])
    const mount = (Array.isArray(svc.volumes) ? svc.volumes : []).find(v => v?.target === seed)
    if (seed === null || seed === '' || mount?.type !== 'bind' || !sameEnginePath(seedPath, mount.source) || mount.read_only !== true) {
      add(
        'command',
        `does not seed Emulate from ${SEED_SHOWN} mounted read-only`,
        `Mount ./emulate.config.json:/cfg/emulate.config.json:ro and pass \`--seed /cfg/emulate.config.json\`.`,
        ['--seed', 'command'],
      )
      continue
    }
    const read = readSeed(hostRoot)
    if (read.kind === 'problem') {
      out.push({ service: name, path: `${SEED_SHOWN} (file)`, problem: read.problem, fix: read.fix, line: null })
      continue
    }
    for (const problem of seedProblems(read.seed, listed))
      out.push({ service: name, path: `${SEED_SHOWN} ${problem.key}`, problem: problem.problem, fix: problem.fix, line: null })
    const env = svc.environment ?? {}
    for (const service of listed) {
      const route = EMULATE_PROBE_ROUTES[service]
      const unset = (route?.sidecarKeys ?? []).filter(key => !env[key])
      if (unset.length > 0) {
        add(
          'environment',
          `runs Emulate's ${service} without ${unset.join(' and ')}, which its fake checks requests against`,
          `List \`"vendors": { "${service}": { "uses": [...] } }\` in .kovo/lab.json and add ` +
            `${unset.map(key => `\`${key}: \${${key}}\``).join(' and ')} to this service's \`environment\`.`,
          ['environment'],
        )
        continue
      }
      const port = read.seed[service]?.port
      if (route !== undefined && network !== null && validPort(port))
        probes.push({ ...route, composeService: name, network, service, port, env })
    }
  }
  return { violations: out, probes, services: [...emulated].sort() }
}

/**
 * Write Kovo's Emulate build context (`.kovo/emulate/`: Dockerfile + compatibility layer) into a repo whose lab seeds
 * Emulate (`.kovo/emulate.config.json` exists), replacing any older copy. A repo without a seed is left untouched.
 * `.kovo/.gitignore` is refreshed here too: the repo copy that follows takes only what git would commit.
 * @param {string} repo host path of the repo
 * @returns {{ kind: 'no_seed' } | import('./lab-emulate-layer.mjs').EmulateBuildWrite}
 */
export function prepareEmulateBuild(repo) {
  if (!existsSync(join(repo, ...SEED_FILE))) return { kind: 'no_seed' }
  const written = writeEmulateBuildContext(join(repo, ...EMULATE_DIR))
  if (written.kind === 'written') ensureLabGitignore(repo)
  return written
}

/** Label carrying the seed's SHA-256 on every Emulate sidecar in Kovo's `up` override. */
export const SEED_HASH_LABEL = 'sh.kovo.emulate-seed'

/**
 * Stamp the seed's content hash on each Emulate sidecar of the `up` override (`aliasesOverride` JSON). Emulate reads
 * its bind-mounted seed only when it starts, and compose recreates a container only when its config changes: the label
 * makes an edited seed a config change, so the next `kovo lab boot` restarts the sidecar on the new seed (an unchanged
 * seed leaves it running).
 * @param {string} override `{ services }` JSON @param {string} hostRoot the repo on the host
 * @param {string[]} sidecars the lab services running Emulate (`EmulateProbe.composeService`)
 * @returns {string}
 */
export function withSeedHash(override, hostRoot, sidecars) {
  if (sidecars.length === 0) return override
  const hash = `sha256:${createHash('sha256').update(readFileSync(join(hostRoot, ...SEED_FILE))).digest('hex')}`
  const parsed = JSON.parse(override)
  const services = (parsed.services ??= {})
  for (const name of sidecars) {
    const svc = (services[name] ??= {})
    svc.labels = { ...svc.labels, [SEED_HASH_LABEL]: hash }
  }
  return JSON.stringify(parsed)
}

/**
 * The running Emulate sidecar that serves `service` for a booted lab, and the service's seed entry (its port, its keys).
 * Sidecars are the containers of the lab carrying Kovo's {@link SEED_HASH_LABEL}; the one whose `--service` lists the
 * service is it.
 * @param {LabEngine} engine @param {{ repo: string, project: string, service: string }} lab `repo`: host path;
 *   `project`: the lab's compose project
 * @returns {Promise<{ kind: 'running', container: string, seed: Record<string, any> } | { kind: 'failed', reason: string }>}
 */
export async function runningEmulate(engine, { repo, project, service }) {
  const failed = reason => ({ kind: /** @type {const} */ ('failed'), reason })
  const read = readSeed(repo)
  if (read.kind === 'problem') return failed(`${read.problem}. ${read.fix}`)
  const seed = read.seed[service]
  if (!validPort(seed?.port)) return failed(`${SEED_SHOWN} gives ${service} no pinned \`port\`.`)
  const filters = [`label=${PROJECT_LABEL}=${project}`, `label=${SEED_HASH_LABEL}`].flatMap(f => ['--filter', f])
  const listed = await engine.docker(['ps', '-q', ...filters])
  if (listed.code !== 0) return failed(`Kovo could not list the lab's containers: ${lastLine(listed)}.`)
  for (const id of listed.stdout.split(/\s+/).filter(Boolean)) {
    const res = await engine.docker(['inspect', '--format', '{{json .Config.Cmd}}', id])
    if (res.code !== 0) return failed(`Kovo could not inspect the lab's Emulate container: ${lastLine(res)}.`)
    const command = JSON.parse(res.stdout.trim() || 'null')
    const services = flagValue(Array.isArray(command) ? command.map(String) : [], ['--service', '-s']) ?? ''
    if (services.split(',').some(s => s.trim() === service)) return { kind: 'running', container: id, seed }
  }
  return failed(`The lab runs no Emulate container serving ${service}.`)
}

const validPort = port => Number.isInteger(port) && port > 0 && port < 65536

/**
 * The host copy of the JSON seed.
 * @param {string} hostRoot
 * @returns {{ kind: 'seed', seed: Record<string, any> } | { kind: 'problem', problem: string, fix: string }}
 */
export function readSeed(hostRoot) {
  const file = join(hostRoot, ...SEED_FILE)
  if (!existsSync(file) || !statSync(file).isFile())
    return { kind: 'problem', problem: `${SEED_SHOWN} does not exist`, fix: 'Write the Emulate seed as JSON there.' }
  let seed
  try {
    seed = readWrittenJson(file)
  } catch (error) {
    const why = String(error?.message ?? error)
    return { kind: 'problem', problem: `${SEED_SHOWN} is not valid JSON (${why})`, fix: 'Fix the JSON.' }
  }
  if (seed === null || typeof seed !== 'object' || Array.isArray(seed))
    return { kind: 'problem', problem: `${SEED_SHOWN} is not a JSON object`, fix: 'Write one object keyed by service.' }
  return { kind: 'seed', seed }
}

/**
 * Problems in the seed: every listed service, and every other seeded service, needs an object with
 * `strict_scopes: true`, a pinned `port` and a `baseUrl`; Stripe also a non-empty `api_keys`.
 * @param {Record<string, any>} seed @param {string[]} listed services named by `--service`
 * @returns {{ key: string, problem: string, fix: string }[]}
 */
function seedProblems(seed, listed) {
  const names = [...new Set([...listed, ...Object.keys(seed).filter(k => k !== SEED_TOKENS_KEY)])].sort()
  const out = []
  for (const name of names) {
    const entry = seed[name]
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      out.push({ key: name, problem: `${SEED_SHOWN} has no \`${name}\` object for a service Emulate runs`, fix: `Add a seeded \`${name}\` block.` })
      continue
    }
    if (entry.strict_scopes !== true) {
      out.push({
        key: `${name}.strict_scopes`,
        problem: `${name} does not set \`strict_scopes: true\`, so Emulate treats unknown tokens as its first seeded user and fakes cross-account access`,
        fix: `Set \`"strict_scopes": true\` on ${name}.`,
      })
    }
    if (name === 'stripe' && !(Array.isArray(entry.api_keys) && entry.api_keys.length > 0)) {
      out.push({
        key: 'stripe.api_keys',
        problem: 'stripe lists no `api_keys`, so Emulate accepts any key',
        fix: 'Set `"api_keys": ["sk_test_..."]` to the fake key the app is configured with.',
      })
    }
    if (!validPort(entry.port))
      out.push({ key: `${name}.port`, problem: `${name} has no pinned \`port\``, fix: `Set \`"port"\` on ${name} (e.g. 4009 for stripe).` })
    if (typeof entry.baseUrl !== 'string' || entry.baseUrl === '')
      out.push({ key: `${name}.baseUrl`, problem: `${name} has no \`baseUrl\``, fix: `Set \`"baseUrl": "http://emulate:<port>"\` on ${name}.` })
  }
  return out
}

/**
 * Prove, from inside the Kovo server container on the lab network, that every Emulate service refuses a random
 * credential Kovo never seeded. Only a 401/403 (Slack: `invalid_auth`) passes; any 2xx means the service accepts
 * bogus credentials and every cross-account finding against it would be fabricated; any other answer is unproven.
 * Both fail the boot. A probe that gets no HTTP answer is retried until `deadline` (at least one attempt) or until the
 * service has no running container.
 * The Kovo container must already be on each probe's network.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ kovoId: string, project: string, probes: EmulateProbe[], deadline: number }} where
 * @returns {Promise<EmulateProbeResult>}
 */
export async function probeEmulateCredentials(ctx, engine, { kovoId, project, probes, deadline }) {
  /** @type {CredentialCheck[]} */
  const checks = []
  for (const probe of probes) {
    const { composeService, service, port, method, path } = probe
    const fail = (kind, fixBy, hint) => ({ kind, composeService, fixBy, hint, checks })
    const container = await serviceContainer(engine, project, composeService)
    if (container.kind === 'failed') {
      return fail(
        'unanswered',
        'compose_file',
        `Kovo could not check that Emulate's ${service} refuses bogus credentials: ${container.reason}. ` +
          `Fix ${composeService} using its log tail, then retry.`,
      )
    }
    const ip = (await containerNetworks(engine, container.id))?.[probe.network.name]?.IPAddress
    if (typeof ip !== 'string' || ip === '') {
      const where = `${composeService}'s address on ${probe.network.name}`
      return fail('unanswered', 'kovo', `Kovo could not read ${where}, so it cannot check Emulate's ${service}.`)
    }
    const url = `http://${ip.includes(':') ? `[${ip}]` : ip}:${port}${path}`
    const asked = `${method} ${path} on port ${port}`
    const verdict = await firstUnrefused(bogusCredentials(probe, url, ctx.now()), async ({ what, headers }) => {
      const running = async () => (await serviceRunning(engine, project, composeService)).kind !== 'gone'
      const answer = await bogusVerdict(ctx, engine, kovoId, url, method, headers, probe.refusal, deadline, running)
      checks.push({ service, tried: `${what}: ${asked}`, result: answer.kind === 'unanswered' ? 'unproven' : answer.kind })
      return { ...answer, what }
    })
    switch (verdict.kind) {
      case 'refused':
        continue
      case 'accepted':
        return fail(
          'failed',
          'compose_file',
          `Emulate's ${service} (service ${composeService}) answered ${asked} with ${verdict.status} to a request with ` +
            `${verdict.what}, so it treats anyone as a real user and every cross-account finding against it ` +
            `would be fabricated. Remove ${service} from \`--service\` and from ${SEED_SHOWN}, use the real ${service} ` +
            'in test mode (listed in .kovo/lab.json) instead, then retry.',
        )
      case 'unproven':
      case 'unanswered':
        return fail(
          verdict.kind === 'unproven' ? 'failed' : 'unanswered',
          'compose_file',
          `Kovo could not prove that Emulate's ${service} (service ${composeService}) refuses bogus credentials: ${asked} ` +
            `${verdict.reason}. Make ${composeService} serve ${service} on port ${port} with \`strict_scopes: true\`, then retry.`,
        )
      default:
        throw new Error(`unexpected Emulate verdict ${JSON.stringify(verdict)}`)
    }
  }
  return { kind: 'refuses_bogus', checks }
}

/** A random value Kovo never seeded. */
const bogusValue = () => `kovo_bogus_${randomBytes(18).toString('hex')}`

/** @param {string} prefix */
const madeUpKey = prefix => ({ what: 'a made-up key', headers: { authorization: `Bearer ${prefix}${bogusValue()}` } })

/**
 * The headers of a bodyless S3 request signed with Signature V4, as an AWS SDK sends them (`fetch` adds `host` itself).
 * @param {{ method: string, url: URL, region: string, keyId: string, secret: string, now: number }} request `now`: epoch ms
 * @returns {Record<string, string>}
 */
export function s3SignedHeaders({ method, url, region, keyId, secret, now }) {
  const amzDate = new Date(now).toISOString().replace(/[-:]|\.\d+/g, '')
  const payload = sha256Hex('')
  const sent = { 'x-amz-content-sha256': payload, 'x-amz-date': amzDate }
  const headers = new Headers({ host: url.host, ...sent })
  const signedHeaders = ['host', ...Object.keys(sent)]
  const request = { method, path: url.pathname, search: url.search, headers }
  const { scope, signature } = signatureV4({ request, signedHeaders, payload, amzDate, region, secret })
  const parts = [`Credential=${keyId}/${scope}`, `SignedHeaders=${signedHeaders.join(';')}`, `Signature=${signature}`]
  return { ...sent, authorization: `AWS4-HMAC-SHA256 ${parts.join(', ')}` }
}

/**
 * Every bogus credential one service is asked with: what it is, in words, and its headers.
 * @param {EmulateProbe} probe @param {string} url @param {number} now
 * @returns {{ what: string, headers: Record<string, string> }[]}
 */
function bogusCredentials({ credential, env, method, path }, url, now) {
  switch (credential.kind) {
    case 'bearer':
      return [madeUpKey(credential.prefix)]
    case 'required_bearer':
      return [madeUpKey(credential.prefix), { what: 'no key', headers: {} }]
    case 'aws_signature':
      return [
        { what: 'a made-up access key', keyId: bogusValue() },
        { what: "the lab's access key id with a wrong secret", keyId: env[credential.keyIdEnv] },
      ].map(({ what, keyId }) => {
        const signed = { method, url: new URL(path, url), region: 'us-east-1', keyId, secret: bogusValue(), now }
        return { what, headers: s3SignedHeaders(signed) }
      })
    default:
      throw new Error(`unexpected probe credential ${JSON.stringify(credential)}`)
  }
}

/**
 * Ask with each bogus credential in turn: the first answer that is not a refusal, else `refused`.
 * @template A @template {{ kind: string }} V
 * @param {A[]} attempts @param {(attempt: A) => Promise<V>} ask
 */
async function firstUnrefused(attempts, ask) {
  for (const attempt of attempts) {
    const verdict = await ask(attempt)
    if (verdict.kind !== 'refused') return verdict
  }
  return { kind: /** @type {const} */ ('refused') }
}

/**
 * One service's answer to the bogus credential; `running`: whether it may still give one.
 * @returns {Promise<{ kind: 'refused' } | { kind: 'accepted', status: number } | { kind: 'unproven' | 'unanswered', reason: string }>}
 */
async function bogusVerdict(ctx, engine, kovoId, url, method, headers, refusal, deadline, running) {
  for (let attempt = 0; ; attempt++) {
    const remaining = deadline - ctx.now()
    if (remaining <= 0 && attempt > 0) break
    const res = await engine.docker(
      ['exec', kovoId, 'node', '-e', PROBE_SCRIPT, url, method, JSON.stringify(headers), String(LAB_PROBE_ATTEMPT_TIMEOUT_MS)],
      { timeoutMs: Math.max(remaining, LAB_PROBE_ATTEMPT_TIMEOUT_MS) },
    )
    const answer = res.code === 0 ? parseAnswer(res.stdout) : null
    if (answer !== null) return judge(answer, refusal)
    if (deadline - ctx.now() <= 0) return { kind: 'unanswered', reason: `got no HTTP answer (${lastLine(res)})` }
    if (!(await running())) return { kind: 'unanswered', reason: `got no HTTP answer (${lastLine(res)}) and its container stopped` }
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
  return { kind: 'unanswered', reason: 'got no HTTP answer before the boot deadline' }
}

/** @returns {{ status: number, ok: boolean | null, error: string | null } | null} */
function parseAnswer(stdout) {
  let parsed
  try {
    parsed = JSON.parse(String(stdout).trim())
  } catch {
    return null
  }
  const { status, ok, error } = parsed ?? {}
  if (!(Number.isInteger(status) && status >= 100 && status < 600)) return null
  return { status, ok: typeof ok === 'boolean' ? ok : null, error: typeof error === 'string' ? error : null }
}

/**
 * @param {{ status: number, ok: boolean | null, error: string | null }} answer @param {EmulateRefusal} refusal
 * @returns {{ kind: 'refused' } | { kind: 'accepted', status: number } | { kind: 'unproven', reason: string }}
 */
function judge({ status, ok, error }, refusal) {
  if (status === 401 || status === 403) return { kind: 'refused' }
  const success = status >= 200 && status < 300
  switch (refusal) {
    case 'http':
      break
    case 'slack':
      if (success && ok === false) {
        return error === 'invalid_auth'
          ? { kind: 'refused' }
          : { kind: 'unproven', reason: `answered ${status} with error ${JSON.stringify(error)}, not invalid_auth` }
      }
      break
    default:
      throw new Error(`unexpected refusal ${JSON.stringify(refusal)}`)
  }
  return success ? { kind: 'accepted', status } : { kind: 'unproven', reason: `answered ${status}, not 401 or 403` }
}
