/**
 * Emulate compatibility probe runner (manual; needs Docker and registry access to build the probe image).
 *
 *   node scripts/emulate-compat/run.mts [--through-layer] [--results <results.json>]
 *                                       [--layer-results <results-layer.json>] [--out <file.md>]
 *                                                             build, run every probe, write results + table
 *   node scripts/emulate-compat/run.mts --render <results.json> [--layer-results <file>] [--out <file.md>]
 *                                                             regenerate the table from recorded results only
 *
 * A full run builds `probe/Dockerfile` (base image pinned by digest, npm packages by lockfile integrity, the Stripe
 * OpenAPI spec by SHA-256), then starts two containers from it on a fresh `--internal` Docker network (no route out):
 * `emulate` (emulate@<pinned> serving every service from `probe/seed.json`) and `probe` (the vendor client libraries
 * running `probe/main.js`). Both run as the unprivileged `node` user with `--cap-drop=ALL`, `no-new-privileges`, a
 * read-only root filesystem, no docker.sock and no host networking. Nothing third-party runs on the host. The
 * containers and the network are removed when the run ends, also on failure or Ctrl-C.
 *
 * `--through-layer` runs the same probes with the Kovo compatibility layer (`packages/cli/assets/emulate-compat/`,
 * mounted read-only) in front of Emulate inside the `emulate` container, for the services the layer serves (one
 * `services/<name>.mjs` each), and writes `--layer-results`. The table joins both runs: the layer column reads
 * `results-layer.json` when it exists. As in a lab's transparent mode, the layer also serves every vendor host its
 * services fake (`vendor.hosts`, such as `checkout.stripe.com`) over HTTPS: the run mints a throwaway lab CA (its key
 * never leaves this process) and a leaf for those hosts, mounts the leaf's TLS file and the CA certificate read-only,
 * names the `emulate` container after each host on the internal network, and has the probe trust the CA, so a link
 * the layer hands out (a hosted Checkout `url`) opens the way a browser in the lab opens it.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseRun, renderMarkdown, countsByService } from './table.mts'
import type { ProbeRun } from './table.mts'

const HERE = import.meta.dirname
const ROOT = resolve(HERE, '..', '..')
const PROBE_DIR = join(HERE, 'probe')
const PROBE_SEED = join(PROBE_DIR, 'seed.json')
const RESULTS_JSON = join(HERE, 'results.json')
const LAYER_JSON = join(HERE, 'results-layer.json')
const LAYER_DIR = join(ROOT, 'packages', 'cli', 'assets', 'emulate-compat')
/** Where the layer is mounted in the `emulate` container, and the PATH its `emulate` child resolves on. */
const LAYER_MOUNT = '/opt/kovo-compat'
const LAYER_PATH = '/opt/probe/node_modules/.bin:/usr/local/bin:/usr/bin:/bin'
const TABLE_MD = join(ROOT, 'docs', 'emulate-compat.md')
/** Where the layer run mounts the HTTPS front's TLS file and the CA certificate (read-only), in both containers. */
const TLS_MOUNT = '/opt/kovo-tls'
/** The port the layer's HTTPS front listens on: the vendor hosts' own HTTPS port. */
const FRONT_PORT = 443
const IMAGE_REPO = 'kovo-emulate-compat'

/** The layer's keys in this run (made up), given to both containers as a lab gives them to the app and the fake. */
const FAKE_KEY_ENV = [
  '--env',
  'KOVO_S3_ACCESS_KEY_ID=KOVOFAKEPROBE',
  '--env',
  'KOVO_S3_SECRET_ACCESS_KEY=kovofakeprobe',
  '--env',
  'KOVO_RESEND_API_KEY=re_kovoprobe',
]

/** Exit codes: 0 ok, 1 probe/run failure, 4 Docker missing, 8 usage. */
const EXIT = { ok: 0, error: 1, envMissing: 4, usage: 8 } as const

/** Flags every container in the run gets: unprivileged, no capabilities, immutable root filesystem. */
const HARDENING = [
  '--user',
  'node',
  '--cap-drop=ALL',
  '--security-opt',
  'no-new-privileges',
  '--read-only',
  '--tmpfs',
  '/tmp',
]

/** Which server the probes talk to: Emulate alone, or the Kovo compatibility layer in front of it. */
type Target = 'emulate' | 'layer'

type Args =
  | { mode: 'run'; target: Target; results: string; layerResults: string; out: string }
  | { mode: 'render'; results: string; layerResults: string | null; out: string }

/**
 * `--render <file>` selects render mode; `--through-layer` (run mode only) probes through the layer; `--results`
 * (run mode only), `--layer-results` and `--out` override the committed paths.
 */
function parseArgs(argv: string[]): Args {
  const flags = new Map<string, string>()
  let throughLayer = false
  for (let i = 0; i < argv.length; i += 2) {
    const [flag, value] = [argv[i], argv[i + 1]]
    if (flag === '--through-layer' && !throughLayer) {
      throughLayer = true
      i -= 1
      continue
    }
    if (
      !['--render', '--results', '--layer-results', '--out'].includes(flag) ||
      value === undefined ||
      flags.has(flag)
    )
      throw new UsageError()
    flags.set(flag, resolve(value))
  }
  const out = flags.get('--out') ?? TABLE_MD
  const rendered = flags.get('--render')
  if (rendered === undefined)
    return {
      mode: 'run',
      target: throughLayer ? 'layer' : 'emulate',
      results: flags.get('--results') ?? RESULTS_JSON,
      layerResults: flags.get('--layer-results') ?? LAYER_JSON,
      out,
    }
  if (flags.has('--results') || throughLayer) throw new UsageError()
  return {
    mode: 'render',
    results: rendered,
    layerResults: flags.get('--layer-results') ?? null,
    out,
  }
}

class UsageError extends Error {
  constructor() {
    super(
      'usage: node scripts/emulate-compat/run.mts [--through-layer] [--results <results.json>] [--layer-results <file>] [--out <file.md>] | --render <results.json> [--layer-results <file>] [--out <file.md>]',
    )
  }
}

/** Write the rendered table and print the per-service counts of `shown` (the run just made or read). */
function writeTable(markdown: string, out: string, shown: ProbeRun): void {
  writeFileSync(out, markdown)
  for (const [service, c] of countsByService(shown))
    console.log(
      `${service.padEnd(12)} works ${c.works}  differs ${c.differs}  missing ${c.missing}  unsafe ${c.unsafe}`,
    )
  console.log(`wrote ${relative(process.cwd(), out) || out}`)
}

const readRun = (path: string): ProbeRun => parseRun(JSON.parse(readFileSync(path, 'utf8')))

function render(args: Extract<Args, { mode: 'render' }>): number {
  const run = readRun(args.results)
  const layer = args.layerResults === null ? null : readRun(args.layerResults)
  writeTable(renderMarkdown(run, layer), args.out, run)
  return EXIT.ok
}

/** The services the layer serves: one `services/<name>.mjs` each (auto-discovered, like the layer itself does). */
function layerServices(): string[] {
  return readdirSync(join(LAYER_DIR, 'services'))
    .filter(f => f.endsWith('.mjs'))
    .map(f => f.slice(0, -'.mjs'.length))
    .sort()
}

/** The layer run's HTTPS front: a temp folder holding `fake-tls.json` and `lab-ca.pem`, and the hosts it serves. */
type Front = { dir: string; hosts: string[] }

/** Mint the throwaway CA and the leaf for every vendor host the layer's services fake; write the files to mount. */
async function prepareFront(services: string[]): Promise<Front> {
  const labCa = await import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'lab-ca.mjs')).href)
  const front = await import(pathToFileURL(join(LAYER_DIR, 'https-front.mjs')).href)
  const owners: Map<string, string> = await front.serviceHosts(
    services,
    JSON.parse(readFileSync(PROBE_SEED, 'utf8')),
  )
  const hosts = [...owners.keys()].sort()
  const now = Date.now()
  const ca = labCa.createLabCa('emulate-compat', now)
  const leaf = labCa.issueLeaf(ca, hosts, now)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-emucompat-tls-'))
  // Readable by the containers' `node` user whatever its uid; the CA key is never written, and the folder is removed
  // when the run ends.
  chmodSync(dir, 0o755)
  writeFileSync(join(dir, 'lab-ca.pem'), ca.cert, { mode: 0o644 })
  const tls = { port: FRONT_PORT, hosts, cert: leaf.cert, key: leaf.key }
  writeFileSync(join(dir, 'fake-tls.json'), JSON.stringify(tls), { mode: 0o644 })
  return { dir, hosts }
}

/** The `emulate` container's command: Emulate alone, or the layer running Emulate as its child. */
function serverCommand(
  target: Target,
  image: string,
  front: Front | null,
): { args: string[]; probeEnv: string[] } {
  const seed = ['--host', '0.0.0.0', '--seed', '/opt/probe/seed.json']
  switch (target) {
    case 'emulate':
      return {
        args: [image, 'node', 'node_modules/emulate/dist/index.js', 'start', ...seed],
        probeEnv: [],
      }
    case 'layer': {
      const services = layerServices().join(',')
      return {
        args: [
          '--volume',
          `${LAYER_DIR}:${LAYER_MOUNT}:ro`,
          '--env',
          `PATH=${LAYER_PATH}`,
          ...FAKE_KEY_ENV,
          ...(front === null
            ? []
            : [
                '--volume',
                `${front.dir}:${TLS_MOUNT}:ro`,
                '--env',
                `KOVO_COMPAT_TLS=${TLS_MOUNT}/fake-tls.json`,
                ...front.hosts.flatMap(host => ['--network-alias', host]),
              ]),
          image,
          'node',
          `${LAYER_MOUNT}/layer.mjs`,
          'start',
          ...seed,
          '--service',
          services,
        ],
        probeEnv: [
          '--env',
          `PROBE_SERVICES=${services}`,
          ...FAKE_KEY_ENV,
          ...(front === null
            ? []
            : [
                '--volume',
                `${front.dir}:${TLS_MOUNT}:ro`,
                '--env',
                `NODE_EXTRA_CA_CERTS=${TLS_MOUNT}/lab-ca.pem`,
              ]),
        ],
      }
    }
    default:
      return assertNever(target)
  }
}

function assertNever(value: never): never {
  throw new Error(`unhandled target ${JSON.stringify(value)}`)
}

function docker(args: string[], opts: { quiet?: boolean } = {}): string {
  const r = spawnSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', opts.quiet ? 'pipe' : 'inherit'],
  })
  if (r.error) throw r.error
  if (r.status !== 0)
    throw new Error(
      `docker ${args[0]} exited ${r.status}${opts.quiet ? `: ${r.stderr.trim()}` : ''}`,
    )
  return r.stdout.trim()
}

/** Content hash of the build context, so a changed probe always rebuilds and an unchanged one reuses the image. */
function contextTag(): string {
  const hash = createHash('sha256')
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      const abs = join(dir, ent.name)
      if (ent.isDirectory()) walk(abs)
      else hash.update(relative(PROBE_DIR, abs)).update('\0').update(readFileSync(abs)).update('\0')
    }
  }
  walk(PROBE_DIR)
  return hash.digest('hex').slice(0, 16)
}

/** Run the probe container attached; resolve its stdout (the JSON document), stream its stderr. */
function runProbe(args: string[]): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'inherit'] })
    const chunks: Buffer[] = []
    child.stdout.on('data', (c: Buffer) => chunks.push(c))
    child.on('error', reject)
    child.on('close', code => {
      const stdout = Buffer.concat(chunks).toString('utf8')
      if (code === 0) resolvePromise(stdout)
      else reject(new Error(`probe container exited ${code}`))
    })
  })
}

async function fullRun(args: Extract<Args, { mode: 'run' }>): Promise<number> {
  // A layer run joins the plain run: read it first, so a missing or broken plain run fails before any Docker call.
  const base = args.target === 'layer' ? readRun(args.results) : null
  const version = spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], {
    encoding: 'utf8',
  })
  if (version.error || version.status !== 0) {
    console.error(
      'Docker is not available: the probe needs a Docker engine to build and run its containers.',
    )
    return EXIT.envMissing
  }
  const image = `${IMAGE_REPO}:${contextTag()}`
  console.error(`[emulate-compat] building ${image}`)
  docker(['build', '-t', image, PROBE_DIR])

  const id = randomBytes(6).toString('hex')
  const network = `kovo-emucompat-${id}`
  const emulate = `kovo-emucompat-emulate-${id}`
  const probe = `kovo-emucompat-probe-${id}`
  const front = args.target === 'layer' ? await prepareFront(layerServices()) : null
  const cleanup = (): void => {
    for (const name of [probe, emulate])
      spawnSync('docker', ['rm', '-f', name], { stdio: 'ignore' })
    spawnSync('docker', ['network', 'rm', network], { stdio: 'ignore' })
    if (front !== null) rmSync(front.dir, { recursive: true, force: true })
  }
  const onSignal = (signal: NodeJS.Signals): void => {
    cleanup()
    process.exit(signal === 'SIGINT' ? 130 : 143)
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  try {
    const server = serverCommand(args.target, image, front)
    docker(['network', 'create', '--internal', network], { quiet: true })
    docker(
      [
        'run',
        '-d',
        '--name',
        emulate,
        '--network',
        network,
        '--network-alias',
        'emulate',
        ...HARDENING,
        ...server.args,
      ],
      { quiet: true },
    )
    console.error(`[emulate-compat] probing (network ${network})`)
    let stdout: string
    try {
      stdout = await runProbe([
        'run',
        '--name',
        probe,
        '--network',
        network,
        '--network-alias',
        'probe',
        // The Resend probe takes the mail the layer's Resend fake sends to the lab's mail catcher.
        '--network-alias',
        'mock-smtp',
        ...HARDENING,
        ...server.probeEnv,
        image,
        'node',
        'main.js',
      ])
    } catch (err) {
      const logs = spawnSync('docker', ['logs', '--tail', '40', emulate], { encoding: 'utf8' })
      console.error(`[emulate-compat] Emulate log tail:\n${logs.stdout}${logs.stderr}`)
      throw err
    }
    const document = stdout.trim().split('\n').at(-1) ?? ''
    const run = parseRun(JSON.parse(document))
    const written = base === null ? args.results : args.layerResults
    const write = (): void => {
      writeFileSync(written, `${JSON.stringify(run, null, 2)}\n`)
      console.log(`wrote ${relative(process.cwd(), written) || written}`)
    }
    if (base === null) {
      // The plain run is kept even when an older layer run no longer joins it (the table then fails, naming why).
      write()
      const layer = existsSync(args.layerResults) ? readRun(args.layerResults) : null
      writeTable(renderMarkdown(run, layer), args.out, run)
    } else {
      // Join before writing, so a layer run that does not match the plain run leaves no file behind.
      const markdown = renderMarkdown(base, run)
      write()
      writeTable(markdown, args.out, run)
    }
    return EXIT.ok
  } finally {
    cleanup()
    process.removeListener('SIGINT', onSignal)
    process.removeListener('SIGTERM', onSignal)
  }
}

async function main(argv: string[]): Promise<number> {
  let args: Args
  try {
    args = parseArgs(argv)
  } catch (err) {
    console.error((err as Error).message)
    return EXIT.usage
  }
  try {
    return args.mode === 'render' ? render(args) : await fullRun(args)
  } catch (err) {
    console.error(`[emulate-compat] ${(err as Error).message}`)
    return EXIT.error
  }
}

process.exitCode = await main(process.argv.slice(2))
