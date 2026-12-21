/**
 * Emulate compatibility probe runner (manual; needs Docker and registry access to build the probe image).
 *
 *   node scripts/emulate-compat/run.mts [--results <results.json>] [--out <file.md>]
 *                                                             build, run every probe, write results + table
 *   node scripts/emulate-compat/run.mts --render <results.json> [--out <file.md>]
 *                                                             regenerate the table from recorded results only
 *
 * A full run builds `probe/Dockerfile` (base image pinned by digest, npm packages by lockfile integrity, the Stripe
 * OpenAPI spec by SHA-256), then starts two containers from it on a fresh `--internal` Docker network (no route out):
 * `emulate` (emulate@<pinned> serving every service from `probe/seed.json`) and `probe` (the vendor client libraries
 * running `probe/main.js`). Both run as the unprivileged `node` user with `--cap-drop=ALL`, `no-new-privileges`, a
 * read-only root filesystem, no docker.sock and no host networking. Nothing third-party runs on the host. The
 * containers and the network are removed when the run ends, also on failure or Ctrl-C.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { parseRun, renderMarkdown, countsByService } from './table.mts'
import type { ProbeRun } from './table.mts'

const HERE = import.meta.dirname
const ROOT = resolve(HERE, '..', '..')
const PROBE_DIR = join(HERE, 'probe')
const RESULTS_JSON = join(HERE, 'results.json')
const TABLE_MD = join(ROOT, 'docs', 'emulate-compat.md')
const IMAGE_REPO = 'kovo-emulate-compat'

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

type Args =
  | { mode: 'run'; results: string; out: string }
  | { mode: 'render'; results: string; out: string }

/** `--render <file>` selects render mode; `--results` (run mode only) and `--out` override the committed paths. */
function parseArgs(argv: string[]): Args {
  const flags = new Map<string, string>()
  for (let i = 0; i < argv.length; i += 2) {
    const [flag, value] = [argv[i], argv[i + 1]]
    if (
      !['--render', '--results', '--out'].includes(flag) ||
      value === undefined ||
      flags.has(flag)
    )
      throw new UsageError()
    flags.set(flag, resolve(value))
  }
  const out = flags.get('--out') ?? TABLE_MD
  const rendered = flags.get('--render')
  if (rendered === undefined)
    return { mode: 'run', results: flags.get('--results') ?? RESULTS_JSON, out }
  if (flags.has('--results')) throw new UsageError()
  return { mode: 'render', results: rendered, out }
}

class UsageError extends Error {
  constructor() {
    super(
      'usage: node scripts/emulate-compat/run.mts [--results <results.json>] [--out <file.md>] | --render <results.json> [--out <file.md>]',
    )
  }
}

/** Write the table for a parsed run and print the per-service counts. */
function writeTable(run: ProbeRun, out: string): void {
  writeFileSync(out, renderMarkdown(run))
  for (const [service, c] of countsByService(run))
    console.log(
      `${service.padEnd(12)} works ${c.works}  differs ${c.differs}  missing ${c.missing}  unsafe ${c.unsafe}`,
    )
  console.log(`wrote ${relative(process.cwd(), out) || out}`)
}

function render(args: Extract<Args, { mode: 'render' }>): number {
  writeTable(parseRun(JSON.parse(readFileSync(args.results, 'utf8'))), args.out)
  return EXIT.ok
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
  const cleanup = (): void => {
    for (const name of [probe, emulate])
      spawnSync('docker', ['rm', '-f', name], { stdio: 'ignore' })
    spawnSync('docker', ['network', 'rm', network], { stdio: 'ignore' })
  }
  const onSignal = (signal: NodeJS.Signals): void => {
    cleanup()
    process.exit(signal === 'SIGINT' ? 130 : 143)
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  try {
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
        image,
        'node',
        'node_modules/emulate/dist/index.js',
        'start',
        '--host',
        '0.0.0.0',
        '--seed',
        '/opt/probe/seed.json',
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
        ...HARDENING,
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
    writeFileSync(args.results, `${JSON.stringify(run, null, 2)}\n`)
    console.log(`wrote ${relative(process.cwd(), args.results) || args.results}`)
    writeTable(run, args.out)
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
