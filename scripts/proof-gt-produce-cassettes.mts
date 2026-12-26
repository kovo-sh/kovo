#!/usr/bin/env node
// @coord-callable: publish an anonymized Proof-GT cassette bundle from a finished pulse's kovo.sqlite files
/**
 * Post-pulse Proof-GT cassette producer CLI (`lib/proof-gt-cassette-producer.mts` holds the per-row pipeline).
 *
 *   node scripts/proof-gt-produce-cassettes.mts --runs-dir <dir> [--manifest <pairs.json>] [--pulse <id>]
 *     [--private-targets <file>] [--out-dir <dir>] [--key-file <file>] [--private-report <file>] [--sync] [--json]
 *
 * With `--manifest` (a `proof_gt_pairs_v1` ground-truth document) exactly its rows are published as `latest.jsonl.gz`,
 * and one refused row refuses the whole bundle: a silently missing decoy would weaken the 0-FP gate. Without it every
 * retained row is published as the unlabeled live-parity bundle `micro-live.jsonl.gz` and `latest.jsonl.gz` is never
 * touched; refused rows are counted and left out.
 *
 * Publication is atomic: the bundle is written and fsynced under `bundles/<sha256-16>.jsonl.gz` (mode 0600, immutable),
 * then its alias, a symlink to that file, is swapped by rename(2): the layout `lib/proof-gt-bundle-pin.mts` readers pin,
 * so a running replay keeps the generation it resolved. An alias that is still a plain file is kept under its own digest.
 *
 * `--private-targets` lists target names (one per line, off-git) beyond the leak guard's hashed list. `--key-file` holds
 * the anonymization key (created 0600 on first use); keep it, so case ids stay comparable across pulses. Stdout and
 * stderr carry counts, digests, keyed tokens and closed codes only; `--private-report` (0600, off-git) names the rows.
 *
 * Exit 0 published, 1 refused (nothing published), 2 usage / malformed input, 75 host fault (unreadable database,
 * unwritable output, or a failed `--sync` after publishing).
 */
import { spawnSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import {
  createWriteStream,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { pipeline } from 'node:stream/promises'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { createGzip } from 'node:zlib'
import { targetScanner } from './check-no-oss-vuln-leaks.mts'
import { renameDurable, writeFileAtomic, writeFileDurable } from './lib/atomic-write.mts'
import { runSqliteFiles } from './lib/kis-canary-runs-dir.mts'
import { PROOF_GT_CASSETTES_ENV, PROOF_GT_CASSETTES_REL } from './lib/kovo-paths.mts'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'
import { bundleFileName, PROOF_GT_BUNDLES_DIR } from './lib/proof-gt-bundle-pin.mts'
import { bundleSha256, type BundleSha256 } from './lib/proof-gt-bundle-provenance.mts'
import {
  anonymizerOf,
  type PairManifest,
  parsePairManifest,
  type ProducedRow,
  type ProducerContext,
  ProducerInputError,
  produceCassettes,
  type RowRefusal,
} from './lib/proof-gt-cassette-producer.mts'
import { isInsideRepo } from './lib/public-summary.mts'

const NAME = 'proof-gt-produce'
const USAGE =
  'usage: node scripts/proof-gt-produce-cassettes.mts --runs-dir <dir> [--manifest <pairs.json>] [--pulse <id>]\n' +
  '         [--private-targets <file>] [--out-dir <dir>] [--key-file <file>] [--private-report <file>] [--sync] [--json]'
const SYNC_SCRIPT = fileURLToPath(new URL('sync-proof-gt-cassettes.sh', import.meta.url))
const KEY_BYTES = 32

interface Args {
  readonly runsDir: string
  readonly manifest: string | null
  readonly pulse: string
  readonly privateTargets: string | null
  readonly outDir: string
  readonly keyFile: string
  readonly privateReport: string | null
  readonly sync: boolean
  readonly json: boolean
}

function parseCli(argv: string[]): Args {
  let values
  try {
    ;({ values } = parseArgs({
      args: argv,
      options: {
        'runs-dir': { type: 'string' },
        manifest: { type: 'string' },
        pulse: { type: 'string' },
        'private-targets': { type: 'string' },
        'out-dir': { type: 'string' },
        'key-file': { type: 'string' },
        'private-report': { type: 'string' },
        sync: { type: 'boolean' },
        json: { type: 'boolean' },
      },
    }))
  } catch {
    throw new ProducerInputError(`unknown or malformed argument\n${USAGE}`)
  }
  const runs = values['runs-dir']
  if (runs === undefined) throw new ProducerInputError(`--runs-dir is required\n${USAGE}`)
  const runsDir = resolve(runs)
  if (!lstatSync(runsDir, { throwIfNoEntry: false })?.isDirectory())
    throw new ProducerInputError('--runs-dir is not a directory')
  const path = (v: string | undefined): string | null => (v === undefined ? null : resolve(v))
  const args: Args = {
    runsDir,
    manifest: path(values.manifest),
    pulse: values.pulse ?? basename(runsDir),
    privateTargets: path(values['private-targets']),
    outDir: resolve(
      values['out-dir'] ||
        process.env[PROOF_GT_CASSETTES_ENV]?.trim() ||
        join(homedir(), PROOF_GT_CASSETTES_REL),
    ),
    keyFile: resolve(
      values['key-file'] ?? join(homedir(), '.config', 'guardian-bench', 'proof-gt-anon.key'),
    ),
    privateReport: path(values['private-report']),
    sync: values.sync === true,
    json: values.json === true,
  }
  for (const out of [args.outDir, args.keyFile, args.privateReport])
    if (out !== null && isInsideRepo(out))
      throw new ProducerInputError('every output must be outside the repository (off-git)')
  return args
}

/** The anonymization key, created on first use; any other content is refused, never replaced. */
function readKey(file: string): Buffer {
  if (!existsSync(file)) {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
    writeFileDurable(file, `${randomBytes(KEY_BYTES).toString('hex')}\n`)
  }
  const hex = readFileSync(file, 'utf8').trim()
  if (!/^[0-9a-f]{64}$/.test(hex))
    throw new ProducerInputError(`--key-file does not hold a ${KEY_BYTES}-byte hex key`)
  return Buffer.from(hex, 'hex')
}

function readManifest(file: string): PairManifest {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    throw new ProducerInputError('--manifest is not a readable JSON document')
  }
  return parsePairManifest(raw)
}

/** Every produced row of the run directory, databases in path order (`manifest`: exactly its rows). */
function* rowsOf(
  args: Args,
  manifest: PairManifest | null,
  ctx: ProducerContext,
): Generator<ProducedRow> {
  const source = (sqlite: string) => ({
    sqlite,
    runsDir: args.runsDir,
    runsLabel: basename(args.runsDir),
  })
  if (manifest === null) {
    for (const sqlite of [...runSqliteFiles(args.runsDir)].sort())
      yield* produceCassettes(source(sqlite), { kind: 'all' }, ctx)
    return
  }
  for (const [sqlite, cases] of Map.groupBy(manifest.cases, c => resolve(args.runsDir, c.sqlite))) {
    if (!lstatSync(sqlite, { throwIfNoEntry: false })?.isFile())
      throw new ProducerInputError('the pair manifest names a database that does not exist')
    yield* produceCassettes(source(sqlite), { kind: 'paired', cases }, ctx)
  }
}

interface Tally {
  readonly findings: number
  readonly decoys: number
  readonly refused: Readonly<Partial<Record<RowRefusal, number>>>
}

/** Stream every emitted cassette into `file` (created 0600), counting as it goes. */
async function writeBundle(
  file: string,
  rows: Iterable<ProducedRow>,
): Promise<{ readonly tally: Tally; readonly refusals: readonly ProducedRow[] }> {
  let findings = 0
  let decoys = 0
  const refused: Partial<Record<RowRefusal, number>> = {}
  const refusals: ProducedRow[] = []
  function* lines(): Generator<string> {
    for (const row of rows) {
      const { outcome } = row
      if (outcome.kind === 'refused') {
        refused[outcome.code] = (refused[outcome.code] ?? 0) + 1
        refusals.push(row)
        continue
      }
      if (outcome.isDecoy) decoys += 1
      else findings += 1
      yield `${outcome.line}\n`
    }
  }
  await pipeline(lines, createGzip(), createWriteStream(file, { flags: 'wx', mode: 0o600 }))
  return { tally: { findings, decoys, refused }, refusals }
}

/** Point `dir/<alias>` at `bundle` by one rename; a previous alias keeps its bytes under its own digest. */
async function swapAlias(dir: string, alias: string, bundle: string): Promise<void> {
  const path = join(dir, alias)
  if (lstatSync(path, { throwIfNoEntry: false })?.isFile()) {
    const kept = join(dir, PROOF_GT_BUNDLES_DIR, bundleFileName(await bundleSha256(path), alias))
    if (!existsSync(kept)) linkSync(path, kept)
  }
  const tmp = join(dir, `.${alias}.${randomUUID()}.tmp`)
  try {
    symlinkSync(join(PROOF_GT_BUNDLES_DIR, basename(bundle)), tmp)
    renameSync(tmp, path)
  } finally {
    rmSync(tmp, { force: true })
  }
}

async function publish(outDir: string, staged: string, alias: string): Promise<BundleSha256> {
  const sha256 = await bundleSha256(staged)
  const bundle = join(outDir, PROOF_GT_BUNDLES_DIR, bundleFileName(sha256, alias))
  renameDurable(staged, bundle)
  await swapAlias(outDir, alias, bundle)
  return sha256
}

const refusedText = (t: Tally): string => {
  const codes = Object.entries(t.refused).sort(([a], [b]) => (a < b ? -1 : 1))
  return codes.length === 0 ? 'refused=0' : codes.map(([c, n]) => `refused_${c}=${n}`).join(' ')
}

async function run(args: Args): Promise<number> {
  const manifest = args.manifest === null ? null : readManifest(args.manifest)
  const ctx: ProducerContext = {
    anonymizer: anonymizerOf(readKey(args.keyFile)),
    scan: targetScanner(args.privateTargets ?? undefined),
    names: [...new Set(manifest?.cases.map(c => c.label.app))],
    pulse: args.pulse,
    guardianSha: manifest?.guardianSha ?? null,
    foundrySha: manifest?.foundrySha ?? null,
  }
  mkdirSync(join(args.outDir, PROOF_GT_BUNDLES_DIR), { recursive: true, mode: 0o700 })
  const staged = join(args.outDir, PROOF_GT_BUNDLES_DIR, `.staged-${randomUUID()}.jsonl.gz`)
  try {
    const { tally, refusals } = await writeBundle(staged, rowsOf(args, manifest, ctx))
    if (args.privateReport !== null) {
      const rows = refusals.map(r => ({
        sqlite: r.sqlite,
        runId: r.runId,
        attemptIndex: r.attemptIndex,
        code: r.outcome.kind === 'refused' ? r.outcome.code : null,
      }))
      writeFileAtomic(args.privateReport, `${JSON.stringify({ refusals: rows }, null, 2)}\n`)
    }
    const emitted = tally.findings + tally.decoys
    if (emitted === 0 || (manifest !== null && refusals.length > 0)) {
      const why = emitted === 0 ? 'no row could be emitted' : 'a manifest row was refused'
      process.stderr.write(`${NAME}: NOT PUBLISHED: ${why} (${refusedText(tally)})\n`)
      return 1
    }
    const alias = manifest === null ? 'micro-live.jsonl.gz' : 'latest.jsonl.gz'
    const sha256 = await publish(args.outDir, staged, alias)
    const pulse = ctx.anonymizer.id('pulse', args.pulse)
    process.stdout.write(
      args.json
        ? `${JSON.stringify({ alias, sha256, pulse, ...tally, parity: emitted })}\n`
        : `${NAME}: alias=${alias} sha256=${sha256} pulse=${pulse} findings=${tally.findings} ` +
            `decoys=${tally.decoys} parity=${emitted}/${emitted} ${refusedText(tally)}\n`,
    )
    if (!args.sync) return 0
    const sync = spawnSync('bash', [SYNC_SCRIPT, join(args.outDir, alias)], {
      stdio: ['ignore', args.json ? process.stderr.fd : 'inherit', 'inherit'],
    })
    if (sync.status === 0) return 0
    process.stderr.write(`${NAME}: published locally, but the pool sync failed\n`)
    return INFRA_FAULT_EXIT
  } finally {
    rmSync(staged, { force: true })
  }
}

try {
  process.exitCode = await run(parseCli(process.argv.slice(2)))
} catch (err) {
  // A database, decoder or filesystem error can quote a path or recorded bytes: print its class only.
  const input = err instanceof ProducerInputError
  process.stderr.write(
    `${NAME}: ${input ? err.message : `failed (${err instanceof Error ? err.name : 'unknown'})`}\n`,
  )
  process.exitCode = input ? 2 : INFRA_FAULT_EXIT
}
