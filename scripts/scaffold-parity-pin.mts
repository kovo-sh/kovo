/**
 * R3-05 rejecting FP corpus pin scaffolder (VELOCITY-EFFECTIVENESS-NEXT c).
 *
 * An independent kernel reviewer must author a rejecting FP pin under `tests/parity/`. Instead of hand-writing a
 * transcript, clone the closest existing FP case and mutate its evidence into the counterexample:
 *
 *   node scripts/scaffold-parity-pin.mts --from <fp-case> --id <new-case-id> --covers <kernel-file,...>
 *     [--out-dir tests/parity] [--dry-run]
 *   node scripts/scaffold-parity-pin.mts --list-closest <kernel-file>
 *
 * Fail-closed rules: `--from` must be a self-replayable FP case (`side: fp`, `expected.confirmed: false`, routed
 * by its own composite / proofReceipt JSON rather than an id-keyed parity test table) with a pinned rejection
 * signature, so the scaffold is a rejecting case with a known signature and can never default to confirming; every
 * `--covers` path must be listed in `scripts/kernel-manifest.json`; an existing `<id>` is never overwritten. The
 * corpus case lands in `<out-dir>/corpus/<id>.json` and its `{ id, signature }` pin (the per-case format
 * `tests/kernel-parity-pin.test.ts` replays) in `<out-dir>/pin-signatures/<id>.json`. If the mutated evidence moves
 * the rejecting gate, the parity pin test prints the new signature to record in the same reviewed diff.
 */
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  corpusPinSummary,
  isIdRoutedCaseId,
  rankClosestCorpusPins,
} from './lib/kernel-review-packet.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PARITY_DIR = join(REPO_ROOT, 'tests/parity')
const MANIFEST_PATH = join(REPO_ROOT, 'scripts/kernel-manifest.json')
const CASE_ID_RE = /^[a-z0-9][a-z0-9-]*$/

class ScaffoldError extends Error {}

type Command =
  | { readonly kind: 'list-closest'; readonly kernelFile: string }
  | {
      readonly kind: 'scaffold'
      readonly from: string
      readonly id: string
      readonly covers: readonly string[]
      readonly outDir: string
      readonly dryRun: boolean
    }

const USAGE =
  'usage: scaffold-parity-pin.mts --from <fp-case> --id <new-case-id> --covers <kernel-file,...> ' +
  '[--out-dir tests/parity] [--dry-run] | --list-closest <kernel-file>'

function parseArgs(argv: readonly string[]): Command {
  const values = new Map<string, string>()
  let dryRun = false
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i] ?? ''
    if (flag === '--dry-run') {
      dryRun = true
      continue
    }
    if (!['--from', '--id', '--covers', '--out-dir', '--list-closest'].includes(flag))
      throw new ScaffoldError(`unknown argument ${JSON.stringify(flag)}; ${USAGE}`)
    const value = argv[++i]
    if (value === undefined || value.startsWith('--'))
      throw new ScaffoldError(`${flag} needs a value`)
    values.set(flag, value)
  }
  const listClosest = values.get('--list-closest')
  if (listClosest !== undefined) {
    if (values.size > 1 || dryRun)
      throw new ScaffoldError(`--list-closest takes no other flags; ${USAGE}`)
    return { kind: 'list-closest', kernelFile: listClosest }
  }
  const from = values.get('--from')
  const id = values.get('--id')
  const coversArg = values.get('--covers')
  if (from === undefined || id === undefined || coversArg === undefined)
    throw new ScaffoldError(`--from, --id and --covers are required; ${USAGE}`)
  for (const [flag, v] of [
    ['--from', from],
    ['--id', id],
  ] as const)
    if (!CASE_ID_RE.test(v))
      throw new ScaffoldError(`${flag} ${JSON.stringify(v)} is not a [a-z0-9-] case id`)
  const covers = [
    ...new Set(
      coversArg
        .split(',')
        .map(f => f.trim())
        .filter(Boolean),
    ),
  ].sort()
  if (covers.length === 0) throw new ScaffoldError('--covers lists no kernel file')
  return {
    kind: 'scaffold',
    from,
    id,
    covers,
    outDir: resolve(values.get('--out-dir') ?? PARITY_DIR),
    dryRun,
  }
}

function kernelManifestFiles(): ReadonlySet<string> {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8')) as { files?: unknown }
  if (!Array.isArray(manifest.files)) throw new ScaffoldError(`${MANIFEST_PATH}: no files array`)
  return new Set(manifest.files.filter((f): f is string => typeof f === 'string'))
}

function assertKernelFiles(files: readonly string[]): void {
  const manifest = kernelManifestFiles()
  const outside = files.filter(f => !manifest.has(f))
  if (outside.length > 0)
    throw new ScaffoldError(
      `not in scripts/kernel-manifest.json (covers must name kernel files): ${outside.join(', ')}`,
    )
}

function readJson(path: string): unknown {
  if (!existsSync(path)) throw new ScaffoldError(`missing ${path}`)
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new ScaffoldError(`${path}: invalid JSON (${(err as Error).message})`)
  }
}

function listClosest(kernelFile: string): string[] {
  assertKernelFiles([kernelFile])
  const corpusDir = join(PARITY_DIR, 'corpus')
  const summaries = readdirSync(corpusDir)
    .filter(f => f.endsWith('.json'))
    .sort()
    .flatMap(f => {
      try {
        return corpusPinSummary(readFileSync(join(corpusDir, f), 'utf8')) ?? []
      } catch (err) {
        throw new ScaffoldError(`${join(corpusDir, f)}: invalid JSON (${(err as Error).message})`)
      }
    })
  const closest = rankClosestCorpusPins(summaries, [kernelFile])
  if (closest.length === 0)
    throw new ScaffoldError(`no FP corpus pin lists ${kernelFile} in covers.files`)
  return closest.map(p => `${p.id}\t(covers ${p.coversFiles.length} file(s))`)
}

function scaffold(cmd: Extract<Command, { kind: 'scaffold' }>): string[] {
  assertKernelFiles(cmd.covers)
  const source = readJson(join(PARITY_DIR, 'corpus', `${cmd.from}.json`))
  if (!source || typeof source !== 'object' || Array.isArray(source))
    throw new ScaffoldError(`${cmd.from}: corpus case is not a JSON object`)
  const base = source as Record<string, unknown>
  const expected = base.expected as { confirmed?: unknown } | undefined
  if (base.side !== 'fp' || expected?.confirmed !== false)
    throw new ScaffoldError(
      `${cmd.from}: --from must be an FP case (side fp, expected.confirmed false) so the scaffold rejects`,
    )
  const summary = corpusPinSummary(JSON.stringify(base))
  if (!summary?.selfReplayable)
    throw new ScaffoldError(
      `${cmd.from}: --from must replay from its own JSON (composite or proofReceipt, no id-routed family); ` +
        'pick a base with --list-closest',
    )
  if (isIdRoutedCaseId(cmd.id))
    throw new ScaffoldError(
      `--id ${cmd.id}: id-routed case families need a parity test table entry`,
    )
  const sourcePin = readJson(join(PARITY_DIR, 'pin-signatures', `${cmd.from}.json`)) as {
    signature?: unknown
  }
  if (typeof sourcePin.signature !== 'string' || sourcePin.signature.length === 0)
    throw new ScaffoldError(`${cmd.from}: pin signature is not a non-empty string`)
  const casePath = join(cmd.outDir, 'corpus', `${cmd.id}.json`)
  const pinPath = join(cmd.outDir, 'pin-signatures', `${cmd.id}.json`)
  for (const p of [casePath, pinPath])
    if (existsSync(p)) throw new ScaffoldError(`refusing to overwrite ${p}`)
  const covers = (base.covers ?? {}) as Record<string, unknown>
  // Embedded `*Pins` twin/variant arrays belong to the base case (some are id-asserted); the reviewer adds their own.
  const dropped = Object.keys(base).filter(k => k.endsWith('Pins'))
  const clone = {
    ...Object.fromEntries(Object.entries(base).filter(([k]) => !dropped.includes(k))),
    id: cmd.id,
    side: 'fp',
    source: 'independent_review',
    description:
      `TODO(R3-05 reviewer): describe the FP bypass this pin rejects and mutate the evidence into it. ` +
      `Scaffolded from ${cmd.from}: ${String(base.description ?? '')}`,
    covers: { ...covers, files: cmd.covers },
    expected: { ...(expected as object), confirmed: false },
  }
  const pin = { id: cmd.id, signature: sourcePin.signature }
  if (!cmd.dryRun) {
    mkdirSync(dirname(casePath), { recursive: true })
    mkdirSync(dirname(pinPath), { recursive: true })
    writeFileSync(casePath, `${JSON.stringify(clone, null, 2)}\n`, { flag: 'wx' })
    writeFileSync(pinPath, `${JSON.stringify(pin, null, 2)}\n`, { flag: 'wx' })
  }
  const verb = cmd.dryRun ? 'would write' : 'wrote'
  return [
    `${verb} ${casePath}${dropped.length > 0 ? ` (dropped base variant pins: ${dropped.join(', ')})` : ''}`,
    `${verb} ${pinPath} (signature ${pin.signature})`,
    'next: mutate the evidence into your bypass, then run node --test tests/kernel-parity-pin.test.ts',
  ]
}

/** CLI entry: returns the exit code (0 ok, 1 fail-closed rejection with the reason on stderr). */
export async function main(argv: readonly string[]): Promise<number> {
  try {
    const cmd = parseArgs(argv)
    const lines = cmd.kind === 'list-closest' ? listClosest(cmd.kernelFile) : scaffold(cmd)
    process.stdout.write(`${lines.join('\n')}\n`)
    return 0
  } catch (err) {
    if (!(err instanceof ScaffoldError)) throw err
    process.stderr.write(`scaffold-parity-pin: ${err.message}\n`)
    return 1
  }
}

if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
)
  process.exitCode = await main(process.argv.slice(2))
