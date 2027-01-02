/**
 * add-parity-pin — scaffold the `tests/parity/pin-signatures/<id>.json` FP pin for one parity corpus case
 * (HOST-BOOKKEEPING-AUTOMATIONS: a).
 *
 * The signature is never re-derived here: the CLI copies the live `tests/kernel-parity-pin.test.ts` harness (everything
 * above its first `test(` block) into a scratch module, rewrites its relative imports to absolute URLs, and calls that
 * harness's own `caseVerdict` / `isPinnable` on the one case. So the pin always equals what the C0 pin test computes.
 *
 * Before the kernel runs, the case JSON is checked for required fields, `side` and expected-verdict agreement, and the
 * path-parity R2-11 rule that every non-retest case asserts at least one live entry point. Any failure is fail-closed.
 *
 * `--register <NAME_PINS> --pin-config '<json>'` adds `'<id>': <config>` to that `*_PINS` record in the test file.
 * It runs before the signature, because the specialized oracles read the record. It is idempotent and inserts in
 * sorted key position.
 *
 *   node scripts/add-parity-pin.mts --case tests/parity/corpus/<id>.json [--register FIELD_SCOPE_PINS --pin-config '{...}']
 *     [--check | --dry-run] [--repo <dir>] [--json]
 *
 * Exit 0 = ok, 1 = validation / kernel / `--check` failure, 2 = usage error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { KERNEL_MANIFEST_REL, kernelManifestFiles } from './lib/kernel-lane.mts'

const TAG = 'add-parity-pin'
const PIN_TEST_REL = 'tests/kernel-parity-pin.test.ts'
const CORPUS_REL = 'tests/parity/corpus'
const PIN_SIGNATURES_REL = 'tests/parity/pin-signatures'
const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
const PINS_NAME_RE = /^[A-Z][A-Z0-9_]*_PINS$/
const MAX_LINE_CHARS = 140 // kovo-cap: render:lane=source-line-width (repo 140-char added-line style)

export type ScaffoldMode = 'write' | 'check' | 'dry-run'
export type PinStatus =
  | 'written'
  | 'updated'
  | 'unchanged'
  | 'would-write'
  | 'ok'
  | 'missing'
  | 'drift'
  | 'n/a'
export type RegisterStatus = 'added' | 'present' | 'would-add' | 'missing'

export interface ScaffoldParityPinInput {
  casePath: string
  repoDir: string
  /** `*_PINS` record in `tests/kernel-parity-pin.test.ts` to register the case id in (omit to skip registration). */
  registerSuite?: string
  /** Pin config object written as the record value; required when `registerSuite` adds a new entry. */
  pinConfig?: Record<string, unknown>
  mode?: ScaffoldMode
}

export interface ScaffoldParityPinResult {
  ok: boolean
  id: string
  side: 'tp' | 'fp'
  confirmed: boolean
  /** Kernel rejection signature (`confirmed` for confirming TP cases). */
  signature: string
  pinPath: string | null
  pin: PinStatus
  register: { suite: string; status: RegisterStatus } | null
  /** Previous pin signature when `pin` is `updated` or `drift`. */
  previousSignature?: string
  summary: string
}

export class ParityPinError extends Error {}

/** Validated, pinnable corpus case (retest / modernSaas-only cases never reach the kernel-parity-pin harness). */
interface CorpusCase {
  id: string
  side: 'tp' | 'fp'
  expectedConfirmed: boolean
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** Required-field, `side`, and R2-11 live-entry-point validation (mirrors `tests/path-parity.test.ts`). */
export function validateCorpusCase(raw: unknown, label: string): CorpusCase {
  const fail = (msg: string): never => {
    throw new ParityPinError(`${label}: ${msg}`)
  }
  if (!isRecord(raw)) fail('corpus case must be a JSON object')
  const c = raw as Record<string, unknown>
  if (typeof c.id !== 'string' || !CASE_ID_RE.test(c.id)) fail(`id must match ${CASE_ID_RE.source}`)
  if (c.side !== 'tp' && c.side !== 'fp' && c.side !== 'retest')
    fail(`side must be tp | fp | retest, got ${JSON.stringify(c.side)}`)
  for (const k of ['archetype', 'description'] as const) {
    if (typeof c[k] !== 'string' || (c[k] as string).trim() === '')
      fail(`missing required string field "${k}"`)
  }
  for (const k of ['canonicalLabel', 'paths', 'expected'] as const)
    if (!isRecord(c[k])) fail(`missing required object field "${k}"`)
  for (const k of ['personas', 'exchanges'] as const)
    if (!Array.isArray(c[k])) fail(`missing required array field "${k}"`)
  const expected = c.expected as Record<string, unknown>
  const paths = c.paths as Record<string, unknown>
  if (typeof expected.confirmed !== 'boolean') fail('expected.confirmed must be a boolean')
  if (c.side === 'retest') {
    fail(
      paths.retest === true
        ? 'retest cases are judged by the agent-script retest engine, not pinned'
        : 'R2-11: retest case must enable paths.retest',
    )
  }
  if (c.side === 'fp' && expected.confirmed !== false)
    fail('side "fp" requires expected.confirmed === false')
  if (c.side === 'tp' && expected.confirmed !== true)
    fail('side "tp" requires expected.confirmed === true')
  if (paths.modernSaas) {
    if (!c.modernSaas) fail('R2-11: modernSaas case must supply the modernSaas payload')
    fail(
      'modernSaas-only cases are pinned by path-parity (sqlite Store + RequestBroker), not kernel-parity-pin',
    )
  }
  const live = [
    paths.composite === true,
    Boolean(paths.proofReceipt),
    Boolean(paths.agentScriptReceipt),
    paths.crossAccountEnrollment === true,
    paths.egressExfil === true,
  ].filter(Boolean).length
  if (live < 1)
    fail(
      'R2-11: corpus case must assert at least 1 live entry point (paths.composite | proofReceipt | agentScriptReceipt | ' +
        'crossAccountEnrollment | egressExfil)',
    )
  const { id, side } = c
  if (
    typeof id !== 'string' ||
    (side !== 'tp' && side !== 'fp') ||
    typeof expected.confirmed !== 'boolean'
  ) {
    return fail('unreachable: validated fields lost their types')
  }
  return { id, side, expectedConfirmed: expected.confirmed }
}

/**
 * `covers` of a case under review, as the merge gate reads it (`tests/check-contract-change-history.test.ts`): kernel files
 * and classes. The manifest changes with the files it lists and is no kernel file itself. Only `--check` asks: an old case
 * may still name a file that has moved since.
 */
function assertCoversKernelFiles(raw: unknown, label: string, repoDir: string): void {
  const covers = isRecord(raw) && isRecord(raw.covers) ? raw.covers : {}
  for (const k of ['files', 'classes'] as const)
    if (!Array.isArray(covers[k]) || covers[k].length === 0)
      throw new ParityPinError(`${label}: covers.${k} must list at least one entry`)
  const kernel = kernelManifestFiles(repoDir)
  const outside = (covers.files as unknown[]).filter(f => typeof f !== 'string' || !kernel.has(f))
  if (outside.length > 0)
    throw new ParityPinError(
      `${label}: covers.files must name only files listed in ${KERNEL_MANIFEST_REL}; remove ${outside.join(', ')}`,
    )
}

// ---------------------------------------------------------------------------
// `*_PINS` record registration (text edit of tests/kernel-parity-pin.test.ts)
// ---------------------------------------------------------------------------

const quote = (s: string): string =>
  `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n')}'`
const IDENT_RE = /^[A-Za-z_$][\w$]*$/

/** JSON value -> single-line TS object literal in the test file's style (`{ mode: 'read', anon: ['denied'] }`). */
export function toTsLiteral(v: unknown): string {
  if (v === null || typeof v === 'number' || typeof v === 'boolean') return String(v)
  if (typeof v === 'string') return quote(v)
  if (Array.isArray(v)) return `[${v.map(toTsLiteral).join(', ')}]`
  if (isRecord(v)) {
    const props = Object.entries(v).map(
      ([k, val]) => `${IDENT_RE.test(k) ? k : quote(k)}: ${toTsLiteral(val)}`,
    )
    return props.length === 0 ? '{}' : `{ ${props.join(', ')} }`
  }
  throw new ParityPinError(`pin config holds a non-JSON value (${typeof v})`)
}

function formatEntry(id: string, config: Record<string, unknown>): string {
  const oneLine = `  ${quote(id)}: ${toTsLiteral(config)},`
  if (oneLine.length <= MAX_LINE_CHARS) return oneLine
  const lines: string[] = []
  let cur = ''
  for (const [k, val] of Object.entries(config)) {
    const prop = `${IDENT_RE.test(k) ? k : quote(k)}: ${toTsLiteral(val)},`
    if (cur && 4 + cur.length + 1 + prop.length > MAX_LINE_CHARS) {
      lines.push(`    ${cur}`)
      cur = prop
    } else cur = cur ? `${cur} ${prop}` : prop
  }
  if (cur) lines.push(`    ${cur}`)
  return [`  ${quote(id)}: {`, ...lines, '  },'].join('\n')
}

/** Adds `'<id>': <config>` to the `suite` record in sorted key position; no-op when the id is already a key. */
export function registerPinEntry(
  source: string,
  suite: string,
  id: string,
  config: Record<string, unknown> | undefined,
): { source: string; status: 'added' | 'present' } {
  if (!PINS_NAME_RE.test(suite))
    throw new ParityPinError(`--register must name a *_PINS record, got ${JSON.stringify(suite)}`)
  const lines = source.split('\n')
  const headRe = new RegExp(`^const ${suite}: Readonly<Record<string, \\w+>> = \\{$`)
  const start = lines.findIndex(l => headRe.test(l))
  if (start < 0)
    throw new ParityPinError(
      `${PIN_TEST_REL} declares no "const ${suite}: Readonly<Record<string, …>> = {" record`,
    )
  const end = lines.findIndex((l, i) => i > start && l === '}')
  if (end < 0) throw new ParityPinError(`${suite}: unterminated record (no closing "}" line)`)
  const keys: { key: string; line: number }[] = []
  for (let i = start + 1; i < end; i++) {
    const m = /^ {2}'([^']+)':/.exec(lines[i]!)
    if (m) keys.push({ key: m[1]!, line: i })
  }
  if (keys.some(k => k.key === id)) return { source, status: 'present' }
  if (!config)
    throw new ParityPinError(`${suite}: registering ${id} needs --pin-config '<json object>'`)
  let at = keys.find(k => k.key > id)?.line ?? end
  // Keep a following entry's leading comment block attached to it.
  if (at !== end) while (at - 1 > start && /^\s*\/\//.test(lines[at - 1]!)) at--
  lines.splice(at, 0, formatEntry(id, config))
  return { source: lines.join('\n'), status: 'added' }
}

// ---------------------------------------------------------------------------
// Signature: run the live kernel-parity-pin harness on the one case
// ---------------------------------------------------------------------------

interface HarnessVerdict {
  confirmed: boolean
  signature: string
  reason: string
  failedStage?: string
  rejectedBy?: string
}

/** Harness prefix (up to the first `test(`) with relative imports pinned to the original file location. */
export function buildHarnessModule(pinTestSource: string, pinTestPath: string): string {
  const cut = pinTestSource.search(/^test\(/m)
  if (cut < 0)
    throw new ParityPinError(
      `${PIN_TEST_REL}: no top-level test( block to cut the harness prefix at`,
    )
  const prefix = pinTestSource.slice(0, cut)
  for (const needed of ['function caseVerdict(', 'const isPinnable =', 'readFileSync']) {
    if (!prefix.includes(needed))
      throw new ParityPinError(`${PIN_TEST_REL}: harness prefix lost "${needed}" (update ${TAG})`)
  }
  const baseUrl = pathToFileURL(pinTestPath)
  const rewritten = prefix.replace(
    /(\bfrom\s+|^import\s+)'(\.{1,2}\/[^']+)'/gm,
    (_m, lead: string, spec: string) => `${lead}'${new URL(spec, baseUrl).href}'`,
  )
  return `${rewritten}
// ---- ${TAG} driver ----
const kovoAddPinCase = JSON.parse(readFileSync(process.argv[2]!, 'utf8')) as Case
const kovoAddPinFirst = caseVerdict(kovoAddPinCase)
const kovoAddPinAgain = caseVerdict(kovoAddPinCase)
process.stdout.write(\`\${JSON.stringify({ pinnable: isPinnable(kovoAddPinCase), first: kovoAddPinFirst, again: kovoAddPinAgain })}\\n\`)
`
}

function runHarness(
  harnessSource: string,
  casePath: string,
): { pinnable: boolean; first: HarnessVerdict; again: HarnessVerdict } {
  const dir = mkdtempSync(join(tmpdir(), `${TAG}-`))
  try {
    const modPath = join(dir, 'kernel-parity-pin-harness.mts')
    writeFileSync(modPath, harnessSource)
    const r = spawnSync(process.execPath, [modPath, casePath], {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    })
    if (r.error) throw new ParityPinError(`kernel harness spawn failed: ${r.error.message}`)
    if (r.status !== 0) {
      const err =
        (r.stderr || '').split('\n').find(l => /Error|assert/i.test(l)) ??
        r.stderr.trim().split('\n')[0] ??
        ''
      throw new ParityPinError(
        `kernel harness exited ${String(r.status ?? r.signal)}: ${err.trim()}`,
      )
    }
    const last = r.stdout.trim().split('\n').pop() ?? ''
    try {
      return JSON.parse(last) as { pinnable: boolean; first: HarnessVerdict; again: HarnessVerdict }
    } catch (e) {
      throw new ParityPinError(
        `kernel harness printed no verdict JSON (${(e as Error).message}): ${last.slice(0, 200)}`,
      )
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const pinFileText = (id: string, signature: string): string =>
  `${JSON.stringify({ id, signature }, null, 2)}\n`

/** Validate, (optionally) register, compute the kernel signature, and write/check `pin-signatures/<id>.json`. */
export function scaffoldParityPin(input: ScaffoldParityPinInput): ScaffoldParityPinResult {
  const mode = input.mode ?? 'write'
  const repoDir = resolve(input.repoDir)
  const casePath = resolve(input.casePath)
  const corpusDir = join(repoDir, CORPUS_REL)
  if (dirname(casePath) !== corpusDir) {
    throw new ParityPinError(
      `--case must live in ${CORPUS_REL}/ (kernel-parity-pin only loads that directory), got ${casePath}`,
    )
  }
  if (!existsSync(casePath)) throw new ParityPinError(`case file not found: ${casePath}`)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(casePath, 'utf8'))
  } catch (e) {
    throw new ParityPinError(`${basename(casePath)}: invalid JSON (${(e as Error).message})`)
  }
  const label = relative(repoDir, casePath).split(sep).join('/')
  const c = validateCorpusCase(raw, label)
  if (mode === 'check') assertCoversKernelFiles(raw, label, repoDir)
  const side = c.side

  const pinTestPath = join(repoDir, PIN_TEST_REL)
  const original = readFileSync(pinTestPath, 'utf8')
  let pinTestSource = original
  let register: ScaffoldParityPinResult['register'] = null
  if (input.registerSuite) {
    const reg = registerPinEntry(original, input.registerSuite, c.id, input.pinConfig)
    pinTestSource = reg.source
    const status: RegisterStatus =
      reg.status === 'present'
        ? 'present'
        : mode === 'write'
          ? 'added'
          : mode === 'dry-run'
            ? 'would-add'
            : 'missing'
    register = { suite: input.registerSuite, status }
  }

  // Signature from the (possibly registered) harness text; the real file is only written after the kernel agrees.
  const h = runHarness(buildHarnessModule(pinTestSource, pinTestPath), casePath)
  if (!h.pinnable) {
    throw new ParityPinError(
      `${c.id}: not reachable by kernel-parity-pin (host-minted TP oracle or unregistered specialized case)`,
    )
  }
  if (h.first.signature !== h.again.signature) {
    throw new ParityPinError(
      `${c.id}: nondeterministic signature (${h.first.signature} vs ${h.again.signature})`,
    )
  }
  if (h.first.confirmed !== c.expectedConfirmed) {
    throw new ParityPinError(
      `${c.id}: kernel ${h.first.confirmed ? 'CONFIRMED' : 'rejected'} a side=${side} case (${h.first.signature}: ${h.first.reason})`,
    )
  }
  if (side === 'fp') {
    const [stage, rejecter] = h.first.signature.split('/')
    if (!stage || !rejecter || h.first.reason.trim() === '') {
      throw new ParityPinError(
        `${c.id}: malformed or reason-free rejection signature ${h.first.signature}`,
      )
    }
  }

  const pinPath = side === 'fp' ? join(repoDir, PIN_SIGNATURES_REL, `${c.id}.json`) : null
  let pin: PinStatus = 'n/a'
  let previousSignature: string | undefined
  if (pinPath) {
    const want = pinFileText(c.id, h.first.signature)
    const have = existsSync(pinPath) ? readFileSync(pinPath, 'utf8') : null
    if (have !== null && have !== want) {
      try {
        previousSignature = String((JSON.parse(have) as { signature?: unknown }).signature)
      } catch {
        previousSignature = '<invalid JSON>'
      }
    }
    if (mode === 'check') pin = have === null ? 'missing' : have === want ? 'ok' : 'drift'
    else if (have === want) pin = 'unchanged'
    else if (mode === 'dry-run') pin = 'would-write'
    else {
      writeFileSync(pinPath, want)
      pin = have === null ? 'written' : 'updated'
    }
  }
  if (mode === 'write' && pinTestSource !== original) writeFileSync(pinTestPath, pinTestSource)

  const ok =
    mode !== 'check' ||
    ((pin === 'ok' || pin === 'n/a') && (register === null || register.status === 'present'))
  const pinPart = previousSignature !== undefined ? `${pin}(was ${previousSignature})` : pin
  const summary = `${TAG}: ${ok ? 'OK' : 'FAIL'} ${c.id} side=${side} signature=${h.first.signature} pin=${pinPart} register=${
    register ? `${register.suite}:${register.status}` : '-'
  }`
  return {
    ok,
    id: c.id,
    side,
    confirmed: h.first.confirmed,
    signature: h.first.signature,
    pinPath,
    pin,
    register,
    summary,
    ...(previousSignature !== undefined ? { previousSignature } : {}),
  }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

interface CliOpts {
  casePath: string
  repo: string | null
  register: string | null
  pinConfig: Record<string, unknown> | undefined
  mode: ScaffoldMode
  json: boolean
}

function parseArgs(argv: readonly string[]): CliOpts {
  const o: CliOpts = {
    casePath: '',
    repo: null,
    register: null,
    pinConfig: undefined,
    mode: 'write',
    json: false,
  }
  const val = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (v === undefined || v.startsWith('--')) throw new Error(`${flag} needs a value`)
    return v
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--case') o.casePath = val(i++, a)
    else if (a === '--repo') o.repo = val(i++, a)
    else if (a === '--register') o.register = val(i++, a)
    else if (a === '--pin-config') {
      let parsed: unknown
      try {
        parsed = JSON.parse(val(i++, a))
      } catch (e) {
        throw new Error(`--pin-config is not JSON: ${(e as Error).message}`)
      }
      if (!isRecord(parsed)) throw new Error('--pin-config must be a JSON object')
      o.pinConfig = parsed
    } else if (a === '--check' || a === '--dry-run') {
      if (o.mode !== 'write') throw new Error('--check and --dry-run are mutually exclusive')
      o.mode = a === '--check' ? 'check' : 'dry-run'
    } else if (a === '--json') o.json = true
    else throw new Error(`unknown argument ${a}`)
  }
  if (!o.casePath) throw new Error('--case <tests/parity/corpus/<id>.json> is required')
  if (o.pinConfig && !o.register) throw new Error('--pin-config needs --register <NAME_PINS>')
  return o
}

function main(): void {
  let opts: CliOpts
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    process.stderr.write(
      `Usage: node scripts/${TAG}.mts --case <corpus.json> [--register <NAME_PINS> [--pin-config <json>]]` +
        ` [--check|--dry-run] [--repo <dir>] [--json]\n`,
    )
    process.exit(2)
  }
  const repoDir = resolve(opts.repo ?? fileURLToPath(new URL('..', import.meta.url)))
  let result: ScaffoldParityPinResult
  try {
    result = scaffoldParityPin({
      casePath: resolve(opts.casePath),
      repoDir,
      mode: opts.mode,
      ...(opts.register ? { registerSuite: opts.register } : {}),
      ...(opts.pinConfig ? { pinConfig: opts.pinConfig } : {}),
    })
  } catch (err) {
    process.stderr.write(`${TAG}: FAIL ${(err as Error).message}\n`)
    process.exit(1)
  }
  process.stdout.write(opts.json ? `${JSON.stringify(result)}\n` : `${result.summary}\n`)
  process.exit(result.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
