/**
 * R3-05 review packet (THROUGHPUT-LAYER2-D-R305-REVIEW-PACKET): a deterministic, `$0`, `<2s` host-assembled
 * context map appended to every independent kernel reviewer brief, so a fresh session starts from an index
 * instead of cold repo grepping. It is advisory only: it never changes reviewer selection, model, effort,
 * the raw-diff audit duty, or the rejecting FP corpus-pin requirement (the brief keeps all of those verbatim).
 *
 * Everything is read from git objects at `headRef` (never the working tree), so the same refs always yield the
 * same bytes:
 *   - changed kernel files with `+added/-deleted` from `git diff --numstat baseRef...headRef`;
 *   - direct importers: relative `from` / `import(` / `require(` specifiers resolved against each changed file;
 *   - tests: `tests/**` code that imports a changed file or names its repo path;
 *   - corpus pins: `tests/parity/corpus/*.json` whose parsed `covers.files` lists a changed file.
 * Closest-pin suggestions exclude cases the head's `tests/kernel-parity-pin.test.ts` routes by id (`parseIdRouting`).
 * A scaffolder hint names the top closest FP pins (`rankClosestCorpusPins`) and the exact
 * `scripts/scaffold-parity-pin.mts` command that clones one into a new signed rejecting pin.
 * The rendered markdown is bounded by `KERNEL_REVIEW_PACKET_MAX_BYTES`; truncated lists say how many entries
 * were omitted and the exact command that lists them, and the omission counts are returned as telemetry.
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, posix } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

/** Prompt-bloat ceiling for the rendered packet (UTF-8 bytes). */
export const KERNEL_REVIEW_PACKET_MAX_BYTES = 12 * 1024
const GIT_MAX_BUFFER_BYTES = 64 << 20
const CORPUS_DIR = 'tests/parity/corpus/'
/** The parity pin test whose `caseVerdict` is the sole source of truth for which case ids route by id. */
const PARITY_PIN_TEST = 'tests/kernel-parity-pin.test.ts'
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const CODE_GLOBS = ['*.ts', '*.mts', '*.cts', '*.tsx', '*.js', '*.mjs', '*.cjs']
const TEST_GLOBS = CODE_GLOBS.map(g => `tests/${g}`)
const RESOLVE_SUFFIXES = ['', '.ts', '.mts', '.tsx', '.js', '.mjs', '/index.ts', '/index.mts']
const SPECIFIER_RE = /(?:\bfrom|\bimport|\brequire)\s*\(?\s*(['"])(\.{1,2}\/[^'"]*)\1/g

type SpawnResult = {
  readonly status: number | null
  readonly stdout?: string | Buffer | null
  readonly stderr?: string | Buffer | null
  readonly error?: Error
}
type Spawn = (cmd: string, args: readonly string[], opts: object) => SpawnResult

export interface KernelReviewPacketInput {
  readonly cwd: string
  readonly baseRef: string
  readonly headRef: string
  readonly kernelFiles: readonly string[]
  readonly spawnSync?: Spawn
}

export interface KernelReviewPacketOmitted {
  readonly importers: number
  readonly tests: number
  readonly corpusPins: number
}

export type KernelReviewPacket =
  | {
      readonly kind: 'packet'
      readonly markdown: string
      readonly bytes: number
      readonly elapsedMs: number
      readonly omitted: KernelReviewPacketOmitted
    }
  | { readonly kind: 'unavailable'; readonly markdown: string; readonly reason: string }

/** How many closest FP corpus pins the scaffolder hint and `--list-closest` print (display count, not a cap). */
export const CLOSEST_PIN_SUGGESTIONS = 3

/** A parsed corpus case reduced to what the closest-pin ranking needs. */
export interface CorpusPinSummary {
  readonly id: string
  readonly side: string
  readonly coversFiles: readonly string[]
  /** Replays from its own JSON alone (see `corpusPinSummary`), so a renamed clone keeps the same verdict route. */
  readonly selfReplayable: boolean
}

/**
 * The case ids `tests/kernel-parity-pin.test.ts` routes by id (tenancy / intra-tenant RBAC / field-scope oracles):
 * every id-family regex and every id-keyed pin-table key its `caseVerdict` consults before the JSON routes. A clone
 * of such a case under a new id would silently change verdict route, so it is never a scaffoldable base.
 */
interface IdRouting {
  readonly patterns: readonly RegExp[]
  readonly ids: ReadonlySet<string>
}

/** The parity pin source no longer has the `caseVerdict` shape this parser proves routing from (fail closed). */
class IdRoutingError extends Error {}

const unwrapExpr = unwrapExpression

/**
 * Keys an object-literal member adds: a static property name, or a shared-config spread
 * `...Object.fromEntries(['id', ...].map(id => [id, ...]))` over string literals; `null` for any other shape.
 */
function staticKeys(p: ts.ObjectLiteralElementLike): string[] | null {
  if (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) {
    const n = p.name
    return ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNumericLiteral(n) ? [n.text] : null
  }
  if (!ts.isSpreadAssignment(p)) return null
  const call = unwrapExpr(p.expression)
  const map =
    ts.isCallExpression(call) && call.arguments.length === 1 ? unwrapExpr(call.arguments[0]!) : null
  if (
    !ts.isCallExpression(call) ||
    call.expression.getText() !== 'Object.fromEntries' ||
    !map ||
    !ts.isCallExpression(map) ||
    !ts.isPropertyAccessExpression(map.expression) ||
    map.expression.name.text !== 'map'
  )
    return null
  const list = unwrapExpr(map.expression.expression)
  const fn = map.arguments[0]
  const param = fn && ts.isArrowFunction(fn) ? fn.parameters[0]?.name : undefined
  const body = fn && ts.isArrowFunction(fn) ? unwrapExpr(fn.body as ts.Expression) : undefined
  const head = body && ts.isArrayLiteralExpression(body) ? body.elements[0] : undefined
  const keyIsParam =
    param && ts.isIdentifier(param) && head && ts.isIdentifier(head) && head.text === param.text
  if (!ts.isArrayLiteralExpression(list) || !keyIsParam || map.arguments.length !== 1) return null
  const keys = list.elements.map(el => (ts.isStringLiteral(el) ? el.text : null))
  return keys.every((k): k is string => k !== null) ? keys : null
}

/**
 * Derive `IdRouting` from the parity pin test source: each `caseVerdict` condition reading `<case>.id` is an id
 * route; every top-level name it reaches (transitively through helper functions) must be a regex literal (an id
 * family) or an object literal with static keys (an id-keyed pin table). Any other shape throws.
 */
function parseIdRouting(source: string): IdRouting {
  const sf = ts.createSourceFile(PARITY_PIN_TEST, source, ts.ScriptTarget.Latest, true)
  const decls = new Map<string, ts.Node>()
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) decls.set(st.name.text, st)
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.initializer) decls.set(d.name.text, d.initializer)
  }
  const verdict = decls.get('caseVerdict')
  if (!verdict || !ts.isFunctionDeclaration(verdict) || !verdict.body)
    throw new IdRoutingError(`${PARITY_PIN_TEST}: no caseVerdict function`)
  const param = verdict.parameters[0]?.name
  if (!param || !ts.isIdentifier(param))
    throw new IdRoutingError(`${PARITY_PIN_TEST}: caseVerdict has no case parameter`)
  const patterns: RegExp[] = []
  const ids = new Set<string>()
  const seen = new Set<string>()
  const collect = (node: ts.Node): void => {
    // `RE.test(id)`: only the receiver is a name reference; `.test` is a member name.
    if (ts.isPropertyAccessExpression(node)) return collect(node.expression)
    if (ts.isParameter(node)) {
      if (node.initializer) collect(node.initializer)
      return
    }
    if (ts.isIdentifier(node) && decls.has(node.text) && !seen.has(node.text)) {
      seen.add(node.text)
      const d = decls.get(node.text)!
      const e = ts.isFunctionDeclaration(d) ? d : unwrapExpr(d as ts.Expression)
      if (ts.isRegularExpressionLiteral(e)) {
        const m = /^\/(.*)\/([a-z]*)$/s.exec(e.text)
        if (!m) throw new IdRoutingError(`${PARITY_PIN_TEST}: ${node.text} is not a regex literal`)
        patterns.push(new RegExp(m[1]!, m[2]))
      } else if (ts.isObjectLiteralExpression(e)) {
        for (const p of e.properties) {
          const keys = staticKeys(p)
          if (!keys)
            throw new IdRoutingError(`${PARITY_PIN_TEST}: ${node.text} has a non-static key`)
          for (const k of keys) ids.add(k)
        }
      } else if (
        ts.isFunctionDeclaration(e) ||
        ts.isArrowFunction(e) ||
        ts.isFunctionExpression(e)
      ) {
        if (e.body) collect(e.body)
      } else
        throw new IdRoutingError(`${PARITY_PIN_TEST}: id route reaches unsupported ${node.text}`)
      return
    }
    ts.forEachChild(node, collect)
  }
  let routes = 0
  const readsCaseId = (node: ts.Node): boolean =>
    (ts.isPropertyAccessExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === param.text &&
      node.name.text === 'id') ||
    (ts.forEachChild(node, readsCaseId) ?? false)
  const visit = (node: ts.Node): void => {
    if (ts.isIfStatement(node) && readsCaseId(node.expression)) {
      routes++
      collect(node.expression)
    }
    ts.forEachChild(node, visit)
  }
  visit(verdict.body)
  if (routes === 0 || (patterns.length === 0 && ids.size === 0))
    throw new IdRoutingError(`${PARITY_PIN_TEST}: caseVerdict has no id route`)
  return { patterns, ids }
}

let repoRouting: IdRouting | undefined
/** `IdRouting` of this checkout's parity pin test (the scaffolder's base and `--id` checks). */
function repoIdRouting(): IdRouting {
  repoRouting ??= parseIdRouting(readFileSync(join(REPO_ROOT, PARITY_PIN_TEST), 'utf8'))
  return repoRouting
}

/**
 * Rank self-replayable FP corpus pins (the only scaffoldable bases: a clone keeps a known rejecting signature) by how
 * many of `kernelFiles` their `covers.files` list, then by the tightest `covers.files`, then by id.
 */
export function rankClosestCorpusPins(
  pins: readonly CorpusPinSummary[],
  kernelFiles: readonly string[],
): CorpusPinSummary[] {
  const wanted = new Set(kernelFiles)
  const scored = pins
    .filter(p => p.side === 'fp' && p.selfReplayable)
    .map(p => ({ p, hits: p.coversFiles.filter(f => wanted.has(f)).length }))
    .filter(s => s.hits > 0)
  scored.sort(
    (a, b) =>
      b.hits - a.hits ||
      a.p.coversFiles.length - b.p.coversFiles.length ||
      (a.p.id < b.p.id ? -1 : a.p.id > b.p.id ? 1 : 0),
  )
  return scored.slice(0, CLOSEST_PIN_SUGGESTIONS).map(s => s.p)
}

/**
 * Parse corpus JSON text into a ranking summary; `null` when it has no string id or no `covers.files` array.
 * `selfReplayable` mirrors the parity pin's routing: composite receipts, or proof receipts carrying their
 * `proofReceipt` object, whose id `routing` does not route by id and that embed no `tenancyPin` / `intraRbacPin`
 * block. Other cases depend on id-keyed test tables or an inline oracle pin.
 */
function summarizeCorpusPin(text: string, routing: IdRouting): CorpusPinSummary | null {
  const raw = JSON.parse(text) as {
    id?: unknown
    side?: unknown
    covers?: { files?: unknown }
    paths?: { composite?: unknown; proofReceipt?: unknown }
    proofReceipt?: unknown
    tenancyPin?: unknown
    intraRbacPin?: unknown
  }
  const files = raw.covers?.files
  if (typeof raw.id !== 'string' || !Array.isArray(files)) return null
  const id = raw.id
  const routed =
    raw.paths?.composite === true ||
    (raw.paths?.proofReceipt === true &&
      typeof raw.proofReceipt === 'object' &&
      raw.proofReceipt !== null)
  return {
    id,
    side: typeof raw.side === 'string' ? raw.side : '',
    coversFiles: files.filter((f): f is string => typeof f === 'string'),
    // An inline `tenancyPin` / `intraRbacPin` block routes the case to its oracle (`hasTenancyPin` / `hasIntraRbacPin`),
    // never the JSON receipt route.
    selfReplayable:
      routed &&
      raw.tenancyPin === undefined &&
      raw.intraRbacPin === undefined &&
      !routesById(routing, id),
  }
}

const routesById = (routing: IdRouting, id: string): boolean =>
  routing.ids.has(id) || routing.patterns.some(re => re.test(id))

/** `summarizeCorpusPin` against this checkout's parity pin routing (`IdRoutingError` when it is unparseable). */
export function corpusPinSummary(text: string): CorpusPinSummary | null {
  return summarizeCorpusPin(text, repoIdRouting())
}

/** True when this checkout's parity pin routes `id` by id (family regex or id-keyed pin table) rather than JSON. */
export function isIdRoutedCaseId(id: string): boolean {
  return routesById(repoIdRouting(), id)
}

/** The 2-line scaffolder hint + closest FP bases for the reviewer's rejecting pin. */
function scaffoldHint(closest: readonly CorpusPinSummary[], files: readonly string[]): string[] {
  const base = closest[0]?.id ?? '<closest-fp-pin>'
  return [
    '### Scaffold your rejecting FP corpus pin',
    'Clone the closest FP pin into a new signed rejecting case (expected `confirmed: false`), then mutate its',
    `evidence into your negative-control counterexample: \`node scripts/scaffold-parity-pin.mts --from ${base} --id <new-r305-case-id> --covers ${files.join(',')}\``,
    ...(closest.length === 0
      ? ['- (no FP pin covers a changed file; pick a base with `--list-closest <kernel-file>`)']
      : closest.map(p => `- \`${p.id}\` (covers ${p.coversFiles.length} file(s))`)),
  ]
}

/** Path → the changed kernel files it touches (sorted, deterministic). */
type Hits = Map<string, Set<string>>

class PacketGitError extends Error {}

function gitRunner(cwd: string, spawn: Spawn) {
  return (args: readonly string[], input?: string): Buffer => {
    const r = spawn('git', ['-C', cwd, ...args], {
      maxBuffer: GIT_MAX_BUFFER_BYTES,
      ...(input === undefined ? {} : { input }),
    })
    if (r.error) throw new PacketGitError(`git ${args[0]}: ${r.error.message}`)
    // `git grep` exits 1 when nothing matches: a conclusive empty answer, not a failure.
    const empty = r.status === 1 && args[0] === 'grep'
    if (r.status !== 0 && !empty) {
      const err =
        String(r.stderr ?? '')
          .trim()
          .split('\n')[0] ?? ''
      throw new PacketGitError(`git ${args[0]} exited ${r.status ?? 'by signal'}: ${err}`)
    }
    return empty ? Buffer.alloc(0) : Buffer.from(r.stdout ?? '')
  }
}

function addHit(hits: Hits, path: string, kernelFile: string): void {
  const set = hits.get(path) ?? new Set<string>()
  set.add(kernelFile)
  hits.set(path, set)
}

/** Resolve a relative specifier from `importer` onto the changed kernel file it names, if any. */
function resolveSpecifier(
  importer: string,
  spec: string,
  kernel: ReadonlySet<string>,
): string | null {
  const joined = posix.normalize(posix.join(posix.dirname(importer), spec))
  const stems = [joined, joined.replace(/\.(m|c)?js$/, '')]
  for (const stem of stems)
    for (const suffix of RESOLVE_SUFFIXES) if (kernel.has(stem + suffix)) return stem + suffix
  return null
}

/** `git grep -z` at a tree ref prints `<ref>:<path>\0<line>\0<text>`; split it back into records. */
function grepRecords(out: Buffer, headRef: string): Array<{ path: string; text: string }> {
  const lines = out.toString('utf8').split('\n')
  const records: Array<{ path: string; text: string }> = []
  for (const line of lines) {
    const [ref, lineNo, text] = line.split('\0')
    if (!ref || lineNo === undefined || text === undefined) continue
    records.push({ path: ref.slice(headRef.length + 1), text })
  }
  return records
}

function directImporters(
  git: ReturnType<typeof gitRunner>,
  headRef: string,
  kernel: ReadonlySet<string>,
): Hits {
  const out = git([
    'grep',
    '-n',
    '-z',
    '-I',
    '-E',
    String.raw`(from|import|require)\s*\(?\s*['"]\.`,
    headRef,
    '--',
    ...CODE_GLOBS,
  ])
  const hits: Hits = new Map()
  for (const { path, text } of grepRecords(out, headRef)) {
    if (kernel.has(path)) continue
    for (const m of text.matchAll(SPECIFIER_RE)) {
      const target = resolveSpecifier(path, m[2] ?? '', kernel)
      if (target) addHit(hits, path, target)
    }
  }
  return hits
}

function pathReferences(
  git: ReturnType<typeof gitRunner>,
  headRef: string,
  files: readonly string[],
  pathspec: readonly string[],
): Hits {
  const hits: Hits = new Map()
  for (const file of files) {
    const out = git(['grep', '-l', '-z', '-F', '-e', file, headRef, '--', ...pathspec])
    for (const ref of out.toString('utf8').split('\0').filter(Boolean))
      addHit(hits, ref.slice(headRef.length + 1), file)
  }
  return hits
}

/** Parse `git cat-file --batch` output (byte-sized records) into `[path, text]` in request order. */
function catFileBatch(
  git: ReturnType<typeof gitRunner>,
  headRef: string,
  paths: readonly string[],
): Array<[string, string]> {
  if (paths.length === 0) return []
  const out = git(['cat-file', '--batch'], paths.map(p => `${headRef}:${p}\n`).join(''))
  const blobs: Array<[string, string]> = []
  let at = 0
  for (const path of paths) {
    const nl = out.indexOf(0x0a, at)
    const header = out.subarray(at, nl).toString('utf8').split(' ')
    if (header[1] !== 'blob') throw new PacketGitError(`git cat-file: ${headRef}:${path} missing`)
    const size = Number(header[2])
    blobs.push([path, out.subarray(nl + 1, nl + 1 + size).toString('utf8')])
    at = nl + 1 + size + 1
  }
  return blobs
}

function coveringCorpusPins(
  git: ReturnType<typeof gitRunner>,
  headRef: string,
  files: readonly string[],
): { hits: Hits; summaries: CorpusPinSummary[] } {
  const candidates = pathReferences(git, headRef, files, [`${CORPUS_DIR}*.json`])
  const hits: Hits = new Map()
  const summaries: CorpusPinSummary[] = []
  if (candidates.size === 0) return { hits, summaries }
  const routing = parseIdRouting(catFileBatch(git, headRef, [PARITY_PIN_TEST])[0]![1])
  for (const [path, text] of catFileBatch(git, headRef, [...candidates.keys()].sort())) {
    let summary: CorpusPinSummary | null
    try {
      summary = summarizeCorpusPin(text, routing)
    } catch (err) {
      throw new PacketGitError(`${path}: invalid JSON (${(err as Error).message})`)
    }
    if (!summary) continue
    summaries.push(summary)
    for (const f of summary.coversFiles) if (files.includes(f)) addHit(hits, path, f)
  }
  return { hits, summaries }
}

function lineDeltas(
  git: ReturnType<typeof gitRunner>,
  baseRef: string,
  headRef: string,
  files: readonly string[],
): Map<string, string> {
  const out = git([
    'diff',
    '--numstat',
    '-z',
    '--no-renames',
    `${baseRef}...${headRef}`,
    '--',
    ...files,
  ])
  const deltas = new Map<string, string>()
  for (const rec of out.toString('utf8').split('\0').filter(Boolean)) {
    const [added, deleted, path] = rec.split('\t')
    if (path) deltas.set(path, added === '-' ? 'binary' : `+${added}/-${deleted}`)
  }
  return deltas
}

const basename = (f: string) => posix.basename(f)

/** Render `hits` into at most `budget` bytes; returns the lines and the omitted entry count. */
function renderList(hits: Hits, budget: number, reproduce: string): [string[], number] {
  const entries = [...hits.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  if (entries.length === 0) return [['- (none found by the static scan)'], 0]
  const lines: string[] = []
  let used = 0
  for (const [i, [path, targets]] of entries.entries()) {
    const line = `- \`${path}\` → ${[...targets].sort().map(basename).join(', ')}`
    const tail = entries.length - i - 1
    // Keep room for the omission line whenever entries remain after this one.
    const reserve = tail > 0 ? 200 + reproduce.length : 0
    if (used + Buffer.byteLength(line) + 1 + reserve > budget) {
      const omitted = entries.length - i
      lines.push(`- … ${omitted} more omitted (packet byte ceiling); list them: ${reproduce}`)
      return [lines, omitted]
    }
    lines.push(line)
    used += Buffer.byteLength(line) + 1
  }
  return [lines, 0]
}

const HEADER = [
  '', // the brief before the packet ends with a single newline
  '## Host context map (advisory, pre-assembled; NOT a review)',
  'A static `$0` index the host built from git objects so you can skip cold repo grepping. It is NOT evidence',
  'and NOT a verdict: you MUST still read the raw diff and every numbered file yourself, verify anything below',
  'independently, and author your own rejecting FP corpus pin. Lists can be incomplete (dynamic or',
  'non-relative imports, generated paths); grep further wherever your audit needs it.',
]

/** Build the packet; git failures surface as `unavailable` with the exact reason (never a silent empty map). */
export function buildKernelReviewPacket(input: KernelReviewPacketInput): KernelReviewPacket {
  const started = performance.now()
  const files = [...new Set(input.kernelFiles)].sort()
  const range = `${input.baseRef}...${input.headRef}`
  try {
    if (files.length === 0) throw new PacketGitError('no kernel files to map')
    const git = gitRunner(input.cwd, input.spawnSync ?? (nodeSpawnSync as Spawn))
    const head = input.headRef
    const kernel = new Set(files)
    const deltas = lineDeltas(git, input.baseRef, head, files)
    const importers = directImporters(git, head, kernel)
    const tests = pathReferences(git, head, files, TEST_GLOBS)
    for (const [path, targets] of importers) {
      if (!path.startsWith('tests/')) continue
      for (const t of targets) addHit(tests, path, t)
      importers.delete(path)
    }
    const { hits: pins, summaries } = coveringCorpusPins(git, head, files)
    const fileLines = files.map(f => `- \`${f}\` (${deltas.get(f) ?? 'unchanged in range'})`)
    const fixed = [
      ...HEADER,
      '',
      `### Changed kernel files (\`git diff --numstat ${range}\`)`,
      ...fileLines,
      '',
      ...scaffoldHint(rankClosestCorpusPins(summaries, files), files),
      '',
    ]
    const fixedBytes = Buffer.byteLength(fixed.join('\n'))
    // Each list gets an equal share of what is left; bytes a short list leaves unused flow to the next one.
    let left = KERNEL_REVIEW_PACKET_MAX_BYTES - fixedBytes - 600
    const grepOf = (spec: string) => `\`git grep -l -F -e <kernel-file> ${head} -- ${spec}\``
    const list = (hits: Hits, shares: number, spec: string): [string[], number] => {
      const rendered = renderList(hits, Math.max(0, Math.floor(left / shares)), grepOf(spec))
      left -= Buffer.byteLength(rendered[0].join('\n')) + 1
      return rendered
    }
    const [impLines, impOmitted] = list(importers, 3, 'src scripts worker')
    const [testLines, testOmitted] = list(tests, 2, 'tests')
    const [pinLines, pinOmitted] = list(pins, 1, CORPUS_DIR)
    const markdown = [
      ...fixed,
      '### Direct importers outside `tests/` (relative import specifiers resolved at head)',
      ...impLines,
      '',
      '### Tests importing or naming a changed kernel file',
      ...testLines,
      '',
      `### Parity corpus pins whose \`covers.files\` list a changed kernel file (\`${CORPUS_DIR}\`)`,
      ...pinLines,
      '',
    ].join('\n')
    return {
      kind: 'packet',
      markdown,
      bytes: Buffer.byteLength(markdown),
      elapsedMs: Math.round(performance.now() - started),
      omitted: { importers: impOmitted, tests: testOmitted, corpusPins: pinOmitted },
    }
  } catch (err) {
    if (!(err instanceof PacketGitError || err instanceof IdRoutingError)) throw err
    const reason = err.message
    const markdown = [
      ...HEADER.slice(0, 2),
      `Unavailable for \`${range}\` (${reason}); map importers, tests and corpus pins yourself.`,
      '',
    ].join('\n')
    return { kind: 'unavailable', markdown, reason }
  }
}

/** One dispatcher telemetry line per packet (bytes, latency, per-list omissions or the failure reason). */
export function kernelReviewPacketLogLine(stream: string, packet: KernelReviewPacket): string {
  const prefix = `[kovo-dispatch] KERNEL_REVIEW_PACKET job=${stream}`
  if (packet.kind === 'unavailable')
    return `${prefix} status=unavailable reason=${JSON.stringify(packet.reason)}`
  const o = packet.omitted
  const truncated = o.importers + o.tests + o.corpusPins > 0
  return (
    `${prefix} status=ok bytes=${packet.bytes} ms=${packet.elapsedMs} truncated=${truncated}` +
    ` omitted_importers=${o.importers} omitted_tests=${o.tests} omitted_corpus_pins=${o.corpusPins}`
  )
}
