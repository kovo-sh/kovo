#!/usr/bin/env node
/**
 * Shrink-only ratchet for raw boundary workarounds. A missing baseline can be
 * initialized once. After that, each production file owns its own allowance.
 * Conserved mass: a validated `liveShimUntil` split (`scripts/path-moves.json`)
 * is ONE pooled allowance (`sum(from, ...targets) <= sum of their pins`), and
 * its targets keep the monolith's path-scoped rules while the shim is live.
 */
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { dirname, join, posix, relative, resolve, sep } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import {
  canonicalLiveShimGroup,
  comparePooledCounts,
  KOVO_REPO_ROOT,
  loadLiveShimPooling,
  loadRepoMoveLedger,
  pooledGroupLabel,
} from './lib/path-aliases.ts'
import type { LiveShimPooling } from './lib/path-aliases.ts'
import { enforceBaseRatchet, raisedCountTables } from './lib/ratchet-base-compare.ts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

const TAG = 'check-adt-boundary-bans'
const SERVER = 'src/server'
/**
 * C105 M4: the branded `ClippedBodyPreview` (an unverified 8 KiB stored preview, `core/http/sealed-stored-body.ts`) is
 * display/telemetry only; it never crosses into the confirmation kernel or the prove host's settlement code.
 */
const CLIPPED_PREVIEW_SCOPES = [`${SERVER}/kernel/`, `${SERVER}/verify/coding-prove/`] as const
const CLIPPED_PREVIEW_NAMES: ReadonlySet<string> = new Set(['ClippedBodyPreview', 'clippedText'])
/**
 * C111 W1-E tier firewall. `HostVerifiedPremise` is referenced only by its allowlisted minters (a counterfactual replay or
 * any other module never handles one), and the lower verdict tiers (Tier 2 `PolicyCorroboratedVerdict`, Tier 3
 * `WireHitUnboundCandidate`) never enter the Tier 1 confirmation persistence seam, whose only input is a
 * `KernelConfirmedVerdict` (brand casts between tiers are already refused by `scripts/check-brand-casts.ts`).
 */
const HOST_VERIFIED_PREMISE = 'HostVerifiedPremise'
/** C111 W2-Brands: a premise's `hostVerified` flag is written only through `attestHostVerifiedPremise` (never `true`). */
const HOST_VERIFIED_FLAG = 'hostVerified'
const HOST_VERIFIED_PREMISE_MINTERS: ReadonlySet<string> = new Set([
  `${SERVER}/core/host-verified-premise.ts`,
])
const LOWER_TIER_BRANDS: ReadonlySet<string> = new Set([
  'PolicyCorroboratedVerdict',
  'WireHitUnboundCandidate',
])
const CONFIRM_SEAM_FILES: ReadonlySet<string> = new Set([
  `${SERVER}/verify/finding-sink.ts`,
  `${SERVER}/engine/coding-swarm/seam-host-receipt.ts`,
  `${SERVER}/engine/coding-swarm/shared-plane-receipts.ts`,
  `${SERVER}/verify/inline/exec-verify-finding-store.ts`,
])
const CHECKER = `scripts/${TAG}.mts`
const BASELINE_START = '\n/* ADT boundary bans baseline\n'
const BASELINE_END = '\n*/\n'
const USAGE = `Usage: node ${CHECKER} [--root <dir>] [--write-baseline]`
const GUIDANCE = {
  'raw-bracket-strip':
    'Use stripBracketsAndZone or ValidatedIpLiteral from core/ports/floor-and-load.ts.',
  'case-sensitive-header-index': 'Use headerCI or LosslessHeaderList.',
  'adhoc-form-urlsearchparams': 'Use the lossless DecodedParamPlane or evidence-view.',
  'raw-body-truncated-bypass': 'Use readCompleteBrokerBody and narrow the captured-body ADT.',
  'clipped-body-preview-crossing':
    'Kernel and coding-prove code read verified bodies only (sealedBodyCompleteText); never a ClippedBodyPreview.',
  'host-verified-premise-mint':
    'Only HOST_VERIFIED_PREMISE_MINTERS handle HostVerifiedPremise; replay a premise via kernel.replayCounterfactualPremise.',
  'structural-host-verified-write':
    'Write a premise flag as hostVerified: attestHostVerifiedPremise(kind) (core/host-verified-premise.ts), never a bare true.',
  'lower-tier-verdict-crossing':
    'The confirmation seam persists KernelConfirmedVerdict (Tier 1) only; Tier 2/3 brands stay CI-exit-0 telemetry.',
} as const
type Rule = keyof typeof GUIDANCE
type Baseline = { version: 1; files: Record<string, number> }
type Hit = { rule: Rule; line: number }

function isTestFile(file: string): boolean {
  return /(?:^|\/)(?:tests|__tests__)\//.test(file) || /\.(?:test|spec)\.ts$/.test(file)
}

function isProductionFile(file: string): boolean {
  return (
    file.startsWith(`${SERVER}/`) &&
    !file.startsWith(`${SERVER}/core/`) &&
    file.endsWith('.ts') &&
    !isTestFile(file)
  )
}

function parseBaseline(text: string, label: string): Baseline {
  const baseline: Baseline | null = JSON.parse(text)
  if (
    baseline?.version !== 1 ||
    !baseline.files ||
    typeof baseline.files !== 'object' ||
    Array.isArray(baseline.files)
  ) {
    throw new Error(`Invalid baseline: ${label}`)
  }
  for (const [file, count] of Object.entries(baseline.files)) {
    if (
      !isProductionFile(file) ||
      posix.normalize(file) !== file ||
      file.includes('\\') ||
      !Number.isSafeInteger(count) ||
      count <= 0
    ) {
      throw new Error(`Invalid baseline entry: ${label} (${file})`)
    }
  }
  return baseline
}

function readChecker(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return ''
    throw error
  }
}

// Keep the seed with its checker. Refreshes replace only the trailing data block.
function splitBaseline(source: string, label: string): { code: string; baseline: Baseline | null } {
  const offset = source.lastIndexOf(BASELINE_START)
  if (offset === -1) return { code: source, baseline: null }
  if (!source.endsWith(BASELINE_END)) throw new Error(`Invalid baseline block: ${label}`)
  return {
    code: source.slice(0, offset),
    baseline: parseBaseline(
      source.slice(offset + BASELINE_START.length, -BASELINE_END.length),
      label,
    ),
  }
}

const PARSE_OPTIONS: ts.CreateSourceFileOptions = {
  languageVersion: ts.ScriptTarget.Latest,
  jsDocParsingMode: ts.JSDocParsingMode.ParseNone,
}

const unwrap = unwrapExpression

function memberName(node: ts.Expression): string | undefined {
  if (ts.isIdentifier(node)) return node.text
  if (ts.isPropertyAccessExpression(node)) return node.name.text
  if (ts.isElementAccessExpression(node)) {
    const key = unwrap(node.argumentExpression)
    if (ts.isStringLiteralLike(key)) return key.text
  }
  return undefined
}

function isLiteralText(node: ts.Expression | undefined, text: string): boolean {
  return node !== undefined && ts.isStringLiteralLike(node) && node.text === text
}

function isRawBracketStrip(node: ts.CallExpression): boolean {
  const method = unwrap(node.expression)
  const [pattern, replacement] = node.arguments.map(unwrap)
  return (
    (ts.isPropertyAccessExpression(method) || ts.isElementAccessExpression(method)) &&
    memberName(method) === 'replace' &&
    !!pattern &&
    ts.isRegularExpressionLiteral(pattern) &&
    pattern.text === '/^\\[|\\]$/g' &&
    isLiteralText(replacement, '')
  )
}

function isHeaderLookup(node: ts.ElementAccessExpression): boolean {
  const key = unwrap(node.argumentExpression)
  return (
    /headers$/i.test(memberName(unwrap(node.expression)) ?? '') &&
    ts.isCallExpression(key) &&
    key.arguments.length === 0 &&
    key.typeArguments === undefined &&
    !ts.isIdentifier(unwrap(key.expression)) &&
    memberName(unwrap(key.expression)) === 'toLowerCase'
  )
}

function isRawParamConstructor(node: ts.NewExpression): boolean {
  const callee = unwrap(node.expression)
  if (memberName(callee) !== 'URLSearchParams') return false
  const input = node.arguments?.[0]
  if (!input) return false
  const value = unwrap(input)
  // Empty constructors and explicit key/value containers construct parameters.
  // Other inputs may be unstructured request text, including through aliases.
  return (
    !isLiteralText(value, '') &&
    !ts.isArrayLiteralExpression(value) &&
    !ts.isObjectLiteralExpression(value)
  )
}

/** A type, import, property or element reference naming the clipped preview (or its `clippedText` field). */
function isClippedPreviewReference(node: ts.Node): boolean {
  if (ts.isIdentifier(node)) return CLIPPED_PREVIEW_NAMES.has(node.text)
  if (!ts.isElementAccessExpression(node)) return false
  const key = unwrap(node.argumentExpression)
  return ts.isStringLiteralLike(key) && CLIPPED_PREVIEW_NAMES.has(key.text)
}

/** The tier-firewall rule an identifier breaks in `file` (`null` = none). */
function tierBrandRule(file: string, node: ts.Node): Rule | null {
  if (
    ts.isPropertyAssignment(node) &&
    (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) &&
    node.name.text === HOST_VERIFIED_FLAG &&
    unwrap(node.initializer).kind === ts.SyntaxKind.TrueKeyword &&
    !HOST_VERIFIED_PREMISE_MINTERS.has(file)
  ) {
    return 'structural-host-verified-write'
  }
  if (!ts.isIdentifier(node)) return null
  if (node.text === HOST_VERIFIED_PREMISE && !HOST_VERIFIED_PREMISE_MINTERS.has(file)) {
    return 'host-verified-premise-mint'
  }
  return CONFIRM_SEAM_FILES.has(file) && LOWER_TIER_BRANDS.has(node.text)
    ? 'lower-tier-verdict-crossing'
    : null
}

function isWriteOnly(node: ts.Node, parent: ts.Node): boolean {
  return (
    (ts.isBinaryExpression(parent) &&
      parent.left === node &&
      parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) ||
    ts.isDeleteExpression(parent)
  )
}

function bodyReceiver(node: ts.Node, parent: ts.Node): ts.Expression | undefined {
  if (ts.isPropertyAccessExpression(node)) {
    if (node.name.text === 'body' && !isWriteOnly(node, parent)) return node.expression
  } else if (ts.isElementAccessExpression(node)) {
    if (isLiteralText(unwrap(node.argumentExpression), 'body') && !isWriteOnly(node, parent)) {
      return node.expression
    }
  }
  return undefined
}

/** `name: <receiver>.name` (property or literal-key element access); the receiver, else `undefined`. */
function copiedMember(
  property: ts.ObjectLiteralElementLike,
  name: string,
): ts.Expression | undefined {
  if (!ts.isPropertyAssignment(property) || memberName(property.name as ts.Expression) !== name)
    return undefined
  const value = unwrap(property.initializer)
  if (ts.isPropertyAccessExpression(value) && value.name.text === name) return value.expression
  if (
    ts.isElementAccessExpression(value) &&
    isLiteralText(unwrap(value.argumentExpression), name)
  ) {
    return value.expression
  }
  return undefined
}

/**
 * Lossless carries in one object literal: `{ body: r.body, bodyTruncated: r.bodyTruncated }` moves the bytes together
 * with the same receiver's cut flag (a transport re-projecting its capture), so the `r.body` read is not a circumvention.
 */
function carriedBodyReads(sf: ts.SourceFile, literal: ts.ObjectLiteralExpression): ts.Expression[] {
  const flagged = new Set<string>()
  for (const property of literal.properties) {
    const receiver = copiedMember(property, 'bodyTruncated')
    if (receiver) flagged.add(unwrap(receiver).getText(sf))
  }
  if (flagged.size === 0) return []
  const carried: ts.Expression[] = []
  for (const property of literal.properties) {
    const receiver = copiedMember(property, 'body')
    if (
      receiver &&
      flagged.has(unwrap(receiver).getText(sf)) &&
      ts.isPropertyAssignment(property)
    ) {
      carried.push(unwrap(property.initializer))
    }
  }
  return carried
}

function bodyMayBeTruncated(checker: ts.TypeChecker, type: ts.Type): boolean {
  if (checker.getPropertyOfType(type, 'bodyTruncated')) return true
  if (type.isUnion()) return type.types.some(part => bodyMayBeTruncated(checker, part))
  const constraint = type.isTypeParameter() && checker.getBaseConstraintOfType(type)
  return !!constraint && constraint !== type && bodyMayBeTruncated(checker, constraint)
}

// Candidate hints only. Decode escapes before filtering so equivalent identifier and
// literal spellings still reach the AST.
function candidateText(source: string): string {
  return source.replace(
    /\\(?:u\{([\da-f]+)\}|u([\da-f]{4})|x([\da-f]{2}))/gi,
    (escape, codePoint: string, codeUnit: string, byte: string) => {
      const code = Number.parseInt(codePoint ?? codeUnit ?? byte, 16)
      return code <= 0x10ffff ? String.fromCodePoint(code) : escape
    },
  )
}

const TRIVIA = String.raw`(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\r\n]*)*`
const CLOSE_GROUPS = String.raw`(?:${TRIVIA}[)!])*${TRIVIA}`
const CLOSE_KEY = String.raw`['"\x60]${CLOSE_GROUPS}\]`
const BODY_ACCESS_HINT = new RegExp(
  String.raw`\.${TRIVIA}body\b|\[(?:${TRIVIA}\()*${TRIVIA}(['"\x60])body\1`,
)
const HEADER_INDEX_HINT = new RegExp(
  String.raw`headers(?:${CLOSE_KEY})?${CLOSE_GROUPS}(?:\?\.${TRIVIA})?\[`,
  'i',
)
const LOWERCASE_KEY_HINT = new RegExp(
  String.raw`toLowerCase\b(?:${CLOSE_KEY})?${CLOSE_GROUPS}(?:\?\.${TRIVIA})?\(${TRIVIA}\)` +
    String.raw`${CLOSE_GROUPS}(?:\]|\bas\b|\bsatisfies\b)`,
)
const RELATIVE_MODULE_HINT = /['"](\.{1,2}\/[^'"\r\n]+)['"]/g
// Ask the TS API, not the module resolver: run-static-checks.ts shims 'typescript-v6' to a virtual URL.
const TYPESCRIPT_LIB = dirname(ts.getDefaultLibFilePath({}))
const STANDARD_TYPE_LIBS = ['lib.es5.d.ts', 'lib.es2015.promise.d.ts']

function hit(sf: ts.SourceFile, node: ts.Node, rule: Rule): Hit {
  return { rule, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1 }
}

type Source = {
  absolute: string
  file: string
  source: string
  text: string
  production: boolean
  body: boolean
  truncation: boolean
  ambient: boolean
  replace: boolean
  header: boolean
  params: boolean
  clipped: boolean
  tier: boolean
}

/** Hinted sources plus candidate relative-import edges (absolute path -> imported absolute paths) of every server file. */
type ServerTree = { files: Source[]; imports: Map<string, string[]> }

function serverSources(root: string, pooling: LiveShimPooling): ServerTree {
  const files: Source[] = []
  const specifiers = new Map<string, string[]>()
  for (const entry of readdirSync(join(root, SERVER), { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.ts')) continue
    const absolute = join(entry.parentPath, entry.name)
    const file = relative(root, absolute).split(sep).join('/')
    if (isTestFile(file)) continue
    const production = isProductionFile(file)
    const source = readFileSync(absolute, 'utf8')
    const text = candidateText(source)
    const body = production && text.includes('body') && BODY_ACCESS_HINT.test(text)
    const truncation = text.includes('bodyTruncated')
    const ambient = text.includes('declare') && /\bdeclare\s+global\b/.test(text)
    const replace = production && source.includes('/^\\[|\\]$/g')
    const header =
      production &&
      text.includes('toLowerCase') &&
      LOWERCASE_KEY_HINT.test(text) &&
      HEADER_INDEX_HINT.test(text)
    // A live-shim split target keeps its monolith's path scope (the moved code is still that file's mass).
    const scope = canonicalLiveShimGroup(file, pooling)
    const params =
      production && scope.startsWith(`${SERVER}/kernel/`) && text.includes('URLSearchParams')
    const clipped =
      production &&
      CLIPPED_PREVIEW_SCOPES.some(prefix => scope.startsWith(prefix)) &&
      [...CLIPPED_PREVIEW_NAMES].some(name => text.includes(name))
    const tier =
      production &&
      [HOST_VERIFIED_PREMISE, HOST_VERIFIED_FLAG, ...LOWER_TIER_BRANDS].some(name =>
        text.includes(name),
      )
    specifiers.set(
      absolute,
      Array.from(text.matchAll(RELATIVE_MODULE_HINT), match => match[1]),
    )
    if (body || truncation || ambient || replace || header || params || clipped || tier) {
      files.push({
        absolute,
        file,
        source,
        text,
        production,
        body,
        truncation,
        ambient,
        replace,
        header,
        params,
        clipped,
        tier,
      })
    }
  }
  const imports = new Map<string, string[]>()
  for (const [absolute, list] of specifiers) {
    const directory = dirname(absolute)
    const targets = new Set<string>()
    for (const specifier of list) {
      const target = resolve(directory, specifier)
      for (const path of [
        target,
        `${target}.ts`,
        `${target}/index.ts`,
        target.replace(/\.js$/, '.ts'),
      ]) {
        if (path !== absolute && specifiers.has(path)) targets.add(path)
      }
    }
    imports.set(absolute, [...targets])
  }
  return { files, imports }
}

/**
 * Keep body readers that can see a truncation marker through any chain of imports, plus every module on such a chain
 * (declarations, re-exporters and intermediate types such as an imported state interface that holds the marked
 * response). With `noResolve`, a module left out of the program types its exports as errors and silently hides the
 * marker, so the program covers each path from a reader to a declaration. Quoted relative paths are only candidate
 * edges. The TypeScript checker resolves the actual imports and checks the receiver.
 */
function bodyTypeContext(
  tree: ServerTree,
  parsed: Map<string, ts.SourceFile>,
): { program: Set<string>; readers: Set<string> } {
  const { files, imports } = tree
  const declarations = new Set(files.filter(file => file.truncation).map(file => file.absolute))
  if (declarations.size === 0) return { program: declarations, readers: declarations }
  let ambient = false
  for (const file of files) {
    if (!file.truncation && !file.ambient) continue
    const sf = ts.createSourceFile(file.absolute, file.source, PARSE_OPTIONS, false)
    parsed.set(file.absolute, sf)
    if (
      (file.truncation && !ts.isExternalModule(sf)) ||
      sf.statements.some(
        node => ts.isModuleDeclaration(node) && !!(node.flags & ts.NodeFlags.GlobalAugmentation),
      )
    ) {
      declarations.add(file.absolute)
      ambient = true
    }
  }
  // Modules that transitively import a declaration (or are one).
  const importers = new Map<string, string[]>()
  for (const [file, targets] of imports) {
    for (const target of targets) importers.set(target, [...(importers.get(target) ?? []), file])
  }
  const reaches = new Set(declarations)
  for (const path of reaches) {
    for (const file of importers.get(path) ?? []) reaches.add(file)
  }
  const bodies = files.filter(file => file.body).map(file => file.absolute)
  const readers = new Set(ambient ? bodies : bodies.filter(file => reaches.has(file)))
  // Every module on an import path from a reader to a declaration.
  const program = new Set([...declarations, ...readers])
  const pending = [...readers]
  for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
    for (const target of imports.get(file) ?? []) {
      if (!reaches.has(target) || program.has(target)) continue
      program.add(target)
      pending.push(target)
    }
  }
  return { program, readers }
}

const TYPED_OPTIONS: ts.CompilerOptions = {
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  target: ts.ScriptTarget.Latest,
  noLib: true,
  noResolve: true,
  types: [],
  strict: true,
}

/** In-process runners share the per-tree program (`ctx`); the standalone CLI builds its own over the same roots. */
type TypedProgram = (rootNames: readonly string[]) => ts.Program
const typedProgramFor =
  (ctx: StaticCheckContext | undefined): TypedProgram =>
  rootNames =>
    ctx
      ? ctx.programs.program(ctx.tree, rootNames, TYPED_OPTIONS)
      : ts.createProgram(rootNames, TYPED_OPTIONS, ts.createCompilerHost(TYPED_OPTIONS, true))

function scan(root: string, pooling: LiveShimPooling, program: TypedProgram): Map<string, Hit[]> {
  const hits = new Map<string, Hit[]>()
  const bodyReads: { file: string; sf: ts.SourceFile; node: ts.Node; receiver: ts.Expression }[] =
    []
  const tree = serverSources(root, pooling)
  const { files } = tree
  const parsed = new Map<string, ts.SourceFile>()
  const typeContext = bodyTypeContext(tree, parsed)
  const isBody = (file: Source) => file.body && typeContext.readers.has(file.absolute)
  // Body reads are typed against the reader-to-declaration import paths (plus the standard libs) only. The checker's
  // nodes must be the program's own, so every typed file is visited through `program.getSourceFile`.
  const checkerProgram = files.some(isBody)
    ? program([
        ...[...typeContext.program].sort(),
        ...STANDARD_TYPE_LIBS.map(lib => join(TYPESCRIPT_LIB, lib)),
      ])
    : null

  for (const file of files) {
    const { absolute, source, production, replace, header, params, clipped, tier } = file
    const body = isBody(file)
    const declaration = typeContext.program.has(absolute)
    if (!production || !(body || replace || header || params || clipped || tier)) continue

    const sf =
      checkerProgram && (declaration || body)
        ? checkerProgram.getSourceFile(absolute)
        : (parsed.get(absolute) ?? ts.createSourceFile(absolute, source, PARSE_OPTIONS, false))
    if (!sf) throw new Error(`typed program has no source for ${file.file}`)
    const fileHits: Hit[] = []
    const carried = new Set<ts.Node>()
    let parent: ts.Node = sf
    const visit = (node: ts.Node): void => {
      if (replace && ts.isCallExpression(node) && isRawBracketStrip(node)) {
        fileHits.push(hit(sf, node, 'raw-bracket-strip'))
      }
      if (
        header &&
        ts.isElementAccessExpression(node) &&
        isHeaderLookup(node) &&
        !isWriteOnly(node, parent)
      ) {
        fileHits.push(hit(sf, node, 'case-sensitive-header-index'))
      }
      if (params && ts.isNewExpression(node) && isRawParamConstructor(node)) {
        fileHits.push(hit(sf, node, 'adhoc-form-urlsearchparams'))
      }
      if (clipped && isClippedPreviewReference(node)) {
        fileHits.push(hit(sf, node, 'clipped-body-preview-crossing'))
      }
      const tierRule = tier ? tierBrandRule(file.file, node) : null
      if (tierRule) fileHits.push(hit(sf, node, tierRule))
      if (body && ts.isObjectLiteralExpression(node)) {
        for (const read of carriedBodyReads(sf, node)) carried.add(read)
      }
      if (body && !carried.has(node)) {
        const receiver = bodyReceiver(node, parent)
        if (receiver) {
          bodyReads.push({ file: file.file, sf, node, receiver })
        }
      }
      const previousParent = parent
      parent = node
      ts.forEachChild(node, visit)
      parent = previousParent
    }
    ts.forEachChild(sf, visit)
    if (fileHits.length) hits.set(file.file, fileHits)
  }

  if (checkerProgram && bodyReads.length > 0) {
    const checker = checkerProgram.getTypeChecker()
    for (const { file, sf, node, receiver } of bodyReads) {
      const inner = unwrap(receiver)
      if (
        !bodyMayBeTruncated(checker, checker.getTypeAtLocation(receiver)) &&
        (inner === receiver || !bodyMayBeTruncated(checker, checker.getTypeAtLocation(inner)))
      )
        continue
      const fileHits = hits.get(file) ?? []
      fileHits.push(hit(sf, node, 'raw-body-truncated-bypass'))
      hits.set(file, fileHits)
    }
  }
  return hits
}

/**
 * Exit code for `argv`. In-process runners pass their per-tree `ctx`: its checkout is the default `--root` (another
 * root fails closed) and the typed-body program comes from its shared program cache; the CLI runs without one.
 */
export function main(argv: readonly string[], ctx?: StaticCheckContext): number {
  const started = performance.now()
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        root: { type: 'string' },
        'write-baseline': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    })
    if (values.help) {
      console.log(USAGE)
      return 0
    }

    const root = ctx
      ? resolve(ctx.tree.root, values.root ?? '.')
      : resolve(values.root ?? KOVO_REPO_ROOT)
    if (ctx && root !== resolve(ctx.tree.root))
      throw new Error(`--root ${root} is not the ctx checkout ${ctx.tree.root}`)
    const path = join(root, CHECKER)
    const write = values['write-baseline']
    const { code, baseline } = splitBaseline(readChecker(path), path)
    if (!baseline && !write)
      throw new Error(`Baseline missing in ${CHECKER} (initialize with --write-baseline)`)

    const ledger = loadRepoMoveLedger(root)
    const pooling = loadLiveShimPooling(root, ledger, f => (isProductionFile(f) ? f : null))
    const hits = scan(root, pooling, typedProgramFor(ctx))
    const files = Object.fromEntries(
      [...hits.keys()].sort().map(file => [file, hits.get(file)!.length]),
    )
    const next: Baseline = { version: 1, files }
    const gate = enforceBaseRatchet({
      root,
      baselineRel: CHECKER,
      candidate: baseline,
      parse: (source, label) => {
        const { baseline } = splitBaseline(source, label)
        if (!baseline) throw new Error(`Baseline missing in ${label}`)
        return baseline
      },
      compare: (base, candidate) =>
        raisedCountTables({ [TAG]: base.files }, { [TAG]: candidate.files }, ledger),
    })
    for (const message of gate.messages) console.error(message)
    if (gate.exitCode !== 0) return gate.exitCode

    let growth = false
    if (baseline) {
      for (const d of comparePooledCounts(files, baseline.files, pooling)) {
        if (d.current <= d.baseline) continue
        growth = true
        console.error(`${pooledGroupLabel(d)}: violation count rose ${d.baseline} -> ${d.current}`)
        for (const file of d.files.filter(f => hits.has(f))) {
          for (const { rule, line } of hits.get(file)!.sort((a, b) => a.line - b.line)) {
            console.error(`  ${file}:${line} [${rule}] ${GUIDANCE[rule]}`)
          }
        }
      }
    }
    if (growth) {
      console.error(`${TAG}: FAIL (the baseline only moves down)`)
      return 1
    }

    const elapsed = Math.round(performance.now() - started)
    if (write) {
      mkdirSync(dirname(path), { recursive: true })
      const json = JSON.stringify(next, null, 2).replaceAll('*/', '*\\u002f')
      writeFileSync(path, `${code}${BASELINE_START}${json}${BASELINE_END}`)
      console.log(`${TAG}: wrote baseline in ${CHECKER} (${elapsed}ms)`)
    } else {
      console.log(`${TAG}: PASS (${elapsed}ms)`)
    }
    return 0
  } catch (error) {
    console.error(`${TAG}: ${error instanceof Error ? error.message : String(error)}`)
    return 2
  }
}

const isMainModule = import.meta.main
if (isMainModule) process.exitCode = main(process.argv.slice(2))

/* ADT boundary bans baseline
{
  "version": 1,
  "files": {
    "src/server/boundary/auth/browser-session-auth.ts": 1,
    "src/server/boundary/auth/persona-auth-manager-base.ts": 2,
    "src/server/boundary/auth/persona-auth-probe.ts": 4,
    "src/server/boundary/browser/launch.ts": 1,
    "src/server/boundary/browser/scoped-browser-launch-guards.ts": 1,
    "src/server/boundary/browser/session-seed.ts": 3,
    "src/server/boundary/browser/wire-tap-page-response.ts": 1,
    "src/server/boundary/browser/wire-tap.ts": 9,
    "src/server/boundary/transport/broker-captured-body.ts": 2,
    "src/server/boundary/transport/broker-exchange-h1.ts": 1,
    "src/server/boundary/transport/broker-http.ts": 1,
    "src/server/boundary/transport/broker-session-liveness.ts": 1,
    "src/server/discovery/detectors/deterministic-engine.ts": 1,
    "src/server/engine/live-browser-visit-recorder.ts": 1,
    "src/server/engine/live-egress.ts": 4,
    "src/server/kernel/causal/rbac-dynamic-premise-eval.ts": 2,
    "src/server/kernel/fact-graph/builder.ts": 2,
    "src/server/kernel/fact-graph/oracle-fact-adapter.ts": 1,
    "src/server/kernel/fact-graph/predicates.ts": 3,
    "src/server/kernel/invariants/baseline-disclosure.ts": 1,
    "src/server/kernel/invariants/crypto-forgery.ts": 4,
    "src/server/kernel/invariants/state-witness.ts": 1,
    "src/server/kernel/invariants/victim-setup-idor.ts": 4,
    "src/server/kernel/oracles/auth-state-machine.ts": 2,
    "src/server/kernel/oracles/boundary-witness.ts": 3,
    "src/server/kernel/oracles/effect-typing.ts": 1,
    "src/server/kernel/oracles/header-contract.ts": 1,
    "src/server/kernel/oracles/identity-binding.ts": 2,
    "src/server/kernel/oracles/intra-tenant-rbac-twin.ts": 1,
    "src/server/kernel/oracles/protocol-state-helpers.ts": 1,
    "src/server/kernel/oracles/protocol-state-reauth.ts": 1,
    "src/server/kernel/oracles/protocol-state.ts": 1,
    "src/server/kernel/oracles/query-differential.ts": 1,
    "src/server/kernel/oracles/signed-url-upload-policy.ts": 1,
    "src/server/kernel/oracles/tenancy-context-swap.ts": 4,
    "src/server/kernel/oracles/tenancy-handle-veto.ts": 1,
    "src/server/kernel/oracles/tenancy-secondary-fk.ts": 2,
    "src/server/kernel/oracles/tenancy-visibility.ts": 2,
    "src/server/kernel/support/capability-lattice.ts": 1,
    "src/server/kernel/support/conversion-guards.ts": 1,
    "src/server/kernel/support/econ-binding.ts": 3,
    "src/server/kernel/support/missing-authentication-anon-carriers.ts": 1,
    "src/server/kernel/support/observed-operation.ts": 3,
    "src/server/kernel/support/rbac-wire-readback.ts": 1,
    "src/server/kernel/support/rbac-wire-soft-denial.ts": 1,
    "src/server/kernel/support/resource-identity.ts": 1,
    "src/server/kernel/support/signed-url-parse.ts": 1,
    "src/server/kernel/support/stale-privilege-guard.ts": 1,
    "src/server/kernel/support/text-export-evidence.ts": 3,
    "src/server/orchestration/planner/exec-recon-planner-phase0.ts": 2,
    "src/server/provider-runtime-policy.ts": 1,
    "src/server/public-suffix.ts": 1,
    "src/server/remediation/patch-workflow-composite.ts": 1,
    "src/server/remediation/patch-workflow-replay-state.ts": 4
  }
}
*/
