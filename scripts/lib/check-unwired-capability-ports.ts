/**
 * Write-only capability ports (`scripts/check-unwired.ts`): a property declared on a core runtime handle that
 * production code fills in but never reads. The producer is wired, the consumer was forgotten, and nothing fails at
 * run time.
 *
 * Every use is resolved by the TypeChecker to the property's own declaration, never by its name, so a same-named
 * property of another type counts for nothing, while a use through `Pick`, an intersection or a base interface counts.
 *   - write: a member of an object literal whose contextual type is the handle, or an assignment to the property;
 *   - read: a property access, a string-literal element access, or a destructured binding.
 * A handle's structural `views` lend it their reads, member by member, only while the checker finds the handle's member
 * assignable to the view's: a port the view leaves out, or declares with another type, gains no reader from it.
 * Uses in test files count as neither. A spread names no property, so it counts as neither too.
 *
 * One read settles a port, so files that name a handle are visited first and a file that spells no open port name is
 * skipped. Whether a port has a reader or a writer does not depend on the order; the places a finding lists do, so a
 * tree with findings is visited again in file order.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import ts from 'typescript-v6'
import { expandPathAliases, type PathMoveLedger } from './path-aliases.ts'
import {
  createPerTreeProgramCache,
  gitBlobOid,
  STATIC_PROGRAM_CACHE_MAX_BYTES,
  type StaticCheckContext,
} from './static-program-cache.mts'

export interface CapabilityHandle {
  readonly typeName: string
  /** Repo-relative file that declares the handle (resolved through the move ledger). */
  readonly file: string
  /** Types another layer declares structurally for the same runtime object: a read through one reads the handle. */
  readonly views: readonly { readonly typeName: string; readonly file: string }[]
}

export interface WriteOnlyPortException {
  /** `TypeName.propName`. */
  readonly port: string
  readonly reason: string
}

export type CapabilityPortFinding =
  | { readonly kind: 'write_only'; readonly port: string; readonly writers: readonly string[] }
  | { readonly kind: 'stale_exception'; readonly port: string; readonly readers: readonly string[] }
  | { readonly kind: 'missing_handle'; readonly port: string; readonly file: string }

export interface CapabilityPortReport {
  readonly portsChecked: number
  readonly findings: readonly CapabilityPortFinding[]
}

const CAPABILITY_HANDLES: readonly CapabilityHandle[] = [
  {
    typeName: 'LaunchedForkUniverse',
    file: 'src/server/runtime/lab/lab-fork-coordinator.ts',
    views: [
      { typeName: 'ProveForkUniverse', file: 'src/server/verify/coding-prove/prove-host-ports.ts' },
    ],
  },
  { typeName: 'RunSession', file: 'src/server/orchestration/run-session.ts', views: [] },
  {
    typeName: 'ProveHostCore',
    file: 'src/server/verify/coding-prove/prove-host-core.ts',
    views: [],
  },
]

/** Removal-only: an entry whose port gains a production reader (or goes away) fails the check until it is deleted. */
const WRITE_ONLY_PORT_EXCEPTIONS: readonly WriteOnlyPortException[] = [
  { port: 'LaunchedForkUniverse.backend', reason: 'only tests read which backend built the fork' },
  {
    port: 'LaunchedForkUniverse.witness',
    reason: 'rounds reach a guest witness through fsSentinel, never through this port',
  },
  { port: 'RunSession.closed', reason: 'only tests read it' },
  { port: 'RunSession.digest', reason: 'only the mode-parity test reads it' },
]

const TYPED_OPTIONS: ts.CompilerOptions = {
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  target: ts.ScriptTarget.ES2024,
  lib: ['lib.es2024.d.ts', 'lib.esnext.disposable.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
  jsx: ts.JsxEmit.ReactJSX,
  types: ['node'],
  allowImportingTsExtensions: true,
  strict: true,
  skipLibCheck: true,
  noEmit: true,
}

interface PortUses {
  readonly port: string
  readonly name: string
  readonly writers: string[]
  readonly readers: string[]
}

/** `x` of a destructuring assignment `({ a } = x)`: its members are reads of `x`, not members of a new object. */
function destructuredSource(literal: ts.ObjectLiteralExpression): ts.Expression | null {
  const { parent } = literal
  const assigned =
    ts.isBinaryExpression(parent) &&
    parent.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
    parent.left === literal
  return assigned ? parent.right : null
}

function isAssigned(access: ts.Expression): boolean {
  const { parent } = access
  return (
    ts.isBinaryExpression(parent) &&
    parent.left === access &&
    parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
  )
}

/** `\xXX`, `\uXXXX`, `\u{X..}`, a line continuation, or an escaped character that stands for itself. */
const ESCAPE_RE =
  /\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]+)\}|\r\n|([^]))/g

/** `text` with its escapes decoded, so a name spelled `'\x6aournal'` is found as `journal`. */
const unescaped = (text: string): string =>
  text.replace(ESCAPE_RE, (_raw, x?: string, u?: string, braced?: string, self?: string) => {
    const hex = x ?? u ?? braced
    if (hex === undefined) return self === undefined || /[\n\r\u2028\u2029]/.test(self) ? '' : self
    const code = Number.parseInt(hex, 16)
    return code <= 0x10ffff ? String.fromCodePoint(code) : ''
  })

/** False only when no property access, key or binding in `text` can be one of `names`. */
function mentionsAny(text: string, names: ReadonlySet<string>): boolean {
  const spelledIn = (source: string) => [...names].some(name => source.includes(name))
  return spelledIn(text) || (text.includes('\\') && spelledIn(unescaped(text)))
}

function staticName(name: ts.PropertyName): string | null {
  if (ts.isComputedPropertyName(name))
    return ts.isStringLiteralLike(name.expression) ? name.expression.text : null
  return name.text
}

/** Checks `handles` over `program`; `isProduction` says whether a program file's uses count. */
export function checkCapabilityPorts(input: {
  readonly program: ts.Program
  readonly rootDir: string
  readonly files: readonly string[]
  readonly handles: readonly CapabilityHandle[]
  readonly exceptions: readonly WriteOnlyPortException[]
  readonly isProduction: (relPath: string) => boolean
}): CapabilityPortReport {
  const { program, rootDir } = input
  const checker = program.getTypeChecker()
  const findings: CapabilityPortFinding[] = []
  const ports: PortUses[] = []
  /** One declaration may serve several handles (an inherited member). */
  const byDeclaration = new Map<ts.Node, PortUses[]>()
  /** Names with a port no production read has reached yet: one read settles a port, so only these are type-checked. */
  const names = new Set<string>()

  const declaredType = ({
    typeName,
    file,
  }: {
    readonly typeName: string
    readonly file: string
  }): ts.Type | null => {
    const declaration = program
      .getSourceFile(join(rootDir, file))
      ?.statements.find(
        s =>
          (ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s)) &&
          s.name.text === typeName,
      )
    if (declaration) return checker.getTypeAtLocation(declaration)
    findings.push({ kind: 'missing_handle', port: typeName, file })
    return null
  }
  const bind = (property: ts.Symbol, uses: PortUses) => {
    for (const d of property.declarations ?? [])
      byDeclaration.set(d, [...(byDeclaration.get(d) ?? []), uses])
  }

  for (const handle of input.handles) {
    const type = declaredType(handle)
    const views = handle.views.map(declaredType)
    for (const property of type?.getProperties() ?? []) {
      const uses: PortUses = {
        port: `${handle.typeName}.${property.name}`,
        name: property.name,
        writers: [],
        readers: [],
      }
      ports.push(uses)
      names.add(property.name)
      bind(property, uses)
      for (const view of views) {
        const seen = view?.getProperty(property.name)
        if (
          seen &&
          checker.isTypeAssignableTo(
            checker.getTypeOfSymbol(property),
            checker.getTypeOfSymbol(seen),
          )
        )
          bind(seen, uses)
      }
    }
  }

  const record = (
    type: ts.Type | undefined,
    name: string,
    node: ts.Node,
    side: 'writers' | 'readers',
  ) => {
    if (!type) return
    const members = type.isUnion() ? type.types : [type]
    const touched = new Set(
      members
        .flatMap(
          member =>
            checker.getPropertyOfType(checker.getApparentType(member), name)?.declarations ?? [],
        )
        .flatMap(d => byDeclaration.get(d) ?? []),
    )
    if (touched.size === 0) return
    const sf = node.getSourceFile()
    const at = `${sf.fileName.slice(resolve(rootDir).length + 1)}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`
    for (const uses of touched) uses[side].push(at)
    if (side === 'readers' && ports.every(p => p.name !== name || p.readers.length > 0))
      names.delete(name)
  }

  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && names.has(node.name.text)) {
      record(
        checker.getTypeAtLocation(node.expression),
        node.name.text,
        node,
        isAssigned(node) ? 'writers' : 'readers',
      )
    } else if (
      ts.isElementAccessExpression(node) &&
      ts.isStringLiteralLike(node.argumentExpression) &&
      names.has(node.argumentExpression.text)
    ) {
      const side = isAssigned(node) ? 'writers' : 'readers'
      record(checker.getTypeAtLocation(node.expression), node.argumentExpression.text, node, side)
    } else if (
      ts.isBindingElement(node) &&
      ts.isObjectBindingPattern(node.parent) &&
      !node.dotDotDotToken
    ) {
      const key = node.propertyName ?? node.name
      const name =
        ts.isObjectBindingPattern(key) || ts.isArrayBindingPattern(key) ? null : staticName(key)
      if (name !== null && names.has(name))
        record(checker.getTypeAtLocation(node.parent), name, node, 'readers')
    } else if (
      ts.isObjectLiteralElementLike(node) &&
      node.name &&
      ts.isObjectLiteralExpression(node.parent)
    ) {
      const name = staticName(node.name)
      if (name !== null && names.has(name)) {
        const source = destructuredSource(node.parent)
        if (source) record(checker.getTypeAtLocation(source), name, node, 'readers')
        else record(checker.getContextualType(node.parent), name, node, 'writers')
      }
    }
    ts.forEachChild(node, visit)
  }
  const sources = input.files.filter(input.isProduction).map(rel => {
    const sf = program.getSourceFile(join(rootDir, rel))
    if (!sf) throw new Error(`capability-port program is missing ${rel}`)
    return sf
  })
  const writeOnlyPorts = (order: readonly ts.SourceFile[]): PortUses[] => {
    for (const uses of ports) {
      uses.writers.length = 0
      uses.readers.length = 0
      names.add(uses.name)
    }
    for (const sf of order) if (mentionsAny(sf.text, names)) visit(sf)
    return ports.filter(p => p.writers.length > 0 && p.readers.length === 0)
  }

  const excepted = new Set(input.exceptions.map(e => e.port))
  const handleNames = new Set(input.handles.flatMap(h => [h, ...h.views]).map(h => h.typeName))
  const naming = new Set(sources.filter(sf => mentionsAny(sf.text, handleNames)))
  let writeOnly = writeOnlyPorts([...naming, ...sources.filter(sf => !naming.has(sf))])
  const open = new Set(writeOnly.map(p => p.port))
  if (open.size !== excepted.size || [...open].some(port => !excepted.has(port)))
    writeOnly = writeOnlyPorts(sources)
  for (const { port, writers } of writeOnly)
    if (!excepted.has(port)) findings.push({ kind: 'write_only', port, writers })
  for (const { port } of input.exceptions) {
    if (writeOnly.some(p => p.port === port)) continue
    findings.push({
      kind: 'stale_exception',
      port,
      readers: ports.find(p => p.port === port)?.readers ?? [],
    })
  }
  return { portsChecked: ports.length, findings }
}

/** The repo's own handles and exceptions over `files`, on the runner's shared per-tree program when it has one. */
export function checkRepoCapabilityPorts(input: {
  readonly rootDir: string
  readonly files: readonly string[]
  readonly isProduction: (relPath: string) => boolean
  readonly ledger: PathMoveLedger
  /** False in a fixture tree that declares none of the handles: nothing to check there. */
  readonly requireHandles: boolean
  readonly ctx: StaticCheckContext | undefined
}): CapabilityPortReport {
  const { rootDir, ctx } = input
  const present = (file: string) =>
    expandPathAliases(file, input.ledger).find(f => existsSync(join(rootDir, f))) ?? file
  const handles = CAPABILITY_HANDLES.map(h => ({
    ...h,
    file: present(h.file),
    views: h.views.map(v => ({ ...v, file: present(v.file) })),
  }))
  if (!input.requireHandles && !handles.some(h => existsSync(join(rootDir, h.file))))
    return { portsChecked: 0, findings: [] }
  const files = input.files.filter(input.isProduction)
  let program: ts.Program
  if (ctx && resolve(ctx.tree.root) === resolve(rootDir))
    program = ctx.programs.program(ctx.tree, files, TYPED_OPTIONS)
  else {
    const lockfile = join(rootDir, 'package-lock.json')
    const programs = createPerTreeProgramCache({
      lockfileSha: gitBlobOid(existsSync(lockfile) ? readFileSync(lockfile, 'utf8') : ''),
      maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
      onEvict: e =>
        process.stderr.write(
          `check-unwired: static-program-cache evicted ${e.treeOid} (${e.freedBytes}B)\n`,
        ),
    })
    const checkerTreeOid = gitBlobOid(JSON.stringify(TYPED_OPTIONS))
    program = programs.program(
      { root: rootDir, treeOid: `worktree:${gitBlobOid(rootDir)}`, checkerTreeOid },
      files,
      TYPED_OPTIONS,
    )
  }
  return checkCapabilityPorts({
    ...input,
    files,
    program,
    handles,
    exceptions: WRITE_ONLY_PORT_EXCEPTIONS,
  })
}

export function renderCapabilityPortFinding(finding: CapabilityPortFinding): string {
  switch (finding.kind) {
    case 'write_only':
      return (
        `FAIL [write-only-capability-port]: ${finding.port} is written (${finding.writers.join(', ')}) but no production ` +
        'code reads it — wire its consumer or delete the property'
      )
    case 'stale_exception':
      return (
        `FAIL [stale-capability-port-exception]: ${finding.port} is no longer write-only (readers: ` +
        `${finding.readers.join(', ') || 'none; the port has no writer either'}) — delete its WRITE_ONLY_PORT_EXCEPTIONS ` +
        'entry in scripts/lib/check-unwired-capability-ports.ts'
      )
    case 'missing_handle':
      return `FAIL [missing-capability-handle]: ${finding.port} is not declared in ${finding.file} — update CAPABILITY_HANDLES`
  }
}
