#!/usr/bin/env node
/**
 * Council c85's static debt inventory. The five rules track individual AST sites in the
 * coding-prove and coding-swarm trees. Both the working tree and its committed allowance
 * must be subsets of their respective baselines. The Wave 0 file has a separate prose and
 * line freeze, which permits deletion of the file.
 *
 * An identity is `<file>#<site>@<digest>`; its file resolves through the move ledger (`scripts/path-moves.json` plus
 * `scripts/path-moves.d/*.json`, `resolveCanonicalPath`) on both sides of every comparison, so a ledger-recorded move
 * of an unchanged site keeps its allowance instead of reading as a new site (a changed site still does).
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { unwrapExpression, unwrapParentheses } from './lib/ts-unwrap-expression.mts'
import { enforceBaseRatchet } from './lib/ratchet-base-compare.ts'
import {
  loadRepoMoveLedger,
  resolveCanonicalPath,
  type PathMoveLedger,
} from './lib/path-aliases.ts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

const BASELINE = 'scripts/prose-coaching-baseline.json'
const SCHEMA = 'kovo.prose-coaching-baseline/v1'
const PROVE = 'src/server/verify/coding-prove'
const SWARM = 'src/server/engine/coding-swarm'
const REJECT_REGISTRIES = 'src/server/verify/leads/reject-codes'
const CITATION_MODULES = [
  'src/server/kernel/primitives/obligation-types.ts',
  'src/server/kernel/primitives/index.ts',
  'src/server/kernel/oracles/tenancy-prior-grant-scope.ts',
]
const FROZEN = PROVE + '/prove-next-move.ts'

const RULES = [
  'reject-code-prose-map',
  'open-prose-dictionary',
  'reject-code-prose-branch',
  'duplicate-catalog-owner',
  'kernel-reason-only-emitter',
] as const
type Rule = (typeof RULES)[number]

interface Baseline {
  readonly schema: typeof SCHEMA
  readonly rules: Readonly<Record<Rule, readonly string[]>>
  readonly freeze: { readonly lines: number; readonly prose: readonly string[] }
}

const BRANCH_TYPES = [
  'RegisteredRejectCode',
  'PersonaPairing',
  'ProveNextMoveClass',
  'KernelCitationRole',
]
const CATALOG_TYPES = [
  'ProveOobCarrier',
  'ProveCanaryFormat',
  'SdkMintKind',
  'ProveSettlementKind',
  'KernelSettlementTopology',
  'SettlementTopology',
]

const unwrap = unwrapExpression

function resolvedSymbol(checker: ts.TypeChecker, node: ts.Node): ts.Symbol | undefined {
  const symbol = checker.getSymbolAtLocation(node)
  return symbol && symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol
}

type StringParts = { readonly text: string; readonly complete: boolean }
const DYNAMIC: StringParts = { text: '', complete: false }

function stringParts(
  expression: ts.Expression,
  checker: ts.TypeChecker,
  resolving = new Set<ts.Symbol>(),
): StringParts {
  const node = unwrap(expression)
  if (ts.isStringLiteralLike(node)) return { text: node.text, complete: true }
  if (ts.isTemplateExpression(node)) {
    let text = node.head.text
    let complete = true
    for (const span of node.templateSpans) {
      const value = stringParts(span.expression, checker, resolving)
      text += value.text + span.literal.text
      complete &&= value.complete
    }
    return { text, complete }
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = stringParts(node.left, checker, resolving)
    const right = stringParts(node.right, checker, resolving)
    return { text: left.text + right.text, complete: left.complete && right.complete }
  }
  if (!ts.isIdentifier(node) && !ts.isPropertyAccessExpression(node)) return DYNAMIC
  const symbol = resolvedSymbol(checker, node)
  if (!symbol || resolving.has(symbol)) return DYNAMIC
  const decl = symbol.valueDeclaration
  if (!decl) return DYNAMIC
  if (
    ts.isVariableDeclaration(decl) &&
    ts.isVariableDeclarationList(decl.parent) &&
    decl.parent.flags & ts.NodeFlags.Const &&
    decl.initializer
  ) {
    resolving.add(symbol)
    const value = stringParts(decl.initializer, checker, resolving)
    resolving.delete(symbol)
    return value
  }
  const type = checker.getTypeAtLocation(node)
  return type.isStringLiteral() ? { text: type.value, complete: true } : DYNAMIC
}

function constantString(expression: ts.Expression, checker: ts.TypeChecker): string | undefined {
  const value = stringParts(expression, checker)
  return value.complete ? value.text : undefined
}

function nameOf(
  name: ts.PropertyName | ts.BindingName,
  checker: ts.TypeChecker,
): string | undefined {
  if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name) || ts.isStringLiteralLike(name))
    return name.text
  if (ts.isNumericLiteral(name)) return name.text
  return ts.isComputedPropertyName(name) ? constantString(name.expression, checker) : undefined
}

function digest(text: string): string {
  return createHash('sha256').update(text).digest('hex')
}

function branchIdentity(node: ts.Node): string {
  const shape: Array<string | number> = []
  const visit = (part: ts.Node): void => {
    if (ts.isParenthesizedExpression(part)) return visit(unwrapParentheses(part))
    shape.push(part.kind)
    if (ts.isIdentifier(part) || ts.isLiteralExpression(part)) shape.push(part.text)
    ts.forEachChild(part, visit)
    shape.push(-1)
  }
  visit(node)
  return digest(JSON.stringify(shape))
}

/** Stable enclosing declaration and member names. Anonymous occurrences retain their multiplicity. */
function siteOf(node: ts.Node, checker: ts.TypeChecker): string {
  const names: string[] = []
  let child = node
  for (let current: ts.Node | undefined = node; current; current = current.parent) {
    if (
      ts.isVariableDeclaration(current) ||
      ts.isFunctionDeclaration(current) ||
      ts.isMethodDeclaration(current) ||
      ts.isPropertyDeclaration(current) ||
      ts.isPropertyAssignment(current)
    ) {
      const name = current.name && nameOf(current.name, checker)
      if (name) names.push(encodeURIComponent(name))
    }
    if (ts.isCaseClause(current)) names.push('case@' + branchIdentity(current.expression))
    if (ts.isDefaultClause(current)) names.push('default')
    if (ts.isIfStatement(current) && child !== current.expression)
      names.push(
        (child === current.thenStatement ? 'then@' : 'else@') + branchIdentity(current.expression),
      )
    child = current
  }
  return names.toReversed().join('/') || '<module>'
}

const hasWhitespace = (text: string): boolean => /\s/u.test(text)

interface ProseEntry {
  readonly member: string
  readonly text: string
}

/** Follow value positions through containers and conditional arms, skipping keys and metadata types. */
function* proseEntries(
  expression: ts.Expression,
  checker: ts.TypeChecker,
  member = '',
): IterableIterator<ProseEntry> {
  const node = unwrap(expression)
  if (ts.isObjectLiteralExpression(node)) {
    for (const prop of node.properties) {
      if (ts.isSpreadAssignment(prop)) yield* proseEntries(prop.expression, checker, member)
      if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) {
        const key = nameOf(prop.name, checker) ?? '<computed>'
        const value = ts.isPropertyAssignment(prop) ? prop.initializer : prop.name
        yield* proseEntries(value, checker, member + '/' + encodeURIComponent(key))
      }
    }
  } else if (ts.isArrayLiteralExpression(node)) {
    for (const element of node.elements)
      yield* proseEntries(
        ts.isSpreadElement(element) ? element.expression : element,
        checker,
        member + '/[]',
      )
  } else if (ts.isConditionalExpression(node)) {
    yield* proseEntries(node.whenTrue, checker, member + '/then')
    yield* proseEntries(node.whenFalse, checker, member + '/else')
  } else {
    const { text } = stringParts(node, checker)
    if (hasWhitespace(text)) yield { member, text }
  }
}

type Domains = ReadonlyMap<string, ReadonlySet<string>>

function stringDomain(type: ts.Type): Set<string> {
  const types = type.isUnion() ? type.types : [type]
  return types.every(member => member.isStringLiteral())
    ? new Set(types.map(member => member.value))
    : new Set()
}

function domainTypes(sources: readonly ts.SourceFile[], checker: ts.TypeChecker): Domains {
  const domains = new Map<string, Set<string>>()
  for (const sf of sources) {
    for (const stmt of sf.statements) {
      if (!ts.isTypeAliasDeclaration(stmt)) continue
      const name = stmt.name.text
      if (!BRANCH_TYPES.includes(name) && !CATALOG_TYPES.includes(name)) continue
      const values = domains.get(name) ?? new Set<string>()
      for (const value of stringDomain(checker.getTypeAtLocation(stmt.name))) values.add(value)
      domains.set(name, values)
    }
  }
  return domains
}

/** Recover literal keys from the actual typed registry definitions at this revision. */
function registeredCodes(
  registries: readonly ts.SourceFile[],
  checker: ts.TypeChecker,
  domains: Domains,
): Set<string> {
  const codes = new Set(domains.get('RegisteredRejectCode'))
  for (const sf of registries) {
    for (const stmt of sf.statements) {
      if (!ts.isVariableStatement(stmt)) continue
      for (const decl of stmt.declarationList.declarations) {
        if (!decl.type || !ts.isTypeReferenceNode(decl.type) || !decl.initializer) continue
        if (resolvedSymbol(checker, decl.type.typeName)?.name !== 'OracleRejectCodes') continue
        const registry = unwrap(decl.initializer)
        if (!ts.isObjectLiteralExpression(registry)) continue
        for (const prop of registry.properties) {
          if (!ts.isPropertyAssignment(prop) && !ts.isShorthandPropertyAssignment(prop)) continue
          const name = nameOf(prop.name, checker)
          if (name !== 'host' && name !== 'kernel' && name !== 'refuted') continue
          const value = ts.isPropertyAssignment(prop) ? prop.initializer : prop.name
          const symbol = ts.isShorthandPropertyAssignment(prop)
            ? checker.getShorthandAssignmentValueSymbol(prop)
            : undefined
          const type = symbol
            ? checker.getTypeOfSymbolAtLocation(symbol, value)
            : checker.getTypeAtLocation(value)
          for (const member of type.getProperties()) codes.add(member.name)
        }
      }
    }
  }
  return codes
}

/** Include explicit annotation and satisfies/as types through initializer wrappers, including Object.freeze. */
function objectContext(
  node: ts.ObjectLiteralExpression,
  checker: ts.TypeChecker,
): { types: ts.Type[]; declaration: string | undefined } {
  const types: ts.Type[] = []
  let child: ts.Expression = node
  for (let parent = child.parent; parent; parent = child.parent) {
    const context = checker.getContextualType(child)
    if (context) types.push(context)
    if (ts.isVariableDeclaration(parent) || ts.isPropertyDeclaration(parent)) {
      if (parent.type) types.push(checker.getTypeFromTypeNode(parent.type))
      return { types, declaration: nameOf(parent.name, checker) }
    }
    if (
      ts.isAsExpression(parent) ||
      ts.isSatisfiesExpression(parent) ||
      ts.isTypeAssertionExpression(parent)
    ) {
      types.push(checker.getTypeFromTypeNode(parent.type))
    } else if (
      !ts.isParenthesizedExpression(parent) &&
      !(
        ts.isCallExpression(parent) &&
        parent.arguments[0] === child &&
        ts.isPropertyAccessExpression(parent.expression) &&
        ts.isIdentifier(parent.expression.expression) &&
        parent.expression.expression.text === 'Object' &&
        parent.expression.name.text === 'freeze'
      )
    ) {
      break
    }
    child = parent
  }
  return { types, declaration: undefined }
}

function hasTypeName(type: ts.Type, name: string): boolean {
  return type.aliasSymbol?.name === name || type.getSymbol()?.name === name
}

function isSubset(values: ReadonlySet<string>, domain: ReadonlySet<string>): boolean {
  for (const value of values) if (!domain.has(value)) return false
  return true
}

function matchesDomain(
  values: ReadonlySet<string>,
  domain: ReadonlySet<string> | undefined,
): boolean {
  return domain !== undefined && values.size === domain.size && isSubset(values, domain)
}

function discriminant(
  expression: ts.Expression,
  checker: ts.TypeChecker,
  domains: Domains,
): boolean {
  const type = checker.getTypeAtLocation(expression)
  if (BRANCH_TYPES.some(name => hasTypeName(type, name))) return true
  const values = stringDomain(type)
  return values.size > 0 && BRANCH_TYPES.some(name => matchesDomain(values, domains.get(name)))
}

function conditionDiscriminates(
  expression: ts.Expression,
  checker: ts.TypeChecker,
  domains: Domains,
  codes: ReadonlySet<string>,
): boolean {
  const node = unwrap(expression)
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken)
    return conditionDiscriminates(node.operand, checker, domains, codes)
  if (!ts.isBinaryExpression(node)) return false
  switch (node.operatorToken.kind) {
    case ts.SyntaxKind.AmpersandAmpersandToken:
    case ts.SyntaxKind.BarBarToken:
      return (
        conditionDiscriminates(node.left, checker, domains, codes) ||
        conditionDiscriminates(node.right, checker, domains, codes)
      )
    case ts.SyntaxKind.EqualsEqualsToken:
    case ts.SyntaxKind.EqualsEqualsEqualsToken:
    case ts.SyntaxKind.ExclamationEqualsToken:
    case ts.SyntaxKind.ExclamationEqualsEqualsToken:
      return [node.left, node.right].some(side => {
        const code = constantString(side, checker)
        return code === undefined ? discriminant(side, checker, domains) : codes.has(code)
      })
    default:
      return false
  }
}

function structuredWitness(type: ts.Type): boolean {
  const members = type.isUnion() ? type.types : [type]
  return members.every(member => {
    const kind = member.getProperty('kind')
    return kind !== undefined && !(kind.flags & ts.SymbolFlags.Optional)
  })
}

function scan(root: string, ctx: StaticCheckContext | undefined): Baseline {
  const sourcesAt = (dir: string) =>
    ts.sys.readDirectory(join(root, dir), ['.ts', '.tsx', '.mts', '.cts'])
  const files = [...sourcesAt(PROVE), ...sourcesAt(SWARM)].sort()
  const registries = sourcesAt(REJECT_REGISTRIES)
  const citationModules = CITATION_MODULES.map(file => join(root, file)).filter(existsSync)
  const options: ts.CompilerOptions = {
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    target: ts.ScriptTarget.ESNext,
    lib: ['lib.es5.d.ts'],
    noResolve: true,
    types: [],
    strict: true,
  }
  const lib = join(dirname(ts.getDefaultLibFilePath(options)), 'lib.es5.d.ts')
  const paths = [...files, ...registries, ...citationModules, lib]
  // In-process runners share the per-tree program (`ctx`); the standalone CLI builds its own over the same roots.
  const program = ctx
    ? ctx.programs.program(ctx.tree, paths, options)
    : ts.createProgram(paths, options, ts.createCompilerHost(options))
  const checker = program.getTypeChecker()
  const source = (file: string) => {
    const sf = program.getSourceFile(file)
    if (!sf) throw new Error('cannot read ' + relative(root, file))
    const [problem] = program.getSyntacticDiagnostics(sf)
    if (problem)
      throw new Error(
        relative(root, file) + ': ' + ts.flattenDiagnosticMessageText(problem.messageText, '\n'),
      )
    return sf
  }
  const inventory = files.map(source)
  const registrySources = registries.map(source)
  const domains = domainTypes(
    [...inventory, ...registrySources, ...citationModules.map(source)],
    checker,
  )
  const codes = registeredCodes(registrySources, checker, domains)
  const rules: Record<Rule, string[]> = {
    'reject-code-prose-map': [],
    'open-prose-dictionary': [],
    'reject-code-prose-branch': [],
    'duplicate-catalog-owner': [],
    'kernel-reason-only-emitter': [],
  }
  const catalogs = new Map<string, Map<string, string[]>>()
  const prose: string[] = []
  let lines = 0

  for (const sf of inventory) {
    const file = relative(root, sf.fileName)
    const frozen = file === FROZEN
    if (frozen)
      lines = sf.getLineStarts().length - Number(sf.text.length === 0 || /[\r\n]$/u.test(sf.text))
    const add = (rule: Rule, site: string) => rules[rule].push(file + '#' + site)

    const inspectObject = (node: ts.ObjectLiteralExpression) => {
      if (!node.properties.length) return
      const type = checker.getTypeAtLocation(node)
      const { types: context, declaration } = objectContext(node, checker)
      const keys = new Set(type.getProperties().map(property => property.name))
      let inferredOpen = false
      for (const prop of node.properties) {
        if (ts.isSpreadAssignment(prop)) {
          inferredOpen ||= !!checker.getTypeAtLocation(prop.expression).getStringIndexType()
        } else if (prop.name) {
          const key = nameOf(prop.name, checker)
          if (key !== undefined) keys.add(key)
          else inferredOpen ||= !!type.getStringIndexType()
        }
      }
      let site: string | undefined
      const declarationSite = () => (site ??= siteOf(node, checker))
      const dto =
        declaration === 'MINT_CONTRACT' || context.some(t => hasTypeName(t, 'ProveRejectionDiff'))
      const open = dto || inferredOpen || context.some(t => !!t.getStringIndexType())
      const codeMap = [...keys].some(key => codes.has(key))
      if (open || codeMap) {
        for (const entry of proseEntries(node, checker)) {
          const id = declarationSite() + entry.member + '@' + digest(entry.text)
          if (codeMap) add('reject-code-prose-map', id)
          if (open) add('open-prose-dictionary', id)
        }
      }

      for (const catalog of CATALOG_TYPES) {
        const domain = domains.get(catalog)
        if (
          !domain?.size ||
          !keys.size ||
          !isSubset(keys, domain) ||
          !(
            matchesDomain(keys, domain) ||
            context.some(t => matchesDomain(new Set(t.getProperties().map(p => p.name)), domain))
          )
        )
          continue
        const owners = catalogs.get(catalog) ?? new Map<string, string[]>()
        const declarations = owners.get(file) ?? []
        declarations.push(declarationSite())
        owners.set(file, declarations)
        catalogs.set(catalog, owners)
      }

      if (!keys.has('kind') && !keys.has('verdict') && !keys.has('confirmed')) return
      const propertyType = (name: string) => {
        const symbol = type.getProperty(name)
        return symbol && checker.getTypeOfSymbolAtLocation(symbol, node)
      }
      const propertyString = (name: string) => {
        const prop = type.getProperty(name)?.valueDeclaration
        if (prop && ts.isPropertyAssignment(prop)) return constantString(prop.initializer, checker)
        const value = propertyType(name)
        return value?.isStringLiteral() ? value.value : undefined
      }
      const kind = propertyString('kind')
      const verdict = propertyString('verdict')
      const confirmedProp = type.getProperty('confirmed')?.valueDeclaration
      const confirmed =
        (confirmedProp &&
          ts.isPropertyAssignment(confirmedProp) &&
          unwrap(confirmedProp.initializer).kind === ts.SyntaxKind.FalseKeyword) ||
        propertyType('confirmed') === checker.getFalseType()
      if (kind === 'kernel_reason_only')
        add('kernel-reason-only-emitter', declarationSite() + '/kernel_reason_only')
      if (confirmed || kind === 'rejected' || verdict === 'rejected') {
        const witness = propertyType('witness')
        if (!witness || !structuredWitness(witness)) {
          const code = propertyString('reasonCode')
          add(
            'kernel-reason-only-emitter',
            declarationSite() + '/missing-witness' + (code ? '@' + digest(code) : ''),
          )
        }
      }
    }

    const visit = (node: ts.Node, selected: string | undefined): void => {
      if (ts.isFunctionLike(node)) selected = undefined
      if (ts.isObjectLiteralExpression(node)) inspectObject(node)
      if (ts.isReturnStatement(node) && node.expression && selected) {
        const site = siteOf(node, checker) + '/branch@' + selected
        for (const entry of proseEntries(node.expression, checker))
          add('reject-code-prose-branch', site + entry.member + '@' + digest(entry.text))
      }
      if (
        frozen &&
        (ts.isStringLiteralLike(node) ||
          ts.isTemplateExpression(node) ||
          (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken))
      ) {
        const parent = node.parent
        if (
          !ts.isLiteralTypeNode(parent) &&
          !ts.isImportDeclaration(parent) &&
          !ts.isExportDeclaration(parent) &&
          !ts.isComputedPropertyName(parent) &&
          !(ts.isPropertyAssignment(parent) && parent.name === node)
        ) {
          const { text } = stringParts(node, checker)
          if (hasWhitespace(text)) prose.push(siteOf(node, checker) + '@' + digest(text))
        }
      }
      if (
        ts.isIfStatement(node) &&
        conditionDiscriminates(node.expression, checker, domains, codes)
      ) {
        const id = branchIdentity(node.expression)
        visit(node.expression, selected)
        visit(node.thenStatement, id + '/then')
        if (node.elseStatement) visit(node.elseStatement, id + '/else')
        return
      }
      if (ts.isSwitchStatement(node)) {
        const clauses = node.caseBlock.clauses
        if (
          discriminant(node.expression, checker, domains) ||
          clauses.some(
            clause =>
              ts.isCaseClause(clause) &&
              codes.has(constantString(clause.expression, checker) ?? ''),
          )
        ) {
          visit(node.expression, selected)
          const id = branchIdentity(node.expression)
          for (const clause of clauses) {
            const label = ts.isCaseClause(clause) ? branchIdentity(clause.expression) : 'default'
            visit(clause, id + '/' + label)
          }
          return
        }
      }
      ts.forEachChild(node, child => visit(child, selected))
    }
    visit(sf, undefined)
  }

  for (const [catalog, owners] of catalogs) {
    if (owners.size < 2) continue
    for (const [file, sites] of owners)
      for (const site of sites)
        rules['duplicate-catalog-owner'].push(file + '#' + site + '/' + catalog)
  }
  for (const rule of RULES) rules[rule].sort()
  return { schema: SCHEMA, rules, freeze: { lines, prose: prose.sort() } }
}

const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

function parseBaseline(text: string, label: string): Baseline {
  const data: unknown = JSON.parse(text)
  const identities = (value: unknown): value is string[] =>
    Array.isArray(value) && value.every(id => typeof id === 'string' && id.length > 0)
  if (!record(data) || data.schema !== SCHEMA || !record(data.rules) || !record(data.freeze))
    throw new Error(label + ': invalid baseline schema')
  const { rules, freeze } = data
  const { lines, prose } = freeze
  if (
    Object.keys(rules).length !== RULES.length ||
    typeof lines !== 'number' ||
    !Number.isSafeInteger(lines) ||
    lines < 0 ||
    !identities(prose)
  )
    throw new Error(label + ': invalid rule inventory or freeze')
  const decoded = {} as Record<Rule, string[]>
  for (const rule of RULES) {
    const ids = rules[rule]
    if (!identities(ids)) throw new Error(label + ': invalid identities for ' + rule)
    decoded[rule] = ids
  }
  return { schema: SCHEMA, rules: decoded, freeze: { lines, prose } }
}

function addedIdentities(allowed: readonly string[], actual: readonly string[]): string[] {
  const allowance = new Map<string, number>()
  for (const id of allowed) allowance.set(id, (allowance.get(id) ?? 0) + 1)
  return actual.filter(id => {
    const remaining = allowance.get(id) ?? 0
    allowance.set(id, remaining - 1)
    return remaining <= 0
  })
}

/** `<file>#<site>@<digest>` with its file resolved to the ledger's canonical current path. */
function canonicalIdentity(id: string, ledger: PathMoveLedger): string {
  const hash = id.indexOf('#')
  return hash < 0 ? id : resolveCanonicalPath(id.slice(0, hash), ledger) + id.slice(hash)
}

/** The rule comparison over ledger-canonical identities (each delta names the current identity). */
const compareWith =
  (ledger: PathMoveLedger) =>
  (base: Baseline, current: Baseline): string[] => {
    const canon = (ids: readonly string[]) => ids.map(id => canonicalIdentity(id, ledger))
    return compare(
      { ...base, rules: mapRules(base.rules, canon) },
      { ...current, rules: mapRules(current.rules, canon) },
    )
  }

function mapRules(
  rules: Readonly<Record<Rule, readonly string[]>>,
  f: (ids: readonly string[]) => string[],
): Record<Rule, string[]> {
  return Object.fromEntries(RULES.map(rule => [rule, f(rules[rule])])) as Record<Rule, string[]>
}

function compare(base: Baseline, current: Baseline): string[] {
  const deltas = RULES.flatMap(rule =>
    addedIdentities(base.rules[rule], current.rules[rule]).map(id => rule + ' ' + id),
  )
  if (current.freeze.lines > base.freeze.lines)
    deltas.push(FROZEN + ' line freeze ' + base.freeze.lines + ' -> ' + current.freeze.lines)
  for (const id of addedIdentities(base.freeze.prose, current.freeze.prose))
    deltas.push(FROZEN + ' prose freeze ' + id)
  return deltas
}

function check(argv: readonly string[], ctx: StaticCheckContext | undefined): 0 | 1 | 2 {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      root: { type: 'string', default: '.' },
      'write-baseline': { type: 'boolean', default: false },
    },
  })
  const root = resolve(ctx?.tree.root ?? '.', values.root)
  if (ctx && root !== resolve(ctx.tree.root))
    throw new Error(`--root ${root} is not the ctx checkout ${ctx.tree.root}`)
  const path = join(root, BASELINE)
  const current = scan(root, ctx)
  const compareCanonical = compareWith(loadRepoMoveLedger(root))
  const committed =
    values['write-baseline'] && !existsSync(path)
      ? null
      : parseBaseline(readFileSync(path, 'utf8'), BASELINE)
  const base = enforceBaseRatchet({
    root,
    baselineRel: BASELINE,
    candidate: values['write-baseline'] ? current : committed,
    parse: parseBaseline,
    compare: compareCanonical,
  })
  if (base.exitCode !== 0) {
    process.stderr.write(base.messages.join('\n') + '\n')
    return base.exitCode
  }
  const deltas = committed ? compareCanonical(committed, current) : []
  if (deltas.length) {
    process.stderr.write('FAIL prose-coaching ratchet\n' + deltas.join('\n') + '\n')
    return 1
  }
  if (values['write-baseline']) writeFileSync(path, JSON.stringify(current, null, 2) + '\n')
  process.stdout.write(
    'PASS prose-coaching ratchet (' +
      RULES.map(rule => rule + '=' + current.rules[rule].length).join(', ') +
      ', frozen lines=' +
      current.freeze.lines +
      ')\n',
  )
  return 0
}

/**
 * Exit code for `argv`. In-process runners pass their per-tree `ctx`: its checkout is the default `--root` (another
 * root fails closed) and the scan program comes from its shared program cache; the CLI runs without one.
 */
export function main(argv: readonly string[], ctx?: StaticCheckContext): 0 | 1 | 2 {
  try {
    return check(argv, ctx)
  } catch (error) {
    process.stderr.write(
      'check-prose-coaching-ratchet: ' +
        (error instanceof Error ? error.message : String(error)) +
        '\n',
    )
    return 2
  }
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
