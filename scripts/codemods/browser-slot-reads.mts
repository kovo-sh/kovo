/**
 * Which members of an outside-browser type does a function really read? (for `uncast-browser-stand-ins.mts`)
 *
 * A SLOT is a place that names a browser type (`PlaywrightPage`, `AuthBrowserContext`, ..) for a value it receives: a
 * parameter, or a field of the object a parameter takes. `SlotReads.needs(slot)` follows the value with the type checker
 * through local names, destructuring and every function it is handed on to, and answers with the members read and the
 * further slots that must shrink with it. A use that cannot be followed (returned, kept in a collection, handed to
 * a function without a body) needs the whole type, and says where.
 */
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper } from '../lib/ts-unwrap-expression.mts'

/** Our names for the outside browser. Nothing else may be narrowed: no grant, store, broker, runner or session. */
export const BROWSER_TYPE =
  /Playwright|AuthBrowser|CrossSiteOriginPageSession|CrossSitePageRecord|CdpWitnessBus|LivePage|KovoPage/

/** The place of a browser type name, by the file and the offset of that name in the unedited tree. */
export interface Slot {
  readonly decl: SlotDeclaration
  readonly ref: ts.TypeReferenceNode
}
export type SlotDeclaration =
  | ts.ParameterDeclaration
  | ts.PropertySignature
  | ts.PropertyDeclaration

export interface SlotNeeds {
  readonly members: ReadonlySet<string>
  /** Every slot on the way, this one included, with the members IT needs. */
  readonly slots: ReadonlyMap<Slot, ReadonlySet<string>>
  /** Uses that need the whole type: `file:line what`. */
  readonly whole: readonly string[]
}

const WRAPPERS: ReadonlySet<string> = new Set(['Promise', 'Readonly', 'NonNullable'])

/** The name a type reference was declared under, whatever this file imported it as. */
function declaredName(checker: ts.TypeChecker, name: ts.EntityName): string {
  const symbol = checker.getSymbolAtLocation(name)
  const spec = symbol?.declarations?.find(ts.isImportSpecifier)
  return (spec?.propertyName ?? spec?.name)?.text ?? name.getText()
}

/** The one full browser type an annotation names, also inside `| null`, `Promise<..>` or `Readonly<..>`. */
export function browserRefIn(
  checker: ts.TypeChecker,
  type: ts.TypeNode | undefined,
): ts.TypeReferenceNode | null {
  if (type === undefined) return null
  if (ts.isParenthesizedTypeNode(type)) return browserRefIn(checker, type.type)
  if (ts.isUnionTypeNode(type) || ts.isIntersectionTypeNode(type)) {
    const found = type.types.flatMap(t => browserRefIn(checker, t) ?? [])
    return found.length === 1 ? (found[0] ?? null) : null
  }
  if (!ts.isTypeReferenceNode(type)) return null
  if (ts.isIdentifier(type.typeName) && WRAPPERS.has(type.typeName.text))
    return browserRefIn(checker, type.typeArguments?.[0])
  return type.typeArguments === undefined && BROWSER_TYPE.test(declaredName(checker, type.typeName))
    ? type
    : null
}

export const isSlotDeclaration = (d: ts.Node | undefined): d is SlotDeclaration =>
  d !== undefined && (ts.isParameter(d) || ts.isPropertySignature(d) || ts.isPropertyDeclaration(d))

const hasBody = (d: ts.ParameterDeclaration): boolean => {
  const f = d.parent
  return 'body' in f && f.body !== undefined
}

/** `file:line` of a node. */
export const placeOf = (n: ts.Node, root: string): string => {
  const sf = n.getSourceFile()
  const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  return `${sf.fileName.startsWith(root) ? sf.fileName.slice(root.length + 1) : sf.fileName}:${line}`
}

interface Found {
  readonly members: Set<string>
  readonly whole: string[]
  /** Slots this value is handed on to. */
  readonly next: Set<Slot>
}

export class SlotReads {
  readonly #checker: ts.TypeChecker
  readonly #files: readonly ts.SourceFile[]
  readonly #root: string
  readonly #slots = new Map<ts.Node, Slot>()
  readonly #direct = new Map<Slot, Found>()

  /** `files`: where a field may be read (our code and the tests, never `node_modules`). */
  constructor(program: ts.Program, files: readonly ts.SourceFile[], root: string) {
    this.#checker = program.getTypeChecker()
    this.#files = files
    this.#root = root
  }

  /** The slot a declaration is, or null when it names no full browser type. */
  slotOf(decl: SlotDeclaration): Slot | null {
    const ref = browserRefIn(this.#checker, decl.type)
    if (ref === null) return null
    const known = this.#slots.get(ref)
    if (known !== undefined) return known
    const slot = { decl, ref }
    this.#slots.set(ref, slot)
    return slot
  }

  needs(slot: Slot): SlotNeeds {
    const reached = new Set<Slot>([slot])
    for (const s of reached) for (const n of this.#directOf(s).next) reached.add(n)
    // A cycle of functions needs the union of its members: repeat until nothing grows.
    const needs = new Map([...reached].map(s => [s, new Set(this.#directOf(s).members)]))
    for (let grew = true; grew;) {
      grew = false
      for (const [s, members] of needs)
        for (const n of this.#directOf(s).next)
          for (const m of needs.get(n) ?? [])
            if (!members.has(m)) {
              members.add(m)
              grew = true
            }
    }
    return {
      members: needs.get(slot) ?? new Set(),
      slots: needs,
      whole: [...reached].flatMap(s => this.#directOf(s).whole),
    }
  }

  #directOf(slot: Slot): Found {
    const known = this.#direct.get(slot)
    if (known !== undefined) return known
    const found: Found = { members: new Set(), whole: [], next: new Set() }
    this.#direct.set(slot, found)
    const { decl } = slot
    if (ts.isParameter(decl)) {
      if (!hasBody(decl)) found.whole.push(`${this.#at(decl)} is a signature without a body`)
      else {
        this.#binding(decl.name, found, decl.parent)
        // `constructor(private readonly page: Page)` is a field as well.
        if (ts.isParameterPropertyDeclaration(decl, decl.parent)) this.#field(decl, found)
      }
    } else this.#field(decl, found)
    return found
  }

  #at(n: ts.Node): string {
    return placeOf(n, this.#root)
  }

  /** What is read of a value bound to `name` inside `scope`. */
  #binding(name: ts.BindingName, found: Found, scope: ts.Node): void {
    if (ts.isIdentifier(name)) {
      const symbol = this.#checker.getSymbolAtLocation(name)
      const visit = (n: ts.Node): void => {
        if (ts.isIdentifier(n) && n !== name && n.text === name.text) {
          const shorthand = ts.isShorthandPropertyAssignment(n.parent)
          const used = shorthand
            ? this.#checker.getShorthandAssignmentValueSymbol(n.parent)
            : this.#checker.getSymbolAtLocation(n)
          if (used === symbol) this.#use(n, found)
        }
        n.forEachChild(visit)
      }
      visit(scope)
      return
    }
    for (const el of name.elements) {
      if (ts.isOmittedExpression(el)) continue
      const key = el.propertyName ?? el.name
      if (el.dotDotDotToken !== undefined || !(ts.isIdentifier(key) || ts.isStringLiteral(key)))
        found.whole.push(`${this.#at(el)} takes the rest of it`)
      else found.members.add(key.text)
    }
  }

  /** What is read of a field, wherever our code reads that field. */
  #field(decl: SlotDeclaration, found: Found): void {
    const name = decl.name
    if (!(ts.isIdentifier(name) || ts.isPrivateIdentifier(name))) {
      found.whole.push(`${this.#at(decl)} has a computed name`)
      return
    }
    const same = (s: ts.Symbol | undefined) => s?.declarations?.includes(decl) === true
    for (const sf of this.#files) {
      if (!sf.text.includes(name.text)) continue
      const visit = (n: ts.Node): void => {
        if (ts.isPropertyAccessExpression(n) && n.name.text === name.text) {
          if (same(this.#checker.getSymbolAtLocation(n.name))) this.#use(n, found)
        } else if (ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent)) {
          const key = n.propertyName ?? n.name
          if (ts.isIdentifier(key) && key.text === name.text) {
            const owner = this.#checker.getTypeAtLocation(n.parent)
            if (same(this.#checker.getPropertyOfType(owner, key.text)))
              this.#binding(n.name, found, scopeAround(n))
          }
        }
        n.forEachChild(visit)
      }
      visit(sf)
    }
  }

  /** One use of the value `e` (an identifier or a field access). */
  #use(e: ts.Expression, found: Found): void {
    const p = e.parent
    const whole = (what: string): void => void found.whole.push(`${this.#at(e)} ${what}`)
    if (ts.isPropertyAccessExpression(p) && p.expression === e) found.members.add(p.name.text)
    else if (ts.isElementAccessExpression(p) && p.expression === e) {
      if (ts.isStringLiteralLike(p.argumentExpression)) found.members.add(p.argumentExpression.text)
      else whole('reads a computed member')
    } else if (ts.isAsExpression(p) || ts.isTypeAssertionExpression(p)) whole('casts it')
    else if (isTransparentExpressionWrapper(p) || ts.isAwaitExpression(p)) this.#use(p, found)
    else if (ts.isConditionalExpression(p)) {
      if (p.condition !== e) this.#use(p, found)
    } else if (ts.isBinaryExpression(p)) this.#binary(e, p, found)
    else if (ts.isVariableDeclaration(p) && p.initializer === e) {
      if (p.type === undefined) this.#binding(p.name, found, scopeAround(p))
      else whole('gets a declared type of its own')
    } else if ((ts.isCallExpression(p) || ts.isNewExpression(p)) && p.expression !== e)
      this.#argument(e, p, found)
    else if (
      (ts.isPropertyAssignment(p) && p.initializer === e) ||
      ts.isShorthandPropertyAssignment(p)
    ) {
      const type = this.#checker.getContextualType(p.parent)
      const field = type === undefined ? undefined : propertyOf(this.#checker, type, p.name)
      this.#handOn(e, field, found)
    } else if (
      !(
        ts.isExpressionStatement(p) ||
        ts.isPrefixUnaryExpression(p) ||
        ts.isTypeOfExpression(p) ||
        ts.isVoidExpression(p) ||
        ts.isIfStatement(p) ||
        ts.isTypeQueryNode(p)
      )
    )
      whole(ts.isReturnStatement(p) || ts.isArrowFunction(p) ? 'returns it' : 'uses it as a whole')
  }

  #binary(e: ts.Expression, p: ts.BinaryExpression, found: Found): void {
    const op = p.operatorToken.kind
    if (op === ts.SyntaxKind.EqualsToken) {
      if (p.left === e) return
      if (ts.isIdentifier(p.left)) {
        const d = this.#checker.getSymbolAtLocation(p.left)?.valueDeclaration
        if (d !== undefined && ts.isVariableDeclaration(d) && d.type === undefined)
          this.#binding(d.name, found, scopeAround(d))
        else found.whole.push(`${this.#at(e)} keeps it in \`${p.left.text}\``)
      } else this.#handOn(e, this.#checker.getSymbolAtLocation(p.left), found)
    } else if (
      op === ts.SyntaxKind.QuestionQuestionToken ||
      op === ts.SyntaxKind.BarBarToken ||
      (op === ts.SyntaxKind.AmpersandAmpersandToken && p.right === e)
    )
      this.#use(p, found)
  }

  #argument(e: ts.Expression, call: ts.CallExpression | ts.NewExpression, found: Found): void {
    const target = parameterFor(this.#checker, call, e)
    if (target === null) found.whole.push(`${this.#at(e)} hands it to an unknown parameter`)
    else this.#handOn(e, target, found)
  }

  /** The value goes into a parameter or a field: that slot's needs count, or every member its type names. */
  #handOn(e: ts.Expression, target: ts.Symbol | undefined, found: Found): void {
    const decl = target?.valueDeclaration
    if (target === undefined) {
      found.whole.push(`${this.#at(e)} hands it to an undeclared field`)
      return
    }
    const slot = isSlotDeclaration(decl) ? this.slotOf(decl) : null
    if (slot !== null) {
      found.next.add(slot)
      return
    }
    const type = this.#checker.getNonNullableType(
      this.#checker.getTypeOfSymbolAtLocation(target, e),
    )
    // `object` is a key in a weak map. Behind `unknown` a member may be read that no type names.
    if ((type.flags & ts.TypeFlags.NonPrimitive) !== 0) return
    if ((type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) !== 0) {
      found.whole.push(`${this.#at(e)} hands it on as \`unknown\`, where no member is checked`)
      return
    }
    if ((type.flags & ts.TypeFlags.TypeParameter) !== 0) {
      found.whole.push(`${this.#at(e)} hands it to a generic parameter`)
      return
    }
    const named = (type.aliasSymbol ?? type.symbol)?.name ?? ''
    if (BROWSER_TYPE.test(named)) found.whole.push(`${this.#at(e)} hands on the whole ${named}`)
    else for (const m of this.#checker.getPropertiesOfType(type)) found.members.add(m.name)
  }
}

/** The declared parameter an argument lands in, or null (a spread, a rest parameter, an unresolved call). */
export function parameterFor(
  checker: ts.TypeChecker,
  call: ts.CallExpression | ts.NewExpression,
  arg: ts.Node,
): ts.Symbol | null {
  const args = call.arguments ?? []
  const at = args.findIndex(a => a === arg)
  if (at === -1 || args.slice(0, at + 1).some(ts.isSpreadElement)) return null
  const param = checker.getResolvedSignature(call)?.parameters[at]
  const decl = param?.valueDeclaration
  const rest = decl !== undefined && ts.isParameter(decl) && decl.dotDotDotToken !== undefined
  return param === undefined || rest ? null : param
}

export function propertyOf(
  checker: ts.TypeChecker,
  type: ts.Type,
  name: ts.PropertyName,
): ts.Symbol | undefined {
  if (ts.isComputedPropertyName(name)) return undefined
  return checker.getPropertyOfType(checker.getNonNullableType(type), name.text)
}

/** The function or file around a declaration: every use of a name declared there is inside. */
function scopeAround(n: ts.Node): ts.Node {
  let p = n.parent
  while (!ts.isFunctionLike(p) && !ts.isSourceFile(p)) p = p.parent
  return p
}
