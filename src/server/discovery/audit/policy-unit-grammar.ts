/**
 * Language-grammar predicates of the policy unit parser (`policy-unit-parse.ts`). Each one reads a grammar rather than
 * an English vocabulary: accessibility keywords from the TypeScript scanner's keyword table, constructor members from
 * each language's instantiation rule, GraphQL operation decorators from the GraphQL executable-document grammar, HTTP
 * route-handler exports from the RFC 9110 method-token shape, and tRPC routers / procedures from builder-call shape.
 */
import ts from 'typescript-v6'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import {
  parseGraphqlExecutableDocument,
  type GraphqlOperationType,
} from '../../core/graphql/lexer.ts'
import { identifierAt } from './data-access-obligations.ts'
import type { PolicyLanguage } from './policy-model-types.ts'

const keywordKind = (word: string): ts.SyntaxKind | undefined =>
  ts.identifierToKeywordKind(ts.factory.createIdentifier(word))
/** `private` / `protected` accessibility keyword kind. */
export const isNonPublicKind = (kind: ts.SyntaxKind | undefined): boolean =>
  kind === ts.SyntaxKind.PrivateKeyword || kind === ts.SyntaxKind.ProtectedKeyword
/** A declared modifier / bare Ruby section word that is a non-public accessibility keyword (exact spelling). */
export const isNonPublicWord = (word: string): boolean => isNonPublicKind(keywordKind(word))

/**
 * The member a language invokes on instantiation, by its spec: TS `constructor` (the keyword), Python `__init__`,
 * Ruby `initialize`, PHP `__construct` (case-insensitive), Go's receiverless package `init`, and Java / C# members
 * named after their class. Rust has no constructor in its grammar (`new` is an ordinary associated function).
 */
export function isConstructorMember(
  lang: PolicyLanguage,
  name: string,
  cls: string | undefined,
): boolean {
  switch (lang) {
    case 'typescript':
      return keywordKind(name) === ts.SyntaxKind.ConstructorKeyword
    case 'python':
      return name === '__init__'
    case 'ruby':
      return name === 'initialize'
    case 'php':
      return name.toLowerCase() === '__construct'
    case 'go':
      return name === 'init' && cls === undefined
    case 'java':
    case 'csharp':
      return cls !== undefined && name === cls
    case 'rust':
      return false
    default:
      return assertNeverLang(lang)
  }
}
function assertNeverLang(lang: never): never {
  throw new Error(`policy-unit-grammar: unhandled policy language ${String(lang)}`)
}

/**
 * GraphQL operation type a resolver method decorator names (`@Query` / `@Mutation` / `@Subscription`): the decorator
 * name, as a GraphQL operation-type keyword, must open a valid executable document; anything else is `null`.
 */
export function graphqlOperationTypeOf(decorator: string): GraphqlOperationType | null {
  const doc = parseGraphqlExecutableDocument(`${decorator.toLowerCase()} { __typename }`, null)
  return doc.ok ? (doc.operations[0]?.type ?? null) : null
}

/** Route-handler export named as an RFC 9110 method token in canonical upper case (`GET`, `POST`, `OPTIONS`, ...). */
export const isHttpMethodExport = (name: string): boolean =>
  name.length > 0 && name === canonicalMethod(name) && [...name].every(ch => ch >= 'A' && ch <= 'Z')

/** Next.js dynamic segment (`[id]`, `[...slug]`, `[[...slug]]`) -> `:id`. */
export const normNextSeg = (s: string): string =>
  s.length > 2 && s.startsWith('[') && s.endsWith(']') ? ':id' : s
/** Segments between `app/` and `route.<ext>` of a Next.js App Router route handler path, else `undefined`. */
export function nextAppRouteSegments(rel: string): string[] | undefined {
  const parts = rel.split('/'),
    app = parts.indexOf('app'),
    file = parts.at(-1) ?? ''
  const ext = file.startsWith('route.') ? file.slice('route.'.length) : ''
  if (app < 0 || app > parts.length - 3 || !ext || identifierAt(`_${ext}`, 0) !== `_${ext}`)
    return undefined
  return parts.slice(app + 1, -1)
}
/** tRPC procedure key of an exported builder const: `getUserRoute` / `getUserProcedure` -> `getUser`. */
export function procedureKey(name: string): string {
  for (const suffix of ['Route', 'Procedure'])
    if (name.endsWith(suffix) && name.length > suffix.length) return name.slice(0, -suffix.length)
  return name
}
const namesBuilder = (word: string, role: 'procedure' | 'router'): boolean =>
  word.toLowerCase().endsWith(role)
export const namesProcedure = (word: string): boolean => namesBuilder(word, 'procedure')
/** Callee names along a builder chain (`publicProcedure.input(x).query(fn)` -> `query`, `input`, `publicProcedure`). */
export function builderSpine(e: ts.Expression): string[] {
  const out: string[] = []
  for (let cur: ts.Expression | undefined = e; cur;) {
    if (ts.isCallExpression(cur) || ts.isParenthesizedExpression(cur) || ts.isAwaitExpression(cur))
      cur = cur.expression
    else if (ts.isPropertyAccessExpression(cur)) {
      out.push(cur.name.text)
      cur = cur.expression
    } else {
      if (ts.isIdentifier(cur)) out.push(cur.text)
      cur = undefined
    }
  }
  return out
}
/** A record value a tRPC router holds: a procedure / sub-router builder call or a reference to one (split files). */
const isProcedureRecordValue = (e: ts.Expression): boolean =>
  ts.isCallExpression(e) || ts.isIdentifier(e) || ts.isPropertyAccessExpression(e)
/**
 * tRPC router construction (`router({..})`, `t.router({..})`, `createTRPCRouter({..})`): the callee names a router and
 * its first argument is a non-empty record whose every entry is a builder call or a reference (never config literals).
 */
export function isTrpcRouterCall(call: ts.CallExpression): boolean {
  const callee = builderSpine(call.expression)[0],
    record = call.arguments[0]
  if (callee === undefined || !namesBuilder(callee, 'router')) return false
  if (!record || !ts.isObjectLiteralExpression(record) || record.properties.length === 0)
    return false
  return record.properties.every(
    p =>
      ts.isShorthandPropertyAssignment(p) ||
      ts.isSpreadAssignment(p) ||
      (ts.isPropertyAssignment(p) && isProcedureRecordValue(p.initializer)),
  )
}
