/**
 * No operator-configured role reaches the post-loop review. A persona's role, rank and label are what the operator typed
 * into the harness: nobody checked them against the application, so a wire gate that reads one admits a legal read, and a
 * brief that prints one anchors the reviewer on it. Over `src/server/verify/policy-corroboration/**` and the two
 * orchestration files that feed it, with no allowlist:
 *
 *   - no name that carries a config role ({@link BANNED_NAMES}), as an identifier, a property or a string key;
 *   - no `role` or `privilege` member read off a persona: off an expression naming `persona` / `personas`, a binding or a
 *     callback parameter drawn from one, or a parameter typed `*Persona` (a citation's `role` is no such read);
 *   - no `unverified_config` / `unverifiedConfig` token in any text a reader could be shown.
 *
 * The two questions the review may ask about config roles are answered as booleans by `verify/replay/kis-config-roles.ts`:
 * whether two senders were configured alike (it narrows a refused equal the wire already proved), and whether a persona
 * handle is only a role word.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const REVIEW_DIR = 'src/server/verify/policy-corroboration'
const FEEDERS = [
  'src/server/orchestration/judged-observed-denials.ts',
  'src/server/orchestration/run-session-judged.ts',
] as const

const BANNED_NAMES: ReadonlySet<string> = new Set([
  'actorRole',
  'roleLabel',
  'personaLabelOf',
  'personaPrivileges',
  'PersonaPrivilege',
  'privilegeRankOf',
  'rankRelationOf',
  'RankRelation',
])
const ROLE_MEMBERS: ReadonlySet<string> = new Set(['role', 'privilege'])
const PERSONA_NAMES: ReadonlySet<string> = new Set(['persona', 'personas'])
const RENDERED_TOKENS = ['unverified_config', 'unverifiedconfig'] as const

const isFunction = (n: ts.Node): n is ts.ArrowFunction | ts.FunctionExpression =>
  ts.isArrowFunction(n) || ts.isFunctionExpression(n)

function identifiersIn(node: ts.Node): string[] {
  const out: string[] = []
  const walk = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) out.push(n.text)
    // What a callback does inside is not what the expression draws from.
    if (!isFunction(n)) ts.forEachChild(n, walk)
  }
  walk(node)
  return out
}

const boundNames = (name: ts.BindingName): string[] =>
  ts.isIdentifier(name)
    ? [name.text]
    : name.elements.flatMap(e => (ts.isOmittedExpression(e) ? [] : boundNames(e.name)))

/** Every name of the file that stands for a persona row (a name is judged file-wide: a shadowed one fails closed). */
function personaNamesOf(sf: ts.SourceFile): ReadonlySet<string> {
  const names = new Set(PERSONA_NAMES)
  const draws = (n: ts.Node): boolean => identifiersIn(n).some(id => names.has(id))
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
      if (n.initializer !== undefined && isPersonaRow(n.initializer, draws)) names.add(n.name.text)
    } else if (ts.isParameter(n) && ts.isIdentifier(n.name) && n.type !== undefined) {
      if (ts.isTypeReferenceNode(n.type) && n.type.typeName.getText(sf).endsWith('Persona'))
        names.add(n.name.text)
    } else if (ts.isForOfStatement(n) && ts.isVariableDeclarationList(n.initializer)) {
      if (draws(n.expression))
        for (const d of n.initializer.declarations)
          for (const bound of boundNames(d.name)) names.add(bound)
    } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      if (draws(n.expression.expression))
        for (const fn of n.arguments.filter(isFunction))
          for (const p of fn.parameters) if (ts.isIdentifier(p.name)) names.add(p.name.text)
    }
    ts.forEachChild(n, visit)
  }
  // A name drawn from a later-found one needs another pass; each pass only adds names, so this ends.
  for (let before = -1; before !== names.size;) {
    before = names.size
    visit(sf)
  }
  return names
}

/** The value of `init` is a persona, or a collection of them: a member chain or a lookup, never a value computed off one. */
function isPersonaRow(wrapped: ts.Expression, draws: (n: ts.Node) => boolean): boolean {
  const init = unwrapExpression(wrapped)
  if (ts.isPropertyAccessExpression(init)) return PERSONA_NAMES.has(init.name.text)
  if (ts.isIdentifier(init)) return draws(init)
  if (ts.isBinaryExpression(init))
    return isPersonaRow(init.left, draws) || isPersonaRow(init.right, draws)
  if (ts.isNewExpression(init)) return (init.arguments ?? []).some(draws)
  return (
    ts.isCallExpression(init) &&
    ts.isPropertyAccessExpression(init.expression) &&
    draws(init.expression.expression)
  )
}

function violationsIn(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const personas = personaNamesOf(sf)
  const report = (n: ts.Node, what: string): void => {
    out.push(`${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1} ${what}`)
  }
  const drawn = (n: ts.Node): boolean => identifiersIn(n).some(id => personas.has(id))
  const readsRole = (name: ts.Node, from: ts.Node): void => {
    const member = ts.isIdentifier(name) || ts.isStringLiteralLike(name) ? name.text : ''
    if (ROLE_MEMBERS.has(member) && drawn(from)) report(name, `reads a persona's config ${member}`)
  }
  const visit = (n: ts.Node): void => {
    if ((ts.isIdentifier(n) || ts.isStringLiteralLike(n)) && BANNED_NAMES.has(n.text))
      report(n, `names the config role carrier ${n.text}`)
    if (ts.isIdentifier(n) || ts.isStringLiteralLike(n) || ts.isTemplateLiteralToken(n)) {
      const text = n.text.toLowerCase()
      if (RENDERED_TOKENS.some(t => text.includes(t)))
        report(n, 'spells an unverified config token')
    }
    if (ts.isPropertyAccessExpression(n)) readsRole(n.name, n.expression)
    else if (ts.isElementAccessExpression(n)) readsRole(n.argumentExpression, n.expression)
    else if (ts.isObjectBindingPattern(n)) {
      const { parent } = n
      const call = ts.isParameter(parent) ? parent.parent.parent : null
      const from = ts.isVariableDeclaration(parent)
        ? ts.isForOfStatement(parent.parent.parent)
          ? parent.parent.parent.expression
          : parent.initializer
        : call !== null && ts.isCallExpression(call)
          ? call.expression
          : ts.isParameter(parent)
            ? parent.type
            : undefined
      for (const e of n.elements) if (from !== undefined) readsRole(e.propertyName ?? e.name, from)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const check = (ctx: RepoInvariantContext): string[] =>
  [...ctx.files(REVIEW_DIR).filter(f => f.endsWith('.ts')), ...FEEDERS].flatMap(rel =>
    violationsIn(rel, ctx.sourceFile(rel)),
  )

const FEEDER_STUBS = Object.fromEntries(FEEDERS.map(rel => [rel, 'export const stub = 1\n']))

export const invariant: RepoInvariant = {
  id: 'no-config-role-in-corroboration',
  description:
    'the post-loop review (policy-corroboration/** and what feeds it) never reads or prints an operator-configured role',
  check,
  fixtures: {
    clean: {
      ...FEEDER_STUBS,
      [`${REVIEW_DIR}/case-file.ts`]: [
        "import { sharesConfigRole } from '../replay/kis-config-roles.ts'",
        'export const tenantOf = (s, f) => s.personas.find(p => p.handle === f.actorPersona)?.tenantRef',
        'export const alike = (s, a, b) => sharesConfigRole(s, a, b)',
        // A citation's role is what the span shows, never a persona's.
        "export const cited = reply => reply.citations.some(c => c.role === 'restriction')",
        'export const line = p => `persona=${p.persona} config_tenant=${p.tenant}`',
        '',
      ].join('\n'),
    },
    violating: {
      ...FEEDER_STUBS,
      [`${REVIEW_DIR}/case-file.ts`]: [
        'export const roles = s => s.personas.map(p => p.role)',
        'export const line = r => `unverified_config_role=${r}`',
        '',
      ].join('\n'),
      [`${REVIEW_DIR}/wire-facts.ts`]: 'export const roleOf = f => f.actorRole ?? null\n',
    },
  },
}
