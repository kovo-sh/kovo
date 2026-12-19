/**
 * Parameter-bound role checks read from the polyglot syntax IR (`cam-guard-param-bound-ir.ts`), hermetic and <5s.
 *
 * Parity: every case pins the verdict of the deleted line-regex scanner (`cam-guard-param-bound.ts` at c24b55b84) and
 * the IR verdict; the IR never credits a case the regex rejected (credit side IR <= regex), with ONE pinned exception:
 * a Go negated predicate hop `if !EvalPermission(r, role) {`, which the regex dropped only because its lazy capture
 * swallowed the call's closing parenthesis (the callee and deny branch still verify in full).
 * Fail closed: an unparsed / ambiguous hop, an `Opaque` subtree naming the parameter, a parse-error region, a comment or
 * string spelling the check, and every non-dominating, rebinding, splat or inverted use never verify.
 */
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { after, before, describe, it } from 'node:test'

import { bareName, languageOf } from '../src/server/discovery/audit/cam-guard-param-bound.ts'
import {
  fileStmts,
  type ParamFlow,
  type ResolvedCallable,
  scopesOf,
  verifyParamBound,
} from '../src/server/discovery/audit/cam-guard-param-bound-ir.ts'
import {
  openPolicySyntaxPhase,
  type PolicySyntaxPhase,
  syntaxFileOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import type { ParsedSyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'

const FILES: Readonly<Record<string, readonly string[]>> = {
  'app/guards.py': [
    'RANK = {"viewer": 1, "admin": 3}',
    '',
    '',
    'def eq_check(user, role):',
    '    return user.role == role',
    '',
    '',
    'def ne_assert(user, role):',
    '    if user.role != role:',
    '        raise PermissionDenied()',
    '',
    '',
    'def rank_floor(user, minimum):',
    '    if RANK[user["role"]] < RANK[minimum]:',
    '        raise PermissionDenied()',
    '',
    '',
    'def rank_get(user, minimum):',
    '    return RANK.get(user.role, 0) >= RANK.get(minimum, 0)',
    '',
    '',
    'def loose_floor(user, minimum):',
    '    if RANK[user["role"]] <= RANK[minimum]:',
    '        raise PermissionDenied()',
    '',
    '',
    'def forward_assert(user, role):',
    '    ne_assert(user, role)',
    '',
    '',
    'def forward_negated(user, role):',
    '    if not eq_check(user, role):',
    '        raise PermissionDenied()',
    '',
    '',
    'def forward_return(user, role):',
    '    return eq_check(user, role)',
    '',
    '',
    'def factory(role):',
    '    def dep(user):',
    '        ne_assert(user, role)',
    '        return user',
    '    return dep',
    '',
    '',
    'def inverted(user, role):',
    '    if user.role == role:',
    '        raise PermissionDenied()',
    '',
    '',
    'def constant_compare(user, role):',
    '    if role != "admin":',
    '        raise PermissionDenied()',
    '',
    '',
    'def elif_arm(user, role, flag):',
    '    if flag:',
    '        log(flag)',
    '    elif user.role != role:',
    '        raise PermissionDenied()',
    '',
    '',
    'def looped(user, role):',
    '    for _ in range(1):',
    '        if user.role != role:',
    '            raise PermissionDenied()',
    '',
    '',
    'def tried(user, role):',
    '    try:',
    '        if user.role != role:',
    '            raise PermissionDenied()',
    '    except ValueError:',
    '        log(user)',
    '',
    '',
    'def reassigned(user, role):',
    '    role = "viewer"',
    '    if user.role != role:',
    '        raise PermissionDenied()',
    '',
    '',
    'def in_comment(user, role):',
    '    # if user.role != role: raise PermissionDenied()',
    '    log("user.role != role")',
    '    return True',
    '',
    '',
    'def message_read(user, role):',
    '    if user.role != role:',
    '        raise PermissionDenied(f"{role} required")',
    '',
    '',
    'def opaque_read(user, role):',
    '    if user.role != role:',
    '        raise PermissionDenied()',
    '    return [r for r in role]',
    '',
    '',
    'def bypassed(user, role, preview):',
    '    if preview:',
    '        return',
    '    if user.role != role:',
    '        raise PermissionDenied()',
    '',
    '',
    'def no_deny(user, role):',
    '    if user.role != role:',
    '        log("below")',
    '',
    '',
    'def splat(user, *roles):',
    '    if user.role != roles:',
    '        raise PermissionDenied()',
    '',
    '',
    'def cyclic(user, role):',
    '    cyclic(user, role)',
    '',
    '',
    'def or_owner(user, role):',
    '    return user.is_owner or user.role == role',
    '',
    '',
    'class Policy:',
    '    def permits(self, user, role):',
    '        return user.role == role',
    '',
    '    @staticmethod',
    '    def static_permits(user, role):',
    '        return user.role == role',
    '',
  ],
  'app/broken.py': [
    'def broken(user, role):',
    '    if user.role != role:',
    '        raise PermissionDenied(',
    '    return ))) role',
    '',
  ],
  'internal/auth/perm.go': [
    'package auth',
    '',
    'func EvalPermission(r *http.Request, role string) bool {',
    '\treturn RoleOf(r) == role',
    '}',
    '',
    'func RequireRole(role string) func(http.Handler) http.Handler {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tif UserFrom(r).Role != role {',
    '\t\t\t\thttp.Error(w, "forbidden", 403)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
    '',
    'func Gate(w http.ResponseWriter, r *http.Request, role string) {',
    '\tif !EvalPermission(r, role) {',
    '\t\thttp.Error(w, "forbidden", 403)',
    '\t}',
    '}',
    '',
    'func Shadowed(role string) func(string) bool {',
    '\treturn func(role string) bool {',
    '\t\treturn Current() == role',
    '\t}',
    '}',
    '',
    'func AnyOf(r *http.Request, roles ...string) bool {',
    '\treturn RoleOf(r) == roles',
    '}',
    '',
    'func Inverted(r *http.Request, role string) bool {',
    '\treturn RoleOf(r) != role',
    '}',
    '',
  ],
  'app/gate.rb': [
    'class Gate',
    '  def admin_only(user, role)',
    '    raise Forbidden unless user.role == role',
    '  end',
    '',
    '  def role?(user, role)',
    '    user.role == role',
    '  end',
    '',
    '  def inverted(user, role)',
    '    raise Forbidden if user.role == role',
    '  end',
    'end',
    '',
  ],
  'app/gate.php': [
    '<?php',
    'function require_role($user, $role) {',
    '    if ($user->role !== $role) {',
    '        abort(403);',
    '    }',
    '}',
    '',
    'function has_role($user, $role) {',
    '    return $user->role === $role;',
    '}',
    '',
  ],
}

type Verdict = 'rejected' | `asserts@${number}` | `predicate@${number}`
/** One call site: callee, bound argument position, member call; the IR verdict and the deleted regex scanner's. */
const CASES: Readonly<
  Record<string, readonly [string, string, number, boolean, Verdict, Verdict]>
> = {
  eq_predicate: ['app/guards.py', 'eq_check', 1, false, 'predicate@5', 'predicate@5'],
  ne_assert: ['app/guards.py', 'ne_assert', 1, false, 'asserts@9', 'asserts@9'],
  rank_floor: ['app/guards.py', 'rank_floor', 1, false, 'asserts@14', 'asserts@14'],
  rank_get_predicate: ['app/guards.py', 'rank_get', 1, false, 'predicate@19', 'predicate@19'],
  non_floor_rank: ['app/guards.py', 'loose_floor', 1, false, 'rejected', 'rejected'],
  forwarded_assert: ['app/guards.py', 'forward_assert', 1, false, 'asserts@28', 'asserts@28'],
  forwarded_negated: ['app/guards.py', 'forward_negated', 1, false, 'asserts@32', 'asserts@32'],
  forwarded_return: ['app/guards.py', 'forward_return', 1, false, 'predicate@37', 'predicate@37'],
  closure_factory: ['app/guards.py', 'factory', 0, false, 'asserts@42', 'asserts@42'],
  inverted: ['app/guards.py', 'inverted', 1, false, 'rejected', 'rejected'],
  constant_compare: ['app/guards.py', 'constant_compare', 1, false, 'rejected', 'rejected'],
  elif_arm: ['app/guards.py', 'elif_arm', 1, false, 'rejected', 'rejected'],
  loop_body: ['app/guards.py', 'looped', 1, false, 'rejected', 'rejected'],
  try_body: ['app/guards.py', 'tried', 1, false, 'rejected', 'rejected'],
  reassigned: ['app/guards.py', 'reassigned', 1, false, 'rejected', 'rejected'],
  comment_and_string_only: ['app/guards.py', 'in_comment', 1, false, 'rejected', 'rejected'],
  message_interpolation: ['app/guards.py', 'message_read', 1, false, 'asserts@91', 'asserts@91'],
  opaque_read: ['app/guards.py', 'opaque_read', 1, false, 'rejected', 'rejected'],
  bypassed_before: ['app/guards.py', 'bypassed', 1, false, 'rejected', 'rejected'],
  no_deny_exit: ['app/guards.py', 'no_deny', 1, false, 'rejected', 'rejected'],
  splat_param: ['app/guards.py', 'splat', 1, false, 'rejected', 'rejected'],
  cyclic_hop: ['app/guards.py', 'cyclic', 1, false, 'rejected', 'rejected'],
  owner_or_role: ['app/guards.py', 'or_owner', 1, false, 'rejected', 'rejected'],
  method_member_call: ['app/guards.py', 'permits', 1, true, 'predicate@128', 'predicate@128'],
  method_bare_call: ['app/guards.py', 'permits', 1, false, 'rejected', 'rejected'],
  static_method: ['app/guards.py', 'static_permits', 1, true, 'rejected', 'rejected'],
  parse_error_region: ['app/broken.py', 'broken', 1, false, 'rejected', 'rejected'],
  go_predicate: ['internal/auth/perm.go', 'EvalPermission', 1, false, 'predicate@4', 'predicate@4'],
  go_returned_closure: [
    'internal/auth/perm.go',
    'RequireRole',
    0,
    false,
    'asserts@10',
    'asserts@10',
  ],
  go_negated_hop: ['internal/auth/perm.go', 'Gate', 2, false, 'asserts@20', 'rejected'],
  go_shadowed: ['internal/auth/perm.go', 'Shadowed', 0, false, 'rejected', 'rejected'],
  go_variadic: ['internal/auth/perm.go', 'AnyOf', 1, false, 'rejected', 'rejected'],
  go_inverted: ['internal/auth/perm.go', 'Inverted', 1, false, 'rejected', 'rejected'],
  ruby_unless_modifier: ['app/gate.rb', 'admin_only', 1, false, 'asserts@3', 'asserts@3'],
  ruby_implicit_return: ['app/gate.rb', 'role', 1, false, 'predicate@7', 'predicate@7'],
  ruby_inverted: ['app/gate.rb', 'inverted', 1, false, 'rejected', 'rejected'],
  php_assert: ['app/gate.php', 'require_role', 1, false, 'asserts@3', 'asserts@3'],
  php_predicate: ['app/gate.php', 'has_role', 1, false, 'predicate@9', 'predicate@9'],
}
/** The one credit the IR adds over the regex (see the module doc). */
const IR_ONLY_CREDITS: ReadonlySet<string> = new Set(['go_negated_hop'])

let phase: PolicySyntaxPhase | undefined
const parsed = new Map<string, ParsedSyntaxFile>()
before(() => {
  phase = openPolicySyntaxPhase(tmpdir(), Date.now() + 30_000)
  for (const [rel, lines] of Object.entries(FILES)) {
    const sf = syntaxFileOf(phase.source, rel, lines.join('\n'))
    assert.equal(sf.kind, 'parsed', rel)
    if (sf.kind === 'parsed') parsed.set(rel, sf)
  }
})
after(() => phase?.close())

const callables = (language: string): ResolvedCallable[] =>
  [...parsed].flatMap(([file, sf]) =>
    languageOf(file) === language
      ? scopesOf(fileStmts(sf)).fns.map(fn => ({
          file,
          line: fn.nameSpan.startLine,
          lines: FILES[file]!,
          fn,
          sf,
        }))
      : [],
  )
/** The fixture repo's unique callable of one language (`undefined`: ambiguous), as the linkage resolver answers. */
const flowOf = (language: string): ParamFlow => ({
  lookup: name => {
    const ds = callables(language).filter(c => bareName(c.fn.name) === name)
    return ds.length > 1 ? undefined : (ds[0] ?? null)
  },
  active: new Set(),
})
const verdictOf = (v: ReturnType<typeof verifyParamBound>): Verdict =>
  v.kind === 'verified' ? `${v.form}@${v.line}` : 'rejected'

function verifyCase(
  file: string,
  name: string,
  argIndex: number,
  memberCall: boolean,
  flow?: ParamFlow,
) {
  const language = languageOf(file)!
  const target = callables(language).find(c => c.file === file && bareName(c.fn.name) === name)
  assert.ok(target, `${file}:${name}`)
  const call = { argIndex, role: 'admin' }
  return verifyParamBound(target, call, language, memberCall, flow ?? flowOf(language))
}

describe('parameter-bound role checks bind through the polyglot syntax IR', () => {
  it('matches the pinned regex verdicts case by case (credit side IR <= regex)', () => {
    for (const [id, [file, name, argIndex, memberCall, ir, regex]] of Object.entries(CASES)) {
      assert.equal(verdictOf(verifyCase(file, name, argIndex, memberCall)), ir, id)
      const credited = ir !== 'rejected'
      if (credited && regex === 'rejected')
        assert.ok(IR_ONLY_CREDITS.has(id), `${id}: IR-only credit`)
      else if (!IR_ONLY_CREDITS.has(id)) assert.equal(ir, regex, `${id}: parity`)
    }
  })

  it('fails closed when a forwarding hop has no parsed, unique in-repo callee', () => {
    for (const answer of [undefined, null]) {
      const flow: ParamFlow = { lookup: () => answer, active: new Set() }
      for (const name of ['forward_assert', 'forward_negated', 'forward_return'])
        assert.equal(verdictOf(verifyCase('app/guards.py', name, 1, false, flow)), 'rejected', name)
    }
  })

  it('never binds a negative argument position or a position past the parameter list', () => {
    assert.equal(verdictOf(verifyCase('app/guards.py', 'eq_check', -1, false)), 'rejected')
    assert.equal(verdictOf(verifyCase('app/guards.py', 'eq_check', 2, false)), 'rejected')
    assert.equal(verdictOf(verifyCase('app/guards.py', 'eq_check', 0, false)), 'rejected')
  })
})
