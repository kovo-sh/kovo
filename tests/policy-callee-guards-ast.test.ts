/**
 * Policy callee guards read from the TypeScript compiler AST and lexer, not regexes (hermetic, <5s): injected-service
 * calls bind through the AST (a multi-line `this.svc\n.method(..)` chain binds; an optional `m?.(..)` call, a `#private`
 * member and a call spelled in a comment never do), and every polyglot guard / route / import fragment is tokenized,
 * so a keyword, connective, call or decorator spelled inside a string literal or comment never decides a verdict.
 * Each fixed grammar keeps its clean twin (0 FP); only the 3 role / deny vocabulary matchers (semantic-regex debt, not code
 * parsing) stay regexes under the audit-code-regex ratchet (66 -> 3).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import {
  classRoutePrefix,
  decoratorRoutePath,
  deniesOnMatch,
  isOptOutGuard,
  nestGuardShape,
  nonRestrictiveRoleCheck,
  statementCallees,
  stripOptOutGuards,
  stripStrings,
  unanchoredRouteHint,
  UNRESOLVED_ROUTE_PREFIX,
} from '../src/server/discovery/audit/policy-callee-guards.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  AUDIT_REGEX_BASELINE_REL,
  runAuditCodeRegexCheck,
} from '../scripts/check-audit-code-regex.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const FILE = 'src/server/discovery/audit/policy-callee-guards.ts'

function modelOf(files: Readonly<Record<string, string>>): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-callee-ast-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const adminPremises = (m: PolicyModel, op: string): string[][] =>
  m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise' && p.operationHint === op)
    .map(p => [...p.requiredRoles])

const controller = (call: string[]): string =>
  [
    `import { Controller, Delete, Param, Req } from '@nestjs/common'`,
    `import { TeamsService } from './teams.service'`,
    `@Controller('teams')`,
    `export class TeamsController {`,
    `  constructor(private readonly teamsService: TeamsService) {}`,
    `  @Delete(':id')`,
    `  async remove(@Param('id') id: string, @Req() req: Request) {`,
    ...call,
    `  }`,
    `}`,
  ].join('\n')
const TEAMS_SERVICE = [
  `import { Injectable, ForbiddenException } from '@nestjs/common'`,
  `@Injectable()`,
  `export class TeamsService {`,
  `  async removeTeam(user: User, id: string) {`,
  `    if (user.role !== 'admin') throw new ForbiddenException()`,
  `    return this.repo.delete(id)`,
  `  }`,
  `  async archiveTeam(user: User, id: string) {`,
  `    return this.repo.update(id, { archived: true })`,
  `  }`,
  `}`,
].join('\n')
const removeRoute = (call: string[]): string[][] =>
  adminPremises(
    modelOf({
      'src/teams/teams.controller.ts': controller(call),
      'src/teams/teams.service.ts': TEAMS_SERVICE,
    }),
    'DELETE /teams/:id',
  )

describe('injected-service calls from the compiler AST', () => {
  it('a multi-line `this.svc\\n.method(..)` chain binds the service guard (the line regex missed it)', () => {
    assert.deepEqual(
      removeRoute([`    return this.teamsService`, `      .removeTeam(req.user, id)`]),
      [['admin']],
    )
    assert.deepEqual(removeRoute([`    return this.teamsService.removeTeam(req.user, id)`]), [
      ['admin'],
    ])
  })

  it('0 FP: a comment, an optional call or an unguarded method never binds the guard', () => {
    const commented = [
      `    // was: this.teamsService.removeTeam(req.user, id)`,
      `    return this.teamsService.archiveTeam(req.user, id)`,
    ]
    assert.deepEqual(removeRoute(commented), [])
    assert.deepEqual(removeRoute([`    return this.teamsService.archiveTeam(req.user, id)`]), [])
  })
})

describe('statement grammar from tokens', () => {
  it('statement-level callees ignore calls spelled in strings and comments', () => {
    assert.deepEqual(statementCallees(`  await assertTeamAdmin(ctx) // then auditLog(ctx)`), [
      'assertTeamAdmin',
    ])
    assert.deepEqual(statementCallees(`  logLine("call requireOwner(x)")`), ['logLine'])
    assert.deepEqual(statementCallees(`  const team = await this.teams.loadManageableTeam(id)`), [
      'loadManageableTeam',
    ])
    assert.deepEqual(statementCallees(`  if (requireOwner(x)) return`), ['if'])
  })

  it('a connective inside a string literal never splits a role condition (the deny stays a guard)', () => {
    const post = '        raise PermissionDenied'
    assert.equal(
      nonRestrictiveRoleCheck('    if ', `user.role == 'admin'`, ` and note == 'a or b':`, post),
      false,
    )
    assert.equal(
      nonRestrictiveRoleCheck('    if ', `user.role == 'admin'`, ` or request.debug:`, post),
      true,
    )
  })

  it('a bare `return` with a trailing comment is no early data return; `return true` still grants', () => {
    assert.equal(
      nonRestrictiveRoleCheck('  if (', `user.role === 'admin'`, `) return // done`, ''),
      false,
    )
    assert.equal(
      nonRestrictiveRoleCheck(
        '  if (',
        `user.role === 'admin'`,
        `) return true`,
        '  throw new Error()',
      ),
      false,
    )
    assert.equal(
      nonRestrictiveRoleCheck('  if (', `user.role === 'admin'`, `) return true`, '  doWork()'),
      true,
    )
  })

  it('deny statements across languages; a condition opened only inside a comment denies nothing', () => {
    assert.equal(deniesOnMatch('if not ', 'user.is_admin: raise PermissionDenied', ''), true)
    assert.equal(
      deniesOnMatch('\tif ', '!c.HasRole("admin") {', '\t\tc.AbortWithStatus(403)'),
      true,
    )
    assert.equal(
      deniesOnMatch('  if (', `user.role !== 'admin') return res.status(403).end()`, ''),
      true,
    )
    assert.equal(deniesOnMatch('  render(x) // `if (', '!x.admin) throw`', ''), false)
    assert.equal(
      deniesOnMatch('  if (', `user.role !== 'admin') return res.status(200).end()`, ''),
      false,
    )
  })

  it('stripStrings blanks literals and cuts only a real trailing comment', () => {
    assert.equal(stripStrings(`const a = "//not" // real`), 'const a = "" ')
    assert.equal(stripStrings(`url('http://x')`), `url("")`)
  })
})

describe('decorators and guard lists from tokens', () => {
  it('class route prefixes: literals bind, a comment is skipped, non-literals stay unresolved', () => {
    assert.equal(classRoutePrefix(`@Controller(/* v2 */ 'users')`), 'users')
    assert.equal(classRoutePrefix(`@Controller({ path: 'companies', version: '1' })`), 'companies')
    assert.equal(classRoutePrefix(`@RequestMapping(value = "/api/companies")`), '/api/companies')
    assert.equal(classRoutePrefix(`@Controller(['x'])`), 'x')
    assert.equal(classRoutePrefix(`@Controller(['a', 'b'])`), UNRESOLVED_ROUTE_PREFIX)
    assert.equal(classRoutePrefix(`@Controller(API_PREFIX)`), UNRESOLVED_ROUTE_PREFIX)
    assert.equal(classRoutePrefix('@Controller(`${base}/x`)'), UNRESOLVED_ROUTE_PREFIX)
    assert.equal(classRoutePrefix(`@Controller()`), undefined)
    assert.equal(classRoutePrefix(`const s = '@Controller("x")'`), undefined)
  })

  it('method route paths: literal or empty arguments only', () => {
    assert.equal(decoratorRoutePath(`  @Get(':id')`, 'teams'), '/teams/:id')
    assert.equal(decoratorRoutePath(`  @Get(/* legacy */ 'x')`, 'teams'), '/teams/x')
    assert.equal(decoratorRoutePath(`@GetMapping(value = "/users/{id}")`, undefined), '/users/{id}')
    assert.equal(decoratorRoutePath(`@app.get("/items/{item_id}")`, undefined), '/items/{item_id}')
    assert.equal(decoratorRoutePath(`  @Get()`, 'teams'), '/teams')
    assert.equal(decoratorRoutePath(`  @Get(PATH)`, 'teams'), undefined)
    assert.equal(decoratorRoutePath(`  @Get(':id')`, UNRESOLVED_ROUTE_PREFIX), undefined)
  })

  it('route hints with no static segment are unanchored', () => {
    for (const h of ['GET /:a/:b', 'GET /{id}', 'GET /[[...slug]]', 'POST /*', 'GET /<int:id>'])
      assert.equal(unanchoredRouteHint(h), true, h)
    for (const h of ['GET /users/:id', 'get /:a', 'GET /:a?x=1', undefined])
      assert.equal(unanchoredRouteHint(h), false, String(h))
  })

  it('opt-out guards strip by whole word; permission factories route to body resolution', () => {
    assert.equal(stripOptOutGuards('NoPermissionGuard, AuthGuard'), ', AuthGuard')
    assert.equal(isOptOutGuard('PublicEndpointGuard'), true)
    assert.equal(isOptOutGuard('NoGuardian'), false)
    assert.deepEqual(nestGuardShape('XPermissionGuard'), {
      restricts: true,
      adminDefault: false,
      refs: ['XPermissionGuard'],
    })
    assert.deepEqual(nestGuardShape(`XPermissionGuard(Flag.Manage)`), {
      restricts: true,
      adminDefault: false,
      refs: [],
    })
    assert.deepEqual(nestGuardShape('AuthGuard /* XPermissionGuard */'), {
      restricts: false,
      adminDefault: false,
      refs: [],
    })
  })
})

it('policy-callee-guards.ts keeps only its 3 vocabulary regexes under the audit-code-regex ratchet', () => {
  const report = runAuditCodeRegexCheck(REPO_ROOT)
  assert.deepEqual(report.violations, [])
  const baseline = JSON.parse(readFileSync(join(REPO_ROOT, AUDIT_REGEX_BASELINE_REL), 'utf8')) as {
    files: Record<string, number>
  }
  assert.equal(baseline.files[FILE], 3)
})
