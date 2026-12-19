/**
 * C# attribute grammar read from the polyglot syntax IR, never source-text regexes: `[Http*]` / `[Route]` templates
 * (`[controller]` / `[action]` tokens, `{param}` forms, rooted `~/` and `/` templates), `Forbid()` / `Challenge()` deny
 * calls found by IR call traversal (nested lambdas count; comments and string literals never do), `[TypeFilter]`
 * operands resolved from the `typeof` IR node, whitespace-insensitive policy keys, and `[return: X]` target groups.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'

const modelOf = (files: Readonly<Record<string, string>>): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({ rel, ext: '.cs', text })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })

const controller = (name: string, classAttrs: readonly string[], body: readonly string[]): string =>
  [
    'using Microsoft.AspNetCore.Mvc;',
    'namespace App.Controllers',
    '{',
    ...classAttrs.map(a => `    ${a}`),
    `    public class ${name} : ControllerBase`,
    '    {',
    ...body,
    '    }',
    '}',
  ].join('\n')

const action = (attrs: readonly string[], sig: string, stmts: readonly string[] = []): string[] => [
  ...attrs.map(a => `        ${a}`),
  `        public IActionResult ${sig}`,
  '        {',
  ...stmts.map(s => `            ${s}`),
  '            return Ok();',
  '        }',
]

test('route hints: verbs, [controller]/[action] tokens (any case), parameter forms and rooted templates', () => {
  const m = modelOf({
    'Controllers/FilesController.cs': controller(
      'FilesController',
      ['[Route("api/[Controller]/[action]")]'],
      [
        ...action(['[HttpGet("{id:int?}")]'], 'Show(int id)'),
        ...action(['[HttpPatch("{*path}")]'], 'Touch(string path)'),
        ...action(['[HttpOptions("{**slug}/{v=1}")]'], 'Probe(string slug)'),
        ...action(['[HttpHead("~/health/{key}")]'], 'Health(string key)'),
        ...action(['[HttpPut("/abs/[action]")]'], 'Absolute()'),
        ...action(['[Route("raw/{1x}")]'], 'Raw()'),
      ],
    ),
  })
  const ops = new Set(m.unguardedOperations ?? [])
  for (const op of [
    'GET /api/Files/Show/:id',
    'PATCH /api/Files/Touch/:path',
    'OPTIONS /api/Files/Probe/:slug/:v',
    'HEAD /health/:key',
    'PUT /abs/Absolute',
  ])
    assert.ok(ops.has(op), `${op} in ${JSON.stringify([...ops])}`)
  // A brace group that is not a parameter (`{1x}`) stays verbatim; `[Route]` alone binds every method.
  assert.ok(
    [...ops].some(op => op.includes('/raw/{1x}')),
    JSON.stringify([...ops]),
  )
})

const membersWith = (stmts: readonly string[]): PolicyModel =>
  modelOf({
    'Controllers/MembersController.cs': controller(
      'MembersController',
      ['[Route("api/[controller]")]'],
      [
        ...action(['[Authorize(Roles = "Admin")]', '[HttpDelete("{id}")]'], 'DeleteTeam(int id)'),
        ...action(['[Authorize(Roles = "Admin")]', '[HttpPut("{id}/role")]'], 'ChangeRole(int id)'),
        ...action(
          ['[HttpDelete("{id}/members/{userId}")]'],
          'RemoveMember(int id, int userId)',
          stmts,
        ),
      ],
    ),
  })
const isLead = (m: PolicyModel): boolean =>
  m.missingGuardLeads.some(l => l.enclosingSymbol === 'RemoveMember')

test('deny calls come from IR call nodes: nested lambda Forbid()/Challenge() count, text mentions never do', () => {
  assert.equal(isLead(membersWith([])), true)
  assert.equal(
    isLead(
      membersWith(['Func<IActionResult> deny = () => Forbid();', 'if (id < 0) return deny();']),
    ),
    false,
  )
  assert.equal(isLead(membersWith(['if (id < 0) { return this.Challenge(); }'])), false)
  // A local whose initializer the lowering drops is read as opaque: naming a deny result fails closed (no lead).
  assert.equal(
    isLead(membersWith(['var r = id < 0 ? Forbid() : null;', 'if (r != null) return r;'])),
    false,
  )
  // A comment or a string literal naming a deny result is not a deny call: the lead survives.
  assert.equal(isLead(membersWith(['// return Forbid();', 'Console.WriteLine("Forbid()");'])), true)
})

test('[TypeFilter(typeof(..))] resolves the in-repo authorization filter from the typeof operand', () => {
  const m = modelOf({
    'Filters/StaffOnlyFilter.cs': [
      'public class StaffOnlyFilter : IAsyncAuthorizationFilter',
      '{',
      '    public Task OnAuthorizationAsync(AuthorizationFilterContext ctx) { return Task.CompletedTask; }',
      '}',
    ].join('\n'),
    'Controllers/ReportsController.cs': controller(
      'ReportsController',
      ['[Route("api/[controller]")]'],
      [
        ...action(
          ['[TypeFilter(typeof(App.Filters.StaffOnlyFilter))]', '[HttpGet("{id}")]'],
          'Get(int id)',
        ),
        ...action(['[HttpGet]'], 'List()'),
      ],
    ),
  })
  const ops = new Set(m.unguardedOperations ?? [])
  assert.equal(ops.has('GET /api/Reports/:id'), false)
  assert.ok(ops.has('GET /api/Reports'))
  assert.ok(
    m.rules.some(r => r.enclosingSymbol === 'Get' && r.guardKind === 'permission_decorator'),
  )
})

test('policy keys ignore whitespace; a [return: ..] attribute group never decorates the action', () => {
  const m = modelOf({
    'Program.cs': [
      'builder.Services.AddAuthorization(o =>',
      '    o.AddPolicy(nameof(Policies.Staff), p => p.RequireRole("Admin")));',
    ].join('\n'),
    'Controllers/OpsController.cs': controller(
      'OpsController',
      ['[Route("api/[controller]")]'],
      [
        ...action(['[Authorize(Policy = nameof( Policies.Staff ))]', '[HttpPost]'], 'Run()'),
        ...action(['[HttpDelete("{id}")]', '[return: Authorize(Roles = "Admin")]'], 'Drop(int id)'),
      ],
    ),
  })
  const premise = m.rolePremises.find(p => p.operationHint === 'POST /api/Ops')
  assert.deepEqual(premise?.requiredRoles.slice(), ['admin'])
  assert.ok(m.unguardedOperations?.includes('DELETE /api/Ops/:id'))
})
