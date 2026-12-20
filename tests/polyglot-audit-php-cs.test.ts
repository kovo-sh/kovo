/**
 * C# attributes read from the polyglot syntax IR (hermetic, <5s), driven through the public `extractPolicyModel` seam:
 * `[return: X]` targets (alone or leading a mixed group) never decorate the action while a target-less group does;
 * comments trailing a body statement never count as a guard; `AddPolicy` registered in top-level statements binds
 * `[Authorize(Policy)]`; a custom `AuthorizeAttribute` subclass resolves its constructor's `Roles`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'

type Files = Readonly<Record<string, readonly string[]>>
const PRIVILEGED = new Set(['owner', 'admin', 'superadmin'])
const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function fixture(files: Files) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-php-cs-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  let model: PolicyModel | undefined
  const modelOf = (): PolicyModel => (model ??= extractPolicyModel({ repoRoot: root, env: {} }))
  return {
    roles(file: string, symbol: string): string[] {
      const rs = modelOf().rules.filter(r => r.file === file && r.enclosingSymbol === symbol)
      return [...new Set(rs.map(r => r.role).filter(r => PRIVILEGED.has(r)))].sort()
    },
    premises(file: string): string[] {
      return modelOf()
        .rolePremises.filter(p => p.kind === 'whitebox_guard_premise' && p.file === file)
        .map(p => `${p.operationHint.replace(/(?<=.)\/$/, '')} [${p.requiredRoles.join('|')}]`)
        .sort()
    },
  }
}

const CS_CTRL = 'Controllers/ReportsController.cs'
const action = (attrs: readonly string[], sig: string, body: readonly string[]): string[] => [
  ...attrs.map(a => `        ${a}`),
  `        public IActionResult ${sig}`,
  '        {',
  ...body.map(b => `            ${b}`),
  '        }',
  '',
]

describe('C# attributes on the syntax IR', () => {
  const fx = fixture({
    'Program.cs': [
      'var builder = WebApplication.CreateBuilder(args);',
      'builder.Services.AddAuthorization(o =>',
      '{',
      '    o.AddPolicy("Reports.Manage", p => p.RequireRole("Admin"));',
      '});',
      'var app = builder.Build();',
      'app.Run();',
    ],
    'Auth/AdminOnlyAttribute.cs': [
      'namespace App.Auth',
      '{',
      '    public class AdminOnlyAttribute : AuthorizeAttribute',
      '    {',
      '        public AdminOnlyAttribute() { Roles = "Admin"; }',
      '    }',
      '}',
    ],
    [CS_CTRL]: [
      'namespace App.Controllers',
      '{',
      '    [ApiController]',
      '    [Route("api/reports")]',
      '    public class ReportsController : ControllerBase',
      '    {',
      ...action(['[HttpGet("{id}"), Authorize(Roles = "Admin")]'], 'Show(int id)', [
        'return Ok();',
      ]),
      ...action(
        ['[HttpPost("{id}/publish")]', '[return: NotNull, Authorize(Roles = "Admin")]'],
        'Publish(int id)',
        ['return Ok();'],
      ),
      ...action(['[HttpPost("{id}/archive")]'], 'Archive(int id)', [
        'Audit(id); // if (!User.IsInRole("Admin")) return Forbid();',
        'return Ok();',
      ]),
      ...action(['[HttpPut("{id}")]', '[Authorize(Policy = "Reports.Manage")]'], 'Update(int id)', [
        'return Ok();',
      ]),
      ...action(['[HttpDelete("{id}")]', '[AdminOnly]'], 'Delete(int id)', ['return Ok();']),
      '    }',
      '}',
    ],
  })

  it('a target-less attribute group decorates the action; a mixed `[return: ...]` group never does', () => {
    assert.deepEqual(fx.roles(CS_CTRL, 'Show'), ['admin'])
    assert.ok(fx.premises(CS_CTRL).includes('GET /api/reports/:id [admin]'))
    assert.deepEqual(fx.roles(CS_CTRL, 'Publish'), [])
    assert.ok(!fx.premises(CS_CTRL).some(p => p.includes('/publish ')))
  })

  it('a comment trailing a body statement is never a body guard', () => {
    assert.deepEqual(fx.roles(CS_CTRL, 'Archive'), [])
    assert.ok(!fx.premises(CS_CTRL).some(p => p.includes('/archive ')))
  })

  it('`AddPolicy` in top-level statements binds `[Authorize(Policy)]`; a custom attribute resolves its own Roles', () => {
    const premises = fx.premises(CS_CTRL)
    assert.ok(premises.includes('PUT /api/reports/:id [admin]'), JSON.stringify(premises))
    assert.ok(premises.includes('DELETE /api/reports/:id [admin]'), JSON.stringify(premises))
  })
})
