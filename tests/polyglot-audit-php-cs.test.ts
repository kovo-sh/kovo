/**
 * PHP structural guards and C# attributes read from the polyglot syntax IR (hermetic, <5s), driven through the public
 * seams only (`verifyCamGuardAnchor`, `extractPolicyModel`):
 *   - PHP: an `elseif` chain on one request parameter binds each arm to its own value (0-FP: never a sibling value);
 *     a `switch` with `break`s before a guard no longer blocks its dominance (break leaves only the switch); a deny
 *     callee resolves by IR call form (a free `deny()` never binds a same-named class method: fail closed); a guard
 *     inside a `switch` the lowering keeps `Opaque` (non-empty fallthrough) never verifies.
 *   - C#: `[return: X]` targets (alone or leading a mixed group) never decorate the action while a target-less group
 *     does; comments trailing a body statement never count as a guard; `AddPolicy` registered in top-level statements
 *     binds `[Authorize(Policy)]`; a custom `AuthorizeAttribute` subclass resolves its constructor's `Roles`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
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
  const anchorOf = (marker: string): string => {
    for (const [rel, lines] of Object.entries(files)) {
      const at = lines.findIndex(l => l.includes(`@${marker}`))
      if (at >= 0) return `${rel}:${at + 1}`
    }
    throw new Error(`no fixture marker ${marker}`)
  }
  return {
    verify: (marker: string, operationKey: string) =>
      verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey, scope: 'target' }),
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

const PHP_HEAD = ['<?php', "require_once(__DIR__ . '/../system/common.php');"]
const PHP_GUARD = 'if (!$gCurrentUser->isAdministrator()) {'

describe('PHP structural guards on the syntax IR', () => {
  const fx = fixture({
    'system/common.php': [
      '<?php',
      'session_start();',
      "$gCurrentSession = $_SESSION['gCurrentSession'];",
      "$gCurrentUser = new User($gCurrentSession->getValue('ses_usr_id'));",
      '$gMessage = new Message();',
    ],
    'system/Message.php': [
      '<?php',
      'class Message',
      '{',
      '    public function deny()',
      '    {',
      '        exit();',
      '    }',
      '}',
    ],
    'modules/chain.php': [
      ...PHP_HEAD,
      "if ($_GET['mode'] === 'view') {",
      '    renderView();',
      "} elseif ($_GET['mode'] === 'delete') {",
      `    ${PHP_GUARD} // @elseif-arm-guard`,
      '        exit;',
      '    }',
      '    deleteAll();',
      '}',
    ],
    'modules/after-switch.php': [
      ...PHP_HEAD,
      "switch ($_GET['tab']) {",
      "    case 'a':",
      '        renderA();',
      '        break;',
      "    case 'b':",
      '        renderB();',
      '        break;',
      '}',
      `${PHP_GUARD} // @after-switch-guard`,
      '    exit;',
      '}',
      'deleteAll();',
    ],
    'modules/callee-form.php': [
      ...PHP_HEAD,
      `${PHP_GUARD} // @method-callee`,
      '    $gMessage->deny();',
      '}',
      `${PHP_GUARD} // @free-callee`,
      '    deny();',
      '}',
      'deleteAll();',
    ],
    'modules/fallthrough.php': [
      ...PHP_HEAD,
      "switch ($_GET['mode']) {",
      "    case 'delete':",
      `        ${PHP_GUARD} // @opaque-switch-guard`,
      '            exit;',
      '        }',
      '        deleteAll();',
      "    case 'save':",
      '        saveAll();',
      '}',
    ],
  })

  it('an `elseif` dispatch arm binds its own parameter value, never its sibling value (0-FP)', () => {
    const v = fx.verify('elseif-arm-guard', 'POST /modules/chain.php?mode=delete')
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
    for (const key of ['POST /modules/chain.php?mode=view', 'POST /modules/chain.php'])
      assert.deepEqual(fx.verify('elseif-arm-guard', key), {
        verified: false,
        reason: 'operation_unbound',
      })
  })

  it('`break` inside a preceding switch leaves only the switch: the later guard still dominates', () => {
    const v = fx.verify('after-switch-guard', 'POST /modules/after-switch.php')
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
  })

  it('a deny callee resolves by call form: `$o->deny()` binds the method, a free `deny()` never does', () => {
    const v = fx.verify('method-callee', 'POST /modules/callee-form.php')
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
    assert.deepEqual(fx.verify('free-callee', 'POST /modules/callee-form.php'), {
      verified: false,
      reason: 'vacuous_guard',
    })
  })

  it('a guard inside a fallthrough `switch` the lowering keeps Opaque never verifies (fail closed)', () => {
    const v = fx.verify('opaque-switch-guard', 'POST /modules/fallthrough.php?mode=delete')
    assert.equal(v.verified, false, JSON.stringify(v))
  })
})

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
