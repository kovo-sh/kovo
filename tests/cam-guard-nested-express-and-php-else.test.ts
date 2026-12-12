/**
 * Guard-anchor verifier structural shapes (hermetic, <5s):
 *   - Express routes registered inside live nested router factories bind their receiver's preceding `.use`
 *     middleware (path-less, or a literal mount prefix covering the route); a `.use` after the route, on another
 *     receiver, inside a conditional block, or under an unrelated prefix never gates, and a dead factory binds nothing.
 *   - PHP `if (!<principal>) { header('Location: ...') } else { <body> }` verifies when the else arm holds the body
 *     and nothing operative follows; the clean negative controls (work after the if/else, no else arm, a non-redirect
 *     consequent, an `elseif` chain, a dispatch `if` arm whose sibling arm leaves while the guarded arm falls out of
 *     the `if`) are `vacuous_guard`.
 *   - A `switch` holding a code-carrying fallthrough arm lowers wholly `Opaque` (the if-chain cannot express it without
 *     duplicating statements), so no guard inside it verifies, the fallthrough arm's nor a breaking sibling arm's
 *     (`no_role_guard_ast`, fail closed).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const PHP_GUARD = 'if (!$gCurrentUser->isAdministrator()) {'
const PHP_HEAD = ['<?php', "require_once(__DIR__ . '/../system/common.php');"]

const FILES: Readonly<Record<string, readonly string[]>> = {
  'src/routes/admin.ts': [
    'function requireAdmin(req: any, res: any, next: () => void) {',
    "  if (req.user.role !== 'admin') return res.status(403).end()",
    '  next()',
    '}',
    'const h = (req: any, res: any) => res.json({})',
    'export function adminRoutes(router: any) {',
    '  router.use(requireAdmin)',
    "  router.delete('/api/users/:id', (req: any, res: any) => res.status(204).end()) // @nested-use",
    '  return router',
    '}',
    'export default function (app: any) {',
    '  const build = () => {',
    '    const r = express.Router()',
    "    r.use('/api/teams', requireAdmin)",
    "    r.post('/api/teams/archive', h) // @nested-prefix",
    "    r.post('/api/public/ping', h) // @unrelated-prefix",
    '    return r',
    '  }',
    '  app.use(build())',
    '}',
    'export function openRoutes(router: any, other: any, flag: boolean) {',
    "  router.post('/api/open/a', h) // @use-after",
    '  router.use(requireAdmin)',
    '  other.use(requireAdmin)',
    "  other.cache.get('/api/open/z', h)",
    '}',
    'export function guardedElsewhere(router: any, other: any, flag: boolean) {',
    '  other.use(requireAdmin)',
    "  router.post('/api/open/c', h) // @other-receiver",
    '  if (flag) {',
    '    router.use(requireAdmin)',
    '  }',
    "  router.post('/api/open/d', h) // @conditional-use",
    '}',
    'function deadFactory(router: any) {',
    '  router.use(requireAdmin)',
    "  router.post('/api/dead', h) // @dead-factory",
    '}',
    '',
  ],
  'system/common.php': [
    '<?php',
    'session_start();',
    "$gCurrentSession = $_SESSION['gCurrentSession'];",
    "$gCurrentUser = new User($gCurrentSession->getValue('ses_usr_id'));",
  ],
  'modules/else.php': [
    ...PHP_HEAD,
    `${PHP_GUARD} // @else-guard`,
    "    header('Location: login.php');",
    '} else {',
    '    deleteAll();',
    '}',
    'function helper()',
    '{',
    '    doThing();',
    '}',
  ],
  'modules/else-tail.php': [
    ...PHP_HEAD,
    `${PHP_GUARD} // @else-tail`,
    "    header('Location: login.php');",
    '} else {',
    '    renderForm();',
    '}',
    'deleteAll();',
  ],
  'modules/no-else.php': [
    ...PHP_HEAD,
    `${PHP_GUARD} // @no-else`,
    "    header('Location: login.php');",
    '}',
    'deleteAll();',
  ],
  'modules/non-redirect.php': [
    ...PHP_HEAD,
    `${PHP_GUARD} // @non-redirect`,
    "    header('X-Frame-Options: DENY');",
    '} else {',
    '    deleteAll();',
    '}',
  ],
  'modules/elseif.php': [
    ...PHP_HEAD,
    `${PHP_GUARD} // @elseif-chain`,
    "    header('Location: login.php');",
    '} elseif (isPreview()) {',
    '    deleteAll();',
    '} else {',
    '    deleteAll();',
    '}',
  ],
  'modules/sibling-arm.php': [
    ...PHP_HEAD,
    "if ($_GET['mode'] === 'delete') {",
    `    ${PHP_GUARD} // @sibling-arm-leave`,
    "        header('Location: login.php');",
    '    } else {',
    '        deleteAll();',
    '    }',
    "} elseif ($_GET['mode'] === 'view') {",
    '    return;',
    '}',
    'deleteAll();',
  ],
  'modules/arm-exit.php': [
    ...PHP_HEAD,
    "if ($_GET['mode'] === 'delete') {",
    `    ${PHP_GUARD} // @arm-own-exit`,
    "        header('Location: login.php');",
    '    } else {',
    '        deleteAll();',
    '    }',
    '    exit;',
    "} elseif ($_GET['mode'] === 'view') {",
    '    return;',
    '}',
    'deleteAll();',
  ],
  'modules/rooms.php': [
    ...PHP_HEAD,
    "switch ($_GET['mode']) {",
    "    case 'delete':",
    `        ${PHP_GUARD} // @switch-helper`,
    '            redirectToLogin();',
    '        } else {',
    '            deleteRoom();',
    '        }',
    '        break;',
    "    case 'other':",
    '        otherRoom();',
    '        break;',
    '}',
    'function redirectToLogin()',
    '{',
    '    header("Location: /login.php");',
    '}',
  ],
  'modules/rooms-fallthrough.php': [
    ...PHP_HEAD,
    "switch ($_GET['mode']) {",
    "    case 'delete':",
    `        ${PHP_GUARD} // @fallthrough-sibling-arm`,
    "            header('Location: login.php');",
    '        } else {',
    '            deleteRoom();',
    '        }',
    '        break;',
    "    case 'save':",
    `        ${PHP_GUARD} // @switch-fallthrough`,
    "            header('Location: login.php');",
    '        } else {',
    '            saveRoom();',
    '        }',
    "    case 'other':",
    '        otherRoom();',
    '}',
  ],
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-guard-nested-else-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const i = lines.findIndex(l => l.includes(`// ${marker}`))
    if (i >= 0) return `${rel}:${i + 1}`
  }
  throw new Error(`marker ${marker}`)
}

describe('guard-anchor nested Express router factories and PHP else-arm guards', () => {
  const root = repo()
  const verify = (marker: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey })

  it('binds `.use` middleware of a live nested router factory to the routes it precedes', () => {
    const direct = verify('@nested-use', 'DELETE /api/users/7')
    assert.equal(direct.verified && direct.requiredRole, 'admin', JSON.stringify(direct))
    assert.equal(direct.verified && direct.symbol, 'router.delete /api/users/:id')
    const prefixed = verify('@nested-prefix', 'POST /api/teams/archive')
    assert.equal(prefixed.verified && prefixed.requiredRole, 'admin', JSON.stringify(prefixed))
  })

  it('never gates through a later, foreign-receiver, conditional or unrelated-prefix `.use`', () => {
    for (const [marker, opKey] of [
      ['@unrelated-prefix', 'POST /api/public/ping'],
      ['@use-after', 'POST /api/open/a'],
      ['@other-receiver', 'POST /api/open/c'],
      ['@conditional-use', 'POST /api/open/d'],
    ] as const)
      assert.deepEqual(
        verify(marker, opKey),
        { verified: false, reason: 'no_role_guard_ast' },
        marker,
      )
  })

  it('a registration inside a dead (unexported, uncalled) factory binds nothing', () => {
    assert.deepEqual(verify('@dead-factory', 'POST /api/dead'), {
      verified: false,
      reason: 'no_exported_handler',
    })
  })

  it('verifies `if (!guard) { header(Location) } else { body }` as the opaque predicate token', () => {
    const v = verify('@else-guard', 'POST /modules/else.php')
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
    const helper = verify('@switch-helper', 'POST /modules/rooms.php?mode=delete')
    assert.equal(helper.verified && helper.requiredRole, 'isadministrator', JSON.stringify(helper))
    const armExit = verify('@arm-own-exit', 'POST /modules/arm-exit.php?mode=delete')
    assert.equal(
      armExit.verified && armExit.requiredRole,
      'isadministrator',
      JSON.stringify(armExit),
    )
  })

  it('clean negative controls: the protected work is not confined to the else arm', () => {
    for (const [marker, opKey] of [
      ['@else-tail', 'POST /modules/else-tail.php'],
      ['@no-else', 'POST /modules/no-else.php'],
      ['@non-redirect', 'POST /modules/non-redirect.php'],
      ['@elseif-chain', 'POST /modules/elseif.php'],
      ['@sibling-arm-leave', 'POST /modules/sibling-arm.php?mode=delete'],
    ] as const)
      assert.deepEqual(verify(marker, opKey), { verified: false, reason: 'vacuous_guard' }, marker)
  })

  it('a `switch` with a code-carrying fallthrough arm lowers Opaque: no guard in it verifies (fail closed)', () => {
    for (const [marker, opKey] of [
      ['@switch-fallthrough', 'POST /modules/rooms-fallthrough.php?mode=save'],
      ['@fallthrough-sibling-arm', 'POST /modules/rooms-fallthrough.php?mode=delete'],
    ] as const)
      assert.deepEqual(
        verify(marker, opKey),
        { verified: false, reason: 'no_role_guard_ast' },
        marker,
      )
  })
})
