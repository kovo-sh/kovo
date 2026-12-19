/**
 * Structural PHP principal guards (hermetic, <5s): a dominating `if (!$cur->isAdministrator()) { <exit> }` on a
 * session-traced receiver is extracted and host-verified with no framework method wordlist (a capability predicate
 * such as `editUsers()` verifies as its opaque member token); entity-ID predicates are `entity_binding_guard`;
 * non-dominating, non-session and non-exiting guards never verify; and a guard inside a request-parameter dispatch
 * branch (`case 'delete':`, `if ($_GET['mode'] === 'delete')`) binds only the operation key selecting that branch
 * (0-FP pin: a `mode=delete` guard never satisfies `mode=save`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

const FILES: Readonly<Record<string, readonly string[]>> = {
  'system/common.php': [
    '<?php',
    'session_start();',
    "$gCurrentSession = $_SESSION['gCurrentSession'];",
    "$userId = $gCurrentSession->getValue('ses_usr_id');",
    '$gCurrentUser = new User($userId);',
    '$gMessage = new Message();',
  ],
  'system/Message.php': [
    '<?php',
    'class Message',
    '{',
    '    public function show($text)',
    '    {',
    '        echo $text;',
    '        exit();',
    '    }',
    '}',
  ],
  'modules/preferences.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    "$getMode = admFuncVariableIsValid($_GET, 'mode', 'string');",
    'if (!$gCurrentUser->isAdministrator()) { // @admin-guard',
    "    $gMessage->show('SYS_NO_RIGHTS');",
    '}',
    'switch ($getMode) {',
    "    case 'save':",
    '        savePrefs();',
    '        break;',
    "    case 'delete':",
    '        if (!$gCurrentUser->editUsers()) { // @delete-guard',
    '            exit;',
    '        }',
    '        deletePrefs();',
    '        break;',
    '}',
  ],
  'modules/groups.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    'function handleGroups()',
    '{',
    '    global $gCurrentUser;',
    '    if (!$gCurrentUser->isAdministrator()) { // @fn-admin-guard',
    '        exit;',
    '    }',
    "    switch ($_GET['mode']) {",
    "        case 'delete':",
    "            if ($gCurrentUser->role !== 'admin') { // @fn-delete-role-guard",
    '                exit;',
    '            }',
    '            deleteGroup();',
    '            break;',
    "        case 'save':",
    '            saveGroup();',
    '            break;',
    '    }',
    '}',
  ],
  'modules/rooms.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    "if ($_GET['mode'] === 'delete') {",
    '    if (!$gCurrentUser->isAdministrator()) { // @if-dispatch-guard',
    "        throw new Exception('denied');",
    '    }',
    '    deleteRoom();',
    '}',
    'saveRoom();',
  ],
  'modules/cookie-mode.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    "if ($_COOKIE['mode'] === 'delete') {",
    '    if (!$gCurrentUser->isAdministrator()) { // @cookie-dispatch-guard',
    '        exit;',
    '    }',
    '    deleteRoom();',
    '}',
  ],
  'modules/status.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    'if (!$gCurrentUser->isAdministrator()) { // @status-403-guard',
    '    http_response_code(403);',
    '}',
    'if (!$gCurrentUser->isAdministrator()) { // @status-octal-guard',
    '    http_response_code(0403);',
    '}',
  ],
  'modules/profile.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    "$getUserId = admFuncVariableIsValid($_GET, 'user_id', 'int');",
    '$user = new User($getUserId);',
    'if (!$gCurrentUser->hasRightEditProfile($user)) { // @entity-guard',
    '    exit;',
    '}',
    '$other = new User(1);',
    'if (!$other->isAdministrator()) { // @foreign-receiver',
    '    exit;',
    '}',
  ],
  'modules/misc.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    'if (!$gCurrentUser->isAdministrator()) { // @no-exit',
    "    logAccess('denied');",
    '}',
    'if (isEnabled()) {',
    '    if (!$gCurrentUser->isAdministrator()) { // @nested-conditional',
    '        exit;',
    '    }',
    '}',
    "if (!$_SESSION['is_admin']) { // @bypassed-after-nested-exit",
    '    die();',
    '}',
  ],
}

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'php-structural-guard-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

const lineOf = (rel: string, marker: string): number => {
  const i = FILES[rel]!.findIndex(l => l.includes(`// ${marker}`))
  assert.ok(i >= 0, `marker ${marker} in ${rel}`)
  return i + 1
}

describe('structural PHP principal guards', () => {
  const root = repo()
  const verify = (rel: string, marker: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor: `${rel}:${lineOf(rel, marker)}`, operationKey })

  it('extracts the dominating session-principal guard with no method wordlist', () => {
    const model = extractPolicyModel({ repoRoot: root, env: {} })
    const line = lineOf('modules/groups.php', '@fn-admin-guard')
    const rule = model.rules.find(r => r.file === 'modules/groups.php' && r.line === line)
    assert.ok(rule, 'isAdministrator() guard extracted')
    assert.equal(rule.role, 'admin')
    assert.equal(rule.language, 'php')
    assert.equal(rule.enclosingSymbol, 'handleGroups')
    const v = verify('modules/groups.php', '@fn-admin-guard', 'GET /modules/groups.php?mode=save')
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
    const entity = lineOf('modules/profile.php', '@entity-guard')
    assert.ok(
      !model.rules.some(
        r =>
          r.file === 'modules/profile.php' &&
          r.line === entity &&
          r.action === 'hasRightEditProfile',
      ),
    )
  })

  it('host-verifies `if (!$gCurrentUser->isAdministrator())` whose consequent exits through an in-repo call', () => {
    const v = verify(
      'modules/preferences.php',
      '@admin-guard',
      'GET /modules/preferences.php?mode=save',
    )
    assert.equal(v.verified, true, JSON.stringify(v))
    assert.equal(v.verified && v.requiredRole, 'isadministrator')
  })

  it('R2 pin: the host-verified role is the opaque member token, never a word-list role guess', () => {
    const at = `modules/preferences.php:${lineOf('modules/preferences.php', '@admin-guard')}`
    const operationKey = 'GET /modules/preferences.php?mode=save'
    const v = verifyCamGuardAnchor(root, { anchor: at, operationKey })
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
    // `isAdministrator` contains `admin`, yet a name confers no vocabulary role on the 0-FP anchor gate.
    assert.deepEqual(
      verifyCamGuardAnchor(root, { anchor: at, operationKey, requiredRole: 'admin' }),
      {
        verified: false,
        reason: 'role_not_guarded',
      },
    )
  })

  it('binds a capability predicate as its opaque member token inside its own dispatch branch', () => {
    const v = verify(
      'modules/preferences.php',
      '@delete-guard',
      'POST /modules/preferences.php?mode=delete',
    )
    assert.equal(v.verified, true, JSON.stringify(v))
    assert.equal(v.verified && v.requiredRole, 'editusers')
  })

  it('0-FP pin: a guard inside `case delete` never satisfies `mode=save` (structural and polyglot guards)', () => {
    const cases = [
      ['modules/preferences.php', '@delete-guard'],
      ['modules/groups.php', '@fn-delete-role-guard'],
    ] as const
    for (const [rel, marker] of cases) {
      assert.equal(
        verify(rel, marker, `POST /${rel}?mode=delete`).verified,
        true,
        `${marker} mode=delete`,
      )
      for (const key of [`POST /${rel}?mode=save`, `POST /${rel}`]) {
        assert.deepEqual(
          verify(rel, marker, key),
          { verified: false, reason: 'operation_unbound' },
          `${marker} ${key}`,
        )
      }
    }
  })

  it('0-FP pin: an `if ($_GET[mode] === delete)` branch guard binds only `mode=delete`', () => {
    assert.equal(
      verify('modules/rooms.php', '@if-dispatch-guard', 'POST /modules/rooms.php?mode=delete')
        .verified,
      true,
    )
    assert.deepEqual(
      verify('modules/rooms.php', '@if-dispatch-guard', 'POST /modules/rooms.php?mode=save'),
      {
        verified: false,
        reason: 'operation_unbound',
      },
    )
  })

  it('0-FP pin: a `$_COOKIE` subject is no request parameter, so its branch binds no operation key', () => {
    assert.deepEqual(
      verify(
        'modules/cookie-mode.php',
        '@cookie-dispatch-guard',
        'POST /modules/cookie-mode.php?mode=delete',
      ),
      { verified: false, reason: 'operation_unbound' },
    )
  })

  it('a deny status is the wire auth-denial code a canonical decimal literal names (`0403` is octal 259)', () => {
    const key = 'GET /modules/status.php'
    const v = verify('modules/status.php', '@status-403-guard', key)
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
    assert.deepEqual(verify('modules/status.php', '@status-octal-guard', key), {
      verified: false,
      reason: 'vacuous_guard',
    })
  })

  it('rejects entity-ID, foreign-receiver, non-exiting and non-dominating guards', () => {
    const key = 'POST /modules/x.php'
    assert.deepEqual(verify('modules/profile.php', '@entity-guard', key), {
      verified: false,
      reason: 'entity_binding_guard',
    })
    assert.deepEqual(verify('modules/profile.php', '@foreign-receiver', key), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
    assert.deepEqual(verify('modules/misc.php', '@no-exit', key), {
      verified: false,
      reason: 'vacuous_guard',
    })
    assert.deepEqual(verify('modules/misc.php', '@nested-conditional', key), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
    assert.deepEqual(verify('modules/misc.php', '@bypassed-after-nested-exit', key), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
  })
})
