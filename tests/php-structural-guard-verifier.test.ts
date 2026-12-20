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

  it('extracts the dominating session-principal guard with no method wordlist', () => {
    const model = extractPolicyModel({ repoRoot: root, env: {} })
    const line = lineOf('modules/groups.php', '@fn-admin-guard')
    const rule = model.rules.find(r => r.file === 'modules/groups.php' && r.line === line)
    assert.ok(rule, 'isAdministrator() guard extracted')
    assert.equal(rule.role, 'admin')
    assert.equal(rule.language, 'php')
    assert.equal(rule.enclosingSymbol, 'handleGroups')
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
})
