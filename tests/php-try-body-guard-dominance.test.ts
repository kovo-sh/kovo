/**
 * PHP `try` body guard dominance (hermetic, <5s): a principal guard inside `try { ... }` dominates the code after the
 * `try` only when EVERY `catch` of every enclosing `try` exits (`exit` / `die` / `throw` / `return`, or an
 * unconditional call resolving to an always-exiting in-repo body). A swallowing or `return true` catch resumes past
 * the `try` with the guard skipped (0-FP pins: never dominating), and a catch's call exit joins the guard's deny so
 * the host resolves it (a status-code-only catch has no in-repo exiting body: never verifies). A non-exiting else-arm
 * redirect guard never treats the end of a `try` body as the end of its scope: control resumes past the `try`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  phpGuardAtLine,
  phpStructureOf,
  type PhpPrincipalGuard,
} from '../src/server/discovery/audit/php-structural-guards.ts'

/** The structural guard on the line marked `// @guard` of a PHP snippet. */
function guardOf(lines: readonly string[]): PhpPrincipalGuard {
  const line = lines.findIndex(l => l.includes('// @guard')) + 1
  assert.ok(line > 0, 'snippet marks its guard')
  const g = phpGuardAtLine(phpStructureOf(['<?php', ...lines].join('\n')), line + 1)
  assert.ok(g, 'guard parsed')
  return g
}

const tryGuard = (...catches: string[]): PhpPrincipalGuard =>
  guardOf([
    'try {',
    '    loadSettings();',
    '    if (!isAdmin()) { // @guard',
    "        throw new Exception('denied');",
    '    }',
    ...catches.map(c => `} ${c}`),
    '}',
    'protectedAction();',
  ])

describe('PHP try-body guard dominance', () => {
  it('(a) a guard in `try` whose sole catch exits dominates the code after the `try`', () => {
    const g = tryGuard('catch (Exception $e) {\n    exit;')
    assert.equal(g.dominates, true)
    assert.deepEqual(g.deny, { kind: 'native' })
  })

  it('(b) FP pin: a swallowing catch resumes past the `try`, so the guard never dominates', () => {
    assert.equal(tryGuard('catch (Exception $e) {\n    /* swallow */').dominates, false)
    assert.equal(tryGuard('catch (Exception $e) {\n    logError($e);').dominates, true) // call: host resolves
    assert.equal(tryGuard("catch (Exception $e) {\n    $x = 'ignored';").dominates, false)
  })

  it('(c) FP pin: multi-catch where one catch falls through never dominates', () => {
    const g = tryGuard(
      'catch (DomainException $e) {\n    die();',
      'catch (Exception $e) {\n    $failed = true;',
    )
    assert.equal(g.dominates, false)
    assert.equal(
      tryGuard('catch (DomainException $e) {\n    die();', 'catch (Throwable $e) {\n    return;')
        .dominates,
      true,
    )
  })

  it('FP pins: `return true`, nested swallowing, and catch-body guards never dominate', () => {
    assert.equal(tryGuard('catch (Exception $e) {\n    return true;').dominates, false)
    const nested = guardOf([
      'try {',
      '    try {',
      '        if (!isAdmin()) { // @guard',
      "            throw new Exception('denied');",
      '        }',
      '    } catch (DomainException $e) {',
      '        exit;',
      '    }',
      '} catch (Exception $e) {',
      '}',
      'protectedAction();',
    ])
    assert.equal(nested.dominates, false)
    const inCatch = guardOf([
      'try {',
      '    loadSettings();',
      '} catch (Exception $e) {',
      '    if (!isAdmin()) { // @guard',
      '        exit;',
      '    }',
      '}',
    ])
    assert.equal(inCatch.dominates, false)
  })

  it('`try` / `finally` with no catch propagates the throw, so the guard dominates', () => {
    assert.equal(tryGuard('finally {\n    cleanup();').dominates, true)
  })

  it('joins catch call exits into the deny; disjoint call exits leave no deny', () => {
    assert.deepEqual(tryGuard('catch (Exception $e) {\n    $msg->show($e->getMessage());').deny, {
      kind: 'calls',
      callees: ['show'],
    })
    const disjoint = guardOf([
      'try {',
      '    if (!isAdmin()) { // @guard',
      '        denyAccess();',
      '    }',
      '} catch (Exception $e) {',
      '    $msg->show($e->getMessage());',
      '}',
    ])
    assert.deepEqual(disjoint.deny, { kind: 'none' })
  })
})

const FILES: Readonly<Record<string, readonly string[]>> = {
  'system/common.php': [
    '<?php',
    'session_start();',
    "$gCurrentUser = $_SESSION['gCurrentUser'];",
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
  'modules/settings.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    'try {',
    '    if (!$gCurrentUser->isAdministrator()) { // @try-show-guard',
    "        throw new Exception('SYS_NO_RIGHTS');",
    '    }',
    '    saveSettings();',
    '} catch (Throwable $e) {',
    '    $gMessage->show($e->getMessage());',
    '}',
  ],
  'modules/status.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    'try {',
    '    if (!$gCurrentUser->isAdministrator()) { // @try-status-guard',
    "        throw new Exception('SYS_NO_RIGHTS');",
    '    }',
    '} catch (Throwable $e) {',
    '    http_response_code(403);',
    '}',
    'saveSettings();',
  ],
  'modules/swallow.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    'try {',
    '    if (!$gCurrentUser->isAdministrator()) { // @try-swallow-guard',
    "        throw new Exception('SYS_NO_RIGHTS');",
    '    }',
    '} catch (Throwable $e) {',
    '    $error = $e->getMessage();',
    '}',
    'saveSettings();',
  ],
  'modules/else-try.php': [
    '<?php',
    "require_once(__DIR__ . '/../system/common.php');",
    'try {',
    '    if (!$gCurrentUser->isAdministrator()) { // @else-try-guard',
    "        header('Location: login.php');",
    '    } else {',
    '        renderForm();',
    '    }',
    '} catch (Exception $e) {',
    '    exit;',
    '}',
    'saveSettings();',
  ],
}

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'php-try-guard-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

describe('PHP try-body guard host verification', () => {
  const root = repo()
  const verify = (rel: string, marker: string) =>
    verifyCamGuardAnchor(root, {
      anchor: `${rel}:${FILES[rel]!.findIndex(l => l.includes(`// ${marker}`)) + 1}`,
      operationKey: `POST /${rel}`,
    })

  it('verifies a `try` guard whose catch exits through an in-repo always-exiting call', () => {
    const v = verify('modules/settings.php', '@try-show-guard')
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
  })

  it('FP pin: a `try` guard whose catch only sets a status code (no in-repo exiting body) never verifies', () => {
    assert.deepEqual(verify('modules/status.php', '@try-status-guard'), {
      verified: false,
      reason: 'vacuous_guard',
    })
  })

  it('FP pin: an else-arm redirect guard in a `try` body never verifies past the `try`', () => {
    // A redirect does not stop PHP: control leaves the `try` body and runs `saveSettings()` for the denied principal.
    assert.deepEqual(verify('modules/else-try.php', '@else-try-guard'), {
      verified: false,
      reason: 'vacuous_guard',
    })
  })

  it('FP pin: a `try` guard whose catch swallows never verifies', () => {
    assert.deepEqual(verify('modules/swallow.php', '@try-swallow-guard'), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
  })
})
