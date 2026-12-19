/**
 * PHP `try` body guard dominance (hermetic, <5s), driven through the IR-backed guard-anchor verifier: a principal guard
 * inside `try { ... }` dominates the code after the `try` only when EVERY `catch` of every enclosing `try` exits
 * (`exit` / `die` / `throw` / `return`, or an unconditional call resolving to an always-exiting in-repo body). A
 * swallowing or `return true` catch resumes past the `try` with the guard skipped (0-FP pins: never verifies), and a
 * catch's call exit joins the guard's deny so the host resolves it (a status-code-only catch, an undeclared callee, or
 * disjoint guard / catch callees never verify). A non-exiting else-arm redirect guard never treats the end of a `try`
 * body as the end of its scope: control resumes past the `try`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  verifyCamGuardAnchor,
  type CamGuardAnchorVerification,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

/** `lib/auth.php` declares a session-reading free predicate and always-exiting helpers (the host resolves calls). */
const AUTH_LIB: readonly string[] = [
  '<?php',
  "function isAdmin() { return !empty($_SESSION['admin']); }",
  'function fail($e) { exit(); }',
  'function denyAccess() { exit(); }',
  'class Message { public function show($text) { echo $text; exit(); } }',
  '$msg = new Message();',
]

/** One PHP entrypoint per shape: `try` with the marked guard, then `protectedAction()` after the `try`. */
const tryFile = (...catches: string[]): readonly string[] => [
  '<?php',
  "require_once(__DIR__ . '/../lib/auth.php');",
  'try {',
  '    loadSettings();',
  '    if (!isAdmin()) { // @guard',
  "        throw new Exception('denied');",
  '    }',
  ...catches.map(c => `} ${c}`),
  '}',
  'protectedAction();',
]

const SHAPES: Readonly<Record<string, readonly string[]>> = {
  'shape/exit.php': tryFile('catch (Exception $e) {\n    exit;'),
  'shape/swallow.php': tryFile('catch (Exception $e) {\n    /* swallow */'),
  'shape/fail-call.php': tryFile('catch (Exception $e) {\n    fail($e);'),
  'shape/undeclared-call.php': tryFile('catch (Exception $e) {\n    logError($e);'),
  'shape/assign.php': tryFile("catch (Exception $e) {\n    $x = 'ignored';"),
  'shape/multi-fallthrough.php': tryFile(
    'catch (DomainException $e) {\n    die();',
    'catch (Exception $e) {\n    $failed = true;',
  ),
  'shape/multi-exit.php': tryFile(
    'catch (DomainException $e) {\n    die();',
    'catch (Throwable $e) {\n    return;',
  ),
  'shape/return-true.php': tryFile('catch (Exception $e) {\n    return true;'),
  'shape/finally.php': tryFile('finally {\n    cleanup();'),
  'shape/nested-swallow.php': [
    '<?php',
    "require_once(__DIR__ . '/../lib/auth.php');",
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
  ],
  'shape/in-catch.php': [
    '<?php',
    "require_once(__DIR__ . '/../lib/auth.php');",
    'try {',
    '    loadSettings();',
    '} catch (Exception $e) {',
    '    if (!isAdmin()) { // @guard',
    '        exit;',
    '    }',
    '}',
    'protectedAction();',
  ],
  'shape/disjoint-calls.php': [
    '<?php',
    "require_once(__DIR__ . '/../lib/auth.php');",
    'try {',
    '    if (!isAdmin()) { // @guard',
    '        denyAccess();',
    '    }',
    '} catch (Exception $e) {',
    '    $msg->show($e->getMessage());',
    '}',
    'protectedAction();',
  ],
}

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

function repo(files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'php-try-guard-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

describe('PHP try-body guard dominance', () => {
  const root = repo({ 'lib/auth.php': AUTH_LIB, ...SHAPES })
  /** Verifies the `// @guard` line of `rel` (its `\n`-joined catch lines expand like the written file). */
  const verify = (rel: string): CamGuardAnchorVerification => {
    const lines = SHAPES[rel]!.join('\n').split('\n')
    const line = lines.findIndex(l => l.includes('// @guard')) + 1
    assert.ok(line > 0, `${rel} marks its guard`)
    return verifyCamGuardAnchor(root, { anchor: `${rel}:${line}`, operationKey: `POST /${rel}` })
  }
  const assertVerified = (rel: string): void => {
    const v = verify(rel)
    assert.equal(v.verified && v.requiredRole, 'isadmin', `${rel}: ${JSON.stringify(v)}`)
  }
  const assertRejected = (rel: string): void => {
    const v = verify(rel)
    assert.equal(v.verified, false, `${rel}: ${JSON.stringify(v)}`)
  }

  it('(a) a guard in `try` whose sole catch exits dominates the code after the `try`', () => {
    assertVerified('shape/exit.php')
  })

  it('(b) FP pins: a swallowing / assigning catch resumes past the `try`; a resolved exiting call dominates', () => {
    assertRejected('shape/swallow.php')
    assertRejected('shape/assign.php')
    assertVerified('shape/fail-call.php')
    assertRejected('shape/undeclared-call.php') // no in-repo declaration: fail closed
  })

  it('(c) FP pin: multi-catch where one catch falls through never dominates', () => {
    assertRejected('shape/multi-fallthrough.php')
    assertVerified('shape/multi-exit.php')
  })

  it('FP pins: `return true`, nested swallowing, and catch-body guards never dominate', () => {
    assertRejected('shape/return-true.php')
    assertRejected('shape/nested-swallow.php')
    assertRejected('shape/in-catch.php')
  })

  it('`try` / `finally` with no catch propagates the throw, so the guard dominates', () => {
    assertVerified('shape/finally.php')
  })

  it('FP pin: disjoint guard and catch call exits leave no deny', () => {
    assertRejected('shape/disjoint-calls.php')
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

describe('PHP try-body guard host verification', () => {
  const root = repo(FILES)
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
