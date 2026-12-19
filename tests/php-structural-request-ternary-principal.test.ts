/**
 * Structural PHP principal tracing through a ternary right-hand side (hermetic, <5s): a receiver first assigned from
 * `$_SESSION` and later reassigned from a ternary whose branch reads `$_GET` is client-controlled, so its
 * `if (!$cur->isAdministrator()) { exit; }` guard must never host-verify. Twins: the same reassignment without the
 * ternary is already rejected, and a session-only receiver keeps verifying (0-FP positive).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const FILES: Readonly<Record<string, readonly string[]>> = {
  'modules/ternary.php': [
    '<?php',
    "$cur = $_SESSION['user'];",
    "$cur = isset($_GET['uid']) ? User::load($_GET['uid']) : $cur;",
    'if (!$cur->isAdministrator()) { // @ternary-request-guard',
    '    exit;',
    '}',
    'deleteAll();',
  ],
  'modules/plain.php': [
    '<?php',
    "$cur = $_SESSION['user'];",
    "$cur = User::load($_GET['uid']);",
    'if (!$cur->isAdministrator()) { // @plain-request-guard',
    '    exit;',
    '}',
    'deleteAll();',
  ],
  'modules/session.php': [
    '<?php',
    "$cur = $_SESSION['user'];",
    'if (!$cur->isAdministrator()) { // @session-guard',
    '    exit;',
    '}',
    'deleteAll();',
  ],
}

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'php-ternary-principal-'))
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

describe('structural PHP principal tracing through ternary right-hand sides', () => {
  const root = repo()
  const verify = (rel: string, marker: string) =>
    verifyCamGuardAnchor(root, {
      anchor: `${rel}:${lineOf(rel, marker)}`,
      operationKey: `POST /${rel}`,
    })

  it('clean twin: a session-only receiver guard host-verifies', () => {
    const v = verify('modules/session.php', '@session-guard')
    assert.equal(v.verified && v.requiredRole, 'isadministrator', JSON.stringify(v))
  })

  it('a plain request-input reassignment of the receiver never verifies', () => {
    assert.deepEqual(verify('modules/plain.php', '@plain-request-guard'), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
  })

  it('a ternary request-input reassignment of the receiver never verifies', () => {
    const v = verify('modules/ternary.php', '@ternary-request-guard')
    assert.equal(v.verified, false, `request-derived receiver verified: ${JSON.stringify(v)}`)
  })
})
