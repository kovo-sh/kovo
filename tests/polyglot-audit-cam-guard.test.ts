/**
 * Polyglot guard-anchor soundness (hermetic, <5s): two 0-FP holes of the Python / Go `file:line` guard-anchor path.
 *
 *   (a) An inline same-file guard statement (`if role != 'admin': ...` inside the handler body) gates only when its
 *       branch (or a deny-only `else` arm of an un-negated check) exits, and no earlier body branch exits without
 *       denying. A logging-only branch, an earlier non-denying early return, and an inverted `else` success return
 *       verify nothing; the denying twins keep verifying (recall).
 *   (b) A non-PHP `target` anchor binds only its own operation: a routed handler binds only an operation one of its
 *       routes serves, an unrouted helper never lends its guard to an operation the policy model routes to another
 *       handler, and a capability-flag route statement (`r.Post("/keys", h)` under `r.Use(F(pkg.Flag))`) binds only
 *       the method + path it spells. `sibling` anchors keep the kernel's router-bound shape.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

type Files = Readonly<Record<string, readonly string[]>>

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-cam-guard-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

/** `rel:line` of the line carrying `// @marker` / `# @marker` (markers sit on the anchored statement). */
function anchorOf(files: Files, marker: string): string {
  for (const [rel, lines] of Object.entries(files)) {
    const at = lines.findIndex(l => l.endsWith(`@${marker}`))
    if (at >= 0) return `${rel}:${at + 1}`
  }
  throw new Error(`no marker ${marker}`)
}

const FLASK: Files = {
  'app/views.py': [
    'from flask import Flask, request, abort',
    'import logging',
    '',
    'app = Flask(__name__)',
    'logger = logging.getLogger(__name__)',
    '',
    '',
    "@app.route('/reports', methods=['POST'])",
    'def create_report():',
    "    if request.user.role != 'admin':  # @py-logging-only",
    "        logger.info('non-admin report')",
    "    return {'ok': True}",
    '',
    '',
    "@app.route('/exports', methods=['POST'])",
    'def create_export():',
    "    if request.user.role != 'admin':  # @py-deny",
    '        abort(403)',
    "    return {'ok': True}",
    '',
    '',
    "@app.route('/imports', methods=['POST'])",
    'def create_import():',
    "    if request.args.get('preview'):",
    "        return {'preview': True}",
    "    if request.user.role != 'admin':  # @py-bypassed",
    '        abort(403)',
    "    return {'ok': True}",
    '',
    '',
    "@app.route('/grants', methods=['POST'])",
    'def create_grant():',
    "    if request.user.role == 'admin':  # @py-else-deny",
    '        record_grant()',
    '    else:',
    '        abort(403)',
    "    return {'ok': True}",
    '',
    '',
    "@app.route('/revokes', methods=['POST'])",
    'def create_revoke():',
    "    if request.user.role != 'admin':  # @py-else-success",
    "        logger.info('non-admin revoke')",
    '    else:',
    "        return {'skipped': True}",
    "    return {'ok': True}",
    '',
    '',
    "@app.route('/public', methods=['POST'])",
    'def create_public():',
    "    return {'ok': True}",
  ],
}

const GO: Files = {
  'api/routes.go': [
    'package api',
    '',
    'func Routes(r chi.Router) {',
    '\tr.Use(mw.RequireBit(db.CanManage))',
    '\tr.Post("/keys", AddKey) // @go-flag-route',
    '\tr.Post("/teams/{id}/keys", AddTeamKey) // @go-flag-templated',
    '\tr.Post("/audit", Audit)',
    '\tr.Post("/open", Open)',
    '}',
    '',
    'func Audit(w http.ResponseWriter, r *http.Request) {',
    '\tif CurrentUser(r).Role != "admin" { // @go-logging-only',
    '\t\tlog.Println("non-admin audit")',
    '\t}',
    '\tw.WriteHeader(200)',
    '}',
    '',
    'func Open(w http.ResponseWriter, r *http.Request) {',
    '\tw.WriteHeader(200)',
    '}',
    '',
    'func Purge(w http.ResponseWriter, r *http.Request) {',
    '\tif CurrentUser(r).Role != "admin" { // @go-helper-deny',
    '\t\thttp.Error(w, "forbidden", 403)',
    '\t\treturn',
    '\t}',
    '\tw.WriteHeader(200)',
    '}',
  ],
  'api/mw/bits.go': [
    'package mw',
    '',
    'func RequireBit(perm db.Perm) func(http.Handler) http.Handler {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tif UserFrom(r).Perms&perm == 0 {',
    '\t\t\t\thttp.Error(w, "forbidden", 403)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
  ],
}

describe('polyglot guard anchors: inline guards must exit on a deny', () => {
  const flask = repoOf(FLASK)
  const go = repoOf(GO)
  const verify = (
    root: string,
    files: Files,
    marker: string,
    operationKey: string,
    scope: 'target' | 'sibling' = 'target',
  ) => verifyCamGuardAnchor(root, { anchor: anchorOf(files, marker), operationKey, scope })

  it('rejects a logging-only `if` (Python and Go): the branch falls through to the handler', () => {
    assert.deepEqual(verify(flask, FLASK, 'py-logging-only', 'POST /reports'), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
    assert.deepEqual(verify(go, GO, 'go-logging-only', 'POST /audit', 'sibling'), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
  })

  it('recall twin: the same check with a denying branch verifies the role', () => {
    const py = verify(flask, FLASK, 'py-deny', 'POST /exports')
    assert.ok(py.verified, JSON.stringify(py))
    assert.equal(py.requiredRole, 'admin')
    const gov = verify(go, GO, 'go-helper-deny', 'POST /purge', 'sibling')
    assert.ok(gov.verified, JSON.stringify(gov))
    assert.equal(gov.requiredRole, 'admin')
  })

  it('rejects a denying `if` an earlier non-denying early return bypasses', () => {
    assert.deepEqual(verify(flask, FLASK, 'py-bypassed', 'POST /imports'), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
  })

  it('an un-negated check denies through its `else` arm; an inverted `else` success return never does', () => {
    const grant = verify(flask, FLASK, 'py-else-deny', 'POST /grants')
    assert.ok(grant.verified, JSON.stringify(grant))
    assert.equal(grant.requiredRole, 'admin')
    assert.deepEqual(verify(flask, FLASK, 'py-else-success', 'POST /revokes'), {
      verified: false,
      reason: 'no_role_guard_ast',
    })
  })
})

describe('polyglot guard anchors: a `target` anchor binds only its own operation', () => {
  const flask = repoOf(FLASK)
  const go = repoOf(GO)
  const verify = (
    root: string,
    files: Files,
    marker: string,
    operationKey: string,
    scope: 'target' | 'sibling' = 'target',
  ) => verifyCamGuardAnchor(root, { anchor: anchorOf(files, marker), operationKey, scope })
  const unbound = { verified: false, reason: 'operation_unbound' }

  it('a routed handler binds only an operation its own route serves', () => {
    assert.ok(verify(flask, FLASK, 'py-deny', 'POST /exports').verified)
    assert.deepEqual(verify(flask, FLASK, 'py-deny', 'POST /reports'), unbound)
    assert.deepEqual(verify(flask, FLASK, 'py-deny', 'POST /public'), unbound)
    assert.deepEqual(verify(flask, FLASK, 'py-deny', 'DELETE /exports/1'), unbound)
    // The kernel's router-bound sibling shape is unchanged.
    assert.ok(verify(flask, FLASK, 'py-deny', 'POST /reports', 'sibling').verified)
  })

  it('an unrouted helper never lends its guard to an operation routed to another handler', () => {
    assert.deepEqual(verify(go, GO, 'go-helper-deny', 'POST /open'), unbound)
    assert.ok(verify(go, GO, 'go-helper-deny', 'POST /open', 'sibling').verified)
  })

  it('a capability-flag route statement binds only the method + path it spells', () => {
    const keys = verify(go, GO, 'go-flag-route', 'POST /keys')
    assert.ok(keys.verified, JSON.stringify(keys))
    assert.equal(keys.requiredRole, 'canmanage')
    assert.ok(verify(go, GO, 'go-flag-templated', 'POST /teams/7/keys').verified)
    assert.deepEqual(verify(go, GO, 'go-flag-route', 'POST /open'), unbound)
    assert.deepEqual(verify(go, GO, 'go-flag-route', 'GET /keys'), unbound)
    assert.deepEqual(verify(go, GO, 'go-flag-templated', 'GET /teams/7/keys'), unbound)
  })
})
