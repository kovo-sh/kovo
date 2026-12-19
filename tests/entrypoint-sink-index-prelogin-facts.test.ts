/**
 * Structural pre-login facts on `entrypoint-sink-index.jsonl` entrypoint rows (`authGuardObserved`, hermetic, <5s):
 * - `guarded`: the policy model attributes a guard to the handler, or a mount-chain layer (chain entry, receiver
 *   middleware, cross-file mount chain, class decorator) names a policy-guard symbol;
 * - `unguarded_in_scope`: a built policy model and an empty observed mount chain, also when the route reaches a sink;
 * - `unknown`: unclassified layers (chain entries, earlier receiver middleware, wrapping handler calls, path-prefix
 *   registrations, layered cross-file mounts, decorator hooks) or a degraded policy model, never a false unguarded;
 * - middleware registered after a route never shields it (registration order is structural);
 * - the IR path (Python decorators through the run's real polyglot IR) carries the same fact.
 */
import assert from 'node:assert/strict'
import { after, describe, test } from 'node:test'
import * as whiteboxBudgets from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import type { PolicyModel, PolicyRule } from '../src/server/discovery/audit/policy-model-types.ts'
import {
  buildEntrypointSinkIndex,
  type EntrypointSinkIndexInput,
} from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'

after(async () => {
  await closePolyglotParseClient()
})

type Policy = Pick<PolicyModel, 'rules' | 'missingGuardLeads'>
type Row = Record<string, unknown> & { kind: string; at: string; symbol: string; hint: string }
const rule = (file: string, line: number, enclosingSymbol: string): PolicyRule => ({
  ...{ role: 'member', action: 'read', objectType: 'project', scope: 'tenant' },
  ...{ guardKind: 'middleware', file, line, enclosingSymbol, language: 'typescript' },
})
const policyOf = (...rules: PolicyRule[]): Policy => ({ rules, missingGuardLeads: [] })

function build(
  files: Record<string, string>,
  policy: Policy | null,
  syntaxFiles: EntrypointSinkIndexInput['syntaxFiles'] = [],
): { rows: Row[]; counts: Readonly<Record<string, number>> } {
  const index = buildEntrypointSinkIndex({
    files: Object.entries(files).map(([rel, text]) => ({ rel, ext: '.ts', text })),
    syntaxFiles,
    policy,
    maxBytes: whiteboxBudgets.ENTRYPOINT_SINK_INDEX_MAX_BYTES,
    shouldStop: () => false,
  })
  const rows = index.text
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as Row)
    .filter(r => r.kind === 'entrypoint')
  return { rows, counts: index.counts }
}
const factOf = (rows: Row[], hint: string): unknown =>
  rows.find(r => r.hint === hint)?.authGuardObserved ?? `missing entrypoint ${hint}`

const APP = [
  "import express from 'express'",
  "import { exec } from 'node:child_process'",
  "import { requireAuth } from './auth'",
  'const app = express()',
  "app.post('/login', login)",
  "app.get('/me', requireAuth, me)",
  "app.get('/reports', loadUser, reports)",
  "app.get('/wrapped', withSession(wrapped))",
  "app.get('/hook', (req, res) => exec(req.query.cmd))",
  'app.listen(8080, () => undefined)',
  'function login(req, res) { runJob(req.body.name) }',
  'function me(req, res) { res.json(req.user) }',
  'function reports(req, res) { res.json([]) }',
  'function wrapped(req, res) { res.end() }',
  'function runJob(name) { exec(name) }',
  '',
].join('\n')
const AUTH =
  'export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next() }\n'

describe('entrypoint sink index: structural pre-login facts', () => {
  test('route-level chains: policy guard -> guarded, empty chain -> unguarded_in_scope', () => {
    const files = { 'src/app.ts': APP, 'src/auth.ts': AUTH }
    const { rows, counts } = build(files, policyOf(rule('src/auth.ts', 1, 'requireAuth')))
    assert.equal(factOf(rows, 'get /me'), 'guarded', 'chain names a policy-guard symbol')
    assert.equal(factOf(rows, 'post /login'), 'unguarded_in_scope')
    const login = rows.find(r => r.hint === 'post /login')
    const reach = login?.reachableSinks as { callee: string }[]
    assert.deepEqual(
      reach.map(s => s.callee),
      ['child_process.exec'],
      'a pre-login route reaching a sink',
    )
    assert.equal(factOf(rows, 'get /hook'), 'unguarded_in_scope', 'inline handler, no chain')
    assert.equal(factOf(rows, 'get /reports'), 'unknown', 'an unclassified chain entry is unknown')
    assert.equal(factOf(rows, 'get /wrapped'), 'unknown', 'a wrapping handler call is a layer')
    // `app.listen(..., cb)` is registered after every route: registration order keeps it off their chains.
    assert.equal(counts.unguardedInScope, 2)
  })

  test('the policy model attributing a guard to the handler itself -> guarded', () => {
    const { rows } = build({ 'src/app.ts': APP }, policyOf(rule('src/app.ts', 13, 'reports')))
    assert.equal(factOf(rows, 'get /reports'), 'guarded')
  })

  test('a degraded policy model never yields unguarded_in_scope', () => {
    const { rows, counts } = build({ 'src/app.ts': APP, 'src/auth.ts': AUTH }, null)
    assert.ok(rows.length > 0)
    for (const r of rows) assert.equal(r.authGuardObserved, 'unknown', r.hint)
    assert.equal(counts.unguardedInScope, 0)
  })

  test('receiver middleware and derived receivers shield only later registrations', () => {
    const src = [
      "import express from 'express'",
      'const app = express()',
      "app.get('/health', health)",
      'app.use(session)',
      "app.get('/after', after)",
      'const api = app.route()',
      "api.get('/derived', derived)",
      'function health(req, res) { res.end() }',
      'function after(req, res) { res.end() }',
      'function derived(req, res) { res.end() }',
      '',
    ].join('\n')
    const { rows } = build({ 'src/server.ts': src }, policyOf())
    assert.equal(factOf(rows, 'get /health'), 'unguarded_in_scope')
    assert.equal(factOf(rows, 'get /after'), 'unknown', 'earlier receiver middleware')
    assert.equal(factOf(rows, 'get /derived'), 'unknown', 'derived receiver inherits its parent')
  })

  test('path-prefix registrations with another method are layers; same-method siblings are not', () => {
    const src = [
      "import express from 'express'",
      'const router = express.Router()',
      "router.get('/items', list)",
      "router.all('/admin', gate)",
      "router.get('/admin/users', users)",
      "router.get('/items/:itemId', show)",
      'function list(req, res) { res.end() }',
      'function gate(req, res, next) { next() }',
      'function users(req, res) { res.end() }',
      'function show(req, res) { res.end() }',
      '',
    ].join('\n')
    const { rows } = build({ 'src/router.ts': src }, policyOf())
    assert.equal(factOf(rows, 'get /admin/users'), 'unknown')
    assert.equal(factOf(rows, 'get /items/:itemId'), 'unguarded_in_scope')
  })

  test('cross-file mounts: a layered mount shields the mounted router, a bare mount does not', () => {
    const root = [
      "import express from 'express'",
      "import adminRouter from './routes/admin'",
      "import publicRouter from './routes/public'",
      "import { requireAuth } from './auth'",
      'const app = express()',
      "app.use('/admin', requireAuth, adminRouter)",
      "app.use('/public', publicRouter)",
      '',
    ].join('\n')
    const admin = [
      "import { Router } from 'express'",
      'const router = Router()',
      "router.post('/purge', purge)",
      'function purge(req, res) { res.end() }',
      'export default router',
      '',
    ].join('\n')
    const pub = admin.replace("'/purge', purge", "'/signup', signup").replace('purge', 'signup')
    const files = {
      'src/app.ts': root,
      'src/auth.ts': AUTH,
      'src/routes/admin.ts': admin,
      'src/routes/public.ts': pub,
    }
    const guarded = build(files, policyOf(rule('src/auth.ts', 1, 'requireAuth'))).rows
    assert.equal(factOf(guarded, 'post /purge'), 'guarded', 'mount chain names a policy guard')
    assert.equal(factOf(guarded, 'post /signup'), 'unguarded_in_scope')
    const unclassified = build(files, policyOf()).rows
    assert.equal(factOf(unclassified, 'post /purge'), 'unknown', 'mount chain, unclassified')
    assert.equal(factOf(unclassified, 'post /signup'), 'unguarded_in_scope')
  })

  test('decorated classes: class-level decorators are layers, a bare prefix controller is not', () => {
    const src = [
      "import { Controller, Get, Post, UseGuards } from '@nestjs/common'",
      "@Controller('open')",
      'export class OpenController {',
      "  @Post('reset')",
      '  reset() { return 1 }',
      '}',
      "@Controller('acct')",
      '@UseGuards(SessionGuard)',
      'export class AcctController {',
      "  @Get(':id')",
      '  show() { return 1 }',
      '}',
      '',
    ].join('\n')
    const files = { 'src/ctl.ts': src }
    assert.equal(factOf(build(files, policyOf()).rows, 'Post open/reset'), 'unguarded_in_scope')
    assert.equal(factOf(build(files, policyOf()).rows, 'Get acct/:id'), 'unknown')
    const policy = policyOf(rule('src/guard.ts', 3, 'SessionGuard'))
    assert.equal(factOf(build(files, policy).rows, 'Get acct/:id'), 'guarded')
  })

  test('IR (Python decorators): a hook on the receiver is a layer, a bare route is unguarded', () => {
    const host = createPolyglotSyntaxIndex(
      createPolyglotLowerFn({ deadlineAtMs: Date.now() + 4_000 }),
    )
    const flask = [
      'from flask import Flask, Blueprint',
      'import subprocess',
      'app = Flask(__name__)',
      "bp = Blueprint('acct', __name__)",
      '',
      '@bp.before_request',
      'def gate():',
      '    return None',
      '',
      "@app.route('/reset')",
      'def reset():',
      "    subprocess.run(['sh'])",
      '',
      "@app.route('/profile')",
      '@login_required',
      'def profile():',
      '    return 1',
      '',
      "@bp.route('/billing')",
      'def billing():',
      '    return 1',
      '',
    ].join('\n')
    let syntaxFiles: EntrypointSinkIndexInput['syntaxFiles']
    try {
      host.syntaxOf({ rel: 'app.py', realpath: '/r/app.py', text: flask })
      syntaxFiles = host.parsedFiles()
    } finally {
      host.dispose()
    }
    const { rows } = build({}, policyOf(), syntaxFiles)
    assert.equal(factOf(rows, 'app.route /reset'), 'unguarded_in_scope')
    assert.equal(factOf(rows, 'app.route /profile'), 'unknown', 'an unclassified decorator')
    assert.equal(factOf(rows, 'bp.route /billing'), 'unknown', 'a receiver hook, any order')
    const guarded = build({}, policyOf(rule('app.py', 16, 'profile')), syntaxFiles).rows
    assert.equal(factOf(guarded, 'app.route /profile'), 'guarded')
  })
})
