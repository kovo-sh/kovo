/**
 * Polyglot guard linkage reads deny exits from the Tree-sitter syntax IR, never from guard-line text (hermetic, <5s):
 *
 *   - An inline guard's branch denies only through an IR exit statement / deny call / 401-403 literal: a comment that
 *     spells `return 403` beside a logging-only branch confers nothing (the retired line scan read it as an exit), a
 *     single-line arm and a Ruby modifier statement keep verifying (recall), and a guard line holding an unlowered
 *     conditional expression fails closed.
 *   - A Go wrapper's predicate with a literal-`true` return (nested in a branch) is an alternative grant and rejects;
 *     its clean twin verifies.
 *   - The grammar's IR primitives: `classAt` reads the innermost enclosing class (unparsed: `undefined`, fail closed;
 *     the text `enclosingClass` scanner is gone) and `declView` strips Rust visibility without a regex.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import * as grammar from '../src/server/discovery/audit/cam-guard-polyglot-grammar.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  syntaxFileOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

type Files = Readonly<Record<string, readonly string[]>>

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-linkage-grammar-prune-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

function anchorOf(files: Files, marker: string): string {
  for (const [rel, lines] of Object.entries(files)) {
    const at = lines.findIndex(l => l.endsWith(`@${marker}`))
    if (at >= 0) return `${rel}:${at + 1}`
  }
  throw new Error(`no marker ${marker}`)
}

const pyRoute = (path: string, fn: string, body: readonly string[]): string[] => [
  `@app.route('/${path}', methods=['POST'])`,
  `def ${fn}():`,
  ...body.map(l => `    ${l}`),
  "    return {'ok': True}",
  '',
  '',
]

const FLASK: Files = {
  'app/views.py': [
    'from flask import Flask, request, abort',
    'import logging',
    '',
    'app = Flask(__name__)',
    'logger = logging.getLogger(__name__)',
    '',
    '',
    ...pyRoute('single', 'create_single', [
      "if request.user.role != 'admin': abort(403)  # @py-single-line",
    ]),
    ...pyRoute('noted', 'create_noted', [
      "if request.user.role != 'admin':  # @py-comment-exit",
      "    logger.info('non-admin')  # return 403 here later",
    ]),
    ...pyRoute('ternary', 'create_ternary', [
      "allowed = True if request.user.role == 'admin' else False  # @py-ternary",
    ]),
  ],
}

const RAILS: Files = {
  'app/controllers/reports_controller.rb': [
    'class ReportsController < ApplicationController',
    '  def destroy',
    "    raise Forbidden unless current_user.role == 'admin' # @rb-modifier",
    '    head :no_content',
    '  end',
    '',
    '  def archive',
    "    logger.info('non-admin') unless current_user.role == 'admin' # @rb-modifier-log",
    '    head :no_content',
    '  end',
    'end',
  ],
}

const goWrapper = (name: string, pred: string): string[] => [
  `func ${name}(p models.Permission, next echo.HandlerFunc) echo.HandlerFunc {`,
  '\treturn func(c echo.Context) error {',
  '\t\tu := c.Get("user").(*models.User)',
  `\t\tif !u.${pred}(p) {`,
  '\t\t\treturn echo.NewHTTPError(http.StatusForbidden, "denied")',
  '\t\t}',
  '\t\treturn next(c)',
  '\t}',
  '}',
]

const GO: Files = {
  'cmd/handlers.go': [
    'package main',
    ...goWrapper('pm', 'HasPerm'),
    ...goWrapper('pmRoot', 'HasPermOrRoot'),
    'func handleLists(c echo.Context) error {',
    '\treturn c.JSON(http.StatusOK, nil)',
    '}',
    'func Routes(g *echo.Group) {',
    '\tg.GET("/api/lists", pm(models.PermListsManage, handleLists)) // @go-clean',
    '\tg.GET("/api/root", pmRoot(models.PermListsManage, handleLists)) // @go-root-grant',
    '}',
  ],
  'models/perms.go': [
    'package models',
    'func (u *User) HasPerm(p Permission) bool {',
    '\t_, ok := u.PermissionsMap[p]',
    '\treturn ok',
    '}',
    'func (u *User) HasPermOrRoot(p Permission) bool {',
    '\tif u.Root {',
    '\t\treturn true',
    '\t}',
    '\t_, ok := u.PermissionsMap[p]',
    '\treturn ok',
    '}',
  ],
}

describe('polyglot linkage reads inline deny exits from the syntax IR', () => {
  const flask = repoOf(FLASK)
  const rails = repoOf(RAILS)
  const go = repoOf(GO)
  const verify = (root: string, files: Files, marker: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(files, marker), operationKey, scope: 'sibling' })

  it('a single-line denying arm verifies (recall)', () => {
    const v = verify(flask, FLASK, 'py-single-line', 'POST /single')
    assert.equal(v.verified && v.requiredRole, 'admin', JSON.stringify(v))
  })

  it('a comment spelling `return 403` beside a logging-only branch confers nothing', () => {
    const v = verify(flask, FLASK, 'py-comment-exit', 'POST /noted')
    assert.equal(v.verified, false, JSON.stringify(v))
  })

  it('a guard line holding an unlowered conditional expression fails closed', () => {
    const v = verify(flask, FLASK, 'py-ternary', 'POST /ternary')
    assert.equal(v.verified, false, JSON.stringify(v))
  })

  it('a Ruby modifier statement denies only through its own exit', () => {
    const v = verify(rails, RAILS, 'rb-modifier', 'DELETE /reports/1')
    assert.equal(v.verified && v.requiredRole, 'admin', JSON.stringify(v))
    const log = verify(rails, RAILS, 'rb-modifier-log', 'POST /reports/1/archive')
    assert.equal(log.verified, false, JSON.stringify(log))
  })

  it('a Go wrapper predicate with a nested literal-`true` return rejects; its clean twin verifies', () => {
    const clean = verify(go, GO, 'go-clean', 'GET /api/lists')
    assert.equal(clean.verified && clean.requiredRole, 'permlistsmanage', JSON.stringify(clean))
    const root = verify(go, GO, 'go-root-grant', 'GET /api/root')
    assert.equal(root.verified, false, JSON.stringify(root))
  })
})

describe('grammar syntax-IR primitives replacing the retired line scanners', () => {
  it('classAt reads the innermost enclosing class; an unparsed file reads undefined (fail closed)', t => {
    const root = repoOf({})
    const phase = openPolicySyntaxPhase(root, policySyntaxDeadlineAtMs())
    t.after(() => phase.close())
    const text = [
      'class Outer:',
      '    class ReportPolicy:',
      '        def show(self):',
      '            return True',
      '',
      'def free():',
      '    return 1',
    ].join('\n')
    const sf = syntaxFileOf(phase.source, 'app/policies.py', text)
    assert.equal(sf.kind, 'parsed')
    const parsed = sf.kind === 'parsed' ? sf : null
    assert.equal(grammar.classAt(parsed, 4), 'ReportPolicy')
    assert.equal(grammar.classAt(parsed, 1), 'Outer')
    assert.equal(grammar.classAt(parsed, 7), null)
    assert.equal(grammar.classAt(null, 4), undefined)
    assert.equal('enclosingClass' in grammar, false)
  })

  it('declView strips Rust visibility only before a declaration head', () => {
    const ls = [
      'pub fn a() {',
      '    pub(crate) async fn b() {',
      'public fn c',
      'pub(crate)fn d',
      'fn e',
    ]
    assert.deepEqual(grammar.declView('src/x.rs', ls), [
      'fn a() {',
      '    async fn b() {',
      'public fn c',
      'pub(crate)fn d',
      'fn e',
    ])
    assert.equal(grammar.declView('src/x.py', ls), ls)
  })
})
