/**
 * Python decorator role linkage (hermetic, <5s): a bare in-repo decorator resolves structurally through its wrapper's
 * dominating guard, every single-call predicate hop and the role literal bound to a compared parameter
 * (`@editor_user_required` -> `is_editor` -> `check_role(journal, "editor")`). The decorator / predicate names are never
 * read (a renamed gate resolves identically), and an owner-or-role compound or a bypassing wrapper never verifies.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

/** One decorator definition: `name(param)` -> wrapper whose body is `lines` (4-space indented under the wrapper). */
const decorator = (name: string, param: string, lines: readonly string[]): string[] => [
  `def ${name}(${param}):`,
  `    @wraps(${param})`,
  '    def wrapper(request, *args, **kwargs):',
  ...lines.map(l => `        ${l}`),
  '',
  '    return wrapper',
  '',
  '',
]

const FILES: Readonly<Record<string, readonly string[]>> = {
  'journal/security/decorators.py': [
    'from functools import wraps',
    'from django.core.exceptions import PermissionDenied',
    '',
    '',
    ...decorator('editor_user_required', 'func', [
      'if not request.user.is_editor(request.journal):',
      '    raise PermissionDenied',
      'return func(request, *args, **kwargs)',
    ]),
    ...decorator('custom_gate_xyz', 'view', [
      'if request.user.can_review(request.ctx):',
      '    return view(request, *args, **kwargs)',
      'raise PermissionDenied',
    ]),
    ...decorator('owner_or_admin_required', 'func', [
      'if not (request.user.is_owner(request.obj) or request.user.check_role(request.ctx, "admin")):',
      '    raise PermissionDenied',
      'return func(request, *args, **kwargs)',
    ]),
    ...decorator('manager_gate', 'func', [
      'if not request.user.can_manage(request.obj):',
      '    raise PermissionDenied',
      'return func(request, *args, **kwargs)',
    ]),
    ...decorator('leaky_gate', 'func', [
      'if not request.user.is_editor(request.journal):',
      '    return func(request, *args, **kwargs)',
      'return func(request, *args, **kwargs)',
    ]),
    ...decorator('inverted_gate', 'func', [
      'if not request.user.lacks_role(request.ctx, "admin"):',
      '    raise PermissionDenied',
      'return func(request, *args, **kwargs)',
    ]),
  ],
  'journal/core/models.py': [
    'class Account(models.Model):',
    '    def is_editor(self, journal):',
    '        return self.check_role(journal, "editor")',
    '',
    '    def can_review(self, ctx):',
    '        return self.check_role(ctx, "reviewer")',
    '',
    '    def can_manage(self, obj):',
    '        return self.is_owner(obj) or self.check_role(obj, "admin")',
    '',
    '    def check_role(self, journal, role):',
    '        return self.role_in(journal) == role',
    '',
    '    def lacks_role(self, journal, role):',
    '        return self.role_in(journal) != role',
    '',
    '    def is_owner(self, obj):',
    '        return obj.owner_id == self.pk',
    '',
  ],
  'journal/views.py': [
    'from journal.security import decorators as d',
    '',
    '',
    '@login_required',
    '@editor_user_required # @jw-editor-decorator',
    'def manage_issue(request, issue_id): # @jw-editor',
    '    return render(request, "issue.html")',
    '',
    '',
    '@custom_gate_xyz',
    'def review_submission(request, pk): # @renamed-reviewer',
    '    return render(request, "review.html")',
    '',
    '',
    '@owner_or_admin_required',
    'def edit_article(request, pk): # @owner-or-admin',
    '    return render(request, "article.html")',
    '',
    '',
    '@manager_gate',
    'def archive_article(request, pk): # @predicate-owner-or-admin',
    '    return render(request, "article.html")',
    '',
    '',
    '@leaky_gate',
    'def publish_issue(request, pk): # @bypassing-wrapper',
    '    return render(request, "issue.html")',
    '',
    '',
    '@inverted_gate',
    'def close_issue(request, pk): # @inverted-terminal',
    '    return render(request, "issue.html")',
    '',
    '',
    '@login_required',
    'def list_issues(request): # @framework-only',
    '    return render(request, "issues.html")',
    '',
  ],
}

function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-py-decorator-linkage-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'))
  }
  return root
}

/** `file:line` of the unique fixture line carrying `@marker`. */
function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const at = lines.findIndex(l => l.includes(`@${marker}`))
    if (at >= 0) return `${rel}:${at + 1}`
  }
  throw new Error(`no fixture marker ${marker}`)
}

/** 1-based line of `text` in a fixture file. */
const lineOf = (rel: string, text: string): number => FILES[rel]!.indexOf(text) + 1

describe('python decorator role linkage: decorator -> wrapper guard -> predicate -> role literal', () => {
  const root = fixtureRepo()
  const verify = (marker: string) =>
    verifyCamGuardAnchor(root, {
      anchor: anchorOf(marker),
      operationKey: 'POST /api/x',
      scope: 'sibling',
    })

  it('resolves @editor_user_required -> is_editor -> check_role(journal, "editor") structurally', () => {
    const res = verify('jw-editor')
    assert.ok(res.verified, JSON.stringify(res))
    assert.equal(res.requiredRole, 'editor')
    assert.equal(res.symbol, 'manage_issue')
    assert.equal(res.line, Number(anchorOf('jw-editor-decorator').split(':')[1]))
    const guard = lineOf(
      'journal/security/decorators.py',
      '        if not request.user.is_editor(request.journal):',
    )
    const models = 'journal/core/models.py'
    assert.equal(
      res.guardPattern,
      [
        '@editor_user_required # @jw-editor-decorator',
        `journal/security/decorators.py:${guard}`,
        `${models}:${lineOf(models, '        return self.check_role(journal, "editor")')}`,
        `${models}:${lineOf(models, '        return self.role_in(journal) == role')}`,
      ].join(' -> ') + ' (editor)',
    )
    // Anchoring the decorator line itself binds the same chain.
    const onDecorator = verify('jw-editor-decorator')
    assert.ok(
      onDecorator.verified && onDecorator.requiredRole === 'editor',
      JSON.stringify(onDecorator),
    )
  })

  it('a renamed decorator over the same predicate shape resolves its literal identically (no name wordlist)', () => {
    const res = verify('renamed-reviewer')
    assert.ok(res.verified, JSON.stringify(res))
    assert.equal(res.requiredRole, 'reviewer')
    assert.equal(res.symbol, 'review_submission')
  })

  it('never classifies an owner-or-role compound as a single-role (or owner-only) guard', () => {
    for (const marker of ['owner-or-admin', 'predicate-owner-or-admin'])
      assert.deepEqual(
        verify(marker),
        { verified: false, reason: 'cross_file_policy_unverified' },
        marker,
      )
  })

  it('rejects bypassing wrappers, inverted terminals and out-of-repo decorators', () => {
    assert.deepEqual(verify('bypassing-wrapper'), { verified: false, reason: 'no_role_guard_ast' })
    assert.deepEqual(verify('inverted-terminal'), {
      verified: false,
      reason: 'cross_file_policy_unverified',
    })
    assert.deepEqual(verify('framework-only'), { verified: false, reason: 'no_role_guard_ast' })
  })
})
