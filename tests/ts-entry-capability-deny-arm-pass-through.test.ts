/**
 * TS entry-accessor capability guards must fail closed when the deny arm is not a single dominating exit: a nested
 * `if` in the deny arm that returns the handler result (an owner pass-through), or an unlowered (`opaque`) statement
 * in the deny arm, means callers WITHOUT the capability can still reach the handler body. `entryGuardShape` must not
 * credit `alwaysDeniesWithoutContinuation` there, so `tsEntryCapabilityApplications` emits no
 * `single_deny_exit_capability` fact. Recall twin: the plain `if (!this.canManage) throw ...` entry guard still binds.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  tsEntryCapabilityApplications,
  type TsCapabilityUnit,
} from '../src/server/discovery/audit/ts-capability-guard-adapter.ts'

const controller = (handlerBody: string): string =>
  [
    'export class PostsController {',
    '  get canManage() {',
    "    return this.perms.has('posts_manage')",
    '  }',
    '  update(req) {',
    handlerBody,
    '  }',
    '}',
    '',
  ].join('\n')

const applicationsFor = (handlerBody: string) => {
  const text = controller(handlerBody)
  const unit: TsCapabilityUnit = { name: 'update', file: 'src/posts.controller.ts', start: 5 }
  const files = [{ rel: unit.file, ext: '.ts', text }]
  return [...tsEntryCapabilityApplications([unit], files).values()]
}

test('clean twin: a dominating single deny exit binds the accessor capability token', () => {
  const apps = applicationsFor(
    [
      '    if (!this.canManage) throw new ForbiddenException()',
      '    return this.svc.update(req)',
    ].join('\n'),
  )
  assert.equal(apps.length, 1)
  assert.equal(apps[0]!.fact.token, 'posts_manage')
  assert.equal(apps[0]!.fact.guard, 'canManage')
})

test('owner pass-through nested in the deny arm binds no capability fact', () => {
  const apps = applicationsFor(
    [
      '    if (!this.canManage) {',
      '      if (req.body.ownerId === req.user.id) return this.svc.update(req)',
      '      throw new ForbiddenException()',
      '    }',
      '    return this.svc.update(req)',
    ].join('\n'),
  )
  assert.deepEqual(
    apps.map(a => a.fact.token),
    [],
    'deny arm with a nested pass-through branch is not a single deny exit',
  )
})

test('unlowered statement in the deny arm binds no capability fact', () => {
  const apps = applicationsFor(
    [
      '    if (!this.canManage) {',
      '      switch (req.body.mode) {',
      "        case 'owner': return this.svc.update(req)",
      '      }',
      '      throw new ForbiddenException()',
      '    }',
      '    return this.svc.update(req)',
    ].join('\n'),
  )
  assert.deepEqual(
    apps.map(a => a.fact.token),
    [],
    'deny arm with an opaque region must fail closed like guardDefinitionShape',
  )
})
