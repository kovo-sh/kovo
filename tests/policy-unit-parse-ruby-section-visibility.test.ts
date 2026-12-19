/**
 * Policy unit visibility reads Ruby section visibility only from the syntax IR's method `modifiers`
 * (`src/server/discovery/syntax/lower-type-body.ts`): singleton methods after a bare `private` stay public, and a
 * `private()` section call starts a private section. No second text-based section tracker overrides the IR.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import {
  parseFile,
  type PolicyUnitParseHost,
} from '../src/server/discovery/audit/policy-unit-parse.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

function unitHost(): PolicyUnitParseHost {
  return Object.freeze({
    detectGuards: () => [],
    normRes: (cls: string) => cls.toLowerCase(),
    opaqueDeny: () => false,
    inWhereCtx: () => false,
    rolesInName: () => [],
    isHandlerPath: () => true,
    CLASS_RE: /^\s*class\s+([A-Za-z_][\w:]*)(.*)$/,
    POLICY_CLASS_RE: /Policy$/,
    HANDLER_CLASS_RE: /Controller$/,
    WRITE_VERB_RE: /\bupdate\w*\s*\(/,
  })
}

const SOURCE = [
  'class AdminController < ApplicationController',
  '  def index',
  '  end',
  '  private',
  '  def self.finder',
  '  end',
  '  def helper',
  '  end',
  '  public',
  '  def show',
  '  end',
  '  private()',
  '  def destroy',
  '  end',
  'end',
].join('\n')

test('Ruby unit privacy follows IR section visibility: singleton methods stay public, `private()` opens a section', () => {
  const rel = 'app/controllers/admin_controller.rb'
  const syntax = syntaxOf({ rel, ext: '.rb', text: SOURCE })
  assert.ok(syntax, 'Ruby source lowers to syntax IR')
  assert.deepEqual(syntax.errorSpans, [])
  const parsed = parseFile(unitHost(), { rel, ext: '.rb', text: SOURCE }, 'ruby', syntax)
  assert.deepEqual(
    parsed.units.map(u => [u.name, u.isPrivate]),
    [
      ['index', false],
      ['finder', false],
      ['helper', true],
      ['show', false],
      ['destroy', true],
    ],
  )
})
