/**
 * Shared fixtures for the polyglot Policy Model & Role-Restriction Premise Extractor suites
 * (`tests/policy-model-extractor-*.test.ts`).
 *
 * Every language fixture comes as a vulnerable / clean twin. The vulnerable twin has one privileged sibling handler
 * that lacks the role guard its siblings enforce; the clean twin adds that guard. The extractor must report a lead
 * on the vulnerable twin and ZERO leads on the clean twin.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before } from 'node:test'
import {
  extractPolicyModel as extractPolicyModelOnce,
  type PolicyModel,
} from '../../src/server/discovery/audit/policy-model-extractor.ts'
import { policySyntaxDeadlineAtMs } from '../../src/server/discovery/audit/policy-syntax-phase.ts'
import {
  createPolyglotSyntaxIndex,
  type PolyglotSyntaxIndex,
} from '../../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../../src/server/discovery/syntax/polyglot-client.ts'
import { AUTH_WIRING } from './guard-principal-wiring.ts'

export type Twin = 'vulnerable' | 'clean'
export type Files = Readonly<Record<string, string>>
type ExtractInput = Omit<Parameters<typeof extractPolicyModelOnce>[0], 'syntax'>
interface TwinExpectation {
  symbol: string
  roles: readonly string[]
  language: string
}

/** Extraction entry points bound to one suite's shared polyglot syntax index. */
export interface PolicyExtractionHarness {
  /** `extractPolicyModel` through the shared index (rooted at the extraction's repo root). */
  extractPolicyModel(input: ExtractInput): PolicyModel
  /** Writes `files` into a fresh temp repo root and extracts its policy model. */
  modelOf(files: Files): PolicyModel
  /** Vulnerable twin: exactly one high-confidence lead on `expect.symbol`; clean twin: zero leads. */
  assertTwin(name: string, build: (twin: Twin) => Files, expect: TwinExpectation): PolicyModel
}

/**
 * One content-keyed polyglot syntax index (one grammar worker + Tree-sitter WASM init) for the whole suite instead of a
 * fresh bounded phase per extraction. Every repo root is distinct, so the realpath-keyed cache never crosses fixtures.
 * Registers the suite's `before` / `after` hooks; call once at the top level of a test file.
 */
export function usePolicySyntaxIndex(): PolicyExtractionHarness {
  let syntaxIndex: PolyglotSyntaxIndex | null = null
  before(() => {
    syntaxIndex = createPolyglotSyntaxIndex(
      createPolyglotLowerFn({ deadlineAtMs: policySyntaxDeadlineAtMs() }),
    )
  })
  after(async () => {
    syntaxIndex?.dispose()
    syntaxIndex = null
    await closePolyglotParseClient()
  })
  const extractPolicyModel = (input: ExtractInput): PolicyModel => {
    if (!syntaxIndex)
      throw new Error('shared polyglot syntax index is not open (before() did not run)')
    const repoRoot = input.repoRoot ?? '/'
    return extractPolicyModelOnce({
      ...input,
      syntax: { kind: 'syntax_index', host: syntaxIndex, repoRoot },
    })
  }
  const modelOf = (files: Files): PolicyModel => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-policy-model-'))
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text, 'utf8')
      }
      return extractPolicyModel({ repoRoot: root, env: {} })
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }

  const assertTwin = (
    name: string,
    build: (twin: Twin) => Files,
    expect: TwinExpectation,
  ): PolicyModel => {
    const vuln = modelOf(build('vulnerable')),
      clean = modelOf(build('clean'))
    const leads = vuln.missingGuardLeads.filter(l => l.confidence === 'high')
    assert.equal(
      leads.length,
      1,
      `${name}: exactly one high-confidence lead on the vulnerable twin (got ${JSON.stringify(vuln.missingGuardLeads.map(l => l.enclosingSymbol))})`,
    )
    const lead = leads[0]!
    assert.equal(
      lead.enclosingSymbol,
      expect.symbol,
      `${name}: lead names the unguarded privileged sibling`,
    )
    assert.equal(lead.language, expect.language)
    assert.deepEqual(
      [...lead.requiredRoles],
      [...expect.roles],
      `${name}: required roles come from the guarded siblings`,
    )
    assert.ok(lead.guardedSiblings.length >= 1)
    assert.equal(lead.rolePremise.kind, 'sibling_handler_premise')
    assert.deepEqual([...lead.rolePremise.requiredRoles], [...expect.roles])
    assert.ok(
      vuln.rolePremises.some(p => p.kind === 'whitebox_guard_premise'),
      `${name}: guarded siblings emit white-box guard premises`,
    )
    assert.equal(
      clean.missingGuardLeads.length,
      0,
      `${name}: clean twin has zero leads (got ${JSON.stringify(clean.missingGuardLeads.map(l => l.enclosingSymbol))})`,
    )
    assert.ok(
      clean.rules.length > vuln.rules.length - 1,
      `${name}: clean twin extracts the added guard rule`,
    )
    return vuln
  }

  return { extractPolicyModel, modelOf, assertTwin }
}

/** Structural tRPC builders: `adminProcedure` is a role guard because its definition chains a role-checking `.use()`. */
export const TRPC_ROLE_BUILDERS: Files = {
  'src/server/trpc.ts': [
    `export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)`,
    `export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {`,
    `  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return next()`,
    `})`,
  ].join('\n'),
}

/**
 * Real NestJS guard bodies on disk: a role-named / `*PermissionGuard` name alone never restricts (C6-P1, body-proven only),
 * so fixtures that expect admin premises ship the guard classes / factories with a live deny exit.
 */
export const NEST_GUARD_BODIES: Files = {
  // The guard module also registers the auth layer (`AUTH_WIRING`): the bodies read the principal it attaches.
  'src/engine/guards/nest-guards.ts': [
    AUTH_WIRING,
    `export const SettingsPermissionGuard = (flag: PermissionFlagType): Type<CanActivate> => {`,
    `  class SettingsPermissionMixin implements CanActivate {`,
    `    async canActivate(context: ExecutionContext): Promise<boolean> {`,
    `      const ok = await this.permissions.userHasWorkspaceSettingPermission(context.switchToHttp().getRequest().user, flag)`,
    `      if (ok === true) return true`,
    `      throw new PermissionsException()`,
    `    }`,
    `  }`,
    `  return mixin(SettingsPermissionMixin)`,
    `}`,
    `export function PermissionGuard(permission: WorkspacePermission): Type<CanActivate> {`,
    `  class PermissionMixin implements CanActivate {`,
    `    canActivate(context: ExecutionContext): boolean {`,
    `      if (!this.roles.memberHasPermission(context.switchToHttp().getRequest().user, permission)) throw new ForbiddenException()`,
    `      return true`,
    `    }`,
    `  }`,
    `  return mixin(PermissionMixin)`,
    `}`,
    `export class AdminPanelGuard implements CanActivate {`,
    `  canActivate(context: ExecutionContext): boolean {`,
    `    const request = GqlExecutionContext.create(context).getContext().req`,
    `    return userIsFullAdmin(request.user)`,
    `  }`,
    `}`,
  ].join('\n'),
}
