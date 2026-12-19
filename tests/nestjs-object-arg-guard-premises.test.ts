/**
 * NestJS GraphQL RBAC guards whose `canActivate` calls a permission helper with ONE options object
 * (`svc.userHasWorkspaceSettingPermission({ userWorkspaceId, setting, workspaceId, apiKeyId })`) are privilege checks: the body
 * classifier reads the object's property values like positional arguments, so static permission-flag guard factories
 * (`SettingsPermissionGuard(PermissionFlagType.WORKSPACE)`) bind admin premises instead of being stripped as non-role guards.
 *
 * 0-FP clean twins: auth-only guards, opt-out guards, a guard body not on disk, auth-only object-arg probes
 * (`isSessionValid({ req })`, spread `{ ...ctx }`), a check with no deny exit, reads / non-RBAC oracles, and an operation that
 * already carries a premise all bind nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyGuardBody,
  collectGuardPrincipals,
} from '../src/server/discovery/audit/guard-body-liveness.ts'
import { nestGuardShape } from '../src/server/discovery/audit/policy-callee-guards.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { AUTH_WIRING, GQL_CONTEXT_FACTORY } from './helpers/guard-principal-wiring.ts'

type Files = Readonly<Record<string, string>>

const OBJECT_ARG_BODY = `
      const ctx = GqlExecutionContext.create(context)
      const workspaceId = ctx.getContext().req.workspace.id
      const userWorkspaceId = ctx.getContext().req.userWorkspaceId
      const apiKeyId = ctx.getContext().req.apiKey?.id
      const hasPermission = await this.permissionsService.userHasWorkspaceSettingPermission({
        userWorkspaceId,
        setting: requiredPermission,
        workspaceId,
        apiKeyId,
      })
      if (hasPermission === true) {
        return true
      }
      throw new PermissionsException('denied', PermissionsExceptionCode.PERMISSION_DENIED)
`
/** Block-bodied mixin guard factory with the object-argument permission helper call (the enforcing body on disk). */
const SETTINGS_GUARD = `
import { CanActivate, ExecutionContext, Injectable, mixin, Type } from '@nestjs/common'
import { GqlExecutionContext } from '@nestjs/graphql'
export const SettingsPermissionGuard = (requiredPermission: PermissionFlagType): Type<CanActivate> => {
  @Injectable()
  class SettingsPermissionMixin implements CanActivate {
    constructor(private readonly permissionsService: PermissionsService) {}

    async canActivate(context: ExecutionContext): Promise<boolean> {${OBJECT_ARG_BODY}    }
  }
  return mixin(SettingsPermissionMixin)
}
`
const API_KEY_RESOLVER = `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
@UseGuards(WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.API_KEYS_AND_WEBHOOKS))
@MetadataResolver(() => ApiKey)
export class ApiKeyResolver {
  constructor(private readonly apiKeyService: ApiKeyService) {}

  @Mutation(() => ApiKey)
  async createApiKey(@Args('input') input: CreateApiKeyInput) {
    return this.apiKeyService.create(input)
  }

  @Mutation(() => ApiKey)
  async updateApiKey(@Args('input') input: UpdateApiKeyInput) {
    return this.apiKeyService.update(input)
  }

  @Mutation(() => ApiKey)
  async revokeApiKey(@Args('input') input: RevokeApiKeyInput) {
    return this.apiKeyService.revoke(input)
  }
}
`
const WORKSPACE_RESOLVER = `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
@MetadataResolver(() => WorkspaceEntity)
export class WorkspaceResolver {
  constructor(private readonly svc: WorkspaceService) {}

  @Mutation(() => WorkspaceEntity)
  @UseGuards(
    WorkspaceAuthGuard,
    SettingsPermissionGuard(PermissionFlagType.WORKSPACE),
  )
  async updateWorkspace(
    @Args('data') data: UpdateWorkspaceInput,
    @AuthWorkspace() { id }: WorkspaceEntity,
  ): Promise<WorkspaceEntity> {
    return this.svc.update(id, data)
  }

  @Query(() => UserEntity)
  @UseGuards(WorkspaceAuthGuard)
  async currentUser(@AuthUser() user: UserEntity) {
    return user
  }
}
`
/** Auth-only (workspace-member) operations: the clean twins of the governance mutations above. */
const MEMBER_RESOLVER = `
import { UseGuards } from '@nestjs/common'
import { Args, Mutation, Query } from '@nestjs/graphql'
@UseGuards(WorkspaceAuthGuard)
@MetadataResolver(() => ViewEntity)
export class ViewResolver {
  @Mutation(() => WorkspaceMember)
  async updateWorkspaceMemberSettings(@Args('input') input: UpdateMemberSettingsInput) {
    return this.svc.updateSettings(input)
  }

  @Mutation(() => Favorite)
  async createFavorite(@Args('input') input: CreateFavoriteInput) {
    return this.svc.createFavorite(input)
  }

  @Mutation(() => ViewEntity)
  async createView(@Args('input') input: CreateViewInput) {
    return this.svc.createView(input)
  }

  @Query(() => [ViewEntity])
  async findManyViews() {
    return this.svc.findMany()
  }
}
`
const WORKSPACE_AUTH_GUARD = `
export class WorkspaceAuthGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = GqlExecutionContext.create(context).getContext().req
    if (!request.workspace) throw new ForbiddenException()
    return true
  }
}
`
/** The repo's own auth middleware (fails closed on an invalid token): attaches the workspace / membership / API key a validated token resolves to. */
const AUTH_MIDDLEWARE = `
export class AuthMiddleware implements NestMiddleware {
  async use(req: Request, res: Response, next: () => void) {
    const data = await this.tokenService.validateToken(req)
    if (!data) throw new UnauthorizedException()
    req.workspace = data.workspace
    req.userWorkspaceId = data.userWorkspaceId
    req.apiKey = data.apiKey
    next()
  }
}
`
const PRINCIPALS = collectGuardPrincipals([AUTH_MIDDLEWARE, AUTH_WIRING])
const ON_DISK: Files = {
  'packages/server/src/engine/middlewares/auth.middleware.ts': AUTH_MIDDLEWARE,
  'packages/server/src/engine/graphql/graphql-context.ts': GQL_CONTEXT_FACTORY,
  'packages/server/src/engine/guards/settings-permission.guard.ts': SETTINGS_GUARD,
  'packages/server/src/engine/guards/workspace-auth.guard.ts': WORKSPACE_AUTH_GUARD,
  'packages/server/src/engine/core-modules/api-key/api-key.resolver.ts': API_KEY_RESOLVER,
  'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts': WORKSPACE_RESOLVER,
  'packages/server/src/engine/core-modules/view/view.resolver.ts': MEMBER_RESOLVER,
}

const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
const adminHints = (m: PolicyModel): string[] =>
  [
    ...new Set(
      m.rolePremises.filter(p => p.requiredRoles.includes('admin')).map(p => p.operationHint),
    ),
  ].sort()

const GOVERNANCE_MUTATIONS = [
  'POST /graphql#gql:mutation:createApiKey',
  'POST /graphql#gql:mutation:revokeApiKey',
  'POST /graphql#gql:mutation:updateApiKey',
  'POST /graphql#gql:mutation:updateWorkspace',
]

test('object-argument permission helper in canActivate is a privilege check (admin: true)', () => {
  assert.deepEqual(classifyGuardBody(OBJECT_ARG_BODY, PRINCIPALS), {
    verdict: 'proven_enforced',
    admin: true,
    tenant: false,
  })
  const inline = classifyGuardBody(
    `if (!(await this.permissions.userHasWorkspaceSettingPermission({ userWorkspaceId: req.userWorkspaceId, setting: flag }))) throw new ForbiddenException()\nreturn true`,
    PRINCIPALS,
  )
  assert.equal(inline.admin, true)
})

test('negative (0 FP): auth-only object-arg probes, spread arguments, and a check with no deny exit are not admin', () => {
  const sessionOnly = classifyGuardBody(
    `if (!(await this.auth.isSessionValid({ req }))) throw new UnauthorizedException()\nreturn true`,

    PRINCIPALS,
  )
  assert.equal(sessionOnly.admin, false, 'isSessionValid({ req })')
  const spread = classifyGuardBody(
    `if (!(await this.auth.userHasAccess({ ...ctx }))) throw new ForbiddenException()\nreturn true`,

    PRINCIPALS,
  )
  assert.equal(spread.admin, false, 'spread object argument')
  const spreadWithKeys = classifyGuardBody(
    `if (!this.auth.isValid({ ...ctx, userWorkspaceId })) throw new ForbiddenException()\nreturn true`,

    PRINCIPALS,
  )
  assert.equal(spreadWithKeys.admin, false, 'spread among named keys')
  const noDeny = classifyGuardBody(
    `const ok = await this.svc.userHasWorkspaceSettingPermission({ userWorkspaceId, setting: flag, workspaceId })\nthis.logger.log(ok)\nreturn true`,

    PRINCIPALS,
  )
  assert.notEqual(noDeny.verdict, 'proven_enforced', 'no deny exit')
  assert.equal(noDeny.admin, false)
})

test('class-level and multi-line method-level governance guards bind admin premises on every governance mutation', () => {
  const m = modelOf(ON_DISK)
  assert.deepEqual(adminHints(m), GOVERNANCE_MUTATIONS)
  const verified = resolveVerifiedRolePremise(m, 'POST /metadata#gql:mutation:createApiKey')
  assert.equal(verified?.requiredRole, 'admin')
})

test('negative (0 FP): auth-only member mutations / queries never resolve an admin premise', () => {
  const m = modelOf(ON_DISK)
  for (const op of [
    'POST /graphql#gql:mutation:updateWorkspaceMemberSettings',
    'POST /graphql#gql:mutation:createFavorite',
    'POST /graphql#gql:mutation:createView',
    'POST /graphql#gql:query:currentUser',
    'POST /graphql#gql:query:findManyViews',
  ]) {
    assert.ok(!adminHints(m).includes(op), op)
    assert.equal(resolveVerifiedRolePremise(m, op), undefined, op)
  }
})

test('negative (0 FP): opt-out guards and a guard body not on disk bind nothing', () => {
  assert.equal(
    nestGuardShape('SettingsPermissionGuard(PermissionFlagType.WORKSPACE)').adminDefault,
    false,
    'no proven canActivate body and no member-grant evidence: never a role (fail closed)',
  )
  for (const optOut of ['NoPermissionGuard', 'CustomPermissionGuard']) {
    const resolver = WORKSPACE_RESOLVER.replace(
      'SettingsPermissionGuard(PermissionFlagType.WORKSPACE)',
      optOut,
    )
    const m = modelOf({
      ...ON_DISK,
      'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts': resolver,
    })
    assert.ok(!adminHints(m).includes('POST /graphql#gql:mutation:updateWorkspace'), optOut)
  }
  const { 'packages/server/src/engine/guards/settings-permission.guard.ts': _guard, ...noBody } =
    ON_DISK
  assert.deepEqual(adminHints(modelOf(noBody)), [], 'unresolved guard body never restricts (C6-P1)')
})
