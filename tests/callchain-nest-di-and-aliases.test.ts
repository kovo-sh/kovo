/**
 * Static call-chain blind spots on monorepo NestJS / multi-line code: the polyglot CodeGraph indexes multi-line decorated
 * resolver methods (GraphQL `@Mutation` / `@Query` / `@ResolveField`) without mis-attaching `@UseGuards`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createPolyglotCodeGraph } from '../src/server/discovery/graph/code-graph-port.ts'

const RESOLVER = 'apps/api/src/application.resolver.ts'
const RESOLVER_SRC = [
  "import { UseGuards } from '@nestjs/common'",
  "import { Args, Mutation, Query, ResolveField, Resolver } from '@nestjs/graphql'",
  "import { ApplicationTokenService } from '@acme/lib'",
  "import { AdminPanelGuard } from '@app/guards/admin-panel.guard'",
  '',
  '@Resolver(() => Application)',
  'export class ApplicationResolver {',
  '  constructor(',
  '    private readonly tokenService: ApplicationTokenService,',
  '  ) {}',
  '',
  '  @Mutation(() => Application)',
  '  @UseGuards(AdminPanelGuard)',
  '  async renewApplicationTokens(',
  "    @Args('input') input: RenewTokensInput,",
  "    @Args('dryRun') dryRun: boolean,",
  '  ): Promise<string> {',
  '    auditTrail(dryRun)',
  '    return this.tokenService.renewTokens(input.applicationId)',
  '  }',
  '',
  '  @Query(() => Application)',
  "  async application(@Args('id') id: string): Promise<string> {",
  '    return id',
  '  }',
  '',
  "  @ResolveField('owner')",
  '  async ownerOf(',
  '    application: Application,',
  '  ): Promise<string> {',
  '    return application.ownerId',
  '  }',
  '}',
  '',
].join('\n')

describe('CodeGraph: multi-line decorated NestJS resolver methods', () => {
  const graph = createPolyglotCodeGraph('', { files: [{ path: RESOLVER, content: RESOLVER_SRC }] })

  test('indexes the multi-line @Mutation method and binds @UseGuards to it only', () => {
    const def = graph.findDefinitions('ApplicationResolver#renewApplicationTokens')
    assert.deepEqual(
      def.map(d => [d.kind, d.line]),
      [['method', 14]],
    )
    const chain = graph.traceMiddlewareChain(RESOLVER, 'renewApplicationTokens')
    assert.deepEqual(
      chain.map(s => [s.name, s.scope]),
      [['AdminPanelGuard', 'method']],
    )
    assert.deepEqual(graph.traceMiddlewareChain(RESOLVER, 'application'), [])
    assert.deepEqual(graph.traceMiddlewareChain(RESOLVER, 'ownerOf'), [])
  })

  test('GraphQL operation decorators bind routes to their methods (param decorators never bind)', () => {
    const [mutation] = graph.resolveRouteHandler(
      'MUTATION /graphql#Mutation.renewApplicationTokens',
    )
    assert.equal(mutation?.handlerLine, 14)
    assert.deepEqual(mutation?.middleware, ['AdminPanelGuard'])
    assert.equal(graph.resolveRouteHandler('QUERY /graphql#Query.application')[0]?.handlerLine, 23)
    assert.equal(graph.resolveRouteHandler('QUERY /graphql#Application.owner')[0]?.handlerLine, 28)
    assert.deepEqual(
      graph.membersOf?.('ApplicationResolver', RESOLVER).map(d => d.symbol),
      ['renewApplicationTokens', 'application', 'ownerOf'],
    )
  })
})
