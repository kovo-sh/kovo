/**
 * Repo auth wiring for guard-body identity tests. A guard read is identity only when principal provenance proves it
 * (guard-principal-provenance.ts): these fixtures supply the repo code that attaches the principal the guards read.
 */
import { collectGuardPrincipals } from '../../src/server/discovery/audit/guard-body-liveness.ts'

/** The repo's GraphQL context factory: hands the request a next-style handler receives on under `req` (a request hop). */
export const GQL_CONTEXT_FACTORY = `export const graphqlContext = (req: Request, res: Response, next: NextFunction) =>
  createHandler({ schema, context: () => ({ req }) })(req, res, next)
`
/**
 * The repo's own auth guards: each verifies the bearer token, fails closed on that verification's result and attaches the
 * verified principal at `req.user`, on the REST request and on the request read off the NestJS GraphQL context. The GraphQL
 * context factory hands the request on under `req`: that key is a request hop, so a REST attach is read through it too.
 */
export const AUTH_WIRING = `import { GqlExecutionContext } from '@nestjs/graphql'
import { JwtService } from '@nestjs/jwt'
export class JwtAuthGuard implements CanActivate {
  constructor(private readonly jwt: JwtService) {}
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest()
    const user = await this.jwt.verifyAsync(req.headers.authorization)
    if (!user) throw new UnauthorizedException()
    req.user = user
    return true
  }
}
export class GqlAuthGuard implements CanActivate {
  constructor(private readonly jwt: JwtService) {}
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const { req } = GqlExecutionContext.create(context).getContext()
    const user = await this.jwt.verifyAsync(req.headers.authorization)
    if (!user) throw new UnauthorizedException()
    req.user = user
    return true
  }
}
${GQL_CONTEXT_FACTORY}`
/** Principal paths of a repo whose auth layer is `AUTH_WIRING`. */
export const WIRED_PRINCIPALS = collectGuardPrincipals([AUTH_WIRING])
/** A fixture repo (`rel -> text`) with its auth layer registered at `src/auth/gql-auth.guard.ts`. */
export const withAuthWiring = <T extends Readonly<Record<string, string>>>(
  files: T,
): T & Record<string, string> => ({
  'src/auth/gql-auth.guard.ts': AUTH_WIRING,
  ...files,
})
