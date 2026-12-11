/**
 * Validator false-dominance: structural resource-binding gates (principal x caller target, never input / schema
 * validators) and entry caller-taint seeding by AST provenance (never identifier vocabulary).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript'
import {
  callerParamNames,
  denyGateShape,
} from '../src/server/discovery/audit/privilege-tier-lattice.ts'

const parse = (body: string): ts.SourceFile =>
  ts.createSourceFile(
    'gate.ts',
    `async function h(input: any, session: any, ctx: any) {\n${body}\n}`,
    ts.ScriptTarget.Latest,
    true,
  )
const callIn = (sf: ts.SourceFile, callee: string): ts.CallExpression => {
  let found: ts.CallExpression | undefined
  const visit = (n: ts.Node): void => {
    if (!found && ts.isCallExpression(n) && n.expression.getText(sf) === callee) found = n
    ts.forEachChild(n, visit)
  }
  visit(sf)
  assert.ok(found, `call ${callee} present`)
  return found
}
const shapeOf = (body: string, callee: string, tainted?: ReadonlySet<string>) =>
  denyGateShape(callIn(parse(body), callee), tainted)

describe('validator false-dominance: resource binding needs principal x caller target', () => {
  it('input / schema validators never bind a resource (nor gate at all)', () => {
    const tuple = 'await validateInputs([environmentId, ZId], [limit, ZOptionalNumber])'
    assert.equal(shapeOf(tuple, 'validateInputs'), undefined)
    assert.equal(shapeOf('await validateInputs([environmentId, ZId])', 'validateInputs'), undefined)
    assert.equal(
      shapeOf('if (!Body.safeParse(input).success) throw new Error()', 'Body.safeParse'),
      undefined,
    )
    assert.equal(shapeOf('await assertValid(input.id, IdSchema)', 'assertValid'), undefined)
    assert.equal(
      shapeOf(
        'const v = z.string().parse(input.id)\nif (!v) throw new Error()',
        'z.string().parse',
      ),
      undefined,
    )
  })
  it('a caller-untainted root plus a caller target binds the resource (taint provenance, never names)', () => {
    const tainted = new Set(['input', 'environmentId'])
    const verify = 'await verifyUserAccess(session.userId, environmentId)'
    assert.deepEqual(shapeOf(verify, 'verifyUserAccess', tainted), {
      shape: 'assertion',
      bindsResource: true,
    })
    assert.deepEqual(
      shapeOf('await checkAccess(ctx.user.id, input.webhookId)', 'checkAccess', tainted),
      {
        shape: 'assertion',
        bindsResource: true,
      },
    )
    // R2: the same `session` / `ctx` roots are caller data once tainted; a name never makes a principal.
    const all = new Set(['input', 'environmentId', 'session', 'ctx'])
    assert.notEqual(shapeOf(verify, 'verifyUserAccess', all)?.bindsResource, true)
    // Fail-closed: with provenance absent nothing is a principal, so nothing binds a resource.
    assert.notEqual(shapeOf(verify, 'verifyUserAccess')?.bindsResource, true)
    assert.notEqual(
      shapeOf('await checkAccess(ctx.user.id, input.webhookId)', 'checkAccess')?.bindsResource,
      true,
    )
  })
  it('two caller references with no principal root never bind (unverified 2-arg inference deleted)', () => {
    const tainted = new Set(['input', 'environmentId', 'webhookId'])
    // Caller input alone carries no identity fact: never a gate, so never a binding one.
    assert.equal(shapeOf('await touch(environmentId, webhookId)', 'touch', tainted), undefined)
    assert.equal(shapeOf('await touch(input.a, input.b)', 'touch'), undefined)
    const local = 'const a = await load(input.a)\nawait touch(a, input.b)'
    assert.equal(shapeOf(local, 'touch')?.bindsResource, false)
  })
  it('validators are input-only by provenance, never by callee name (R2)', () => {
    // A module-level / imported schema constant is never a principal, even with caller taint known.
    const tainted = new Set(['environmentId'])
    const tuple = 'await validateInputs([environmentId, ZId])'
    assert.equal(shapeOf(tuple, 'validateInputs', tainted), undefined)
    // An ownership check over locally bound values stays a gate whatever its callee is named.
    const own =
      'const user = session.user\nconst doc = await load(input.id)\nif (!validateOwnership(user, doc)) throw new Error()'
    assert.deepEqual(shapeOf(own, 'validateOwnership'), { shape: 'decision', bindsResource: false })
    const ownTainted = shapeOf(own, 'validateOwnership', new Set(['input', 'doc']))
    assert.deepEqual(ownTainted, { shape: 'decision', bindsResource: true })
    // A literal capability token is an authorization input, never schema validation.
    const role = "if (!(await canAccess(input.id, 'admin'))) throw new Error()"
    assert.equal(shapeOf(role, 'canAccess')?.shape, 'decision')
  })
  it('with caller taint known, a non-tainted scope root counts as the context side', () => {
    const tainted = new Set(['dto'])
    assert.equal(
      shapeOf(
        'const orgId = await currentOrg()\nawait assertFolder(dto.folderId, orgId)',
        'assertFolder',
        tainted,
      )?.bindsResource,
      true,
    )
    assert.notEqual(
      shapeOf('await assertFolder(dto.folderId, dto.orgId)', 'assertFolder', tainted)
        ?.bindsResource,
      true,
    )
  })
  it('principal provenance: a request-envelope member beside a caller container is context (`req.user.id`)', () => {
    const tainted = new Set(['req'])
    const body = 'const { id } = req.body\nawait assertMember(req.user.id, req.params.id)'
    assert.equal(shapeOf(body, 'assertMember', tainted)?.bindsResource, true)
    // No envelope evidence and no taint: unknown provenance never counts as a principal (conservative).
    assert.notEqual(
      shapeOf('await assertMember(me.id, target.id)', 'assertMember')?.bindsResource,
      true,
    )
  })
})

describe('entry caller taint seeding (structural, zero parameter-name vocabulary)', () => {
  const params = (src: string): string[][] => {
    const sf = ts.createSourceFile('e.ts', src, ts.ScriptTarget.Latest, true)
    const fn = sf.statements[0] as ts.FunctionDeclaration
    return fn.parameters.map(callerParamNames)
  }
  it('a destructured input container is caller data; its sibling bindings are framework context', () => {
    assert.deepEqual(params('function h({ ctx, input }) {}'), [['input']])
    assert.deepEqual(params('function h({ next, body: b, ctx }) {}'), [['b']])
  })
  it('positional / container-free parameters are caller data whatever they are named (R2)', () => {
    assert.deepEqual(params('function h(session, ctx, res) {}'), [['session'], ['ctx'], ['res']])
    assert.deepEqual(params('function h({ ctx, session }) {}'), [['ctx', 'session']])
  })
})
