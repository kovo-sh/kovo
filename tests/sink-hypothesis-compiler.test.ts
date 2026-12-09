/**
 * SinkHypothesisCompiler structural pieces: privilege-tier lattice, AST deny-gate excision and shapes, SDL resolver-map
 * binding, data-access obligations, policy-model deny signals, budget ceilings and the Django / DRF SSRF polyglot entry
 * pass, each paired with a clean twin (properly guarded / scoped) that must yield zero hypotheses.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import ts from 'typescript'
import {
  denyGateShape,
  privilegeTierOf,
  residualDenyText,
} from '../src/server/discovery/audit/sink-callgraph-binder.ts'
import { ROLE_LADDER, ROLE_RANK } from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import {
  polyglotEntry,
  type PolyEmit,
} from '../src/server/discovery/audit/sink-polyglot-families.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'sink-compiler-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

describe('sink hypothesis compiler', () => {
  it('classifies structural guard evidence into the privilege-tier lattice (ladder-only roles)', () => {
    const role = (token: string) => ({ kind: 'role' as const, token })
    assert.equal(privilegeTierOf([], ROLE_LADDER), 'public')
    assert.equal(privilegeTierOf([role('requireAuth')], ROLE_LADDER), 'public')
    assert.equal(privilegeTierOf([{ kind: 'identity_gate' }], ROLE_LADDER), 'authenticated')
    assert.equal(privilegeTierOf([role('MANAGER')], ROLE_LADDER), 'tenant_member')
    assert.equal(privilegeTierOf([{ kind: 'resource_binding' }], ROLE_LADDER), 'tenant_member')
    assert.equal(
      privilegeTierOf([{ kind: 'identity_gate' }, role('OWNER')], ROLE_LADDER),
      'tenant_admin_or_owner',
    )
    assert.equal(privilegeTierOf([{ kind: 'step_up' }], ROLE_LADDER), 'step_up_mfa')
    // The admin threshold comes from the caller's ladder, not a binder-side role word.
    assert.equal(
      privilegeTierOf([role('MANAGER')], {
        roles: ROLE_RANK,
        adminRank: ROLE_RANK.indexOf('manager'),
      }),
      'tenant_admin_or_owner',
    )
  })
  it('excises only AST-classified weak deny gates: binding / identity gates go, opaque or owner checks stay', () => {
    const vetoes = (src: string) => residualDenyText(src, ROLE_LADDER).includes('Forbidden')
    assert.equal(
      vetoes('const m = await svc.lookup(id, req.user.id)\nif (!m) throw new ForbiddenException()'),
      false,
    )
    assert.equal(
      vetoes('const s = await getServerSession()\nif (!s) throw new ForbiddenException()'),
      false,
    )
    assert.equal(
      vetoes("if (!(await policy.check(req.user, 'team:delete'))) throw new ForbiddenException()"),
      true,
    )
    // A decision call tested directly is opaque policy, whatever its argument shape.
    assert.equal(
      vetoes('if (!(await svc.canEdit(doc, req.user))) throw new ForbiddenException()'),
      true,
    )
    // An operand that does not resolve to a lookup in the window stays opaque (conservative).
    assert.equal(vetoes('if (!allowed) throw new ForbiddenException()'), true)
    // Role tokens are AST nodes ranked on the canonical ladder: an owner-tier gate stays a veto.
    assert.equal(
      vetoes(
        "const m = await svc.lookup(id, req.user.id)\nif (m.role !== 'owner') throw new ForbiddenException()",
      ),
      true,
    )
    // A presence test that does not deny is not a gate.
    assert.equal(
      vetoes('const s = await getServerSession()\nif (!s) log(s)\nthrow new ForbiddenException()'),
      true,
    )
  })
})

const OBLIGATION_BASE: Readonly<Record<string, string>> = {
  'prisma/schema.prisma': `model Document {
  id String @id
  organizationId String
  projectId String
}
model Item {
  id String @id
  organizationId String
  folderId String
}
model Folder {
  id String @id
  organizationId String
}
`,
  'src/entities/widget.entity.ts': `@Entity()
export class Widget {
  @PrimaryGeneratedColumn() id: string
  @Column() workspaceId: string
}
`,
  'src/services/widget.service.ts': `export class WidgetService {
  constructor(
    @InjectRepository(Widget)
    private readonly widgets: WidgetRepo,
    private readonly ormManager: OrmManager,
  ) {}
  async one(id: string) {
    return this.widgets.findOneBy({ id })
  }
  async scoped(id: string, workspaceId: string) {
    const repo = await this.ormManager.getRepository(workspaceId, 'widget')
    return repo.findOneBy({ id })
  }
  async viaBuilder(id: string) {
    return this.widgets.createQueryBuilder('w').where('w.id = :id', { id }).getOne()
  }
}
`,
}
const actionsFile = (guarded: boolean): string => `'use server'
export const createItemAction = authActionClient
  .schema(z.object({ name: z.string(), folderId: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    ${guarded ? 'await prisma.folder.findFirst({ where: { id: parsedInput.folderId, organizationId: ctx.orgId } })' : 'await prisma.folder.findMany({ where: { organizationId: ctx.orgId } })'}
    const record = { ...parsedInput, organizationId: ctx.orgId }
    return prisma.item.create({ data: record })
  })

export const getDocumentAction = authActionClient
  .schema(z.object({ documentId: z.string() }))
  .action(async ({ parsedInput, ctx }) => {
    const doc = await prisma.document.findUnique({ where: { id: parsedInput.documentId } })
    ${guarded ? 'await assertAccess(doc, ctx.orgId)' : 'await logAccess(ctx.user.id)'}
    return doc
  })
`

describe('sink hypothesis compiler: structural (AST) replacements for lexical heuristics', () => {
  const sdlHits = (resolvers: string) =>
    compileSinkHypotheses({
      repoDir: repo({
        'src/db.ts': 'export const prisma: any = {}\n',
        'src/graphql/schema.ts': resolvers,
      }),
      routeIr: [],
      sdlOperations: [{ type: 'Mutation', field: 'renameDoc', file: 'schema.graphql', line: 1 }],
    }).hypotheses
  const resolverMap = (rootKey: string): string => `import { prisma } from '../db'
export const resolvers = {
  ${rootKey}: {
    renameDoc: async (_parent: unknown, args: { id: string; title: string }) =>
      prisma.doc.update({ where: { id: args.id }, data: { title: args.title } }),
  },
}
`
  it('binds an SDL root field to its resolver-map member by GraphQL root-type key (no file-name heuristic)', () => {
    const hit = sdlHits(resolverMap('Mutation')).find(h => h.kind === 'unscoped_orm_access')
    assert.ok(hit)
    assert.equal(hit.entrypointKind, 'graphql')
    assert.ok(hit.operationKey.includes('#gql:renameDoc'), hit.operationKey)
    assert.deepEqual(sdlHits(resolverMap('Helpers')), [])
  })
})

describe('data-access obligations: AST builder unwrapping + parameter-bound dominance', async () => {
  const { collectDataAccessObligations } =
    await import('../src/server/discovery/audit/data-access-obligations.ts')
  const { tsPrismaTypeormAdapter } =
    await import('../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts')
  const run = (guarded: boolean) =>
    collectDataAccessObligations(
      repo({ ...OBLIGATION_BASE, 'src/actions/item-actions.ts': actionsFile(guarded) }),
      { adapters: [tsPrismaTypeormAdapter] },
    ).obligations

  it('resolves multiline builder-chain actions to their exported symbol and flags DTO-spread FKs + unbound post-fetch checks', () => {
    const obs = run(false)
    const spread = obs.find(
      o => o.kind === 'unverified_secondary_fk_binding' && o.file === 'src/actions/item-actions.ts',
    )
    assert.ok(spread, JSON.stringify(obs))
    assert.equal(spread.enclosingSymbol, 'createItemAction')
    assert.deepEqual(spread.secondaryFkFields, ['folderId'])
    const lookup = obs.find(o => o.kind === 'unscoped_entity_lookup' && o.model === 'Document')
    assert.ok(lookup, 'an unrelated access-logging call must not dominate the lookup')
    assert.equal(lookup.enclosingSymbol, 'getDocumentAction')
  })

  it('suppresses only when the check consumes the looked-up id / fetched row or the FK under a tenant predicate', () => {
    const obs = run(true).filter(o => o.file === 'src/actions/item-actions.ts')
    assert.deepEqual(
      obs.map(o => `${o.kind}:${o.enclosingSymbol}`),
      [],
    )
  })

  it('covers @InjectRepository, workspace-scoped manager wrappers and createQueryBuilder', () => {
    const widget = run(true).filter(
      o => o.file === 'src/services/widget.service.ts' && o.kind === 'unscoped_entity_lookup',
    )
    assert.deepEqual(widget.map(o => o.enclosingSymbol).sort(), ['one', 'viaBuilder'])
  })
})

describe('policy model extractor: tier-aware deny signals', async () => {
  const { extractPolicyModel } =
    await import('../src/server/discovery/audit/policy-model-extractor.ts')
  const controller = (
    denyCondition: string,
  ): string => `import { Controller, Delete, Param, Post, ForbiddenException } from '@nestjs/common'
@Controller('teams')
export class TeamController {
  @Post(':id/members')
  @Roles('ADMIN')
  async addMember(@Param('id') id: string) {
    return this.svc.addMember(id)
  }

  @Delete(':id/members/:memberId')
  @Roles('OWNER')
  async removeMember(@Param('id') id: string) {
    return this.svc.removeMember(id)
  }

  @Delete(':id')
  async deleteTeam(@Param('id') id: string, @Req() req: any) {
    ${denyCondition}
    return this.svc.deleteTeam(id)
  }
}
`
  const leadsFor = (denyCondition: string) =>
    extractPolicyModel({
      repoRoot: repo({ 'src/teams/team.controller.ts': controller(denyCondition) }),
      env: {},
    }).missingGuardLeads.map(l => l.enclosingSymbol)

  it('a member-only 403 among owner/admin-guarded siblings is a lead (no blanket deny veto)', () => {
    assert.deepEqual(
      leadsFor(
        'const membership = await this.svc.membership(id, req.user.id)\n    if (!membership) throw new ForbiddenException()',
      ),
      ['deleteTeam'],
    )
  })
  it('an owner check or an uninterpretable policy deny stays conservative (0 leads)', () => {
    assert.deepEqual(
      leadsFor(
        'if (!(await this.svc.isTeamOwner(id, req.user.id))) throw new ForbiddenException()',
      ),
      [],
    )
    assert.deepEqual(
      leadsFor(
        "if (!(await this.policy.check(req.user, 'team:delete'))) throw new ForbiddenException()",
      ),
      [],
    )
  })
})

describe('C21 physical budget ceilings', async () => {
  const b = await import('../src/server/run-safety-budgets.ts')
  it('registers generous OOM ceilings', () => {
    assert.equal(b.NEXT_ACTIONS_PER_CHUNK_MAX, 500)
    assert.equal(b.NEXT_ACTIONS_PER_ORIGIN_MAX, 2_000)
    assert.equal(b.MAX_SINK_CALL_DEPTH, 5)
    assert.equal(b.APP_KNOWLEDGE_BRIEFING_MAX_CHARS, 64_000)
  })
})

describe('sink call-graph binder: structural deny-gate shapes (no callee-name grammar)', () => {
  /** Shape of the call to `target` inside `body` (syntax-only parse). */
  const shapeOf = (body: string, target: string) => {
    const sf = ts.createSourceFile(
      'gate.ts',
      `async function h(req: any, id: string, uid: string) {\n${body}\n}`,
      ts.ScriptTarget.Latest,
      true,
    )
    let found: ts.CallExpression | undefined
    const visit = (n: ts.Node): void => {
      if (!found && ts.isCallExpression(n) && n.expression.getText(sf) === target) found = n
      ts.forEachChild(n, visit)
    }
    visit(sf)
    assert.ok(found, `call ${target} present`)
    // Caller taint by provenance (request + the routed id); `uid` is an untainted context value, never a name match.
    return denyGateShape(found, new Set(['req', 'id']))
  }
  it('classifies assertion / decision / lookup gates by shape', () => {
    assert.deepEqual(shapeOf('await guardDoc(id, uid)', 'guardDoc'), {
      shape: 'assertion',
      bindsResource: true,
    })
    assert.deepEqual(shapeOf("await gateRole(uid, ['ADMIN'])", 'gateRole'), {
      shape: 'assertion',
      bindsResource: false,
    })
    assert.deepEqual(shapeOf('if (!(await svc.decide(id, uid))) throw new Error()', 'svc.decide'), {
      shape: 'decision',
      bindsResource: true,
    })
    assert.deepEqual(
      shapeOf('const m = await svc.find(id, uid)\nif (!m) return null', 'svc.find'),
      {
        shape: 'lookup',
        bindsResource: true,
      },
    )
  })
  it('rejects non-gate shapes: discarded single-reference calls, ORM object args, untested lookups', () => {
    assert.equal(shapeOf('await audit.log(id)', 'audit.log'), undefined)
    assert.equal(
      shapeOf('await db.doc.update({ where: { id }, data: req.body })', 'db.doc.update'),
      undefined,
    )
    assert.equal(shapeOf('const m = await svc.find(id, uid)\nreturn m', 'svc.find'), undefined)
    assert.equal(shapeOf('if (await svc.decide(id, uid)) console.log(id)', 'svc.decide'), undefined)
  })
})

describe('sink hypothesis compiler: Django / DRF outbound SSRF sinks (polyglot entry pass)', () => {
  const VIEWS = `import requests
from django.http import HttpResponse
from rest_framework.views import APIView
from rest_framework.response import Response

session = requests.Session()

def preview(request):
    url = request.POST.get("url")
    resp = requests.get(url)
    return HttpResponse(resp.text)

def mirror(request):
    target = request.POST["target"]
    resp = requests.request("GET", target)
    return HttpResponse(resp.status_code)

class FetchView(APIView):
    def get(self, request):
        link = request.query_params.get("link")
        return Response(session.get(link).text)

def cached(request):
    key = request.GET.get("k")
    note = request.session.get(key)
    value = redis_client.get(key)
    return HttpResponse(str(note) + str(value))
`
  const GUARD = `from urllib.parse import urlparse
ALLOWED_HOSTS = {"cdn.example.com"}

def is_allowed_host(url):
    parsed = urlparse(url)
    return parsed.scheme == "https" and parsed.hostname in ALLOWED_HOSTS

`
  const deny = (v: string, pad = '    '): string =>
    `${pad}if not is_allowed_host(${v}):\n${pad}    return HttpResponse(status=400)\n`
  const GUARDED = VIEWS.replace(
    'session = requests.Session()\n',
    `${GUARD}session = requests.Session()\n`,
  )
    .replace('    resp = requests.get(url)', `${deny('url')}    resp = requests.get(url)`)
    .replace('    resp = requests.request(', `${deny('target')}    resp = requests.request(`)
    .replace(
      '        return Response(session.get(',
      `${deny('link', '        ')}        return Response(session.get(`,
    )
  const lineOf = (text: string, needle: string): number =>
    text.split('\n').findIndex(l => l.includes(needle)) + 1
  /** Lexical polyglot pass over each view with its handler location bound (Django function views + DRF CBV). */
  const ssrf = (text: string): [string, number, readonly string[]][] => {
    const out: [string, number, readonly string[]][] = []
    const files = new Map([['shop/views.py', text]])
    for (const view of ['def preview(', 'def mirror(', 'def get(self', 'def cached(']) {
      const line = lineOf(text, view)
      const rec = { sourceFile: 'shop/urls.py', line: 1, handler: { file: 'shop/views.py', line } }
      const emit: PolyEmit = (k, _at, l, unbound) => {
        if (k === 'outbound_ssrf_sink') out.push([view, l, unbound])
      }
      assert.ok(polyglotEntry(rec as unknown as RouteGuardIRRecord, view, files, new Set(), emit))
    }
    return out
  }

  it('binds form-POST, requests.request and DRF query_params URL fetchers (not request.session / redis_client)', () => {
    assert.deepEqual(ssrf(VIEWS), [
      ['def preview(', lineOf(VIEWS, 'requests.get(url)'), ['url']],
      ['def mirror(', lineOf(VIEWS, 'requests.request('), ['target']],
      ['def get(self', lineOf(VIEWS, 'session.get(link)'), ['link']],
    ])
  })

  it('stays silent on the host-allowlist guarded clean twin (0 FP)', () => {
    assert.deepEqual(ssrf(GUARDED), [])
  })
})
