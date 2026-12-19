/**
 * TS Prisma / TypeORM / Drizzle obligation adapter and the JS row-binding of `verifiedSecondaryReference` run on the
 * `typescript-v6` AST (hermetic in-memory fixtures, defensive QA only): schema inference, unscoped PK lookups,
 * parameter-bound post-fetch checks, secondary-FK relation writes, and loose-schema mass assignment keep their verdicts,
 * and AST-only shapes a lexical scan missed (multiline chains, nested `where`) resolve structurally.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  mergeTenantModels,
  type DataAccessObligation,
  type RepoSourceFile,
  type RepoSourceIndex,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { tsPrismaTypeormAdapter } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import {
  hasPostFetchTenantCheck,
  verifiedSecondaryReference,
} from '../src/server/discovery/audit/post-fetch-guard-shape.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

const file = (rel: string, text: string): RepoSourceFile => ({
  rel,
  ext: rel.slice(rel.lastIndexOf('.')),
  text,
})
const indexOf = (files: readonly RepoSourceFile[]): RepoSourceIndex => ({
  files,
  truncated: false,
  bytesRead: files.reduce((n, f) => n + f.text.length, 0),
})

function run(files: readonly RepoSourceFile[]): {
  models: string[]
  obligations: readonly DataAccessObligation[]
  sites: string[]
} {
  const index = indexOf(files)
  const models = tsPrismaTypeormAdapter.inferSchemaTenantKeys('/repo', index, () => {
    throw new Error('ts adapter must not need the polyglot syntax source')
  })
  const keys = mergeTenantModels(models)
  const res = tsPrismaTypeormAdapter.collectObligations(
    '/repo',
    keys,
    index,
    resolveDataAccessObligationScanBudgets({}),
    () => {
      throw new Error('ts adapter must not need the polyglot syntax source')
    },
  )
  return {
    models: models.map(m => `${m.model}@${m.line}:${[...m.tenantKeys].sort().join('+')}`).sort(),
    obligations: res.obligations,
    sites: res.sites
      .map(
        s => `${s.model}.${s.op}@${s.enclosingSymbol}:${s.line}[${s.tenantPredicates.join('+')}]`,
      )
      .sort(),
  }
}
const shape = (obs: readonly DataAccessObligation[]): string[] =>
  obs
    .map(
      o =>
        `${o.kind}:${o.model}@${o.enclosingSymbol}:${o.line}${o.secondaryFkFields.length ? `[${o.secondaryFkFields.join(',')}]` : ''}`,
    )
    .sort()

const PRISMA_SCHEMA = [
  'model Organization {',
  '  id String @id',
  '}',
  'model Project {',
  '  id             String @id',
  '  organizationId String',
  '  organization   Organization @relation(fields: [organizationId], references: [id])',
  '}',
  'model Label {',
  '  id String @id',
  '}',
  'model Widget {',
  '\tid             String @id',
  '  name           String',
  '  organizationId String',
  '  projectId      String',
  '  labelId        String',
  '}',
].join('\n')

const PRISMA_SERVICE = [
  "import { prisma } from './db'",
  "import { z } from 'zod'",
  'const Patch = z.object({ name: z.string() }).passthrough()',
  'export async function getWidget(widgetId: string) {',
  '  const widget = await prisma.widget.findUnique({',
  '    where: { id: widgetId },',
  '    include: { project: { where: { organizationId: "x" } } },',
  '  })',
  '  return widget',
  '}',
  'export async function getScoped(widgetId: string, orgId: string) {',
  '  return prisma.widget.findFirst({ where: { id: widgetId, organizationId: orgId } })',
  '}',
  'export async function getChecked(widgetId: string, user: { organizationId: string }) {',
  '  const widget = await prisma.widget.findUnique({ where: { id: widgetId } })',
  '  if (widget.organizationId !== user.organizationId) throw new Error("no")',
  '  return widget',
  '}',
  'export async function bindLabel(input: { labelId: string; projectId: string }) {',
  '  return prisma.widget.create({ data: { name: "w", project: { connect: { id: input.projectId } }, labelId: input.labelId } })',
  '}',
  'export async function patchWidget(id: string, body: unknown) {',
  '  const patch = Patch.parse(body)',
  '  return prisma.widget.update({ where: { id, organizationId: "o" }, data: { ...patch } })',
  '}',
  'export async function rawWrite(req: { body: unknown }) {',
  '  return prisma.widget.create({ data: req.body })',
  '}',
].join('\n')

test('Prisma: schema inference, nested-where scoping, post-fetch checks, FK connect and loose/raw writes', () => {
  const r = run([
    file('prisma/schema.prisma', PRISMA_SCHEMA),
    file('src/widget.ts', PRISMA_SERVICE),
  ])
  assert.ok(r.models.includes('Widget@12:organization+project'), r.models.join(' | '))
  assert.deepEqual(shape(r.obligations), [
    'permissive_schema_mass_assignment:Widget@patchWidget:24[organizationId,projectId]',
    'permissive_schema_mass_assignment:Widget@rawWrite:27[organizationId,projectId]',
    'unscoped_entity_lookup:Widget@getWidget:5',
    'unverified_secondary_fk_binding:Widget@bindLabel:20[project]',
  ])
  // A tenant predicate nested under `include` never scopes the top-level `where` (AST top-level member only).
  assert.ok(r.sites.includes('Widget.read@getWidget:5[]'), r.sites.join(' | '))
  assert.ok(r.sites.includes('Widget.read@getScoped:12[organization]'), r.sites.join(' | '))
})

const TYPEORM_SERVICE = [
  "import { Entity, Column, PrimaryGeneratedColumn, Repository } from 'typeorm'",
  '@Entity()',
  'export class Invoice {',
  '  @PrimaryGeneratedColumn() id!: number',
  '  @Column() teamId!: string',
  '  @Column({ nullable: true }) note?: string',
  '}',
  'export class InvoiceService {',
  '  constructor(',
  '    @InjectRepository(Invoice)',
  '    private readonly invoices: CustomRepo,',
  '    private readonly typed: Repository<Invoice>,',
  '  ) {}',
  '  async show(id: number) {',
  '    return this.invoices.findOne({ where: { id } })',
  '  }',
  '  async drop(id: number) {',
  '    return this.typed',
  '      .delete(id)',
  '  }',
  '  async scoped(id: number, teamId: string) {',
  '    return this.typed.findOneBy({ id, teamId })',
  '  }',
  '  async viaBuilder(id: number) {',
  "    return this.typed.createQueryBuilder('i').where('i.id = :id', { id }).getOne()",
  '  }',
  '  async viaManager(workspaceId: string, id: number) {',
  "    const repo = await this.mgr.getRepositoryForWorkspace(workspaceId, 'invoice')",
  '    return repo.findOneBy({ id })',
  '  }',
  '}',
].join('\n')

test('TypeORM: @Entity fields, injected / typed / manager-scoped repos, multiline calls and query builders', () => {
  const r = run([file('src/invoice.service.ts', TYPEORM_SERVICE)])
  assert.deepEqual(r.models, ['Invoice@3:team'])
  assert.deepEqual(shape(r.obligations), [
    'unscoped_entity_lookup:Invoice@drop:18',
    'unscoped_entity_lookup:Invoice@show:15',
    'unscoped_entity_lookup:Invoice@viaBuilder:25',
  ])
  assert.ok(r.sites.includes('Invoice.read@scoped:22[team]'), r.sites.join(' | '))
  // The workspace-scoped manager wrapper carries its tenant argument into the filter.
  assert.ok(r.sites.includes('Invoice.read@viaManager:29[workspace]'), r.sites.join(' | '))
})

const DRIZZLE_SCHEMA = [
  "import { pgTable, serial, text, integer } from 'drizzle-orm/pg-core'",
  "export const documents = pgTable('document', {",
  "  id: serial('id').primaryKey(),",
  "  orgId: integer('org_id').notNull(),",
  "  title: text('title'),",
  '})',
].join('\n')
const DRIZZLE_USE = [
  "import { eq, and } from 'drizzle-orm'",
  'export async function readDoc(id: number) {',
  '  return db',
  '    .select()',
  '    .from(documents)',
  '    .where(eq(documents.id, id))',
  '}',
  'export async function readScoped(id: number, orgId: number) {',
  '  return db.select().from(documents).where(and(eq(documents.id, id), eq(documents.orgId, orgId)))',
  '}',
  'export async function dropDoc(id: number) {',
  '  return db.delete(documents).where(eq(documents.id, id))',
  '}',
].join('\n')

test('Drizzle: table inference and multiline select / delete chains', () => {
  const r = run([file('src/schema.ts', DRIZZLE_SCHEMA), file('src/docs.ts', DRIZZLE_USE)])
  assert.deepEqual(r.models, ['document@2:org', 'documents@2:org'])
  assert.deepEqual(shape(r.obligations), [
    'unscoped_entity_lookup:documents@dropDoc:12',
    'unscoped_entity_lookup:documents@readDoc:6',
  ])
  assert.ok(r.sites.includes('documents.read@readScoped:9[org]'), r.sites.join(' | '))
})

test('tRPC .input(z.looseObject) taints `input`; strict schemas never do', () => {
  const src = (schema: string): string =>
    [
      'export const rename = t.procedure',
      `  .input(${schema})`,
      '  .mutation(async ({ input }) => {',
      '    return prisma.widget.update({ where: { id: input.id, organizationId: input.org }, data: { ...input } })',
      '  })',
    ].join('\n')
  const loose = run([
    file('prisma/schema.prisma', PRISMA_SCHEMA),
    file('src/r.ts', src('z.looseObject({ id: z.string() })')),
  ])
  assert.ok(
    loose.obligations.some(o => o.kind === 'permissive_schema_mass_assignment'),
    shape(loose.obligations).join(' | '),
  )
  const strict = run([
    file('prisma/schema.prisma', PRISMA_SCHEMA),
    file('src/r.ts', src('z.object({ id: z.string() })')),
  ])
  assert.ok(
    !strict.obligations.some(o => o.kind === 'permissive_schema_mass_assignment'),
    shape(strict.obligations).join(' | '),
  )
})

test('verifiedSecondaryReference binds the fetched row through the JS declaration AST', () => {
  const checked = [
    'const label = await prisma.label.findUnique({ where: { id: input.labelId } })',
    'if (label.organizationId !== ctx.organizationId) throw new Error("no")',
  ].join('\n')
  assert.equal(verifiedSecondaryReference(checked, 'label', 'labelId'), true)
  // The declaration may span lines (a lexical same-line scan never bound this row).
  const multiline = checked.replace('const label = await', 'const label =\n  await')
  assert.equal(verifiedSecondaryReference(multiline, 'label', 'labelId'), true)
  const unchecked = [
    'const label = await prisma.label.findUnique({ where: { id: input.labelId } })',
    'console.log(label)',
  ].join('\n')
  assert.equal(verifiedSecondaryReference(unchecked, 'label', 'labelId'), false)
  // Python-style windows keep the lexical shape: no JS declaration binds a row.
  assert.equal(
    verifiedSecondaryReference('label = Label.objects.get(pk=label_id)\n', 'label', 'label_id'),
    false,
  )
})

test('hasPostFetchTenantCheck keeps its polyglot line contract', () => {
  const lines = [
    'def show(request, pk):',
    '    doc = Document.objects.get(pk=pk)',
    '    if doc.org_id != request.user.org_id:',
    '        raise PermissionDenied()',
    '    return doc',
  ]
  assert.equal(hasPostFetchTenantCheck(lines, 'lexical', 1, 2, 6, new Set(['doc', 'pk'])), true)
  assert.equal(
    hasPostFetchTenantCheck(lines.slice(0, 2), 'lexical', 1, 2, 3, new Set(['doc'])),
    false,
  )
})
