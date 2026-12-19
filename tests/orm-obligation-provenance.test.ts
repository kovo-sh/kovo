/**
 * ORM data-access obligations derive caller provenance and secondary-FK stems structurally (defensive QA, hermetic
 * fixtures only): schema-declared tenant ownership (never a stem table), AST / lexical caller taint (never session or
 * payload wordlists), guard-call shape (never permission vocabulary), and per-file clipping counted as dropped.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  collectDataAccessObligations,
  type DataAccessObligation,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { pythonDjangoSqlaAdapter } from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

function withRepo<T>(files: Readonly<Record<string, string>>, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dao-provenance-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const bySymbol = (
  obs: readonly DataAccessObligation[],
  kind: DataAccessObligation['kind'],
): string[] =>
  obs
    .filter(o => o.kind === kind)
    .map(o => o.enclosingSymbol)
    .sort()

const PRISMA_SCHEMA = [
  'model Organization {',
  '  id String @id',
  '}',
  'model Project {',
  '  id             String @id',
  '  organizationId String',
  '}',
  'model Label {',
  '  id String @id',
  '}',
  'model Widget {',
  '  id             String @id',
  '  name           String',
  '  organizationId String',
  '  projectId      String',
  '  labelId        String',
  '}',
].join('\n')

const WIDGET_SERVICE = [
  "import { prisma } from './db'",
  'export async function createFromInput({ ctx, input }: Args) {',
  '  return prisma.widget.create({ data: { projectId: input.projectId, labelId: input.labelId } })',
  '}',
  'export async function createFromSession({ ctx, input }: Args) {',
  '  return prisma.widget.create({ data: { name: input.name, projectId: ctx.session.user.projectId } })',
  '}',
  'export async function createFromLocal({ ctx, input }: Args) {',
  '  const { projectId } = input',
  '  return prisma.widget.create({ data: { name: input.name, projectId } })',
  '}',
  'export async function getBound(widgetId: string, user: User) {',
  '  const widget = await prisma.widget.findUnique({ where: { id: widgetId } })',
  '  await bindCheck(widget, user)',
  '  return widget',
  '}',
  'export async function getLogged(widgetId: string) {',
  '  const widget = await prisma.widget.findUnique({ where: { id: widgetId } })',
  '  await checkAccessLog(widget)',
  '  return widget',
  '}',
  'export async function getReturned(widgetId: string, user: User) {',
  '  const widget = await prisma.widget.findUnique({ where: { id: widgetId } })',
  '  return render(widget, user)',
  '}',
].join('\n')

test('TS secondary FK: schema-owned stems only, caller taint decides, principal / session values never flag', () => {
  withRepo({ 'prisma/schema.prisma': PRISMA_SCHEMA, 'src/widget.ts': WIDGET_SERVICE }, root => {
    const r = collectDataAccessObligations(root, { adapters: [tsPrismaTypeormAdapter], env: {} })
    assert.deepEqual(r.adapterErrors, [])
    assert.deepEqual(bySymbol(r.obligations, 'unverified_secondary_fk_binding'), [
      'createFromInput',
      'createFromLocal',
    ])
    const fk = r.obligations.find(o => o.enclosingSymbol === 'createFromInput')!
    // `Label` declares no tenant key and is no tenant root: its FK is not a secondary tenant-owned binding.
    assert.deepEqual(fk.secondaryFkFields, ['projectId'])
  })
})

test('TS post-fetch guard: a statement call binding the row to another reference satisfies; vocabulary alone does not', () => {
  withRepo({ 'prisma/schema.prisma': PRISMA_SCHEMA, 'src/widget.ts': WIDGET_SERVICE }, root => {
    const r = collectDataAccessObligations(root, { adapters: [tsPrismaTypeormAdapter], env: {} })
    assert.deepEqual(bySymbol(r.obligations, 'unscoped_entity_lookup'), [
      'getLogged',
      'getReturned',
    ])
  })
})

const DJANGO_MODELS = [
  'from django.db import models',
  'class Organization(models.Model):',
  '    name = models.CharField(max_length=80)',
  'class Project(models.Model):',
  '    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)',
  'class Widget(models.Model):',
  '    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)',
  '    project = models.ForeignKey(Project, on_delete=models.CASCADE)',
].join('\n')

const DJANGO_VIEWS = [
  'from .models import Widget',
  'def create_from_payload(request, payload):',
  '    return Widget.objects.create(project_id=payload.project_id)',
  'def create_from_body(request):',
  '    return Widget.objects.create(project_id=request.data["project_id"])',
  'def create_from_local(request):',
  '    pid = request.data["project_id"]',
  '    return Widget.objects.create(project_id=pid)',
  'def create_from_session(request):',
  '    return Widget.objects.create(project_id=request.user.profile.project_id)',
  'def create_from_global():',
  '    return Widget.objects.create(project_id=DEFAULT_PROJECT)',
].join('\n')

test('Python secondary FK: def-parameter taint and caller-fed locals flag; envelope principal chains and globals do not', () => {
  withRepo({ 'app/models.py': DJANGO_MODELS, 'app/views.py': DJANGO_VIEWS }, root => {
    const r = collectDataAccessObligations(root, { adapters: [pythonDjangoSqlaAdapter], env: {} })
    assert.deepEqual(r.adapterErrors, [])
    assert.deepEqual(bySymbol(r.obligations, 'unverified_secondary_fk_binding'), [
      'create_from_body',
      'create_from_local',
      'create_from_payload',
    ])
  })
})

test('per-file maxSitesPerFile clipping is counted as dropped obligations and marks the report truncated', () => {
  withRepo({ 'prisma/schema.prisma': PRISMA_SCHEMA, 'src/widget.ts': WIDGET_SERVICE }, root => {
    const full = collectDataAccessObligations(root, { adapters: [tsPrismaTypeormAdapter], env: {} })
    assert.equal(full.obligationsDropped, 0)
    assert.equal(full.truncated, false)
    const budgets = { ...resolveDataAccessObligationScanBudgets({ env: {} }), maxSitesPerFile: 1 }
    const clipped = collectDataAccessObligations(root, {
      adapters: [tsPrismaTypeormAdapter],
      budgets,
    })
    assert.equal(clipped.obligations.length, 1)
    assert.equal(clipped.obligationsDropped, full.obligations.length - 1)
    assert.equal(clipped.truncated, true)
  })
})
