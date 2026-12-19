/**
 * `hasPostFetchTenantCheck` takes REQUIRED bound names (the looked-up id / fetched row) from every ORM adapter: a
 * response call after a GORM lookup (`c.JSON(http.StatusNotFound, gin.H{...})`, `c.JSON(http.StatusOK, invoice)`)
 * must never read as a post-fetch tenant guard, while a real ownership comparison on the fetched row still does.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  collectDataAccessObligations,
  type DataAccessObligation,
  type OrmObligationAdapter,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  goGormAdapter,
  rubyActiveRecordAdapter,
} from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { phpLaravelEloquentAdapter } from '../src/server/discovery/audit/orm-adapters/php-laravel-eloquent.ts'
import { pythonDjangoSqlaAdapter } from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { hasPostFetchTenantCheck } from '../src/server/discovery/audit/post-fetch-guard-shape.ts'

function obligationsOf(
  adapter: OrmObligationAdapter,
  files: Readonly<Record<string, string>>,
): readonly DataAccessObligation[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-post-fetch-bound-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return collectDataAccessObligations(root, { adapters: [adapter], env: {} }).obligations
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const unscoped = (obs: readonly DataAccessObligation[], symbol: string): boolean =>
  obs.some(o => o.kind === 'unscoped_entity_lookup' && o.enclosingSymbol === symbol)

const goHandler = (body: readonly string[]): Record<string, string> => ({
  'go.mod': 'module example.com/billing\n\ngo 1.22\n',
  'handlers/invoice.go': [
    'package handlers',
    '',
    'import (',
    '\t"net/http"',
    '',
    '\t"github.com/gin-gonic/gin"',
    ')',
    '',
    'type Invoice struct {',
    '\tID     uint',
    '\tTeamID uint',
    '\tAmount int',
    '}',
    '',
    'func GetInvoice(c *gin.Context) {',
    '\tvar invoice Invoice',
    '\tid := c.Param("id")',
    ...body,
    '}',
    '',
  ].join('\n'),
})

test('GORM: a not-found response after db.First keeps unscoped_entity_lookup', () => {
  const obs = obligationsOf(
    goGormAdapter,
    goHandler([
      '\tif err := db.First(&invoice, id).Error; err != nil {',
      '\t\tc.JSON(http.StatusNotFound, gin.H{"error": "invoice not found"})',
      '\t\treturn',
      '\t}',
      '\tc.JSON(http.StatusOK, invoice)',
    ]),
  )
  assert.ok(unscoped(obs, 'GetInvoice'), 'a 404 response is not a tenant guard')
})

test('GORM: c.JSON(http.StatusOK, invoice) never binds the fetched row to an identity', () => {
  const obs = obligationsOf(
    goGormAdapter,
    goHandler(['\tdb.First(&invoice, id)', '\tc.JSON(http.StatusOK, invoice)']),
  )
  assert.ok(unscoped(obs, 'GetInvoice'), 'http.StatusOK is a package constant, not an identity')
})

test('GORM clean twin: invoice.TeamID != teamOf(c) after db.First stays suppressed', () => {
  const obs = obligationsOf(
    goGormAdapter,
    goHandler([
      '\tif err := db.First(&invoice, id).Error; err != nil {',
      '\t\tc.JSON(http.StatusNotFound, gin.H{"error": "invoice not found"})',
      '\t\treturn',
      '\t}',
      '\tif invoice.TeamID != teamOf(c) {',
      '\t\tc.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})',
      '\t\treturn',
      '\t}',
      '\tc.JSON(http.StatusOK, invoice)',
    ]),
  )
  assert.equal(unscoped(obs, 'GetInvoice'), false)
})

test('GORM: a tenant comparison on an unrelated value does not satisfy the bound lookup', () => {
  const obs = obligationsOf(
    goGormAdapter,
    goHandler([
      '\tdb.First(&invoice, id)',
      '\tother := loadOther(c)',
      '\tif other.TeamID != teamOf(c) {',
      '\t\treturn',
      '\t}',
      '\tc.JSON(http.StatusOK, invoice)',
    ]),
  )
  assert.ok(unscoped(obs, 'GetInvoice'), 'the check must consume the looked-up id or fetched row')
})

test('Django: the row bound by `doc = Model.objects.get(pk=pk)` satisfies a post-fetch comparison', () => {
  const models = [
    'from django.db import models',
    '',
    'class Organization(models.Model):',
    '    name = models.CharField(max_length=100)',
    '',
    'class Document(models.Model):',
    '    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)',
    '    title = models.CharField(max_length=100)',
  ].join('\n')
  const views = [
    'from .models import Document',
    '',
    'def guarded(request, pk):',
    '    doc = Document.objects.get(pk=pk)',
    '    if doc.organization_id != request.user.organization_id:',
    '        raise PermissionDenied()',
    '    return doc',
    '',
    'def responded(request, pk):',
    '    doc = Document.objects.get(pk=pk)',
    '    return Response(doc, status=status.HTTP_200_OK)',
  ].join('\n')
  const obs = obligationsOf(pythonDjangoSqlaAdapter, {
    'app/models.py': models,
    'app/views.py': views,
  })
  assert.equal(unscoped(obs, 'guarded'), false)
  assert.ok(unscoped(obs, 'responded'))
})

test('Ruby: an @ivar row binding and a PHP $row binding reach the post-fetch check', () => {
  const ruby = obligationsOf(rubyActiveRecordAdapter, {
    'db/schema.rb':
      'ActiveRecord::Schema.define(version: 2024) do\n  create_table "projects", force: :cascade do |t|\n    t.string "name"\n    t.references "organization"\n  end\nend\n',
    'app/controllers/projects_controller.rb': [
      'class ProjectsController < ApplicationController',
      '  def show',
      '    @project = Project.find(params[:id])',
      '    head :forbidden if @project.organization_id != current_user.organization_id',
      '  end',
      '',
      '  def open',
      '    @project = Project.find(params[:id])',
      '    render json: @project',
      '  end',
      'end',
    ].join('\n'),
  })
  assert.equal(unscoped(ruby, 'show'), false)
  assert.ok(unscoped(ruby, 'open'))
  const php = obligationsOf(phpLaravelEloquentAdapter, {
    'database/migrations/2024_01_01_000000_create_invoices_table.php': [
      '<?php',
      "Schema::create('invoices', function (Blueprint $table) {",
      '    $table->id();',
      "    $table->foreignId('team_id');",
      '});',
    ].join('\n'),
    'app/Models/Invoice.php': '<?php\nnamespace App\\Models;\nclass Invoice extends Model {}\n',
    'app/Http/Controllers/InvoiceController.php': [
      '<?php',
      'class InvoiceController extends Controller {',
      '    public function show($id) {',
      '        $invoice = Invoice::find($id);',
      '        if ($invoice->team_id !== auth()->user()->team_id) abort(403);',
      '        return $invoice;',
      '    }',
      '    public function open($id) {',
      '        $invoice = Invoice::find($id);',
      '        return response()->json($invoice, Response::HTTP_OK);',
      '    }',
      '}',
    ].join('\n'),
  })
  assert.equal(unscoped(php, 'show'), false)
  assert.ok(unscoped(php, 'open'))
})

test('boundNames is required: an empty set fails closed and omitting it is a compile error', () => {
  const lines = [
    'func GetInvoice(c *gin.Context) {',
    '\tdb.First(&invoice, id)',
    '\tif invoice.TeamID != teamOf(c) {',
    '\t\treturn',
    '\t}',
    '}',
  ]
  assert.equal(hasPostFetchTenantCheck(lines, 'lexical', 1, 2, 7, new Set(['invoice', 'id'])), true)
  assert.equal(
    hasPostFetchTenantCheck(lines, 'lexical', 1, 2, 7, new Set()),
    false,
    'no unbound fallback',
  )
  // @ts-expect-error boundNames is a required ReadonlySet<string> (no optional unbound mode)
  assert.throws(() => hasPostFetchTenantCheck(lines, 'lexical', 1, 2, 7))
})
