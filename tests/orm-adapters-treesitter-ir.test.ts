/**
 * ORM obligation adapters on the shared polyglot syntax IR (defensive QA, hermetic fixtures only): the obligation pass
 * reuses an index the policy walk already lowered (zero extra grammar calls), lowers each file at most once per pass,
 * reads Eloquent / Doctrine model facts structurally (commented-out or string-literal classes, traits, `$guarded`, and
 * `unguard()` calls are never facts), and fails closed with counts-only coverage when a file did not lower.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'

import {
  collectDataAccessObligations,
  type DataAccessObligationReport,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { phpLaravelEloquentAdapter } from '../src/server/discovery/audit/orm-adapters/php-laravel-eloquent.ts'
import {
  goGormAdapter,
  javaJpaAdapter,
  rubyActiveRecordAdapter,
} from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import {
  createPolyglotSyntaxIndex,
  type SyntaxLowerFn,
} from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'

after(() => closePolyglotParseClient())

const php = (...lines: string[]): string => ['<?php', '', ...lines, ''].join('\n')
const MIGRATION = php(
  "Schema::create('organizations', function (Blueprint $table) { $table->id(); $table->string('name'); });",
  "Schema::create('projects', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id'); });",
  "Schema::create('ghosts', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id'); });",
  "Schema::create('phantoms', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id'); });",
)
const FILES: Readonly<Record<string, string>> = {
  'database/migrations/m.php': MIGRATION,
  'app/Models/Project.php': php(
    'namespace App\\Models;',
    'class Project extends Model',
    '{',
    '    // use BelongsToTenant;',
    "    protected $fillable = ['name'];",
    '    public function organization() { return $this->belongsTo(Organization::class); }',
    '}',
  ),
  'app/Models/Ghost.php': php(
    'namespace App\\Models;',
    '/* class Ghost extends Model { protected $guarded = []; } */',
    '// class Ghost extends Model { use BelongsToTenant; }',
    "$doc = 'class Phantom extends Model { protected $guarded = []; use BelongsToTenant; }';",
    "$hint = 'Phantom::unguard()';",
  ),
  'app/Http/Controllers/ProjectController.php': php(
    'class ProjectController extends Controller',
    '{',
    '    public function show(string $id) { return Project::findOrFail($id); }',
    '}',
  ),
}

function withRepo<T>(fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orm-ir-'))
  try {
    for (const [rel, text] of Object.entries(FILES)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

/** A real grammar lowering that counts every grammar call it serves. */
function countingLower(): { readonly lower: SyntaxLowerFn; readonly calls: () => number } {
  const real = createPolyglotLowerFn({ deadlineAtMs: Date.now() + 60_000 })
  let calls = 0
  return {
    lower: (source, key) => {
      calls += 1
      return real(source, key)
    },
    calls: () => calls,
  }
}

const phpRels = Object.keys(FILES)
const summary = (r: DataAccessObligationReport): string[] =>
  r.obligations.map(o => `${o.kind}:${o.model}:${o.enclosingSymbol}`).sort()

test('orm ir: the obligation pass reuses the policy walk index (zero extra grammar calls) and lowers each file once', () => {
  withRepo(root => {
    const counter = countingLower()
    const host = createPolyglotSyntaxIndex(counter.lower)
    try {
      // The policy walk already lowered every PHP file through the run's shared index.
      for (const rel of phpRels)
        host.syntaxOf({ rel, realpath: resolve(root, rel), text: FILES[rel]! })
      assert.equal(counter.calls(), phpRels.length)
      const r = collectDataAccessObligations(root, {
        adapters: [phpLaravelEloquentAdapter],
        env: {},
        syntax: { kind: 'syntax_index', host, repoRoot: root },
      })
      assert.equal(
        counter.calls(),
        phpRels.length,
        'schema + obligation passes read the shared IR, never re-lower',
      )
      assert.deepEqual(r.syntaxCoverage, { parsed: phpRels.length, unparsed: 0 })
      assert.deepEqual(summary(r), ['unscoped_entity_lookup:Project:show'])
    } finally {
      host.dispose()
    }
    // A pass-scoped index (no shared syntax) still lowers each file exactly once across schema + collect.
    const own = countingLower(),
      ownHost = createPolyglotSyntaxIndex(own.lower)
    try {
      collectDataAccessObligations(root, {
        adapters: [phpLaravelEloquentAdapter],
        env: {},
        syntax: { kind: 'syntax_index', host: ownHost, repoRoot: root },
      })
      assert.equal(own.calls(), phpRels.length)
    } finally {
      ownHost.dispose()
    }
  })
})

test('orm ir: commented-out and string-literal classes, traits, $guarded and unguard() are never model facts', () => {
  withRepo(root => {
    const r = collectDataAccessObligations(root, { adapters: [phpLaravelEloquentAdapter], env: {} })
    // Ghost / Phantom exist only as migration tables, never as model classes; neither carries a mass-assignment fact.
    assert.equal(
      r.obligations.filter(o => o.kind === 'permissive_schema_mass_assignment').length,
      0,
    )
    // The commented-out tenant trait does not globally scope Project, so its unscoped findOrFail stays flagged.
    assert.deepEqual(summary(r), ['unscoped_entity_lookup:Project:show'])
    assert.equal(r.syntaxCoverage.unparsed, 0)
  })
})

test('orm ir: a non-call `->find` property hop never aborts the PHP adapter (other files keep their obligations)', () => {
  const files: Readonly<Record<string, string>> = {
    ...FILES,
    'app/Services/Finder.php': php(
      'class Finder',
      '{',
      '    public function peek($repo) { return $repo->find; }',
      '    public function load($em, string $id) { return $em->find(Project::class, $id); }',
      '}',
    ),
  }
  const root = mkdtempSync(join(tmpdir(), 'kovo-orm-ir-find-prop-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const r = collectDataAccessObligations(root, { adapters: [phpLaravelEloquentAdapter], env: {} })
    assert.deepEqual(r.adapterErrors, [])
    // The managed `$em->find(X::class, $id)` call beside the property read is still a site; `$repo->find` is not.
    assert.deepEqual(summary(r), [
      'unscoped_entity_lookup:Project:load',
      'unscoped_entity_lookup:Project:show',
    ])
    assert.equal(r.accessSites, 2)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('orm ir: a live tenant trait or addGlobalScope scopes the model; empty $guarded and unguard() are structural facts', () => {
  const live: Readonly<Record<string, string>> = {
    ...FILES,
    'app/Models/Project.php': php(
      'class Project extends Model',
      '{',
      '    use HasFactory, BelongsToTenant;',
      '}',
    ),
    'app/Models/Concerns/BelongsToTenant.php': php(
      'trait BelongsToTenant',
      '{',
      '    protected static function bootBelongsToTenant() { static::addGlobalScope(new TenantScope); }',
      '}',
    ),
    'app/Models/Ghost.php': php(
      'class Ghost extends \\Illuminate\\Database\\Eloquent\\Model',
      '{',
      '    protected $guarded = array();',
      '    protected static function booted() { static::addGlobalScope(new OrgScope); }',
      '}',
      'class Seeder extends Base { public function run() { Phantom::unguard(); } }',
    ),
  }
  const root = mkdtempSync(join(tmpdir(), 'kovo-orm-ir-live-'))
  try {
    for (const [rel, text] of Object.entries(live)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const r = collectDataAccessObligations(root, { adapters: [phpLaravelEloquentAdapter], env: {} })
    assert.deepEqual(summary(r), [
      'permissive_schema_mass_assignment:Ghost:(module)',
      'permissive_schema_mass_assignment:Phantom:run',
    ])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('orm ir: global scope comes from the trait IR declaration, never from the trait name', () => {
  const scopes: Readonly<Record<string, string>> = {
    'database/migrations/m.php': php(
      "Schema::create('organizations', function (Blueprint $table) { $table->id(); });",
      ...['projects', 'notes', 'tasks', 'docs', 'files'].map(
        t =>
          `Schema::create('${t}', function (Blueprint $table) { $table->id(); $table->foreignId('organization_id'); });`,
      ),
    ),
    // Relation helpers whose names read like scopes: no addGlobalScope anywhere in their IR.
    'app/Models/Concerns/BelongsToUser.php': php(
      'trait BelongsToUser',
      '{',
      '    public function user() { return $this->belongsTo(User::class); }',
      '}',
    ),
    'app/Models/Concerns/HasTenantName.php': php(
      'trait HasTenantName { public function tenantName() { return $this->name; } }',
    ),
    // A scoping trait under a neutral name, and one that scopes only through the trait it uses.
    'app/Models/Concerns/Visible.php': php(
      'trait Visible',
      '{',
      '    protected static function bootVisible() { static::addGlobalScope(new VisibleScope); }',
      '}',
    ),
    'app/Models/Concerns/Inherits.php': php(
      'trait Inherits { use \\App\\Models\\Concerns\\Visible; }',
    ),
    'app/Models/Project.php': php('class Project extends Model { use BelongsToUser; }'),
    'app/Models/Note.php': php('class Note extends Model { use HasTenantName; }'),
    // Declared nowhere in the repo: the name alone scopes nothing (fail closed).
    'app/Models/Doc.php': php('class Doc extends Model { use BelongsToProject; }'),
    'app/Models/Task.php': php('class Task extends Model { use Visible; }'),
    'app/Models/File.php': php('class File extends Model { use Inherits; }'),
    'app/Http/Controllers/C.php': php(
      'class C extends Controller',
      '{',
      ...['Project', 'Note', 'Doc', 'Task', 'File'].map(
        m => `    public function show${m}(string $id) { return ${m}::findOrFail($id); }`,
      ),
      '}',
    ),
  }
  const root = mkdtempSync(join(tmpdir(), 'kovo-orm-ir-scope-'))
  try {
    for (const [rel, text] of Object.entries(scopes)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const r = collectDataAccessObligations(root, { adapters: [phpLaravelEloquentAdapter], env: {} })
    assert.deepEqual(summary(r), [
      'unscoped_entity_lookup:Doc:showDoc',
      'unscoped_entity_lookup:Note:showNote',
      'unscoped_entity_lookup:Project:showProject',
    ])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('orm ir: files that did not lower contribute no model facts and are counted unparsed (fail closed)', () => {
  withRepo(root => {
    const faulting: SyntaxLowerFn = (source, key) => ({
      kind: 'unparsed',
      reason: 'parse_fault',
      rel: source.rel,
      lang: 'php',
      key,
      message: 'fixture fault',
    })
    const host = createPolyglotSyntaxIndex(faulting)
    try {
      const r = collectDataAccessObligations(root, {
        adapters: [phpLaravelEloquentAdapter],
        env: {},
        syntax: { kind: 'syntax_index', host, repoRoot: root },
      })
      assert.deepEqual(r.syntaxCoverage, { parsed: 0, unparsed: phpRels.length })
      // Migration tables still type the schema, but no model class (and no class-level fact) is read without IR.
      assert.equal(
        r.obligations.filter(o => o.kind === 'permissive_schema_mass_assignment').length,
        0,
      )
    } finally {
      host.dispose()
    }
  })
})

// ---- Ruby / Go / Java / Python on the shared IR ----------------------------------------------------------------------

const POLYGLOT_FILES: Readonly<Record<string, string>> = {
  'db/schema.rb': [
    'ActiveRecord::Schema.define(version: 2024) do',
    '  create_table "projects", force: :cascade do |t|',
    '    t.references "organization"',
    '    t.string "name"',
    '  end',
    'end',
    '',
  ].join('\n'),
  'app/models/note.rb': 'class Note < ApplicationRecord\n  belongs_to :organization\nend\n',
  'app/controllers/projects_controller.rb': [
    'class ProjectsController < ApplicationController',
    '  def show',
    '    @project = Project.find(params[:id])',
    '  end',
    '  def scoped',
    '    @project = Project.find_by(id: params[:id], organization_id: current_org.id)',
    '  end',
    '  def note',
    '    # Project.find(params[:id])',
    '    msg = "Project.find(params[:id])"',
    '    Note.find(params[:id])',
    '  end',
    '  def update_all',
    '    params.require(:project).permit!',
    '  end',
    'end',
    '',
  ].join('\n'),
  'handlers/invoice.go': [
    'package handlers',
    '',
    'type Invoice struct {',
    '\tID     uint',
    '\tTeamID uint',
    '\tAmount int',
    '}',
    '',
    'func GetInvoice(c *gin.Context) {',
    '\tvar invoice Invoice',
    '\tdb.',
    '\t\tWhere("amount > ?", 0).',
    '\t\tFirst(&invoice, c.Param("id"))',
    '}',
    '',
    'func ScopedInvoice(c *gin.Context) {',
    '\tvar invoice Invoice',
    '\tdb.Where(&Invoice{TeamID: teamOf(c)}).First(&invoice, c.Param("id"))',
    '}',
    '',
    'func Routes(r *gin.Engine) {',
    '\tr.PUT("/invoices", func(c *gin.Context) {',
    '\t\tinv := &Invoice{}',
    '\t\tc.ShouldBindJSON(inv)',
    '\t\tdb.Save(inv)',
    '\t})',
    '}',
    '',
  ].join('\n'),
  'src/main/java/acme/Doc.java': [
    'package acme;',
    '@Entity',
    'public class Doc {',
    '  @Id Long id;',
    '  @ManyToOne @JoinColumn(name = "organization_id") Organization organization;',
    '  private String title;',
    '}',
    '',
  ].join('\n'),
  'src/main/java/acme/DocRepository.java':
    'package acme;\npublic interface DocRepository extends JpaRepository<Doc, Long> {}\n',
  'src/main/java/acme/DocController.java': [
    'package acme;',
    'public class DocController {',
    '  private final DocRepository docs;',
    '  public Doc show(@PathVariable Long id) { return docs.findById(id).orElseThrow(); }',
    '  public Doc scopedByOrg(Long orgId, Long id) { return docs.findByOrganizationIdAndId(orgId, id); }',
    '  public Doc create(@RequestBody Doc body) { return docs.save(body); }',
    '}',
    '',
  ].join('\n'),
  'src/main/kotlin/acme/Legacy.kt': '@Entity\nclass Legacy(val organizationId: Long)\n',
  'app/models.py': [
    'from django.db import models',
    '',
    'class Survey(models.Model):',
    '    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)',
    '    title = models.CharField(max_length=100)',
    '',
  ].join('\n'),
  'app/views.py': [
    'def get_survey(request, pk):',
    '    # Survey.objects.get(pk=pk)',
    '    return Survey.objects.get(pk=pk)',
    '',
    'def scoped(request, pk):',
    '    return Survey.objects.filter(organization=request.user.organization).get(pk=pk)',
    '',
    'def doc_only(request, pk):',
    '    """Survey.objects.get(pk=pk) in a docstring is not a lookup."""',
    '    return None',
    '',
  ].join('\n'),
}
const POLYGLOT_ADAPTERS = [
  rubyActiveRecordAdapter,
  goGormAdapter,
  javaJpaAdapter,
  pythonDjangoSqlaAdapter,
] as const
const polyRels = Object.keys(POLYGLOT_FILES)
/** No site from a comment / string / docstring copy, a tenant-filtered derived query, or a keyed-struct filter. */
const EXPECTED_POLYGLOT: readonly string[] = [
  'permissive_schema_mass_assignment:Doc:(module)@src/main/java/acme/DocController.java:6',
  'permissive_schema_mass_assignment:Invoice:Routes@handlers/invoice.go:24',
  'permissive_schema_mass_assignment:Project:update_all@app/controllers/projects_controller.rb:14',
  'unscoped_entity_lookup:Doc:(module)@src/main/java/acme/DocController.java:4',
  // Multi-line chain: attributed to the `.First(` line, not the receiver line.
  'unscoped_entity_lookup:Invoice:GetInvoice@handlers/invoice.go:13',
  'unscoped_entity_lookup:Note:note@app/controllers/projects_controller.rb:11',
  'unscoped_entity_lookup:Project:show@app/controllers/projects_controller.rb:3',
  'unscoped_entity_lookup:Survey:get_survey@app/views.py:3',
]
const located = (r: DataAccessObligationReport): string[] =>
  r.obligations.map(o => `${o.kind}:${o.model}:${o.enclosingSymbol}@${o.file}:${o.line}`).sort()

function withPolyglotRepo<T>(fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orm-ir-poly-'))
  try {
    for (const [rel, text] of Object.entries(POLYGLOT_FILES)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('orm ir: Ruby / Go / Java / Python sites come from the IR (comments, strings, docstrings never; lines at the call)', () => {
  withPolyglotRepo(root => {
    const r = collectDataAccessObligations(root, { adapters: POLYGLOT_ADAPTERS, env: {} })
    assert.deepEqual(r.adapterErrors, [])
    assert.deepEqual(located(r), EXPECTED_POLYGLOT)
    // Kotlin has no grammar: its entity is never scraped lexically, it is counted unparsed (fail closed).
    assert.equal(r.syntaxCoverage.unparsed, 1)
  })
})

test('orm ir: polyglot adapters reuse the shared index (zero extra grammar calls) and fail closed without IR', () => {
  withPolyglotRepo(root => {
    const counter = countingLower()
    const host = createPolyglotSyntaxIndex(counter.lower)
    try {
      for (const rel of polyRels)
        host.syntaxOf({ rel, realpath: resolve(root, rel), text: POLYGLOT_FILES[rel]! })
      const lowered = counter.calls()
      const r = collectDataAccessObligations(root, {
        adapters: POLYGLOT_ADAPTERS,
        env: {},
        syntax: { kind: 'syntax_index', host, repoRoot: root },
      })
      assert.equal(
        counter.calls(),
        lowered,
        'schema + obligation passes read the shared IR, never re-lower',
      )
      assert.deepEqual(located(r), EXPECTED_POLYGLOT)
    } finally {
      host.dispose()
    }
    const faulting: SyntaxLowerFn = (source, key) => ({
      kind: 'unparsed',
      reason: 'parse_fault',
      rel: source.rel,
      lang: 'ruby',
      key,
      message: 'fixture fault',
    })
    const dead = createPolyglotSyntaxIndex(faulting)
    try {
      const r = collectDataAccessObligations(root, {
        adapters: POLYGLOT_ADAPTERS,
        env: {},
        syntax: { kind: 'syntax_index', host: dead, repoRoot: root },
      })
      assert.deepEqual(r.obligations, [])
      assert.equal(r.syntaxCoverage.parsed, 0)
      assert.ok(r.syntaxCoverage.unparsed > 0)
    } finally {
      dead.dispose()
    }
  })
})

// ---- Chained member receivers (`this.repo.findById(id)`, `self.payload.dict()`) ---------------------------------------

const CHAINED_FILES: Readonly<Record<string, string>> = {
  'src/main/java/acme/Doc.java': POLYGLOT_FILES['src/main/java/acme/Doc.java']!,
  'src/main/java/acme/DocRepository.java': POLYGLOT_FILES['src/main/java/acme/DocRepository.java']!,
  'src/main/java/acme/DocService.java': [
    'package acme;',
    'public class DocService {',
    '  private final DocRepository docs;',
    '  private final Cache cache;',
    '  public Doc show(Long id) { return this.docs.findById(id).orElseThrow(); }',
    '  public void drop(Long id) { this.docs.deleteById(id); }',
    '  public Doc scoped(Long orgId, Long id) { return this.docs.findByOrganizationIdAndId(orgId, id); }',
    '  public Doc cached(Long id) { return this.cache.findById(id); }',
    '}',
    '',
  ].join('\n'),
  'app/models.py': POLYGLOT_FILES['app/models.py']!,
  'app/services.py': [
    'from pydantic import BaseModel, ConfigDict',
    '',
    'class SurveyPatch(BaseModel):',
    '    model_config = ConfigDict(extra="allow")',
    '    title: str',
    '',
    'class SurveyService:',
    '    patch: SurveyPatch',
    '',
    '    def apply(self, pk):',
    '        Survey.objects.filter(pk=pk).update(**self.patch.dict())',
    '',
  ].join('\n'),
}

test('orm ir: chained member receivers (this.repo.findById, self.payload.dict) resolve their terminal receiver', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orm-ir-chained-'))
  try {
    for (const [rel, text] of Object.entries(CHAINED_FILES)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const r = collectDataAccessObligations(root, {
      adapters: [javaJpaAdapter, pythonDjangoSqlaAdapter],
      env: {},
    })
    assert.deepEqual(r.adapterErrors, [])
    // `this.docs` resolves to the typed `DocRepository` field; the tenant-filtered derived query and the untyped
    // `this.cache.findById` stay silent, exactly as for bare-identifier receivers.
    assert.deepEqual(located(r), [
      'permissive_schema_mass_assignment:Survey:apply@app/services.py:11',
      'unscoped_entity_lookup:Doc:(module)@src/main/java/acme/DocService.java:5',
      'unscoped_entity_lookup:Doc:(module)@src/main/java/acme/DocService.java:6',
      'unscoped_entity_lookup:Survey:apply@app/services.py:11',
    ])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
