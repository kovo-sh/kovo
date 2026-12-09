import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { parseDependencyManifests } from '../src/server/cve-broker.ts'
import { generateAndReviewPatch } from '../src/server/remediation/patch-workflow.ts'
import { runSafeTemplates } from '../src/server/surface-engine.ts'
import {
  loadSafeTemplates,
  selectTemplatesForTech,
  vendorApplianceTechTags,
} from '../src/templates/loader.ts'
import {
  mergeTechTags,
  techTagsFromManifests,
  techTagsFromResponse,
} from '../src/templates/tech-tags.ts'
import { transpileNucleiTemplate } from '../scripts/transpile-nuclei-templates.ts'
import { makeLabGrant, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
const compiledDir = join(repoRoot, 'src', 'templates', 'compiled')

// ============================================================================
// M4-T1: Compiled corpus is modern, ranked, and free of appliance noise
// ============================================================================

test('M4-T1: compiled corpus includes 2021+ CVEs and Express limit 60 selects 0 appliance templates', () => {
  const compiled = loadSafeTemplates({ dir: compiledDir, refresh: true })
  assert.equal(compiled.errors.length, 0, `compiled template errors: ${JSON.stringify(compiled.errors.slice(0, 2))}`)
  assert.ok(compiled.templates.length >= 1000, `expected >= 1000 compiled templates, got ${compiled.templates.length}`)

  const modern = compiled.templates.filter(t => t.cve && Number(t.cve.split('-')[1]) >= 2021)
  assert.ok(modern.length >= 100, `expected a meaningful modern CVE set, got ${modern.length}`)
  const years = new Set(modern.map(t => Number(t.cve!.split('-')[1])))
  assert.ok(years.has(2021), 'expected >= 2021 CVEs in compiled inventory')
  assert.ok(years.has(2025) || years.has(2026), 'expected 2025/2026 CVEs in compiled inventory')

  const expressSel = selectTemplatesForTech(compiled.templates, { techTags: ['express'], tier: 2, maxTemplates: 60 })
  assert.equal(expressSel.selected.length, 60)
  const appliance = expressSel.selected.filter(t => t.tech.some(tag => vendorApplianceTechTags.has(tag)))
  assert.deepEqual(appliance.map(t => t.id), [], 'Express target must never select vendor appliance templates')
  assert.ok(expressSel.selected.some(t => t.tech.includes('express')), 'expected Express-specific templates')

  // Empty fingerprint still runs universal exposure checks (never appliance checks).
  const genericSel = selectTemplatesForTech(compiled.templates, { techTags: [], tier: 2, maxTemplates: 60 })
  assert.ok(genericSel.selected.some(t => t.tech.includes('generic-web-exposure')), 'expected generic-web-exposure templates with an empty fingerprint')
  assert.equal(genericSel.selected.filter(t => t.tech.some(tag => vendorApplianceTechTags.has(tag))).length, 0)

  // Ranking: a legacy (<2021) CVE must not outrank a modern one for the same stack.
  const ranked = selectTemplatesForTech(compiled.templates, { techTags: [], tier: 2, maxTemplates: 400 }).selected
  const firstLegacy = ranked.findIndex(t => t.cve && Number(t.cve.split('-')[1]) < 2021)
  const firstModern = ranked.findIndex(t => t.cve && Number(t.cve.split('-')[1]) >= 2021)
  if (firstLegacy >= 0 && firstModern >= 0) assert.ok(firstModern < firstLegacy, 'modern CVEs must rank ahead of legacy CVEs')
})

test('M4-T2: transpiler splits generic into generic-web-exposure and vendor appliance tags (AEM is not GraphQL)', () => {
  const base = (id: string, name: string, path: string, tags: string) => [
    `id: ${id}`,
    'info:',
    `  name: ${name}`,
    '  severity: high',
    `  tags: ${tags}`,
    'http:',
    '  - method: GET',
    `    path: ["${path}"]`,
    '    matchers:',
    '      - type: word',
    '        part: body',
    '        words: [example]',
  ].join('\n')

  const aem = transpileNucleiTemplate(base('aem-querybuilder-bypass', 'AEM QueryBuilder Bypass', '/bin/querybuilder.json', 'aem,graphql'))
  assert.equal(aem.ok, true)
  if (aem.ok) {
    assert.ok(aem.template.tech.includes('aem'), `AEM template tagged ${aem.template.tech.join(',')}`)
    assert.ok(!aem.template.tech.includes('graphql'), 'AEM appliance template must not be mis-tagged as GraphQL')
  }

  const exposure = transpileNucleiTemplate(base('env-file-exposed-generic', 'Environment File Exposed', '/.env', 'exposure,misconfig'))
  assert.equal(exposure.ok, true)
  if (exposure.ok) assert.ok(exposure.template.tech.includes('generic-web-exposure'), `exposure template tagged ${exposure.template.tech.join(',')}`)
})

// ============================================================================
// M4-T6: Patch Gates 4/6 — skip semantics; caller compatibility only from a lab baseline replay
// ============================================================================

test('M4-T6: Gates 4 and 6 never pass offline; a route-disabling patch is never certified caller-compatible', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-m4-patch-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = 'app'
  mkdirSync(join(root, repo), { recursive: true })
  const relFile = 'server.ts'
  writeFileSync(join(root, repo, relFile), [
    'const app = express()',
    'app.get("/orders", (req, res) => {',
    '  const id = req.query.id',
    '  res.json(db.query("SELECT * FROM orders WHERE id=" + id))',
    '})',
    '',
  ].join('\n'))
  const fixBefore = '  const id = req.query.id\n  res.json(db.query("SELECT * FROM orders WHERE id=" + id))'
  const fixAfter = '  const id = Number.parseInt(String(req.query.id ?? "1"), 10)\n  res.json(db.query("SELECT * FROM orders WHERE id = $1", [id]))'

  const result = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: 'run-m4',
    finding: {
      id: 'finding-m4', origin: 'http://127.0.0.1:3000', title: 'SQL injection', cwe: 'CWE-89',
      category: 'injection-input', severity: 'high', status: 'confirmed',
      reason: 'Request input reaches a raw SQL query.', remediation: 'Parameterize the query.',
      evidenceIds: [], scopeRevision: 1,
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
    },
    repo,
    reposDir: root,
    candidatePatch: {
      fixBefore, fixAfter, rationale: 'Parameterize the query.',
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
      coverageInventory: [],
    },
  })
  const gate6 = result.gates.find(g => g.gate === 6)
  assert.ok(gate6)
  assert.equal(gate6.passed, false, 'Gate 6 must never be passed when no dynamic retest ran')
  assert.match(gate6.detail, /unverified|skipped/i)
  assert.equal(result.dynamicRetestVerdict, 'skipped')
  assert.equal(result.status, 'approved', 'host static gates 1-3 should still approve the safe patch')
  assert.equal(result.gates[3]?.passed, false, 'Gate 4 stays unverified without a lab baseline replay')
  assert.equal(result.callerCompatibility, 'needs_operator_step')

  // A route-disabling patch: without a lab, Gate 4 is undecided (only the Gate-6 before/after baseline replay
  // can show breaks_callers), so it must never be certified attacker_only or pass Gates 4/6.
  const breaking = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: 'run-m4-b',
    finding: {
      id: 'finding-m4-b', origin: 'http://127.0.0.1:3000', title: 'Broken patch', cwe: 'CWE-89',
      category: 'injection-input', severity: 'high', status: 'confirmed',
      reason: 'Request input reaches a raw SQL query.', remediation: 'Parameterize the query.',
      evidenceIds: [], scopeRevision: 1,
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
    },
    repo,
    reposDir: root,
    candidatePatch: {
      fixBefore, fixAfter: '  return res.status(403).end()', rationale: 'disable route',
      codeLocations: [{ repo, file: relFile, startLine: 3, endLine: 4 }],
      coverageInventory: [],
    },
  })
  assert.notEqual(breaking.callerCompatibility, 'attacker_only')
  assert.equal(breaking.gates[3]?.passed, false)
  assert.equal(breaking.gates[5]?.passed, false)
  assert.equal(breaking.dynamicRetestVerdict, 'skipped')
})

// ============================================================================
// M4-T7: Dynamic template placeholders target real 401/403 routes
// ============================================================================

test('M4-T7: runSafeTemplates resolves {{discovered_protected_path}} and skips it when discovery is empty', async (t) => {
  const dir = join(repoRoot, 'src', 'templates', 'nextjs')
  const fx = await startHttpFixture(t, (req, _body, res) => {
    const isProbe = Boolean(req.headers['x-middleware-subrequest'])
    if (req.url === '/admin' && isProbe) {
      res.statusCode = 200
      res.setHeader('content-type', 'text/html')
      res.end('<!doctype html><html><body>admin dashboard</body></html>')
      return
    }
    res.statusCode = req.url === '/admin' ? 403 : 404
    res.end('forbidden')
  })

  const withDiscovery = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runSafeTemplates(
    {
      origin: fx.origin,
      techFingerprint: ['nextjs'],
      templatesDir: dir,
      maxTemplates: 8,
      discoveredPaths: { protectedPaths: ['/admin'] },
    },
    new RequestBroker({ rejectUnauthorized: false }),
    makeLabGrant(fx.origin, { tier: 2 }),
    undefined,
    AbortSignal.timeout(20_000),
  ))
  assert.ok(withDiscovery.matches.some(m => m.templateId === 'nextjs-middleware-subrequest-bypass'), `expected dynamic-path match; skipped=${JSON.stringify(withDiscovery.skipped.slice(0, 3))}`)
  assert.ok(fx.requests.some(r => r.url === '/admin' && r.headers['x-middleware-subrequest']), 'probe must target the discovered protected route')

  const withoutDiscovery = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runSafeTemplates(
    {
      origin: fx.origin,
      techFingerprint: ['nextjs'],
      templatesDir: dir,
      maxTemplates: 8,
    },
    new RequestBroker({ rejectUnauthorized: false }),
    makeLabGrant(fx.origin, { tier: 2 }),
    undefined,
    AbortSignal.timeout(20_000),
  ))
  assert.equal(withoutDiscovery.matches.length, 0)
  assert.ok(withoutDiscovery.skipped.some(s => s.id === 'nextjs-middleware-subrequest-bypass' && /discovered path/i.test(s.reason)))
})

// ============================================================================
// M4-T8: Unified tech fingerprint (live + manifests) & SCA correlation
// ============================================================================

test('M4-T8: tech tags unify live headers with mounted manifests; SCA advisories cover Python/Java/Go/Ruby', async () => {
  const live = techTagsFromResponse({ 'x-powered-by': 'Next.js 14.2.0', server: 'nginx/1.25' }, '<div id="__next">shell</div>')
  const repo = techTagsFromManifests([
    { name: 'package.json', content: JSON.stringify({ dependencies: { express: '4.18.2', next: '14.2.0' } }) },
    { name: 'backend/requirements.txt', content: 'django==4.0.1\nfastapi==0.110.0\n' },
    { name: 'go.mod', content: 'require github.com/gin-gonic/gin v1.8.0\n' },
    { name: 'pom.xml', content: '<dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>6.0.10</version></dependency>' },
    { name: 'Gemfile', content: "gem 'rails', '7.0.4'\n" },
  ])
  const merged = mergeTechTags(live, repo)
  for (const expected of ['nextjs', 'express', 'django', 'fastapi', 'go', 'springboot', 'rails']) {
    assert.ok(merged.includes(expected), `expected merged tech tag ${expected}, got ${merged.join(',')}`)
  }

  const manifests = [
    { name: 'backend/requirements.txt', content: 'django==4.0.1\n' },
    { name: 'services/api/pom.xml', content: '<dependency><artifactId>spring-core</artifactId><version>6.0.10</version></dependency>' },
    { name: 'cmd/app/go.mod', content: 'require github.com/gin-gonic/gin v1.8.0\n' },
    { name: 'web/Gemfile', content: "gem 'rails', '7.0.4'\n" },
  ]
  const deps = parseDependencyManifests(manifests)
  assert.ok(deps.some(d => d.ecosystem === 'PyPI' && d.package === 'django' && d.version === '4.0.1'))
  assert.ok(deps.some(d => d.ecosystem === 'Maven' && d.package === 'spring-core'))
  assert.ok(deps.some(d => d.ecosystem === 'Go' && d.package.includes('gin-gonic')))
  assert.ok(deps.some(d => d.ecosystem === 'RubyGems' && d.package === 'rails'))
})
