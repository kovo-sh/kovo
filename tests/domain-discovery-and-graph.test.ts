
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { parseDependencyManifests, parsePomDependencies } from '../src/server/cve-broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { cloneGithubRepos } from '../src/server/remediation/github-connector.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('repo sync history and dependency parsing (formerly v6-graph)', () => {
  /**
   * Preserved bounded git history in synced checkouts (agents run `git log` / `git diff`
   * directly) and Maven pom multi-dependency parsing. Fixtures are synthetic; no benchmark identifiers.
   */
  function makeTempDir(t: TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function writeTree(root: string, files: Record<string, string>): void {
    for (const [path, content] of Object.entries(files)) {
      const full = join(root, path)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content)
    }
  }

  function git(cwd: string, args: readonly string[]): string {
    return execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  }

  describe('github connector: preserved history', () => {
    test('clones with bounded depth and keeps a sanitized .git history', { timeout: 45_000 }, async t => {
      const work = makeTempDir(t, 'kovo-v6-git-')
      const source = join(work, 'source')
      const origin = join(work, 'origin')
      const bare = join(origin, 'acme', 'app.git')
      const pat = join(work, 'github.pat')
      writeFileSync(pat, 'dummy-token-1234567890', { mode: 0o600 })

      mkdirSync(source, { recursive: true })
      mkdirSync(join(origin, 'acme'), { recursive: true })
      execFileSync('git', ['init', '-b', 'main', source], { stdio: 'ignore' })
      git(source, ['config', 'user.email', 'test@kovo.local'])
      git(source, ['config', 'user.name', 'Kovo Test'])
      writeTree(source, {
        'package.json': JSON.stringify({ name: 'app', dependencies: { express: '^4.19.0' } }),
        'routes/users.ts': "router.get('/users/:id', requireAuth, getUser)\n",
      })
      git(source, ['add', '.'])
      git(source, ['commit', '-m', 'initial routes'])
      writeTree(source, {
        'routes/users.ts': [
          "router.get('/users/:id', requireAuth, getUser)",
          '// authorize before destructive handler',
          "router.delete('/users/:id', requireAuth, removeUser)",
        ].join('\n'),
      })
      git(source, ['add', '.'])
      git(source, ['commit', '-m', 'harden user route authorization'])
      execFileSync('git', ['clone', '--bare', source, bare], { stdio: 'ignore' })

      // The default clone is now shallow (DEFAULT_CLONE_DEPTH = 1); history mining opts into the
      // bounded 100-commit ceiling explicitly via `historyDepth`.
      const repos = await cloneGithubRepos(['acme/app'], join(work, 'data'), AbortSignal.timeout(30_000), {
        patPath: pat,
        gitBaseUrl: `file://${origin}`,
        historyDepth: 100,
      })
      assert.equal(repos.length, 1)
      const repo = repos[0]
      const checkout = join(work, 'data', 'acme', 'app')
      assert.equal(existsSync(join(checkout, '.git')), true, 'bounded .git history must be preserved')
      assert.equal(repo.gitHistory?.metadataPreserved, true)
      assert.equal(repo.gitHistory?.depth, 100)
      assert.ok(Number(git(checkout, ['rev-list', '--count', 'HEAD']).trim()) >= 2, 'bounded history keeps both commits')
      assert.match(git(checkout, ['log', '-p', '-1', '--', 'routes/users.ts']), /router\.delete\('\/users\/:id'/)

      const config = readFileSync(join(checkout, '.git', 'config'), 'utf8')
      assert.equal(/extraheader/i.test(config), false, 'credential headers must never persist in .git/config')
      assert.equal(/dummy-token/.test(config), false)

      const stripped = await cloneGithubRepos(['acme/app'], join(work, 'data-stripped'), AbortSignal.timeout(30_000), {
        patPath: pat,
        gitBaseUrl: `file://${origin}`,
        stripGitMetadata: true,
      })
      assert.equal(existsSync(join(work, 'data-stripped', 'acme', 'app', '.git')), false)
      assert.equal(stripped[0].gitHistory?.metadataPreserved, false)
      assert.equal(stripped[0].gitHistory?.depth, 1, 'default clone stays shallow')
    })
  })

  describe('cve broker: Maven dependencies', () => {
    test('parses multiple pom.xml dependency blocks with resolved properties', () => {
      const pom = [
        '<project>',
        '  <properties>',
        '    <spring.version>5.3.20</spring.version>',
        '    <auth.version>1.2.3</auth.version>',
        '  </properties>',
        '  <dependencies>',
        '    <dependency>',
        '      <groupId>org.springframework</groupId>',
        '      <artifactId>spring-web</artifactId>',
        '      <version>${spring.version}</version>',
        '    </dependency>',
        '    <dependency>',
        '      <groupId>com.example</groupId>',
        '      <artifactId>auth-lib</artifactId>',
        '      <version>${auth.version}</version>',
        '    </dependency>',
        '    <dependency>',
        '      <groupId>junit</groupId>',
        '      <artifactId>junit</artifactId>',
        '      <version>4.13</version>',
        '      <scope>test</scope>',
        '    </dependency>',
        '  </dependencies>',
        '</project>',
      ].join('\n')
      const deps = parsePomDependencies(pom, 'pom.xml')
      assert.deepEqual(deps, [
        { ecosystem: 'Maven', package: 'spring-web', version: '5.3.20', sourceFile: 'pom.xml' },
        { ecosystem: 'Maven', package: 'auth-lib', version: '1.2.3', sourceFile: 'pom.xml' },
      ])
      assert.deepEqual(parseDependencyManifests([{ name: 'pom.xml', content: pom }]), deps)
    })
  })
})

describe('mounted repo -> Phase-0 static routes (formerly v6-graphwire)', () => {
  /**
   * A mounted repo contributes only GraphQL SDL operation routes (wire-schema codec) to Phase 0; framework
   * source is navigated by agents with universal tools, never pre-harvested. SDL routes merge with the
   * declared/OpenAPI surface without duplicates, and a missing repo falls back cleanly.
   *
   * Fixtures are synthetic; no benchmark app, seed, route or challenge identifier is consulted.
   */
  function makeRepoDir(t: TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function writeTree(root: string, files: Record<string, string>): void {
    for (const [path, content] of Object.entries(files)) {
      const full = join(root, path)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content)
    }
  }

  const OPENAPI_SPEC = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'synthetic', version: '1' },
    paths: {
      '/api/v2/invoices/{id}': {
        get: { responses: { '200': { description: 'ok' } } },
        delete: { responses: { '204': { description: 'deleted' } } },
      },
      '/api/v2/reports': { get: { responses: { '200': { description: 'ok' } } } },
    },
  })

  async function runStaticRecon(input: {
    t: TestContext
    reposDir?: string
    origin: string
    openapi?: string
  }): Promise<{
    discovery: {
      requestsUsed: number
      frameworksDetected: string[]
      declaredSurface: { specs: number; unparsedSpecs: number; endpoints: number; params: number; sdlRoutes: number }
    }
    endpoints: ReturnType<ReturnType<typeof makeStore>['storage']['listEndpoints']>
  }> {
    const { storage } = makeStore(input.t, 'kovo-v6-graphwire-')
    const setup = await setupApprovedRun(storage, { seeds: [input.origin], budgetRequests: 900 })
    if (input.openapi) {
      storage.upsertProjectSpecRaw(setup.projectId, { name: 'reference.json', kind: 'openapi', content: input.openapi })
    }
    const grant: Grant = makeLabGrant(input.origin, { tier: 0 })
    await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 0,
      origins: [input.origin],
      budgetRequests: 900,
      reposDir: input.reposDir,
      personas: [],
      browser: null,
      assignmentId: 'asg-graphwire',
      onExchange: () => assert.fail('Tier-0 Phase-0 never issues live requests'),
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant,
      signal: AbortSignal.timeout(20_000),
    })
    const event = storage.eventsAfter(setup.runId, 0, 5_000).find(e => e.kind === 'phase0.discovery')
    const discovery = (typeof event?.detail === 'string' ? JSON.parse(event.detail) : event?.detail)
    return { discovery, endpoints: storage.listEndpoints(setup.runId, { origin: input.origin }) }
  }

  describe('v6 graphwire: SDL routes merged with declared surface', () => {
    test('mounted GraphQL SDL yields canonical operation routes beside OpenAPI; framework source is not crawled', async (t) => {
      const origin = 'https://app.graphwire.test'
      const reposDir = makeRepoDir(t, 'graphwire-sdl-')
      writeTree(reposDir, {
        'acme/app/schema.graphql': [
          'type Query {',
          '  invoice(id: ID!): Invoice',
          '}',
          'type Mutation {',
          '  archiveInvoice(id: ID!): Boolean',
          '}',
        ].join('\n'),
        'acme/app/src/app.ts': [
          "const express = require('express')",
          'const app = express()',
          "app.get('/api/v2/ledger/:id', requireAuth, getLedger)",
        ].join('\n'),
      })

      const { discovery, endpoints } = await runStaticRecon({ t, reposDir, origin, openapi: OPENAPI_SPEC })
      const keys = endpoints.map(endpoint => `${endpoint.method} ${endpoint.pathTemplate}`)
      assert.ok(keys.includes('POST /graphql'), `transport route stored (${keys.join(', ')})`)
      assert.ok(keys.includes('POST /graphql#gql:query:invoice'))
      assert.ok(keys.includes('POST /graphql#gql:mutation:archiveInvoice'))
      assert.ok(!keys.some(key => key.includes('/api/v2/ledger')), 'framework source routes are not pre-harvested')
      const invoices = endpoints.filter(endpoint => endpoint.pathTemplate === '/api/v2/invoices/:id')
      assert.equal(invoices.filter(endpoint => endpoint.method === 'GET').length, 1, 'declared GET is stored once')
      assert.equal(invoices.filter(endpoint => endpoint.method === 'DELETE').length, 1, 'declared DELETE is stored once')
      assert.ok(endpoints.some(endpoint => endpoint.method === 'GET' && endpoint.pathTemplate === '/api/v2/reports'))

      assert.equal(discovery.declaredSurface.sdlRoutes, 3, 'transport + two operation routes from the SDL')
      assert.equal(discovery.declaredSurface.specs, 1)
      assert.equal(discovery.declaredSurface.unparsedSpecs, 0)
      assert.deepEqual(discovery.frameworksDetected, ['graphql'])
      assert.equal(discovery.requestsUsed, 0, 'Tier-0 extraction never issues live requests')
    })

    test('declared-surface route count does not decrease when a repo is mounted', async (t) => {
      const origin = 'https://app.graphwire.test'
      const reposDir = makeRepoDir(t, 'graphwire-declared-')
      writeTree(reposDir, {
        'acme/app/src/app.ts': [
          "const express = require('express')",
          'const app = express()',
          "app.get('/api/v2/invoices/:id', getInvoice)",
        ].join('\n'),
      })
      const control = await runStaticRecon({ t, origin, openapi: OPENAPI_SPEC })
      const withRepo = await runStaticRecon({ t, reposDir, origin, openapi: OPENAPI_SPEC })

      const key = (endpoint: { method: string; pathTemplate: string }) => `${endpoint.method} ${endpoint.pathTemplate}`
      const controlKeys = new Set(control.endpoints.map(key))
      const repoKeys = new Set(withRepo.endpoints.map(key))
      for (const declared of controlKeys) {
        assert.ok(repoKeys.has(declared), `declared route ${declared} must survive repo ingestion`)
      }
      assert.ok(control.discovery.declaredSurface.endpoints > 0)
      assert.ok(withRepo.endpoints.length >= control.endpoints.length)
      assert.equal(control.discovery.declaredSurface.sdlRoutes, 0, 'no repo means no static SDL routes')
    })
  })

  describe('v6 graphwire: missing repo fallback', () => {
    test('falls back cleanly when no repo is mounted or the mounted repo has no SDL', async (t) => {
      const origin = 'https://app.graphwire.test'
      const { discovery, endpoints } = await runStaticRecon({ t, origin, openapi: OPENAPI_SPEC })
      assert.equal(discovery.declaredSurface.sdlRoutes, 0)
      assert.ok(endpoints.length >= 3, 'declared surface ingestion is unaffected by the missing repo')

      const emptyDir = makeRepoDir(t, 'graphwire-empty-')
      const empty = await runStaticRecon({ t, reposDir: emptyDir, origin, openapi: OPENAPI_SPEC })
      assert.equal(empty.discovery.declaredSurface.sdlRoutes, 0)
      assert.ok(!empty.endpoints.some(endpoint => endpoint.pathTemplate.startsWith('/graphql')))
    })
  })
})
