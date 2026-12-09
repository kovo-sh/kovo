import assert from 'node:assert/strict'
import { execFile as execFileCb } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  compiledTemplateLimitCeiling,
  defaultCompiledTemplateLimit,
  loadSafeTemplates,
  parseSafeTemplateYaml,
  selectTemplatesForTech,
  TemplateValidationError,
} from '../src/templates/loader.ts'
import { MiniYamlError, parseMiniYaml } from '../src/templates/yaml.ts'
import { transpileNucleiDirectory, transpileNucleiTemplate } from '../scripts/transpile-nuclei-templates.ts'

const execFile = promisify(execFileCb)
const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))

function makeTempDir(t: test.TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  chmodSync(dir, 0o755)
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function dockerHasImage(image: string): Promise<boolean> {
  try {
    await execFile('docker', ['image', 'inspect', image], { timeout: 5_000 })
    return true
  } catch {
    return false
  }
}

// ============================================================================
// Suite 1: kovo-worker:v4 Hardened Offline Toolchain & worker-backend.ts
// ============================================================================

test('M3-T1: worker/Dockerfile & worker-backend.ts enforce kovo-worker:v4, TRIVY_CACHE_DIR, and 1536m/256 defaults', () => {
  const dockerfile = readFileSync(join(repoRoot, 'worker', 'Dockerfile'), 'utf8')
  const backendSrc = readFileSync(join(repoRoot, 'src', 'server', 'runtime', 'sandbox', 'worker-backend.ts'), 'utf8')
  const workerPkg = JSON.parse(readFileSync(join(repoRoot, 'worker', 'package.json'), 'utf8')) as { dependencies: Record<string, string> }
  const rootPkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { scripts: Record<string, string> }

  assert.match(dockerfile, /TRIVY_CACHE_DIR="\/opt\/trivy-cache"/)
  assert.match(dockerfile, /USER 10001:10001/)
  assert.match(backendSrc, /image = 'kovo-worker:v4'/)
  assert.match(backendSrc, /1536/)
  assert.match(backendSrc, /256/)
  assert.match(backendSrc, /4096/)
  assert.match(backendSrc, /384/)
  assert.ok(workerPkg.dependencies['@swc/core'], 'worker/package.json must include @swc/core')
  assert.ok(workerPkg.dependencies.acorn, 'worker/package.json must include acorn')
  assert.ok(rootPkg.scripts['worker:build']?.includes('kovo-worker:v4'))
  assert.ok(rootPkg.scripts['templates:transpile']?.includes('transpile-nuclei-templates.ts'))
})

test('M3-T4: kovo-worker:v4 runs scripts as uid 10001 and denies network/RO-mount writes', async (t) => {
  if (!(await dockerHasImage('kovo-worker:v4'))) {
    t.skip('kovo-worker:v4 image not built')
    return
  }
  const reposDir = makeTempDir(t, 'kovo-m3-sec-')
  const appDir = join(reposDir, 'app')
  mkdirSync(appDir, { recursive: true })
  writeFileSync(join(appDir, 'index.ts'), 'export const ok = true\n')

  const backend = new LinuxWorkerBackend()
  const session = await backend.openSession(randomUUID(), AbortSignal.timeout(30_000), { reposDir })
  t.after(() => session.close())

  const scriptRes = await session.runScript({
    runtime: 'node',
    code: `
import fs from 'node:fs';
import net from 'node:net';
let roErr = false;
try { fs.writeFileSync('/repos/app/pwn.txt', 'x'); } catch { roErr = true; }
const sock = net.connect({ host: '1.1.1.1', port: 80, timeout: 500 });
sock.on('error', () => { process.stdout.write(JSON.stringify({ uid: process.getuid(), roErr, netBlocked: true })); });
sock.on('connect', () => { process.stdout.write(JSON.stringify({ uid: process.getuid(), roErr, netBlocked: false })); sock.destroy(); });
`,
    timeoutMs: 10_000,
  }, AbortSignal.timeout(15_000))
  const probe = JSON.parse(scriptRes.stdout) as { uid: number; roErr: boolean; netBlocked: boolean }
  assert.equal(probe.uid, 10001)
  assert.equal(probe.roErr, true)
  assert.equal(probe.netBlocked, true)
})

// ============================================================================
// Suite 4: MiniYaml, loader.ts & Safe Nuclei Transpiler (Feature #21)
// ============================================================================

test('M3-T12: MiniYaml strictness BVA accepts valid escapes/maps and rejects dangerous YAML constructs', () => {
  const ok = parseMiniYaml('id: test-id\nname: "Hello \\u003cworld\\u003e"\nsingle: \'it\'\'s fine\'\nflow: { a: 1, b: [true, "x"] }\n') as Record<string, unknown>
  assert.equal(ok.name, 'Hello <world>')
  assert.equal(ok.single, "it's fine")

  const invalidCases = [
    '\tid: tabbed',
    'a: 1\na: 2',
    '__proto__: { polluted: true }',
    'a: &anc value',
    'a: *alias',
    'a: !!js/function "1"',
    'a: |\n  block scalar',
    'a: >\n  folded scalar',
    '<<: { a: 1 }',
    'a: 1\n---\nb: 2',
    'a: 1\n...',
    '&anc foo: bar',
  ]
  for (const bad of invalidCases) {
    assert.throws(() => parseMiniYaml(bad), MiniYamlError, `MiniYaml must reject: ${bad}`)
  }
})

test('M3-T13: loader.ts safety gate blocks destructive, webshell, private IP, OAST, ReDoS, forbidden headers & unreviewed mutating methods', () => {
  const validTier3 = [
    'id: valid-tier3-post',
    'name: Valid Tier 3 POST',
    'severity: medium',
    'description: Safe Tier 3 POST check',
    'tech: [generic]',
    'requiresTier3: true',
    'request:',
    '  method: POST',
    '  path: /api/check?r={{rand}}',
    '  body: "{}"',
    'control:',
    '  method: GET',
    '  path: /.kovo-none-{{rand}}',
    'matchers:',
    '  - type: word',
    '    part: body',
    '    words: [ok]',
  ].join('\n')
  assert.equal(parseSafeTemplateYaml(validTier3).requiresTier3, true)

  const unsafeCases = [
    'id: bad-1\nname: Bad\nseverity: high\ndescription: encoded rm\ntech: [generic]\nrequest:\n  method: GET\n  path: /run?c=rm+-rf+/\ncontrol:\n  path: /c\nmatchers:\n  - type: word\n    words: [ok]',
    'id: bad-2\nname: Bad\nseverity: high\ndescription: meta ip\ntech: [generic]\nrequest:\n  method: GET\n  path: /p?u=169.254.169.254/latest\ncontrol:\n  path: /c\nmatchers:\n  - type: word\n    words: [ami]',
    'id: bad-3\nname: Bad\nseverity: high\ndescription: webshell\ntech: [generic]\nrequest:\n  method: GET\n  path: /p?c=<?php+system(1);?>\ncontrol:\n  path: /c\nmatchers:\n  - type: word\n    words: [ok]',
    'id: bad-4\nname: Bad\nseverity: high\ndescription: oast\ntech: [generic]\nrequest:\n  method: GET\n  path: /p?u=x.oast.fun\ncontrol:\n  path: /c\nmatchers:\n  - type: word\n    words: [ok]',
    'id: bad-5\nname: Bad\nseverity: high\ndescription: redos\ntech: [generic]\nrequest:\n  method: GET\n  path: /p\ncontrol:\n  path: /c\nmatchers:\n  - type: regex\n    regex: ["(a+)+$"]',
    'id: bad-6\nname: Bad\nseverity: high\ndescription: auth header\ntech: [generic]\nrequest:\n  method: GET\n  path: /p\n  headers:\n    Authorization: Bearer x\ncontrol:\n  path: /c\nmatchers:\n  - type: word\n    words: [ok]',
    'id: bad-7\nname: Bad\nseverity: high\ndescription: no control\ntech: [generic]\nrequest:\n  method: GET\n  path: /p\nmatchers:\n  - type: word\n    words: [ok]',
  ]
  for (const bad of unsafeCases) {
    assert.throws(() => parseSafeTemplateYaml(bad), TemplateValidationError)
  }
})

test('M3-T14: transpileNucleiTemplate & transpileNucleiDirectory enforce safety filters and rewrite interactsh placeholders', async (t) => {
  const inDir = makeTempDir(t, 'kovo-m3-nuc-in-')
  const outDir = makeTempDir(t, 'kovo-m3-nuc-out-')

  writeFileSync(join(inDir, 'dns-bad.yaml'), 'id: bad-dns\ninfo:\n  name: DNS\n  severity: high\ndns:\n  - name: "{{FQDN}}"\n')
  writeFileSync(join(inDir, 'dsl-bad.yaml'), 'id: bad-dsl\ninfo:\n  name: DSL Only\n  severity: medium\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/a"]\n    matchers:\n      - type: dsl\n        dsl: ["status_code == 200"]\n')
  writeFileSync(join(inDir, 'unknown-ph.yaml'), 'id: bad-ph\ninfo:\n  name: Unknown Placeholder\n  severity: medium\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/a?x={{custom_var}}"]\n    matchers:\n      - type: word\n        words: [ok]\n')
  writeFileSync(join(inDir, 'raw-good.yaml'), [
    'id: cve-2025-12345-raw',
    'info:',
    '  name: Raw HTTP SSRF Canary Check',
    '  severity: high',
    '  tags: nextjs,ssrf,cve',
    'http:',
    '  - raw:',
    '      - |',
    '        GET /api/proxy?u=https://{{interactsh-url}}/cb HTTP/1.1',
    '        Host: {{Hostname}}',
    '        X-Probe: {{randstr}}',
    '    matchers:',
    '      - type: word',
    '        part: interactsh_protocol',
    '        words:',
    '          - http',
  ].join('\n'))

  const report = await transpileNucleiDirectory(inDir, outDir)
  assert.equal(report.scanned, 4)
  assert.equal(report.transpiled, 1)
  assert.equal(report.rejected.length, 3)

  const emitted = readFileSync(join(outDir, 'cve-2025-12345-raw.yaml'), 'utf8')
  assert.ok(emitted.includes('{{kovo_canary_http}}'))
  assert.ok(emitted.includes('{{rand}}'))
  assert.ok(!emitted.includes('interactsh'))
  const parsed = parseSafeTemplateYaml(emitted)
  assert.equal(parsed.request.headers['X-Probe'], '{{rand}}')
  assert.ok(parsed.control?.path?.includes('kovo-none-{{rand}}'))

  // Direct transpileNucleiTemplate check
  assert.equal(transpileNucleiTemplate('id: x\ninfo:\n  name: Bad\n  severity: high\nhttp:\n  - method: POST\n    path: ["/a"]\n    matchers:\n      - type: word\n        words: [ok]\n').ok, false)
})

test('M3-T15: 100% of src/templates/compiled/ passes Zod validation (>= 1,000) and selectTemplatesForTech ranks stack tags ahead of generic', () => {
  const compiledDir = join(repoRoot, 'src', 'templates', 'compiled')
  const compiled = loadSafeTemplates({ dir: compiledDir, refresh: true })
  assert.equal(compiled.errors.length, 0, `Compiled errors: ${JSON.stringify(compiled.errors.slice(0, 3))}`)
  assert.ok(compiled.templates.length >= 1000, `Expected >= 1,000 compiled templates, got ${compiled.templates.length}`)

  const combined = loadSafeTemplates({ refresh: true })
  assert.equal(combined.errors.length, 0, `Combined template errors: ${JSON.stringify(combined.errors.slice(0, 3))}`)
  assert.ok(combined.templates.length >= compiled.templates.length + 30)

  assert.equal(defaultCompiledTemplateLimit, 150)
  assert.equal(compiledTemplateLimitCeiling, 400)

  const nextSel = selectTemplatesForTech(compiled.templates, { techTags: ['nextjs'], tier: 1 })
  assert.ok(nextSel.selected.length > 0 && nextSel.selected.length <= 150)
  assert.ok(nextSel.selected[0].tech.includes('nextjs'), `Expected explicit tech 'nextjs' ranked first, got ${nextSel.selected[0].tech.join(',')}`)

  const ceilingSel = selectTemplatesForTech(compiled.templates, { techTags: ['generic'], tier: 1, maxTemplates: 999 })
  assert.equal(ceilingSel.selected.length, 400)
})
