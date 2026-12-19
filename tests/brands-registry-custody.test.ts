/**
 * Brand custody contract (`scripts/brand-registry.json` <-> `src/shared/brands.ts`): every registered brand is an
 * exported type of the brands leaf, and a custody handle with no minter or reader stays withdrawn. The C91-W1
 * `AttestedWireEventRef` handle (pmr-8240ef38971b) was registered with no custodian: `HostWireEventLog` seals wire
 * events with its own `WireEventSeal`, so the brand must not come back as a hollow registry row or leaf export.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BRANDS = join(REPO_ROOT, 'src/shared/brands.ts')
const RETIRED = ['AttestedWireEventRef']

interface Registry {
  readonly brandsFile: string
  readonly brands: Readonly<Record<string, { readonly ownerFile: string }>>
}

/** Exported type names of the brands leaf (parser-only AST walk). */
function exportedBrandTypes(): Set<string> {
  const sf = ts.createSourceFile(BRANDS, readFileSync(BRANDS, 'utf8'), ts.ScriptTarget.Latest, true)
  const out = new Set<string>()
  for (const stmt of sf.statements) {
    const exported = ts
      .getModifiers(stmt as ts.HasModifiers)
      ?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
    if (exported && (ts.isTypeAliasDeclaration(stmt) || ts.isInterfaceDeclaration(stmt)))
      out.add(stmt.name.text)
  }
  return out
}

/** Type-checks a probe that names `B.<brand>` and returns the diagnostic codes it raised. */
function probeBrandCodes(brand: string): number[] {
  const file = join(REPO_ROOT, 'tests/__brand_registry_probe__.ts')
  const source = `import type * as B from '${BRANDS}'\nexport type Probe = B.${brand}\n`
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const readFile = host.readFile.bind(host)
  host.readFile = name => (resolve(name) === file ? source : readFile(name))
  const fileExists = host.fileExists.bind(host)
  host.fileExists = name => resolve(name) === file || fileExists(name)
  const getSourceFile = host.getSourceFile.bind(host)
  host.getSourceFile = (name, lang, ...rest) =>
    resolve(name) === file
      ? ts.createSourceFile(name, source, lang)
      : getSourceFile(name, lang, ...rest)
  const program = ts.createProgram([file], options, host)
  const sf = program.getSourceFile(file)
  assert.ok(sf, 'probe source file must load')
  return ts.getPreEmitDiagnostics(program, sf).map(d => d.code)
}

const registry = JSON.parse(
  readFileSync(join(REPO_ROOT, 'scripts/brand-registry.json'), 'utf8'),
) as Registry

test('every registered brand is an exported type of the brands leaf', () => {
  assert.equal(registry.brandsFile, 'src/shared/brands.ts')
  const exported = exportedBrandTypes()
  const missing = Object.keys(registry.brands).filter(name => !exported.has(name))
  assert.deepEqual(missing, [], 'registry rows must name exported brands')
})

test('the custodian-less wire-event handle stays withdrawn from the registry and the brands leaf', () => {
  for (const brand of RETIRED) {
    assert.ok(!Object.hasOwn(registry.brands, brand), `${brand} must not be re-registered`)
    assert.ok(
      !exportedBrandTypes().has(brand),
      `${brand} must not be re-exported by the brands leaf`,
    )
    // TS2694: namespace has no exported member.
    assert.deepEqual(probeBrandCodes(brand), [2694], `${brand} must not resolve on the brands leaf`)
  }
  assert.deepEqual(
    probeBrandCodes('ConfirmedPremise<"k">'),
    [],
    'a live brand still resolves (probe sanity)',
  )
})
