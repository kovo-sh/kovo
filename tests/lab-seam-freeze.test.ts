/**
 * c58 W1 seam freeze over the landed c57 Wave 3 lab seams consumed by `c58-zero-compose-lab-boot` (M2, M5):
 *
 * - `src/server/runtime/lab/lab-external-host.ts` (`LabExternalServicesHost`, `ext-host-state.json` custody)
 * - `src/server/runtime/lab/persona-bundle.ts` (multi-persona seed bundle loader)
 * - `src/domain/seed-recipe.ts` (seed recipe contract)
 *
 * Each module's exported declaration signatures (bodies and comments stripped, printed canonically by the TypeScript
 * printer) are pinned byte-for-byte, plus a sha256 over the non-exported type/const closure they reference (e.g.
 * `seedRecipeSchema` behind `SeedRecipe`), so a c57-side shape change fails here before it reaches the c58 lab bridge.
 * Compile-time equality pins cover the exact `LabExternalServicesHost` members the lab drives.
 *
 * An `ext-host-state.json` written before the retired mock fields were removed still loads: its signing key and captures
 * survive, the retired fields do not.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import type {
  LabExternalEndpoints,
  LabExternalHostRuntime,
  LabExternalHostSeed,
} from '../src/server/runtime/lab/lab-external-host.ts'

// ------------------------------------------------------------------------------------------ signature extraction

interface FrozenSurface {
  exports: Record<string, string>
  localClosure: string[]
  localClosureSha256: string
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  return ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some(m => m.kind === kind)
}

function isHiddenMember(m: ts.ClassElement): boolean {
  return (
    (m.name !== undefined && ts.isPrivateIdentifier(m.name)) ||
    hasModifier(m, ts.SyntaxKind.PrivateKeyword)
  )
}

function declaredNames(stmt: ts.Statement): string[] {
  if (ts.isVariableStatement(stmt))
    return stmt.declarationList.declarations.flatMap(d =>
      ts.isIdentifier(d.name) ? [d.name.text] : [],
    )
  if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isClassDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt)) &&
    stmt.name
  )
    return [stmt.name.text]
  return []
}

function frozenSurface(relPath: string): FrozenSurface {
  const text = readFileSync(join(import.meta.dirname, '..', relPath), 'utf8')
  const source = ts.createSourceFile(relPath, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const printer = ts.createPrinter({ removeComments: true, newLine: ts.NewLineKind.LineFeed })
  const print = (node: ts.Node): string =>
    printer.printNode(ts.EmitHint.Unspecified, node, source).replace(/\s+/g, ' ').trim()
  const printExport = (node: ts.Node): string => print(node).replace(/^export /, '')
  const f = ts.factory
  const member = (m: ts.ClassElement): string => {
    if (ts.isMethodDeclaration(m))
      return print(
        f.updateMethodDeclaration(
          m,
          m.modifiers,
          m.asteriskToken,
          m.name,
          m.questionToken,
          m.typeParameters,
          m.parameters,
          m.type,
          undefined,
        ),
      )
    if (ts.isConstructorDeclaration(m))
      return print(f.updateConstructorDeclaration(m, m.modifiers, m.parameters, undefined))
    if (ts.isGetAccessorDeclaration(m))
      return print(
        f.updateGetAccessorDeclaration(m, m.modifiers, m.name, m.parameters, m.type, undefined),
      )
    return print(m)
  }
  const signature = (stmt: ts.Statement, name: string): string => {
    if (ts.isFunctionDeclaration(stmt))
      return printExport(
        f.updateFunctionDeclaration(
          stmt,
          stmt.modifiers,
          stmt.asteriskToken,
          stmt.name,
          stmt.typeParameters,
          stmt.parameters,
          stmt.type,
          undefined,
        ),
      )
    if (ts.isClassDeclaration(stmt)) {
      const visible = stmt.members.filter(m => !isHiddenMember(m))
      const heritage = (stmt.heritageClauses ?? []).map(print).join(' ')
      return `class ${name}${heritage === '' ? '' : ` ${heritage}`} { ${visible.map(member).join(' ')} }`
    }
    if (ts.isVariableStatement(stmt)) {
      const decl = stmt.declarationList.declarations.find(
        d => ts.isIdentifier(d.name) && d.name.text === name,
      )
      assert.ok(decl, `${relPath}: export ${name} has no declarator`)
      return `const ${print(decl)}`
    }
    return printExport(stmt)
  }

  const locals = new Map<string, ts.Statement>()
  const exports: Record<string, string> = {}
  const roots: ts.Statement[] = []
  for (const stmt of source.statements) {
    if (ts.isImportDeclaration(stmt)) continue
    if (!hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
      if (!ts.isFunctionDeclaration(stmt))
        for (const name of declaredNames(stmt)) locals.set(name, stmt)
      continue
    }
    const names = declaredNames(stmt)
    assert.ok(
      names.length > 0,
      `${relPath}: unsupported export statement ${ts.SyntaxKind[stmt.kind]}`,
    )
    for (const name of names) exports[name] = signature(stmt, name)
    roots.push(stmt)
  }

  // Non-exported type/const declarations reachable from the exported surface (function bodies excluded).
  const closure = new Map<string, string>()
  const visit = (node: ts.Node): void => {
    if (ts.isClassElement(node) && isHiddenMember(node)) return
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isConstructorDeclaration(node)
    ) {
      node.parameters.forEach(visit)
      if (node.type) visit(node.type)
      return
    }
    if (ts.isIdentifier(node)) {
      const local = locals.get(node.text)
      if (local !== undefined && !closure.has(node.text)) {
        closure.set(node.text, print(local))
        visit(local)
      }
    }
    ts.forEachChild(node, visit)
  }
  roots.forEach(visit)
  const localClosure = [...closure.keys()].sort()
  const digest = createHash('sha256')
  for (const name of localClosure) digest.update(`${name}\0${closure.get(name)}\n`)
  return { exports, localClosure, localClosureSha256: digest.digest('hex') }
}

// ------------------------------------------------------------------------------------------ compile-time pins

type Exactly<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false

const hostTypePins: [
  Exactly<
    typeof LabExternalServicesHost.create,
    (seed: LabExternalHostSeed, runtime: LabExternalHostRuntime) => Promise<LabExternalServicesHost>
  >,
  Exactly<
    typeof LabExternalServicesHost.load,
    (runtime: LabExternalHostRuntime) => Promise<LabExternalServicesHost>
  >,
  Exactly<LabExternalServicesHost['start'], () => Promise<LabExternalEndpoints>>,
  Exactly<LabExternalServicesHost['close'], () => Promise<void>>,
  Exactly<keyof LabExternalEndpoints, 'oidc' | 'smtp' | 'http'>,
  Exactly<
    LabExternalEndpoints['oidc'],
    { socketPath: string; loopback: { host: '127.0.0.1'; port: number } | null }
  >,
] = [true, true, true, true, true, true]

// ------------------------------------------------------------------------------------------ frozen c57 surfaces

const FROZEN: Record<string, FrozenSurface> = {
  'src/server/runtime/lab/lab-external-host.ts': {
    exports: {
      LabExternalHostSeed:
        'interface LabExternalHostSeed { issuer: string; tokenLifetimeSec: number; captureBudgetBytes: number; }',
      LabExternalHostRuntime:
        "interface LabExternalHostRuntime { statePath: string; socketDir: string; loopback: 'enabled' | 'disabled'; nowMs: () => number; }",
      LabExternalEndpoint:
        "interface LabExternalEndpoint { socketPath: string; loopback: { host: '127.0.0.1'; port: number; } | null; }",
      LabExternalEndpoints:
        'interface LabExternalEndpoints { oidc: LabExternalEndpoint; smtp: LabExternalEndpoint; http: LabExternalEndpoint; }',
      LabExternalListenerFaults:
        'type LabExternalListenerFaults = Record<keyof LabExternalEndpoints, { count: number; lastMessage: string | null; }>;',
      LabExtCloneScope:
        'interface LabExtCloneScope { readonly clone: VmCloneListener; readonly smtp: MockSmtpInbox; ' +
        'readonly http: MockHttpSink; readonly sensors: LabPhysicalSensorJournal; ' +
        'readonly oidc: IdpIssuanceLedgerPlane; close(): Promise<void>; }',
      LabExternalServicesHost:
        'class LabExternalServicesHost { readonly oidc: MockOidcProvider; readonly smtp: MockSmtpInbox; ' +
        'readonly http: MockHttpSink; readonly sensors: LabPhysicalSensorJournal; ' +
        'constructor(seed: LabExternalHostSeed, runtime: LabExternalHostRuntime, ' +
        'services: { oidc: MockOidcProvider; smtp: MockSmtpInbox; http: MockHttpSink; sensors: LabPhysicalSensorJournal; }); ' +
        'static async create(seed: LabExternalHostSeed, runtime: LabExternalHostRuntime): Promise<LabExternalServicesHost>; ' +
        'static async load(runtime: LabExternalHostRuntime): Promise<LabExternalServicesHost>; ' +
        'applySignIn(config: LabIdpConfig | null): void; persistOnChange(onError: (err: unknown) => void): void; disown(): void; ' +
        'faults(): LabExternalListenerFaults; async start(): Promise<LabExternalEndpoints>; ' +
        'async openCloneScope(clone: VmCloneListener, ' +
        'sockets: Readonly<Record<keyof LabExternalEndpoints, string>>): Promise<LabExtCloneScope>; ' +
        'async persist(): Promise<void>; ' +
        'get captureBudgetBytes(): number; async close(): Promise<void>; }',
    },
    localClosure: [],
    localClosureSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  },
  'src/server/runtime/lab/persona-bundle.ts': {
    exports: {
      PersonaBundleErrorCode:
        "type PersonaBundleErrorCode = 'symlink' | 'open_failed' | 'not_regular_file' | 'owner_mismatch' | " +
        "'unsafe_mode' | 'invalid_json' | 'invalid_shape' | 'invalid_entry' | 'duplicate_handle';",
      PersonaBundleError:
        'class PersonaBundleError extends Error { readonly code: PersonaBundleErrorCode; ' +
        'readonly entryIndex: number | null; constructor(code: PersonaBundleErrorCode, message: string, ' +
        'entryIndex: number | null = null); }',
      StaticPersonaBundleEntry:
        "interface StaticPersonaBundleEntry extends PersonaBundleEntryBase { authKind: 'cookie' | 'bearer' | 'header'; " +
        'headerName: string | null; email: string | null; verifyPath?: string; }',
      LoginPersonaBundleEntry:
        "interface LoginPersonaBundleEntry extends PersonaBundleEntryBase { authKind: 'login'; loginConfig: PersonaLoginConfig; }",
      PersonaBundleEntry:
        'type PersonaBundleEntry = StaticPersonaBundleEntry | LoginPersonaBundleEntry;',
      loadPersonaBundleFile:
        'function loadPersonaBundleFile(filePath: string): PersonaBundleEntry[];',
    },
    localClosure: ['PersonaBundleEntryBase'],
    localClosureSha256: '6f7b3e229345efe2e23c17c8a2fae41f2aab21b5f10816c1958397c40ce9002d',
  },
  'src/domain/seed-recipe.ts': {
    exports: {
      HOST_MARKER_RE: 'const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/',
      seedRecipeDriftStages:
        "const seedRecipeDriftStages = [ 'pin', 'step', 'whoami', 'owner_readback', 'shared_audience', " +
        "'ext_capture_evicted', 'secret_leak', 'canary_partition', ] as const",
      SeedRecipeDriftStage: 'type SeedRecipeDriftStage = (typeof seedRecipeDriftStages)[number];',
      SeedRecipeDriftReason:
        "type SeedRecipeDriftReason = 'RECIPE_SCHEMA_INVALID' | 'RECIPE_REF_MALFORMED' | " +
        "'RECIPE_PLAINTEXT_SECRET_FORBIDDEN' | 'SHARED_OBJECT_CANARY_FORBIDDEN' | " +
        "'PRIVATE_CANARY_REQUIRES_TENANT_REF' | 'CANARY_OBJECT_UNDECLARED' | 'CANARY_TENANT_MISMATCH' | " +
        "'MINT_INPUT_INVALID';",
      SeedDriftOf:
        'interface SeedDriftOf<Reason extends string> { readonly stage: SeedRecipeDriftStage; readonly reason: Reason; ' +
        'readonly path: string; readonly detail: string; }',
      SeedRecipeResult:
        'type SeedRecipeResult<T> = { readonly ok: true; readonly value: T; } | ' +
        '{ readonly ok: false; readonly error: SeedDriftOf<SeedRecipeDriftReason>; };',
      seedDrift:
        'function seedDrift<Reason extends string>(stage: SeedRecipeDriftStage, reason: Reason, path: string, ' +
        'detail: string): { readonly ok: false; readonly error: SeedDriftOf<Reason>; };',
      SeedMintRef:
        "type SeedMintRef = { readonly kind: 'secret'; readonly handle: string; } | " +
        "{ readonly kind: 'email'; readonly handle: string; } | " +
        "{ readonly kind: 'canary'; readonly tenant: string; readonly slug: string; };",
      SeedRef:
        "type SeedRef = { readonly kind: 'mint'; readonly raw: string; readonly mint: SeedMintRef; } | " +
        "{ readonly kind: 'capture' | 'ext' | 'smtp_link' | 'origin'; readonly raw: string; readonly path: string; } | " +
        "{ readonly kind: 'cookie'; readonly raw: string; readonly persona: string | null; readonly name: string; };",
      readRecipeRefs:
        'function readRecipeRefs(node: unknown, rootPath: string): ' +
        'SeedRecipeResult<Array<{ path: string; ref: SeedRef; }>>;',
      collectRecipeRefs:
        "function collectRecipeRefs(node: unknown, rootPath = '$'): Array<{ path: string; ref: SeedRef; }>;",
      containsHostMarkerLiteral: 'function containsHostMarkerLiteral(node: unknown): boolean;',
      SeedRecipe: 'type SeedRecipe = z.infer<typeof seedRecipeSchema>;',
      SeedRecipePersona: "type SeedRecipePersona = SeedRecipe['personas'][number];",
      SeedRecipeObject: "type SeedRecipeObject = SeedRecipe['objects'][number];",
      SeedRecipeStep: "type SeedRecipeStep = SeedRecipe['steps'][number];",
      parseSeedRecipe: 'function parseSeedRecipe(input: unknown): SeedRecipeResult<SeedRecipe>;',
      checkRecipeSecretFree:
        'function checkRecipeSecretFree(recipe: unknown): SeedRecipeResult<void>;',
    },
    localClosure: [
      'REF_ARG_RE',
      'basePinSchema',
      'browserActionSchema',
      'captureMap',
      'headerMap',
      'httpMethod',
      'httpStatus',
      'jsonPointer',
      'labInputsPinSchema',
      'objectCore',
      'personaSchema',
      'readbackSchema',
      'refToken',
      'registryImageDigest',
      'requestPath',
      'seedObjectSchema',
      'seedRecipeSchema',
      'seedStepSchema',
      'sha256Hex',
      'stepId',
      'whoamiSchema',
    ],
    localClosureSha256: 'b3814db2ec7360c25b8f46cc3d067c92897ffc877ede0be44938dcf213b53939',
  },
}

describe('c58 freeze of the c57 Wave 3 lab seams', () => {
  test('compile-time LabExternalServicesHost member pins hold', () => {
    assert.deepEqual(hostTypePins, [true, true, true, true, true, true])
  })

  for (const [relPath, frozen] of Object.entries(FROZEN)) {
    test(`${relPath} exported signatures and referenced local shapes are frozen`, () => {
      assert.deepEqual(frozenSurface(relPath), frozen)
    })
  }
})

// ------------------------------------------------------------------------------------------ persisted state

test('ext-host-state.json with retired mock fields still loads, and re-persists without them', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'c58-ext-'))
  try {
    const runtime: LabExternalHostRuntime = {
      statePath: join(dir, 'ext-host-state.json'),
      socketDir: dir,
      loopback: 'disabled',
      nowMs: () => 1_700_000_000_000,
    }
    const seed = {
      issuer: 'http://mock-idp:8080',
      tokenLifetimeSec: 300,
      captureBudgetBytes: 64 * 1024,
    }
    const peer = { kind: 'unix_socket_relay' } as const
    const first = await LabExternalServicesHost.create(seed, runtime)
    const reply = first.http.handle(
      { method: 'POST', path: '/sink/hook', headers: [], body: Buffer.from('{}') },
      peer,
    )
    assert.equal(reply.status, 200)
    const mail = { mailFrom: 'a@lab.test', rcptTo: ['b@lab.test'] }
    assert.equal(first.smtp.capture(mail, Buffer.from('Subject: hi\r\n\r\nbody'), 20, peer), 1)
    await first.persist()

    const state = JSON.parse(readFileSync(runtime.statePath, 'utf8')) as {
      oidc: Record<string, unknown>
      http: Record<string, unknown>
      smtp: { ring: { entries: { value: Record<string, unknown> }[] } }
    }
    state.oidc['autoConsentSubject'] = null
    state.http['routes'] = []
    state.http['chatCompletionContent'] = 'lab deterministic completion'
    for (const entry of state.smtp.ring.entries) entry.value['messageId'] = null
    writeFileSync(runtime.statePath, JSON.stringify(state), { mode: 0o600 })

    const second = await LabExternalServicesHost.load(runtime)
    assert.deepEqual(second.oidc.publicJwk, first.oidc.publicJwk)
    assert.equal(second.http.exchanges('/sink/hook').length, 1)
    assert.equal(second.smtp.list({ to: 'b@lab.test' })[0]?.subject, 'hi')
    await second.persist()
    const rewritten = readFileSync(runtime.statePath, 'utf8')
    for (const retired of ['autoConsentSubject', 'routes', 'chatCompletionContent', 'messageId'])
      assert.equal(rewritten.includes(`"${retired}"`), false, retired)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
