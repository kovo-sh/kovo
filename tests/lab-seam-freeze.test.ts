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
 * Compile-time equality pins cover the exact `LabExternalServicesHost` members the `LabExtTransport` adapter drives.
 *
 * The `LabExtTransport` round trip runs over real AF_UNIX listeners: raw HTTP / SMTP bytes through `openExtStream`,
 * then `close()` -> `load` from `ext-host-state.json` rehydrates the same signing key and capture ring.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import type { Socket } from 'node:net'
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
import {
  describeLabExtTransportError,
  openLabExtTransport,
} from '../src/server/runtime/lab/lab-ext-transport.ts'
import type {
  LabExtTransport,
  LabExtTransportError,
} from '../src/server/runtime/lab/lab-ext-transport.ts'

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
      LabExternalServicesHost:
        'class LabExternalServicesHost { readonly oidc: MockOidcProvider; readonly smtp: MockSmtpInbox; ' +
        'readonly http: MockHttpSink; readonly sensors: LabPhysicalSensorJournal; ' +
        'constructor(seed: LabExternalHostSeed, runtime: LabExternalHostRuntime, ' +
        'services: { oidc: MockOidcProvider; smtp: MockSmtpInbox; http: MockHttpSink; sensors: LabPhysicalSensorJournal; }); ' +
        'static async create(seed: LabExternalHostSeed, runtime: LabExternalHostRuntime): Promise<LabExternalServicesHost>; ' +
        'static async load(runtime: LabExternalHostRuntime): Promise<LabExternalServicesHost>; ' +
        'applySignIn(config: LabIdpConfig | null): void; persistOnChange(onError: (err: unknown) => void): void; disown(): void; ' +
        'faults(): LabExternalListenerFaults; async start(): Promise<LabExternalEndpoints>; ' +
        'async persist(): Promise<void>; ' +
        "async attachEbpfSensors(target: Omit<LabEbpfSensorTarget, 'frameBudgetBytes'>): Promise<void>; " +
        'ebpfSensorStatus(): LabEbpfSensorStatus; async close(): Promise<void>; }',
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
        'headerName: string | null; email: string | null; }',
      LoginPersonaBundleEntry:
        "interface LoginPersonaBundleEntry extends PersonaBundleEntryBase { authKind: 'login'; loginConfig: PersonaLoginConfig; }",
      PersonaBundleEntry:
        'type PersonaBundleEntry = StaticPersonaBundleEntry | LoginPersonaBundleEntry;',
      loadPersonaBundleFile:
        'function loadPersonaBundleFile(filePath: string): PersonaBundleEntry[];',
    },
    localClosure: ['PersonaBundleEntryBase'],
    localClosureSha256: 'dff64e23fa255d7d80ecb2be69e2dbcf769f78edbd6e0a51411bf4a35a73679e',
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
        "'MINT_INPUT_INVALID' | 'MINT_MARKER_SHAPE_INVALID';",
      SeedRecipeDriftError:
        "class SeedRecipeDriftError extends Error { readonly code = 'SEED_RECIPE_DRIFT' as const; " +
        'readonly stage: SeedRecipeDriftStage; readonly reason: SeedRecipeDriftReason; readonly path: string; ' +
        'constructor(stage: SeedRecipeDriftStage, reason: SeedRecipeDriftReason, path: string, detail: string); }',
      SeedMintRef:
        "type SeedMintRef = { readonly kind: 'secret'; readonly handle: string; } | " +
        "{ readonly kind: 'email'; readonly handle: string; } | " +
        "{ readonly kind: 'canary'; readonly tenant: string; readonly slug: string; };",
      SeedRef:
        "type SeedRef = { readonly kind: 'mint'; readonly raw: string; readonly mint: SeedMintRef; } | " +
        "{ readonly kind: 'capture' | 'ext' | 'smtp_link' | 'origin'; readonly raw: string; readonly path: string; } | " +
        "{ readonly kind: 'cookie'; readonly raw: string; readonly persona: string | null; readonly name: string; };",
      collectRecipeRefs:
        "function collectRecipeRefs(node: unknown, rootPath = '$'): Array<{ path: string; ref: SeedRef; }>;",
      containsHostMarkerLiteral: 'function containsHostMarkerLiteral(node: unknown): boolean;',
      SeedRecipe: 'type SeedRecipe = z.infer<typeof seedRecipeSchema>;',
      SeedRecipePersona: "type SeedRecipePersona = SeedRecipe['personas'][number];",
      SeedRecipeObject: "type SeedRecipeObject = SeedRecipe['objects'][number];",
      SeedRecipeStep: "type SeedRecipeStep = SeedRecipe['steps'][number];",
      parseSeedRecipe: 'function parseSeedRecipe(input: unknown): SeedRecipe;',
      assertRecipeSecretFree: 'function assertRecipeSecretFree(recipe: unknown): void;',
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

// ------------------------------------------------------------------------------------------ LabExtTransport

const ISSUER = 'http://mock-idp:8080'

function labDirs(): { dir: string; runtime: LabExternalHostRuntime } {
  const dir = mkdtempSync(join(tmpdir(), 'c58-ext-'))
  return {
    dir,
    runtime: {
      statePath: join(dir, 'ext-host-state.json'),
      socketDir: dir,
      loopback: 'disabled',
      nowMs: () => 1_700_000_000_000,
    },
  }
}

function seed(): LabExternalHostSeed {
  return { issuer: ISSUER, tokenLifetimeSec: 300, captureBudgetBytes: 64 * 1024 }
}

async function opened(
  open: Parameters<typeof openLabExtTransport>[0],
): Promise<{ transport: LabExtTransport; host: LabExternalServicesHost }> {
  const result = await openLabExtTransport(open)
  if (!result.ok) assert.fail(describeLabExtTransportError(result.error))
  return result
}

async function streamOf(
  transport: LabExtTransport,
  service: 'oidc' | 'smtp' | 'http',
): Promise<Socket> {
  const result = await transport.openExtStream(service)
  if (!result.ok) assert.fail(describeLabExtTransportError(result.error))
  return result.stream
}

/** HTTP/1.0 over the raw stream: the server closes after one identity-framed response. */
function rawHttp(
  stream: Socket,
  head: string,
  body = '',
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    stream.on('data', (chunk: Buffer) => chunks.push(chunk))
    stream.on('error', reject)
    stream.on('close', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const split = raw.indexOf('\r\n\r\n')
      resolve({ status: Number(raw.slice(9, 12)), body: split < 0 ? '' : raw.slice(split + 4) })
    })
    stream.write(
      `${head}\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
    )
  })
}

function firstLine(stream: Socket): Promise<string> {
  return new Promise((resolve, reject) => {
    let buffer = ''
    stream.on('error', reject)
    stream.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('latin1')
      const end = buffer.indexOf('\r\n')
      if (end >= 0) resolve(buffer.slice(0, end))
    })
  })
}

function errorOf<T>(result: { ok: true } | { ok: false; error: T }): T {
  assert.equal(result.ok, false)
  return (result as { ok: false; error: T }).error
}

describe('LabExtTransport over LabExternalServicesHost', () => {
  test('streams round-trip raw wire bytes and survive close() -> load via ext-host-state.json', async () => {
    const { dir, runtime } = labDirs()
    try {
      const first = await opened({ kind: 'create', seed: seed(), runtime })
      const described = first.transport.describeEndpoint('oidc')
      assert.deepEqual(described, {
        ok: true,
        endpoint: {
          service: 'oidc',
          socketPath: join(dir, 'oidc.sock'),
          loopback: null,
          statePath: runtime.statePath,
        },
      })
      assert.equal(statSync(join(dir, 'oidc.sock')).mode & 0o777, 0o600)

      const jwks = await rawHttp(
        await streamOf(first.transport, 'oidc'),
        'GET /jwks.json HTTP/1.0\r\nHost: mock-idp:8080',
      )
      assert.equal(jwks.status, 200)
      assert.deepEqual(JSON.parse(jwks.body), { keys: [first.host.oidc.publicJwk] })

      const hook = await rawHttp(
        await streamOf(first.transport, 'http'),
        'POST /hook HTTP/1.0\r\nHost: kovo-ext:80\r\nContent-Type: application/json',
        '{"event":"benign-canary"}',
      )
      assert.ok(hook.status >= 200 && hook.status < 500, `http sink status ${hook.status}`)
      assert.equal(first.host.http.exchanges('/hook').length, 1)

      const smtp = await streamOf(first.transport, 'smtp')
      assert.match(await firstLine(smtp), /^220 /)
      const smtpClosed = new Promise(resolve => smtp.once('close', resolve))

      await first.transport.close()
      await smtpClosed
      assert.equal(smtp.destroyed, true, 'close() destroys streams the transport opened')
      await first.transport.close()
      assert.deepEqual(errorOf(first.transport.describeEndpoint('http')), {
        kind: 'closed',
        service: 'http',
      })
      assert.deepEqual(errorOf(await first.transport.openExtStream('oidc')), {
        kind: 'closed',
        service: 'oidc',
      })
      assert.equal(statSync(runtime.statePath).mode & 0o777, 0o600)

      const second = await opened({ kind: 'load', runtime })
      try {
        assert.deepEqual(second.host.oidc.publicJwk, first.host.oidc.publicJwk)
        assert.equal(second.host.http.exchanges('/hook').length, 1)
        const again = await rawHttp(
          await streamOf(second.transport, 'oidc'),
          'GET /jwks.json HTTP/1.0\r\nHost: mock-idp:8080',
        )
        assert.equal(again.body, jwks.body)
      } finally {
        await second.transport.close()
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('failures surface as typed LabExtTransportError values', async () => {
    const { dir, runtime } = labDirs()
    try {
      const missing = errorOf(await openLabExtTransport({ kind: 'load', runtime }))
      assert.equal(missing.kind, 'state_rejected')

      const { transport } = await opened({ kind: 'create', seed: seed(), runtime })
      try {
        const clobber = errorOf(
          await openLabExtTransport({ kind: 'create', seed: seed(), runtime }),
        )
        assert.equal(clobber.kind, 'state_rejected')
        assert.match(describeLabExtTransportError(clobber), /already exists/)

        rmSync(join(dir, 'smtp.sock'))
        const dial = errorOf(await transport.openExtStream('smtp'))
        assert.deepEqual(
          {
            kind: dial.kind,
            code: (dial as Extract<LabExtTransportError, { kind: 'dial_failed' }>).code,
          },
          { kind: 'dial_failed', code: 'ENOENT' },
        )
        assert.match(describeLabExtTransportError(dial), /smtp dial .*smtp\.sock failed \(ENOENT\)/)
      } finally {
        await transport.close()
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
