/**
 * Handler-unit parser of the policy model (`policy-model-extractor.ts`): splits one live-code source file into classes,
 * handler units (with route hints, role-write and deny signals) and class-level guards, and binds JAX-RS resource
 * methods. The extractor's pinned guard grammar, resource normalizer and deny grammar arrive through `PolicyUnitParseHost`.
 */
import {
  enclosingSymbolAt,
  identifiersIn,
  jsDeclarations,
  type RepoSourceFile,
  type SymbolStyle,
} from './data-access-obligations.ts'
import {
  blockEnd,
  decoratorRoutePath,
  stripStrings,
  trpcProcedureEnd,
} from './policy-callee-guards.ts'
import { maskDeadCode } from './dead-code-mask.ts'
import {
  classDecoratorGroupStart,
  classDecoratorRoutePrefix,
  decoratorArgSpanLines,
  decoratorLineShape,
} from './policy-decorator-spans.ts'
import {
  decoratorGroupStart,
  decoratorTexts,
  multiLineUseGuardsSpans,
} from './policy-decorator-spans.ts'
import { nestGqlOperationHint } from './policy-schema-premises.ts'
import { lineGuardContext } from './policy-role-sets.ts'
import { collectJaxRsRoutes } from './policy-java-routes.ts'
import {
  chainDeclAt,
  isRouteLine,
  joinPath,
  resKey,
  trpcRouterDirInfo,
  trpcRouterName,
} from './policy-surface-cohorts.ts'
import type { Guard, ParsedFile, PolicyLanguage, Unit } from './policy-model-types.ts'

/** Extractor-owned grammar the unit parser reads (bound once, frozen, by `policy-model-extractor.ts`). */
export interface PolicyUnitParseHost {
  readonly detectGuards: (
    text: string,
    lang: PolicyLanguage,
    line: number,
    pre?: string,
    post?: () => string,
  ) => Guard[]
  readonly normRes: (cls: string) => string
  readonly opaqueDeny: (body: string, lang: PolicyLanguage) => boolean
  readonly inWhereCtx: (before: string) => boolean
  readonly rolesInName: (name: string) => string[]
  readonly TS_MULTILINE_METHOD_RE: RegExp
  readonly CONTROL_KW_RE: RegExp
  readonly isHandlerPath: (rel: string) => boolean
  readonly CLASS_RE: RegExp
  readonly POLICY_CLASS_RE: RegExp
  readonly HANDLER_CLASS_RE: RegExp
  readonly WRITE_VERB_RE: RegExp
}
/** `only:` / `except:` (Rails) and `->only([...])` / `->except([...])` (Laravel) action filters on a class-level guard. */
function actionFilter(text: string, key: 'only' | 'except'): string[] | undefined {
  const m = (
    key === 'only' ? /\bonly(?::\s*|\(\s*)\[?([^\]\n)]*)/ : /\bexcept(?::\s*|\(\s*)\[?([^\]\n)]*)/
  ).exec(text)
  return m ? identifiersIn(m[1] ?? '').map(s => s.toLowerCase()) : undefined
}
const STYLE: Readonly<Record<PolicyLanguage, SymbolStyle>> = {
  typescript: 'js',
  python: 'py',
  ruby: 'rb',
  go: 'go',
  php: 'php',
  java: 'java',
  csharp: 'java', // never parsed here: `.cs` units come from `policy-csharp-attributes.ts`
}
const GO_RECV_RE = /^func\s*\(\s*\w*\s*\*?\s*(\w+)\s*\)/
const CTOR_NAMES: ReadonlySet<string> = new Set([
  'constructor',
  '__construct',
  'initialize',
  '__init__',
  'init',
  'new',
])
const GENERIC_STEMS: ReadonlySet<string> = new Set([
  'route',
  'routes',
  'index',
  'handler',
  'handlers',
  'controller',
  'views',
  'api',
  'router',
  'page',
  'actions',
  'main',
])
const ROLE_WRITE_RE =
  /\brole['"]?\s*(?:=>|:)|(?:\.|->)role\s*=(?!=)|\bset_?role\s*\(|\[['"]role['"]\]\s*=(?!=)/i
/**
 * The ONE role-defining-mutation predicate for every language grammar (C# attributes included): a line-local exact `role`
 * write (not a `where` predicate) whose write verb sits on the same or the previous line. Never fork a looser copy.
 */
export function bodyMutatesRole(
  host: Pick<PolicyUnitParseHost, 'inWhereCtx' | 'WRITE_VERB_RE'>,
  body: readonly string[],
): boolean {
  return body.some(
    (l, k) =>
      ROLE_WRITE_RE.test(l) &&
      !host.inWhereCtx(`${body[k - 1] ?? ''}${l.split(/\brole\b/i)[0]}`) &&
      (host.WRITE_VERB_RE.test(l) || host.WRITE_VERB_RE.test(body[k - 1] ?? '')),
  )
}
const ROUTE_DECO_RE =
  /@(?:(Get|Post|Put|Patch|Delete|All)(?:Mapping)?|\w+\.(get|post|put|patch|delete|route))\(\s*(?:value\s*=\s*|path\s*=\s*)?['"]?([^'")]*)/
const GQL_DECO_RE = /@(Mutation|Query)\s*\(((?:[^()]|\([^()]*\))*)\)/
const TRPC_ROUTER_DECL_RE = // `const xRouter = router({` or an inline nested sub-router property `settings: router({` (BH21-02)
  /(?:\b(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=|^\s*([A-Za-z_$]\w*)\s*:)\s*(?:createTRPCRouter|createRouter|t\.router|router)\s*\(\s*\{/
const NEXT_DYNAMIC_SEG_RE = /^\[\[?(?:\.\.\.)?[^\]]+\]\]?$/
const NEXT_VERBS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
const normNextSeg = (s: string): string => (NEXT_DYNAMIC_SEG_RE.test(s) ? ':id' : s)
function fileRes(rel: string): string {
  const parts = rel.split('/'),
    stem = (parts[parts.length - 1] ?? '')
      .replace(/\.[^.]+$/, '')
      .replace(
        /[._-]?(?:controller|handlers?|router|routes?|views?|resolver|api|endpoints?|actions?|procedures?|service)$/i,
        '',
      )
  return resKey(
    !stem || GENERIC_STEMS.has(stem.toLowerCase()) ? (parts[parts.length - 2] ?? stem) : stem,
  )
}

interface ClassInfo {
  readonly name: string
  readonly start: number
  readonly end: number
  readonly ext: string
  readonly deco: number
  readonly prefix: string | undefined
}

function multiLineTsMethodName(
  host: PolicyUnitParseHost,
  lines: readonly string[],
  i: number,
): string | undefined {
  const { TS_MULTILINE_METHOD_RE, CONTROL_KW_RE } = host
  const m = TS_MULTILINE_METHOD_RE.exec(lines[i] ?? '')
  if (!m || CONTROL_KW_RE.test(m[1]!)) return undefined
  for (let j = i + 1; j < lines.length && j - i <= 10; j += 1) {
    const t = stripStrings(lines[j] ?? '').trim()
    if (t.includes('{')) return m[1]
    if (t.endsWith(';')) return undefined
  }
  return undefined
}

export function parseFile(
  host: PolicyUnitParseHost,
  f: RepoSourceFile,
  lang: PolicyLanguage,
  trpcKeys: ReadonlyMap<string, string> = new Map(),
): ParsedFile {
  const { detectGuards, normRes, opaqueDeny, rolesInName, isHandlerPath } = host
  const { CLASS_RE, POLICY_CLASS_RE, HANDLER_CLASS_RE } = host
  const lines = maskDeadCode(f.text).split('\n'),
    brace = lang !== 'python' && lang !== 'ruby',
    style = STYLE[lang] // live code only: dead / post-exit guards & denies never count
  // Route-registration lines bind their guards to the registered handler (see `collectRoutes`), not to the enclosing function.
  const lineGuards = lines.map((l, i) =>
    isRouteLine(l) ? [] : detectGuards(l, lang, i + 1, ...lineGuardContext(lines, i)),
  )
  const classes: ClassInfo[] = []
  lines.forEach((l, i) => {
    const m = CLASS_RE.exec(l.replace(/\bclass\s+(?:\w+::)+/, 'class ')) // Ruby `class A::B::C` -> `C`
    if (!m || (lang === 'typescript' && /^\s*\*|\/\//.test(l))) return
    const deco = classDecoratorGroupStart(lines, i, brace, style),
      prefix = classDecoratorRoutePrefix(lines, deco, i)
    classes.push({
      name: m[1]!,
      start: i,
      end: blockEnd(lines, i, brace),
      ext: m[2] ?? '',
      deco,
      prefix,
    })
  })
  const classAt = (i: number): ClassInfo | undefined =>
    classes.filter(c => c.start < i && i <= c.end).sort((a, b) => b.start - a.start)[0]
  const privateMarks =
    lang === 'ruby'
      ? lines.flatMap((l, i) => (/^\s*(?:private|protected)\s*$/.test(l) ? [i] : []))
      : []
  const useServer = /^\s*['"]use server['"]/m.test(f.text)
  const trpcRouters: Array<{ name: string; start: number; end: number }> = []
  if (lang === 'typescript') {
    lines.forEach((l, i) => {
      const m = TRPC_ROUTER_DECL_RE.exec(l)
      if (m)
        trpcRouters.push({
          name: m[1] ? trpcRouterName(m[1]) : m[2]!,
          start: i,
          end: blockEnd(lines, i, true),
        })
    })
  }
  const trpcRouterAt = (i: number): string | undefined =>
    trpcRouters
      .filter(r => r.start < i && i <= r.end) // outermost first:
      .sort((a, b) => a.start - b.start)
      .map(r => r.name)
      .join('.') || undefined // `project.settings` (BH21-02)
  const routerDir = lang === 'typescript' ? trpcRouterDirInfo(f.rel) : undefined
  const units: Unit[] = [],
    covered = new Uint8Array(lines.length),
    astDecls = lang === 'typescript' ? jsDeclarations(lines) : []
  const inDecoArgs = lang === 'typescript' ? decoratorArgSpanLines(lines) : undefined
  for (let i = 0, lastEnd = -1; i < lines.length; i += 1) {
    if (i <= lastEnd || inDecoArgs?.[i]) continue // nested decorator properties (`authPrincipals: {`) are never handlers
    const raw = lines[i] ?? '',
      c = classAt(i),
      ast = /^\s*@/.test(raw) ? undefined : astDecls.find(d => (d.nameLine ?? d.line) === i + 1)
    let name = ast?.name ?? enclosingSymbolAt([raw], 1, style).name
    if (name === '(module)' && lang === 'typescript' && c)
      name = multiLineTsMethodName(host, lines, i) ?? '(module)'
    if (
      name === '(module)' ||
      (lang === 'typescript' && /^\s*(?:if|for|while|switch|catch|return)\b/.test(raw))
    )
      continue
    const chainHead =
      lang === 'typescript' && !c && /^\s*\??\./.test(raw) ? chainDeclAt(lines, i) : undefined // `client.schema(..).action(..)`
    if (chainHead) name = chainHead.name
    const isTrpcProc = lang === 'typescript' && /\b\w*procedure\b/i.test(raw)
    const end = Math.max(
      isTrpcProc ? trpcProcedureEnd(lines, i) : blockEnd(lines, i, brace),
      (ast?.endLine ?? 0) - 1,
    )
    // bracket-balanced: `{` / `}` inside a multi-line `@UseGuards(Policy({ .. }))` never truncates the group
    const deco = decoratorGroupStart(
      lines,
      chainHead?.line ?? i,
      c ? c.start : -1,
      24,
      brace,
      decoratorLineShape(lines, style, brace),
    )
    const cls = c?.name ?? (lang === 'go' ? GO_RECV_RE.exec(raw.trim())?.[1] : undefined)
    const isCtor = CTOR_NAMES.has(name)
    lastEnd = end
    if (!isCtor) for (let k = deco; k <= end; k += 1) covered[k] = 1
    if (isCtor) continue
    const body = lines.slice(deco, end + 1),
      text = body.join('\n'),
      t0 = raw.trim()
    const isPrivate =
      /^(?:private|protected)\b|^#/.test(t0) ||
      (lang === 'python' && name.startsWith('_')) ||
      privateMarks.some(p => p < i && (!c || p > c.start))
    let routeHint: string | undefined
    for (const { text: l } of decoratorTexts(lines, deco, i + 1)) {
      // multi-line `@Patch(\n ':id',\n)` spans joined
      const m = ROUTE_DECO_RE.exec(l)
      if (m) {
        const p = decoratorRoutePath(l, c?.prefix)
        if (p !== undefined)
          routeHint = `${(m[1] ?? m[2] ?? 'ANY').toUpperCase().replace('ROUTE', 'ANY').replace('ALL', 'ANY')} ${p}`
        break
      }
    }
    if (!routeHint && lang === 'typescript' && deco < i) {
      const gqlM = GQL_DECO_RE.exec(lines.slice(deco, i).join('\n'))
      if (gqlM) routeHint = nestGqlOperationHint(gqlM[1]!, gqlM[2] ?? '', name) // same key as the SDL field
    }
    if (
      !routeHint &&
      lang === 'typescript' &&
      (isTrpcProc || (/\.(?:mutation|query)\s*\(/.test(text) && /procedure/i.test(text)))
    ) {
      const isQueryOnly = /\.query\s*\(/.test(text) && !/\.mutation\s*\(/.test(text)
      const router = trpcRouterAt(i) ?? routerDir?.routerName ?? fileRes(f.rel)
      const isObjProp = /^\s*([A-Za-z_$]\w*)\s*:/.exec(raw)?.[1] === name
      const proc = isObjProp ? name : name.replace(/(?:Route|Procedure)$/, '') || name
      const mounted = isObjProp ? undefined : trpcKeys.get(name) // split-file router key (`get: getEnvelopeRoute`)
      routeHint = `${isQueryOnly ? 'GET' : 'POST'} /api/trpc/${mounted ?? `${router ? `${router}.` : ''}${proc}`}`
    }
    if (!routeHint && NEXT_VERBS.has(name) && /(?:^|\/)app\/(.*)\/route\.\w+$/.test(f.rel)) {
      routeHint = `${name} ${joinPath(
        /(?:^|\/)app\/(.*)\/route\.\w+$/
          .exec(f.rel)![1]!
          .split('/')
          .filter(s => !/^\(.*\)$/.test(s))
          .map(normNextSeg)
          .join('/'),
      )}`
    }
    const mutatesRole = bodyMutatesRole(host, body)
    const policyClass = !!cls && (POLICY_CLASS_RE.test(cls) || /BasePermission/.test(c?.ext ?? ''))
    units.push({
      name,
      file: f.rel,
      lang,
      start: i + 1,
      end: end + 1,
      deco: deco + 1,
      ...(cls ? { cls } : {}),
      resource: cls ? normRes(cls) : routerDir?.resource || fileRes(f.rel),
      isPrivate,
      policyClass,
      isServerAction: useServer && !cls,
      mutatesRole,
      denySignal: opaqueDeny(lines.slice(i + 1, end + 1).join('\n'), lang),
      tokens: new Set(identifiersIn(text)),
      guards: [
        ...lineGuards.slice(deco, end + 1).flat(), // + balanced multi-line `@UseGuards(\n ..\n)` spans, joined
        ...(inDecoArgs
          ? multiLineUseGuardsSpans(lines, deco, i).flatMap(g =>
              detectGuards(g.text, lang, g.line + 1),
            )
          : []),
      ],
      ...(routeHint ? { routeHint } : {}),
      handlerLike:
        !policyClass &&
        (!!routeHint ||
          useServer ||
          /procedure/i.test(t0) ||
          (cls ? HANDLER_CLASS_RE.test(cls) : isHandlerPath(f.rel))),
    })
  }
  const classGuards: Array<{ cls: string; g: Guard }> = []
  for (const c of classes) {
    const scoped = (i: number, gs: readonly Guard[]): void => {
      if (lang === 'ruby' && /\bskip_\w+|\b(?:if|unless):/.test(lines[i] ?? '')) return // conditional / skipped Rails filters prove no role
      const only = actionFilter(lines[i] ?? '', 'only'),
        except = actionFilter(lines[i] ?? '', 'except')
      for (const g of gs)
        classGuards.push({
          cls: c.name,
          g: { ...g, ...(only ? { only } : {}), ...(except ? { except } : {}) },
        })
    }
    for (let j = c.deco; j < c.start; j += 1) scoped(j, lineGuards[j] ?? []) // bracket-balanced class decorator group
    if (inDecoArgs)
      for (const g of multiLineUseGuardsSpans(lines, c.deco, c.start))
        scoped(g.line, detectGuards(g.text, lang, g.line + 1))
    for (let i = c.start + 1; i <= c.end; i += 1) {
      if (covered[i]) continue
      const ba = /\bbefore_action\s+:(\w+[!?]?)/.exec(lines[i] ?? '')
      const gs: Guard[] = ba
        ? [
            {
              kind: 'before_action',
              roles: rolesInName(ba[1]!),
              line: i + 1,
              action: ba[1]!,
              text: (lines[i] ?? '').trim(),
              refs: [ba[1]!.replace(/[!?]$/, '')],
            },
          ]
        : []
      scoped(i, [...gs, ...(lineGuards[i] ?? [])])
    }
  }
  return { file: f.rel, lang, units, classGuards }
}

/** JAX-RS resource methods -> routed units (Allman-style bodies the line parser misses become units); annotation guards only. */
export function applyJaxRsRoutes(
  host: PolicyUnitParseHost,
  parsed: ParsedFile[],
  files: readonly RepoSourceFile[],
): void {
  const { detectGuards, normRes, opaqueDeny } = host
  const textOf = new Map(files.map(f => [f.rel, f.text]))
  for (const b of collectJaxRsRoutes(files)) {
    let p = parsed.find(x => x.file === b.file)
    if (!p) parsed.push((p = { file: b.file, lang: 'java', units: [], classGuards: [] }))
    // Java class-level guards are annotations ABOVE the class; body lines the class scan saw (Allman members) are member guards.
    const cg = p.classGuards
    for (let k = cg.length - 1; k >= 0; k -= 1)
      if (cg[k]!.cls === b.cls && cg[k]!.g.line > b.classLine) cg.splice(k, 1)
    let u = p.units.find(x => x.name === b.symbol && x.cls === b.cls)
    if (u?.routeHint) continue // one route per handler unit (first binding wins)
    if (!u) {
      const lines = maskDeadCode(textOf.get(b.file) ?? '').split('\n'),
        span = lines.slice(b.deco - 1, b.end)
      const annotations = span.slice(0, b.start - b.deco + 1) // guards come only from standard annotations
      u = {
        name: b.symbol,
        file: b.file,
        lang: 'java',
        start: b.start,
        end: b.end,
        deco: b.deco,
        cls: b.cls,
        resource: normRes(b.cls),
        isPrivate: false,
        policyClass: false,
        handlerLike: true,
        isServerAction: false,
        mutatesRole: false,
        tokens: new Set(identifiersIn(span.join('\n'))),
        denySignal: opaqueDeny(lines.slice(b.start, b.end).join('\n'), 'java'),
        guards: annotations.flatMap((l, k) => detectGuards(l, 'java', b.deco + k)),
      }
      p.units.push(u)
    }
    u.routeHint = `${b.method} ${b.path}`
    u.handlerLike = true
  }
}
