/**
 * GraphQL schema parsing (SDL + introspection JSON) into one `GraphqlParsedSchema` shape — pure, no I/O.
 * Shared by the black-box bundle harvester, the Phase-0 GraphQL/WS stages, and the differential engine.
 */

export interface GraphqlFieldArg {
  name: string
  typeName: string
  isNonNull: boolean
  isList: boolean
  rawType: string
}

export interface GraphqlFieldDef {
  name: string
  args: GraphqlFieldArg[]
  returnTypeName: string
  isList: boolean
}

export interface GraphqlParsedSchema {
  queryType: string
  mutationType: string | null
  types: Record<string, GraphqlFieldDef[]>
}

function parseSdlTypeString(raw: string): {
  typeName: string
  isNonNull: boolean
  isList: boolean
  rawType: string
} {
  const clean = raw.trim()
  const isNonNull = clean.endsWith('!')
  const isList = clean.includes('[')
  const typeName = clean.replace(/[\[\]!\s]/g, '') || 'String'
  return { typeName, isNonNull, isList, rawType: clean }
}

/** Deterministic GraphQL SDL parser (no external parser dependency; safe against malformed input). */
export function parseGraphqlSdl(sdl: string): GraphqlParsedSchema {
  const types: Record<string, GraphqlFieldDef[]> = {}
  const stripped = sdl
    .replace(/#[^\r\n]*/g, ' ')
    .replace(/"""[\s\S]*?"""/g, ' ')
    .replace(/"(?:\\.|[^"\\])*"/g, ' ')

  const typeRe = /\btype\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+implements\s+[^{]+)?\s*\{([^}]*)\}/g
  for (const m of stripped.matchAll(typeRe)) {
    const typeName = m[1]
    const body = m[2]
    const fields: GraphqlFieldDef[] = []
    const fieldRe = /([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([\[\]!A-Za-z0-9_]+)/g
    for (const fm of body.matchAll(fieldRe)) {
      const fieldName = fm[1]
      const argsRaw = fm[2] ?? ''
      const retRaw = fm[3]
      const args: GraphqlFieldArg[] = []
      if (argsRaw.trim()) {
        for (const piece of argsRaw.split(',')) {
          const am = /([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([\[\]!A-Za-z0-9_]+)/.exec(piece)
          if (!am) continue
          const parsedArgType = parseSdlTypeString(am[2])
          args.push({ name: am[1], ...parsedArgType })
        }
      }
      const parsedRet = parseSdlTypeString(retRaw)
      fields.push({
        name: fieldName,
        args,
        returnTypeName: parsedRet.typeName,
        isList: parsedRet.isList,
      })
    }
    // `type X {}` + `extend type X {}` (modular SDL) contribute to one type: merge, first declaration of a field wins.
    const merged = types[typeName] ?? []
    const seen = new Set(merged.map(f => f.name))
    for (const f of fields) {
      if (seen.has(f.name)) continue
      seen.add(f.name)
      merged.push(f)
    }
    if (merged.length > 0) types[typeName] = merged
  }

  return {
    queryType: types.Query ? 'Query' : (Object.keys(types).find(k => /query/i.test(k)) ?? 'Query'),
    mutationType: types.Mutation
      ? 'Mutation'
      : (Object.keys(types).find(k => /mutation/i.test(k)) ?? null),
    types,
  }
}

function unwrapIntrospectionType(t: unknown): {
  typeName: string
  isNonNull: boolean
  isList: boolean
  rawType: string
} {
  const rec = (t && typeof t === 'object' ? t : {}) as {
    kind?: string
    name?: string | null
    ofType?: unknown
  }
  if (rec.kind === 'NON_NULL' && rec.ofType) {
    const inner = unwrapIntrospectionType(rec.ofType)
    return { ...inner, isNonNull: true, rawType: `${inner.rawType}!` }
  }
  if (rec.kind === 'LIST' && rec.ofType) {
    const inner = unwrapIntrospectionType(rec.ofType)
    return { ...inner, isList: true, rawType: `[${inner.rawType}]` }
  }
  const name = typeof rec.name === 'string' && rec.name ? rec.name : 'String'
  return { typeName: name, isNonNull: false, isList: false, rawType: name }
}

export function parseGraphqlIntrospection(schemaObj: Record<string, unknown>): GraphqlParsedSchema {
  const queryType = (schemaObj.queryType as { name?: string } | undefined)?.name ?? 'Query'
  const mutationType = (schemaObj.mutationType as { name?: string } | undefined)?.name ?? null
  const types: Record<string, GraphqlFieldDef[]> = {}
  const rawTypes = Array.isArray(schemaObj.types) ? schemaObj.types : []
  for (const rt of rawTypes) {
    if (!rt || typeof rt !== 'object') continue
    const tr = rt as { name?: string; kind?: string; fields?: unknown[] }
    if (!tr.name || tr.name.startsWith('__') || !Array.isArray(tr.fields)) continue
    if (tr.kind && tr.kind !== 'OBJECT' && tr.kind !== 'INTERFACE') continue
    const fields: GraphqlFieldDef[] = []
    for (const rf of tr.fields) {
      if (!rf || typeof rf !== 'object') continue
      const fr = rf as { name?: string; args?: unknown[]; type?: unknown }
      if (!fr.name) continue
      const args: GraphqlFieldArg[] = []
      for (const ra of Array.isArray(fr.args) ? fr.args : []) {
        if (!ra || typeof ra !== 'object') continue
        const ar = ra as { name?: string; type?: unknown }
        if (!ar.name) continue
        args.push({ name: ar.name, ...unwrapIntrospectionType(ar.type) })
      }
      const ret = unwrapIntrospectionType(fr.type)
      fields.push({ name: fr.name, args, returnTypeName: ret.typeName, isList: ret.isList })
    }
    if (fields.length > 0) types[tr.name] = fields
  }
  return { queryType, mutationType, types }
}
