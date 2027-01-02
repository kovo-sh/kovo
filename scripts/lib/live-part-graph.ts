/**
 * The value graph behind `live-part-flow.ts`.
 *
 * A node is the declaration of a property: a member of an interface, a class or an object literal. Handing a value of
 * type S on to type T adds one edge per property the two share, and the same again for the types of those properties,
 * for returned values, and (the other way round) for parameters. So a field is filled when a node upstream of it holds
 * a value, and read when a node downstream of it is read.
 *
 * Where the types end, the value has left our sight and counts as used: `any` / `unknown` / an index signature (this is
 * how the proof-script realm takes its globals), and declarations outside the checkout (Node, Playwright, a driver).
 */
import ts from 'typescript-v6'

type Direction = 'read' | 'filled'

export interface PropertyUse {
  /** Where the value comes from (or is read): `null` when it crossed the edge of our types. */
  readonly at: ts.Node | null
}

/** The nearest place of one kind of use per property; `null`: out of our sight. */
export type Uses = Map<ts.Declaration, ts.Node | null>

export interface ValueGraph {
  readonly readAt: Uses
  readonly filledAt: Uses
  /** From here on only properties with these names become nodes. */
  watch(names: ReadonlySet<string>): void
  isWatched(name: string): boolean
  /** From here on {@link reachesAim} asks for these declarations. */
  aim(declarations: ReadonlySet<ts.Declaration>): void
  /** Whether one of the declarations aimed at can be reached from `type`. */
  reachesAim(type: ts.Type): boolean
  /** Every property that hands its value on to this one, or gets it from there. */
  chain(property: ts.Declaration): readonly ts.Declaration[]
  isOurs(d: ts.Declaration): boolean
  isExternal(type: ts.Type): boolean
  resolved(type: ts.Type): ts.Type
  mark(symbol: ts.Symbol | undefined, uses: Uses, at: ts.Node | null): void
  /** `property = value`: an assignment changes the object itself, so it fills every narrower view of it too. */
  assign(property: ts.Symbol, at: ts.Node): void
  connect(from: ts.Declaration, to: ts.Declaration): void
  /** Whether handing a value to `to` can matter; `false` saves asking the checker for the value's own type. */
  matters(to: ts.Type): boolean
  /** Whether a watched property can be reached from `type`. */
  reachesPart(type: ts.Type): boolean
  flow(from: ts.Type, to: ts.Type): void
  /** A value of this type crosses the edge of our types: outwards (`read`) or inwards (`filled`). */
  leaves(type: ts.Type, direction: Direction): void
  /** A cast from `from` to the narrower `to`: it finds again what was once widened to `from`. */
  narrow(from: ts.Type, to: ts.Type): void
  /** Follows everything handed on so far. */
  drain(): void
  /** {@link drain}, and then what the casts find. */
  settle(): void
  filled(property: ts.Declaration): PropertyUse | null
  read(property: ts.Declaration): PropertyUse | null
}

export function openValueGraph(input: {
  readonly checker: ts.TypeChecker
  readonly isOurs: (file: ts.SourceFile) => boolean
  /** Whether a declaration holds a value by itself; a signature only holds what flows into it. */
  readonly holdsValue: (d: ts.Declaration) => boolean
}): ValueGraph {
  const { checker, holdsValue } = input
  const { TypeFlags, ObjectFlags } = ts
  let names: ReadonlySet<string> = new Set()

  const downstream = new Map<ts.Declaration, Set<ts.Declaration>>()
  const upstream = new Map<ts.Declaration, Set<ts.Declaration>>()
  const readAt: Uses = new Map()
  const filledAt: Uses = new Map()
  const assigned = new Set<ts.Declaration>()

  const oursByFile = new Map<ts.SourceFile, boolean>()
  const isOurs = (d: ts.Declaration): boolean => {
    const sf = d.getSourceFile()
    let ours = oursByFile.get(sf)
    if (ours === undefined) oursByFile.set(sf, (ours = input.isOurs(sf)))
    return ours
  }
  const mark = (symbol: ts.Symbol | undefined, uses: Uses, at: ts.Node | null) => {
    for (const d of symbol?.declarations ?? []) if (!uses.get(d)) uses.set(d, at)
  }
  const add = (
    map: Map<ts.Declaration, Set<ts.Declaration>>,
    a: ts.Declaration,
    b: ts.Declaration,
  ) => {
    const set = map.get(a)
    if (set) set.add(b)
    else map.set(a, new Set([b]))
  }
  const connect = (from: ts.Declaration, to: ts.Declaration) => {
    if (from === to) return
    add(downstream, from, to)
    add(upstream, to, from)
  }
  /** Value of property `from` is handed on to property `to`; a side without a declaration of ours is out of sight. */
  const link = (from: ts.Symbol, to: ts.Symbol) => {
    const sources = from.declarations ?? []
    const targets = to.declarations ?? []
    if (sources.length === 0 || !sources.every(isOurs)) mark(to, filledAt, null)
    if (targets.length === 0 || !targets.every(isOurs)) mark(from, readAt, null)
    for (const s of sources) for (const t of targets) connect(s, t)
  }

  type Step =
    | { readonly kind: 'flow'; readonly from: ts.Type; readonly to: ts.Type }
    | { readonly kind: 'leaves'; readonly type: ts.Type; readonly direction: Direction }
  const work: Step[] = []
  /** Types that some cast narrows again, with what was widened to them: the cast finds what the wider type hid. */
  const widened = new Map<ts.Type, Set<ts.Type>>()
  const narrowings: { readonly from: ts.Type; readonly to: ts.Type }[] = []
  const flowsSeen = new Map<ts.Type, Set<ts.Type>>()
  const leftSeen: Record<Direction, Set<ts.Type>> = { read: new Set(), filled: new Set() }
  const STRUCTURED = TypeFlags.Object | TypeFlags.Intersection | TypeFlags.Union
  const OPEN = TypeFlags.Any | TypeFlags.Unknown
  const CAN_REACH = STRUCTURED | OPEN | TypeFlags.NonPrimitive | TypeFlags.Instantiable

  /**
   * A generic signature as it was declared. Its instantiations have new type parameters each time, so following
   * `map<U>(): List<U>` from list to list would never end.
   */
  const asDeclared = (signature: ts.Signature): ts.Signature => {
    let at = signature as ts.Signature & { readonly target?: ts.Signature }
    while (at.typeParameters?.length && at.target) at = at.target
    return at
  }
  const callsOf = (type: ts.Type) => type.getCallSignatures().map(asDeclared)
  const constructsOf = (type: ts.Type) => type.getConstructSignatures().map(asDeclared)

  /**
   * What a type can reach: `part` a property of ours with one of `names`, or a type that may hide one; `edge` a place
   * where our types end.
   */
  type Reach = { readonly part: boolean; readonly edge: boolean }
  const NOWHERE: Reach = { part: false, edge: false }
  /** The members of a type do not depend on the names, so they outlast every {@link ValueGraph.watch}. */
  type Shape = {
    readonly properties: readonly ts.Symbol[]
    readonly external: boolean
    readonly edge: boolean
    readonly next: readonly ts.Type[]
  }
  const shapes = new Map<ts.Type, Shape>()
  const shapeOf = (type: ts.Type): Shape => {
    const plain = (next: readonly ts.Type[], edge = false): Shape => ({
      properties: [],
      external: false,
      edge,
      next,
    })
    if (type.flags & OPEN || type.flags & TypeFlags.NonPrimitive) return plain([], true)
    if (type.flags & TypeFlags.Instantiable) {
      const constraint = checker.getBaseConstraintOfType(type)
      return plain(constraint && constraint !== type ? [constraint] : [])
    }
    if (!(type.flags & STRUCTURED)) return plain([])
    if (type.isUnion()) return plain(type.types)
    const next: ts.Type[] = [...typeArgumentsOf(type)]
    const external = isExternal(type)
    // A generic type is looked at once, as declared, and not again for every set of type arguments.
    const generic = next.length > 0 ? (type as ts.TypeReference).target : type
    if (generic !== type && !external) return plain([generic, ...next])
    // A library's own options may take a part of ours by name; a container only matters for what it carries.
    if (external && next.length > 0) return plain(next)
    const properties = checker.getPropertiesOfType(type)
    const indexes = checker.getIndexInfosOfType(type)
    const edge = indexes.length > 0
    if (external) return { properties, external, edge, next }
    for (const p of properties) next.push(checker.getTypeOfSymbol(p))
    for (const signature of [...callsOf(type), ...constructsOf(type)])
      next.push(
        signature.getReturnType(),
        ...signature.parameters.map(q => checker.getTypeOfSymbol(q)),
      )
    next.push(...mappedMember(type))
    for (const index of indexes) next.push(index.type)
    return { properties, external, edge, next }
  }
  const openReach = (isPart: (type: ts.Type, shape: Shape) => boolean) => {
    const reaches = new Map<ts.Type, Reach>()
    const enter = (type: ts.Type, index: number) => {
      let shape = shapes.get(type)
      if (!shape) {
        const all = shapeOf(type)
        shape = { ...all, next: [...new Set(all.next.filter(t => t.flags & CAN_REACH))] }
        shapes.set(type, shape)
      }
      const { next, edge } = shape
      return { type, index, low: index, next, at: 0, part: isPart(type, shape), edge }
    }
    type Frame = ReturnType<typeof enter>
    /** Each type is looked at once: types that reach each other share one answer (Tarjan, without recursion). */
    const of = (root: ts.Type): Reach => {
      const known = reaches.get(root)
      if (known) return known
      const open = new Map<ts.Type, Frame>([[root, enter(root, 0)]])
      const path: Frame[] = [...open.values()]
      const component: Frame[] = [...path]
      for (let top = path.at(-1); top; top = path.at(-1)) {
        const type = top.next[top.at++]
        if (type) {
          const done = reaches.get(type)
          const pending = open.get(type)
          if (done) {
            top.part ||= done.part
            top.edge ||= done.edge
          } else if (pending) top.low = Math.min(top.low, pending.index)
          else {
            const frame = enter(type, open.size)
            open.set(type, frame)
            path.push(frame)
            component.push(frame)
          }
          continue
        }
        path.pop()
        const below = path.at(-1)
        if (below) {
          below.low = Math.min(below.low, top.low)
          below.part ||= top.part
          below.edge ||= top.edge
        }
        if (top.low !== top.index) continue
        const reach = { part: top.part, edge: top.edge }
        for (let frame = component.pop(); frame; frame = component.pop()) {
          reaches.set(frame.type, reach)
          if (frame === top) break
        }
      }
      return reaches.get(root) ?? NOWHERE
    }
    return { of, clear: () => reaches.clear() }
  }
  const byName = openReach(
    (type, { properties, external }) =>
      widened.has(type) ||
      properties.some(
        p =>
          names.has(p.name) &&
          (external || p.declarations === undefined || p.declarations.some(isOurs)),
      ),
  )
  const reachOf = byName.of
  let aim: ReadonlySet<ts.Declaration> = new Set()
  // A property without a declaration is no node: a value handed to one is marked where that happens.
  const byDeclaration = openReach((_, { properties }) =>
    properties.some(p => names.has(p.name) && (p.declarations?.some(d => aim.has(d)) ?? false)),
  )
  const matters = (to: ts.Type): boolean => {
    const { part, edge } = reachOf(to)
    return part || edge
  }

  const resolved = (type: ts.Type): ts.Type =>
    type.flags & TypeFlags.Instantiable ? (checker.getBaseConstraintOfType(type) ?? type) : type
  const flow = (from: ts.Type, to: ts.Type) => {
    if (from === to) return
    if (!((from.flags | to.flags) & (STRUCTURED | TypeFlags.Instantiable))) return
    if (widened.has(to)) widened.get(to)!.add(from)
    if (!reachOf(to).part && !(reachOf(to).edge && reachOf(from).part)) return
    const seen = flowsSeen.get(from)
    if (seen?.has(to)) return
    if (seen) seen.add(to)
    else flowsSeen.set(from, new Set([to]))
    work.push({ kind: 'flow', from, to })
  }
  const leaves = (type: ts.Type, direction: Direction) => {
    if (!(type.flags & (STRUCTURED | TypeFlags.Instantiable)) || leftSeen[direction].has(type))
      return
    if (!reachOf(type).part) return
    leftSeen[direction].add(type)
    work.push({ kind: 'leaves', type, direction })
  }
  const opposite = (d: Direction): Direction => (d === 'read' ? 'filled' : 'read')
  const isExternal = (type: ts.Type): boolean => {
    const d = type.symbol?.declarations?.[0]
    // `Readonly<Ours>` is declared by the library, but its members are ours.
    return d !== undefined && !ts.isMappedTypeNode(d) && !isOurs(d)
  }
  /** `{ [K in Kind]: Member }` with an open `Kind` has no properties yet; what it holds is a `Member`. */
  const mappedMember = (type: ts.Type): readonly ts.Type[] => {
    const d = type.symbol?.declarations?.[0]
    return d && ts.isMappedTypeNode(d) && isOurs(d) && d.type
      ? [checker.getTypeAtLocation(d.type)]
      : []
  }
  const typeArgumentsOf = (type: ts.Type): readonly ts.Type[] =>
    type.flags & TypeFlags.Object && (type as ts.ObjectType).objectFlags & ObjectFlags.Reference
      ? checker.getTypeArguments(type as ts.TypeReference)
      : []

  const stepLeaves = (type: ts.Type, direction: Direction) => {
    const at = resolved(type)
    if (at.isUnion()) {
      for (const member of at.types) leaves(member, direction)
      return
    }
    const given = typeArgumentsOf(at)
    for (const argument of [...given, ...mappedMember(at)]) leaves(argument, direction)
    if (isExternal(at)) return
    const generic = given.length > 0 ? (at as ts.TypeReference).target : at
    if (generic !== at) return leaves(generic, direction)
    for (const property of checker.getPropertiesOfType(at)) {
      if (names.has(property.name)) mark(property, direction === 'read' ? readAt : filledAt, null)
      leaves(checker.getTypeOfSymbol(property), direction)
    }
    for (const signature of [...callsOf(at), ...constructsOf(at)]) {
      leaves(signature.getReturnType(), direction)
      for (const p of signature.parameters) leaves(checker.getTypeOfSymbol(p), opposite(direction))
    }
  }

  const parameterType = (signature: ts.Signature, index: number): ts.Type | null => {
    const parameter = signature.parameters[index]
    return parameter ? checker.getTypeOfSymbol(parameter) : null
  }
  const stepFlow = (source: ts.Type, target: ts.Type) => {
    const from = resolved(source)
    const to = resolved(target)
    if (from === to || (from.flags | to.flags) & TypeFlags.Never) return
    if (to.flags & OPEN || to.flags & TypeFlags.NonPrimitive) return leaves(from, 'read')
    if (from.flags & OPEN || from.flags & TypeFlags.NonPrimitive) return leaves(to, 'filled')
    if (from.isUnion()) {
      const kept = to.isUnion() ? new Set(to.types) : null
      for (const member of from.types) if (!kept?.has(member)) flow(member, to)
      return
    }
    if (to.isUnion()) {
      if (!(from.flags & STRUCTURED) || to.types.includes(from)) return
      const objects = to.types.filter(t => t.flags & (STRUCTURED | TypeFlags.Instantiable))
      const fitting =
        objects.length > 1 ? objects.filter(t => checker.isTypeAssignableTo(from, t)) : objects
      for (const member of fitting.length > 0 ? fitting : objects) flow(from, member)
      return
    }
    if (!(from.flags & STRUCTURED) || !(to.flags & STRUCTURED)) return
    const fromArguments = typeArgumentsOf(from)
    const toArguments = typeArgumentsOf(to)
    if (
      fromArguments.length > 0 &&
      (from as ts.TypeReference).target === (to as ts.TypeReference).target
    ) {
      fromArguments.forEach((argument, i) => {
        if (toArguments[i]) flow(argument, toArguments[i])
      })
      return
    }
    if (isExternal(from) && isExternal(to)) {
      // Two library types (an array read as an iterable): what they carry is all that can be ours.
      for (const a of fromArguments) for (const b of toArguments) flow(a, b)
      return
    }
    for (const index of checker.getIndexInfosOfType(to)) {
      for (const property of checker.getPropertiesOfType(from)) {
        if (names.has(property.name)) mark(property, readAt, null)
        flow(checker.getTypeOfSymbol(property), index.type)
      }
      for (const own of checker.getIndexInfosOfType(from)) flow(own.type, index.type)
    }
    const fromIndex = checker.getIndexInfosOfType(from)
    for (const property of checker.getPropertiesOfType(to)) {
      const own = checker.getPropertyOfType(from, property.name)
      if (own) {
        if (names.has(property.name)) link(own, property)
        flow(checker.getTypeOfSymbol(own), checker.getTypeOfSymbol(property))
      } else
        for (const index of fromIndex) {
          if (names.has(property.name)) mark(property, filledAt, null)
          flow(index.type, checker.getTypeOfSymbol(property))
        }
    }
    const pairs = [
      [callsOf(from), callsOf(to)],
      [constructsOf(from), constructsOf(to)],
    ] as const
    for (const [offered, asked] of pairs)
      for (const wanted of asked)
        for (const own of offered) {
          flow(own.getReturnType(), wanted.getReturnType())
          own.parameters.forEach((_, i) => {
            const passed = parameterType(wanted, i)
            const taken = parameterType(own, i)
            if (passed && taken) flow(passed, taken)
          })
        }
  }
  const drain = () => {
    for (let step = work.pop(); step; step = work.pop())
      if (step.kind === 'flow') stepFlow(step.from, step.to)
      else stepLeaves(step.type, step.direction)
  }
  const settle = () => {
    drain()
    const count = () => [...widened.values()].reduce((n, sources) => n + sources.size, 0)
    for (let known = -1; known !== count();) {
      known = count()
      for (const { from, to } of narrowings)
        for (const source of [...(widened.get(from) ?? [])]) flow(source, to)
      drain()
    }
    for (const d of assigned)
      for (const s of upstream.get(d) ?? []) {
        if (!filledAt.has(s)) filledAt.set(s, filledAt.get(d) ?? null)
        assigned.add(s)
      }
  }

  /** The nearest use along `edges`; breadth first, so a report names the closest place. */
  const search = (
    start: ts.Declaration,
    edges: ReadonlyMap<ts.Declaration, ReadonlySet<ts.Declaration>>,
    use: (d: ts.Declaration) => PropertyUse | null,
  ): PropertyUse | null => {
    const seen = new Set([start])
    for (const d of seen) {
      const found = use(d)
      if (found) return found
      for (const next of edges.get(d) ?? []) seen.add(next)
    }
    return null
  }
  const chain = (start: ts.Declaration): readonly ts.Declaration[] =>
    [upstream, downstream].flatMap(edges => {
      const seen = new Set([start])
      for (const d of seen) for (const next of edges.get(d) ?? []) seen.add(next)
      return [...seen]
    })
  const filledHere = (d: ts.Declaration): PropertyUse | null => {
    if (filledAt.has(d)) return { at: filledAt.get(d) ?? null }
    if (!isOurs(d)) return { at: null }
    return holdsValue(d) ? { at: d } : null
  }
  const readHere = (d: ts.Declaration): PropertyUse | null =>
    readAt.has(d) ? { at: readAt.get(d) ?? null } : isOurs(d) ? null : { at: null }
  return {
    readAt,
    filledAt,
    watch: watched => {
      names = watched
      byName.clear()
    },
    aim: declarations => {
      aim = declarations
      byDeclaration.clear()
    },
    reachesAim: type => byDeclaration.of(type).part,
    chain,
    isWatched: name => names.has(name),
    isOurs,
    isExternal,
    resolved,
    mark,
    assign: (property, at) => {
      mark(property, filledAt, at)
      for (const d of property.declarations ?? []) assigned.add(d)
    },
    connect,
    matters,
    reachesPart: type => reachOf(type).part,
    flow,
    leaves,
    narrow: (from, to) => {
      narrowings.push({ from, to })
      if (!widened.has(from)) widened.set(from, new Set())
    },
    drain,
    settle,
    filled: property => search(property, upstream, filledHere),
    read: property => search(property, downstream, readHere),
  }
}
