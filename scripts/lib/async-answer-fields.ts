/**
 * The plain fields of what the asynchronous members of our types answer (`check-unwired-capability-ports.ts`).
 *
 * An answer is the awaited type of a member that returns a promise. It is looked at one deep: through unions, and through
 * what a generic type carries (`Result<T, E>`, an array), but never into a field's own type.
 */
import ts from 'typescript-v6'

export interface AnswerFields {
  /** Notes what a member of this type answers, when it is a function that returns a promise. */
  addMember(member: ts.Type): void
  /** The fields noted so far that are `wanted`, one entry per name of a type in a file. */
  fields(wanted: (d: ts.PropertySignature) => boolean): readonly AnswerField[]
}
export interface AnswerField {
  readonly kind: 'answer'
  /** `TypeName.field`. */
  readonly name: string
  /** One per member of a union that declares the field. */
  readonly declarations: ts.Declaration[]
}

/** The named type a field is written in. */
function ownerOf(field: ts.PropertySignature): string | null {
  for (let at: ts.Node = field; !ts.isSourceFile(at); at = at.parent)
    if (ts.isInterfaceDeclaration(at) || ts.isTypeAliasDeclaration(at)) return at.name.text
  return null
}

export function openAnswerFields(checker: ts.TypeChecker): AnswerFields {
  const { TypeFlags, ObjectFlags } = ts
  const seen = new Set<ts.Type>()
  const declared = new Set<ts.PropertySignature>()
  const addAnswer = (type: ts.Type): void => {
    if (seen.has(type)) return
    seen.add(type)
    if (type.isUnion()) return type.types.forEach(addAnswer)
    if (!(type.flags & (TypeFlags.Object | TypeFlags.Intersection))) return
    if ((type as ts.ObjectType).objectFlags & ObjectFlags.Reference)
      checker.getTypeArguments(type as ts.TypeReference).forEach(addAnswer)
    type.aliasTypeArguments?.forEach(addAnswer)
    for (const property of checker.getPropertiesOfType(type))
      for (const d of property.declarations ?? []) if (ts.isPropertySignature(d)) declared.add(d)
  }
  return {
    addMember: member => {
      for (const signature of checker.getNonNullableType(member).getCallSignatures()) {
        const answer = signature.getReturnType()
        const awaited = checker.getAwaitedType(answer)
        if (awaited && awaited !== answer) addAnswer(awaited)
      }
    },
    fields: wanted => {
      const byFile = new Map<ts.SourceFile, Map<string, AnswerField>>()
      for (const d of declared) {
        if (!wanted(d) || !(ts.isIdentifier(d.name) || ts.isStringLiteral(d.name))) continue
        const owner = ownerOf(d)
        // One fixed word tells the cases of a union apart: whoever takes another case has read it.
        if (owner === null || checker.getTypeAtLocation(d).flags & TypeFlags.Unit) continue
        const file = d.getSourceFile()
        const ofFile = byFile.get(file) ?? new Map<string, AnswerField>()
        byFile.set(file, ofFile)
        const name = `${owner}.${d.name.text}`
        const field = ofFile.get(name) ?? { kind: 'answer', name, declarations: [] }
        ofFile.set(name, field)
        field.declarations.push(d)
      }
      return [...byFile.values()].flatMap(ofFile => [...ofFile.values()])
    },
  }
}
