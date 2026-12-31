/**
 * What `kovo retest` can say about the state-changing requests of a proof before it sends anything. Whether a request changes
 * state is the broker's own answer (`classifyRequestMutation`); this file only finds the requests that the script writes out.
 * A method the script works out while it runs is not known here: the grant of the retest holds such a request back when it comes.
 */
import type ts from 'typescript-v6'
import { httpMethods } from '../../src/domain.ts'
import { classifyRequestMutation } from '../../src/server/boundary/transport/request-admission-mutation.ts'
import { compiler } from '../../src/server/verify/coding-prove/ts-compiler.ts'

/** A state-changing request in the words of the command. */
export const stateChangeKindOf = (method: string, hasMultipart: boolean): string =>
  hasMultipart ? `${method} with a file upload` : method

/** The value an object literal gives `key`, or `undefined`. */
function valueOf(object: ts.ObjectLiteralExpression, key: string): ts.Expression | undefined {
  const { isIdentifier, isPropertyAssignment, isStringLiteralLike } = compiler()
  const property = object.properties
    .filter(isPropertyAssignment)
    .find(({ name }) => (isIdentifier(name) || isStringLiteralLike(name)) && name.text === key)
  return property?.initializer
}

/** The kind of state-changing request an options object (`{ method: 'DELETE', … }`) asks for; `null`: none, or not known. */
function kindAskedBy(options: ts.ObjectLiteralExpression): string | null {
  const written = valueOf(options, 'method')
  if (written === undefined || !compiler().isStringLiteralLike(written)) return null
  const method = httpMethods.find(m => m === written.text.trim().toUpperCase())
  if (method === undefined) return null
  const isUpload = valueOf(options, 'multipart') !== undefined
  const request = classifyRequestMutation({
    ...{ method, pathAndQuery: '/' },
    ...(isUpload ? { multipartParts: [{ name: 'file', content: '' }] } : {}),
  })
  return request.isStateChanging
    ? stateChangeKindOf(request.effectiveMethod, request.hasMultipart)
    : null
}

/** Every kind of state-changing request `script` writes out, each once, in the order of the script. */
export function stateChangesWrittenIn(script: string): readonly string[] {
  const { createSourceFile, forEachChild, isObjectLiteralExpression, ScriptTarget } = compiler()
  const kinds = new Set<string>()
  const visit = (node: ts.Node): void => {
    const kind = isObjectLiteralExpression(node) ? kindAskedBy(node) : null
    if (kind !== null) kinds.add(kind)
    forEachChild(node, visit)
  }
  visit(createSourceFile('proof.ts', script, ScriptTarget.ES2022))
  return [...kinds]
}
