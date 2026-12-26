import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript-v6'
import type {
  HostCryptoAttestation,
  HostTranscriptEntry as CompositeEntry,
} from '../src/server/composite-receipt.ts'
import type {
  HostTranscriptEntry,
  HydratableEntry,
} from '../src/server/kernel/ir/transcript-entry.ts'
import type { RoleName } from '../src/server/oracle-invariants.ts'
import type { ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'

type Assert<T extends true> = T
type FactLogEntry = HostTranscriptEntry<ReceiptTranscriptEntry, HostCryptoAttestation>
type SameShape<A, B> = [A, keyof B] extends [B, keyof A]
  ? [B, keyof A] extends [A, keyof B]
    ? true
    : false
  : false
type SignedEntryContract = Assert<SameShape<Omit<FactLogEntry, 'sessionCustody'>, CompositeEntry>>
// L9-05 Wave 0: only the fact log entry carries `sessionCustody`. Wave 1 adds it to the composite entry, which breaks
// this assertion on purpose: delete it and the `Omit` above then.
type Wave0CustodyGap = Assert<'sessionCustody' extends keyof CompositeEntry ? false : true>
type HydratableRoleContract = Assert<
  SameShape<NonNullable<HydratableEntry['actorPrivilege']>, RoleName>
>

test('host fact log has no ambient module declarations', () => {
  const name = 'host-fact-log.ts'
  const text = readFileSync(new URL(`../src/server/${name}`, import.meta.url), 'utf8')
  const source = ts.createSourceFile(name, text, ts.ScriptTarget.Latest)

  function visit(node: ts.Node): void {
    if (ts.isModuleDeclaration(node)) {
      const isAmbient =
        ts.isStringLiteral(node.name) ||
        node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.DeclareKeyword)
      assert.ok(!isAmbient, `Unexpected ambient module in ${name}: ${node.name.text}`)
    }
    ts.forEachChild(node, visit)
  }

  visit(source)
})
