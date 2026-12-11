# BL-R2-C3: one GraphQL parser + token-exact canonicalSignature (audit ID ledger)

- Date: 2026-12-10
- Stream: `bl3-k3-gql-single-parser` (`DECISION: BL-AUDIT-R2-C3 -> a`)
- Scope: `src/server/protocol/codecs/graphql.ts`, `src/server/core/graphql/lexer.ts`, and the new
  `src/server/core/graphql/selection-tree.ts` (all confirmation-kernel manifest files).
- Framing: defensive verification-kernel QA. A second, lenient GraphQL token walker is deleted in favour of the one
  spec parser. One soundness defect in the slot signature is fixed. No new verdict path is added.

## Audit IDs

### BL-R2-C3-GQL-SINGLE-PARSER

- **Surface:** `parseGraphqlDocument` / `parseGraphqlOperationSelection` in `protocol/codecs/graphql.ts`. These
  produce the operation selection signature, the direct-`id` check, and the path-keyed inline arguments.
- **Defect:** a second parser re-walked the lexer's token stream by index (`parseSelSet`, `readDirs`, `skipParens`,
  `parseOpVars`, `parseGqlLit`). That duplicated the spec parser's grammar knowledge and kept `graphql.ts` over its
  size budget.
- **Fix:** the spec parser (`core/graphql/lexer.ts`) now returns the executable-definition AST it already descends.
  The new pure `core/graphql/selection-tree.ts` derives the same views from that AST. A differential run of the old
  and new paths matched on 20,037 documents × 4 variable sets, and the depth and visit bounds are unchanged.
  `graphql.ts` shrinks from 817 to 441 LOC.
- **Pin:** `tests/codec-hardening-flight-and-gql.test.ts` ("the selection tree reads the ONE spec parser").

### BL-R2-C3-GQL-CANONICAL-SIGNATURE

- **Surface:** `inspectGraphqlRequestView` → `GraphqlSlotInfo.canonicalSignature`, which
  `kernel/invariants/victim-setup-idor.ts` uses for the control/terminal argument match.
- **Defect:** the signature was `query.replace(/\s+/g, ' ')`. That collapsed whitespace inside string literals, so
  two distinct operations (`view: "owner  scoped"` and `view: "owner scoped"`) shared one signature. A denied control
  on one of them then bound to the victim read on the other, and the readback confirmed.
- **Fix:** the signature is now built from the spec token stream, with string tokens JSON-quoted. Ignored tokens
  (whitespace, commas, comments) never split a document. An unparsed query beside a persisted hash is keyed on its
  exact raw text.
- **Pin:** corpus FP case `r305-gql-canonical-signature-string-whitespace-borrowed-control-fp`. It confirmed under
  the old signature and rejects at `terminal_impact`. Also pinned by
  `tests/codec-hardening-flight-and-gql.test.ts` ("canonicalSignature is token-exact").

## Residuals

- `GraphqlSlotInfo.normalizedQuery` keeps the whitespace-collapsed text. It is display and redaction input only
  (`engine/wire-template-catalog.ts`) and is no longer a binding key.
- Directive texts inside the selection signature (`sig`) keep the historical unquoted lexeme join. Changing them is a
  separate signature migration.
