/** Built-in `imported` auth adapter: operator-imported Cookie header / bearer / JWT custody with JWT `exp` refresh. */
import type { ImportedAuthAdapter } from '../spi.ts'

export const importedAuthAdapter: ImportedAuthAdapter = Object.freeze({
  id: 'imported',
  description: 'Operator-imported cookie or token custody with JWT exp-scheduled refresh',
  requestKind: 'imported',
  authenticate: (request, context) => context.host.authenticateImported(request),
} satisfies ImportedAuthAdapter)
