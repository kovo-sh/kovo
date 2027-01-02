/** Metamorphic protocol matrix: the second share of the planned rows (`metamorphic-protocol-matrix.test.ts`). */
import { definePlannedRows, openProtocolSuite } from './helpers/quirk-kit/protocol-matrix-suite.ts'

definePlannedRows(openProtocolSuite(), import.meta.url)
