/** The formatter and AST proof of kernel-format-equivalence.ts on a pool node. Run through pool-op.mts, from landed code. */
import { judgeKernelFormat } from './kernel-format-equivalence.ts'
import { poolOpMain } from './pool-op-main.mts'

poolOpMain(import.meta.url, judgeKernelFormat)
