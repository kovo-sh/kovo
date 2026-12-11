/**
 * Runtime/boundary-facing wire contracts hosted in `core` so the sandbox runtime
 * (`runtime/sandbox/run-container-pool.ts`, `runtime/sandbox/worker-backend.ts`) mounts the
 * `kovo_verify` RPC root without a value import of the confirmation kernel (`verify-claims.ts`)
 * or the verify layer (`verify/rpc/verify-rpc.ts`) — Council 15 Phase 2B.
 *
 * These are the container-side file names / env vars the worker SDK reads to reach the host
 * verify RPC socket. The single definition lives in the kernel-manifest member
 * `core/ports/kernel-host-ports.ts`, which the kernel RPC server (`verify-claims.ts`) re-exports too.
 */
export {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_TOKEN_NAME,
} from './kernel-host-ports.ts'
