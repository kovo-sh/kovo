#!/usr/bin/env bash
# Streamed shard (worker-gate.sh --shard-batches <token>): the fast run that starts once build/ is usable also pulls
# the coordinator's tail batches (run-fast-tests --files-stream). Its stdout is a phase log, so its WANT markers go
# to a signal file relayed to this gate's stdout (the coordinator's shard log) as they are written. Sourced by
# worker-gate.sh only when a token is given (fail closed: a missing helper exits the gate 2). Reads / writes the
# gate's globals: SHARD_BATCH_TOKEN GATE_LOG_DIR PREBUILD_BG FAST_RUN_LATE FAST_LATE_ARGS FAST_NOW_ARGS
# BATCH_RELAY_PID fast_phase_t.

# Arm the stream on the run that starts once build/ is usable and start the WANT-marker relay.
shard_stream_arm() {
  if (( PREBUILD_BG == 1 )); then FAST_RUN_LATE=1; FAST_LATE_ARGS+=(--files-stream "$SHARD_BATCH_TOKEN")
  else FAST_NOW_ARGS+=(--files-stream "$SHARD_BATCH_TOKEN"); fi
  export KOVO_GATE_BATCH_SIGNAL="$GATE_LOG_DIR/batch-signal.log"
  : >"$KOVO_GATE_BATCH_SIGNAL"
  tail -n +1 -s 0.1 -f --pid=$$ "$KOVO_GATE_BATCH_SIGNAL" &
  BATCH_RELAY_PID=$!
}

# Stop the relay and span the shard's fast phase from its head run through the end of the run that pulled its tail
# batches (fast-all.rc.t; fast_phase_t then names it).
shard_stream_finish() {
  # The relay also exits on its own with this gate (--pid): an already-gone relay is the expected race.
  if [[ -n "${BATCH_RELAY_PID:-}" ]] && kill -0 "$BATCH_RELAY_PID" 2>/dev/null; then kill "$BATCH_RELAY_PID"; fi
  [[ -s "$GATE_LOG_DIR/fast-late.rc.t" ]] || return 0
  local head_t0="" late_t0 late_t1
  [[ -s "$fast_phase_t" ]] && read -r head_t0 _ <"$fast_phase_t"
  read -r late_t0 late_t1 <"$GATE_LOG_DIR/fast-late.rc.t"
  printf '%s %s\n' "${head_t0:-$late_t0}" "$late_t1" >"$GATE_LOG_DIR/fast-all.rc.t"
  fast_phase_t="$GATE_LOG_DIR/fast-all.rc.t"
}
