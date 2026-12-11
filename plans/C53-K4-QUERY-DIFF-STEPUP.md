# C53-K4-QUERY-DIFF-STEPUP

Council #53 W0-K4 updates the query-differential oracle to unwrap a rewritten JSON carrier when it can identify a single plain operand leaf. Ambiguous carriers fail closed.

The R3-05 follow-up checks operand freshness within each concrete argument group. Reserializing a carrier or changing a sibling operand no longer makes a reused operand count as fresh.

The step-up tests cover clean-twin negative controls and ambiguous carriers. The parity corpus pins `c53-k4-query_differential-stepup-fp` and `c13-fp-compute-query-r305-c53-json-carrier-reserialized-true-arm` as rejecting cases.
