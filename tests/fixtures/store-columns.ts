/**
 * Every column of Kovo's database at its newest form (`STORE_SCHEMA_VERSION`), also those that are only added on first use.
 * `tests/store-opens-old-database.test.ts` holds a new and an upgraded database to it. The lists change only
 * together with `form`, in the commit that adds the numbered step.
 */
export const STORE_COLUMNS: {
  readonly form: number
  readonly tables: Readonly<Record<string, string>>
} = {
  form: 21,
  tables: {
    api_dependencies:
      'consumer_endpoint_id created_at id observed_transitions persona_handle producer_endpoint_id resource_key ' +
      'run_id sample_resource_id_hash tested_bola',
    approval_leases:
      'created_at created_by cross_persona expires_at id last_used_at lease_scope max_uses method origin ' +
      'persona_handle route_pattern run_id scope_revision source_approval_id status updated_at uses',
    approval_requests:
      'assignment_id created_at decided_at decided_by expires_at fail_safe_reason host_floor id method origin ' +
      'original_judge_decision original_risk_level path_and_query persona_handle policy_note rationale ' +
      'request_preview risk_level run_id scope_revision status',
    assignments:
      'approval_parked_at asset_id attempt checks created_at goal_revision id input_assignment_id lease ' +
      'lease_expires_at max_turns objective outcome parent_fact_ids phase requests_used run_id scope_revision ' +
      'session_id source_origins status step_id title turns_used',
    benchmark_runs:
      'confirmed_count created_at duration_ms failure_taxonomy false_positive_count funnel_counts git_sha id ' +
      'model_routing_config suite targets_total total_cost_usd',
    board_members:
      'active_assignment_id created_at goal_revision handle id last_read_seq peer_hops_used posts_count role ' +
      'role_affinity run_id scope_revision session_id source_origins specialist_profile state turns_used updated_at',
    board_messages:
      'area author_handle author_role body created_at goal_revision id kind mentions oracle origin raw_body ' +
      'ref_approval_id ref_exchange_ids ref_fact_ids ref_finding_ids ref_step_id reply_to_seq route route_path run_id ' +
      'scope_revision seq source source_origins tainted',
    broker_exchanges:
      'assignment_id auth_generation body_artifact_id body_preview body_sha256 created_at credential_fingerprint ' +
      'duration_ms exchange_kind extent final_origin fork_id id lease_mode lock_wait_ms media_type method origin ' +
      'origin_mutation_epoch path_and_query persona_handle redirect_origins req_body_artifact_id req_headers ' +
      'resp_headers run_id scope_revision secret_matches status wire_seq worker_id',
    canaries:
      'assignment_id created_at dns_host hit_count id protocol purpose run_id token trigger_detail triggered ' +
      'triggered_at',
    capability_causal_edges:
      'actor_context_json binding_digest created_at_ms edge_binding_kind edge_id hop_receipt_id metadata_json ' +
      'postcondition_cap_id precondition_cap_ids_json run_id source_timestamp_ms target_timestamp_ms terminal_impact',
    capability_negative_edges:
      'attempt_count created_at_ms falsified_by_exchange_ids_json hypothesis_class notes precondition_cap_ids_json ' +
      'precondition_key pruned reason run_id target_surface_key updated_at_ms',
    capability_nodes:
      'actor_persona artifact_digest artifact_summary cap_id created_at_ms kind metadata_json ' +
      'parent_hop_receipt_ids_json promotion_status provenance run_id service_origin surface temporal_state ' +
      'tenant_scope terminal_impact_oracle_verified updated_at_ms validity_ttl_ms',
    chain_steps:
      'category created_at depends_on_fact_ids depends_on_step_ids goal_revision hypothesis id ' +
      'priority run_id scope_revision seq skills source_origins specialist_profile status target_asset_ids title ' +
      'trial_group_id trial_index updated_at',
    coverage_entries:
      'assignment_id category enforcing_control goal_revision id linked_finding_id origin proof_gap_reason run_id ' +
      'scope_revision status summary updated_at',
    endpoint_params:
      'created_at endpoint_id id inferred_type is_csrf is_object_id location name run_id source',
    endpoints:
      'auth_requirement code_location coverage_pct created_at framework id method origin ownership_guard ' +
      'path_template risk_score run_id scope_revision sink_kinds source tested_classes updated_at',
    events: 'created_at detail id kind message run_id workspace_id',
    evidence:
      'assignment_id created_at goal_revision id kind operation_id run_id scope_revision title',
    facts:
      'assignment_id cold_since_round created_at data digest_id evidence_ids exchange_ids goal_revision id kind ' +
      'origin run_id scope_revision source_origins summary tainted',
    findings:
      'asset_id case_id check_id code_locations confidence_rationale counterevidence cwe finding finding_kind ' +
      'fingerprint_hash goal_revision id origin parent_finding_ids provenance replay_spec_id run_id severity ' +
      'severity_change_conditions source_origins status superseded_by_finding_id triage_status verification_class ' +
      'verification_tier',
    graph_edges: 'created_at edge_kind from_id from_kind id run_id to_id to_kind',
    kernel_input_snapshots:
      'attempt_index created_at id op_id oracle outcome reason_code run_id snapshot_json',
    kis_exchanges: 'body created_at run_id sha256',
    lab_containers:
      'assignment_id container_name created_at id image_name run_id status updated_at',
    messages: 'content created_at evidence_ids id reply_to role run_id thread_id',
    model_profiles:
      'cached_input_cost_per_mtok context_window cooldown_until enabled health_state id input_cost_per_mtok ' +
      'last_error max_tokens model name output_cost_per_mtok priority provider_id provider_routing region retention ' +
      'role_affinity thinking_level updated_at workspace_id',
    model_providers:
      'credential_id endpoint id key_error key_health key_health_at name protocol updated_at workspace_id',
    operations: 'created_at fingerprint id result workspace_id',
    patch_proposals:
      'caller_compatibility code_locations created_at diff dynamic_retest_verdict finding_id id repo review_notes ' +
      'run_id status undecided_status updated_at',
    personas:
      'auth_kind canary_markers created_at credential_id entitlement handle header_name id login_config ' +
      'origin_allowlist parent_tenant_ref platform_scope privilege project_id role_label sign_in_check tenant_ref ' +
      'verify_path verify_request workspace_id',
    policy_corroborated_assessments:
      'calibrated_severity ci_exit_policy cited_spans_json created_at cvss_score cvss_vector effect_data_class ' +
      'exported_tier id label lead_id method operation_key origin packet_sha256 path_template run_id steelman_defense ' +
      'verified_cited_defect_class',
    project_assets:
      'access_policy dns_source id include_subdomains origin prepared project_id source third_party',
    project_specs: 'content created_at id kind name origin project_id',
    projects:
      'created_at default_scope environment id lab_config lab_data_stores lab_gateway lab_listed_hosts ' +
      'lab_sign_in_providers lab_vendor_routes name sandbox_write_allowlist seeds tenant_id workspace_id',
    replay_specs:
      'assignment_id attempt_count created_at finding_id goal_revision id last_verification_diff proof_artifact_id ' +
      'proof_kind proof_receipt proof_runtime proof_script_sha256 proof_verdict run_id scope_revision source_origins ' +
      'spec spec_sha256 verified_inline',
    reports: 'body created_at id partial run_id version',
    resource_samples:
      'authenticated collection_path created_at endpoint id media_type method origin owner_persona resource_id ' +
      'resource_key run_id updated_at',
    retest_runs:
      'created_at evidence_ids exchange_ids finding_id id project_id replay_spec_id run_id scope_revision summary ' +
      'verdict',
    run_persona_keyring: 'persona_id recorded_at run_id',
    runs:
      'allow_web_search approval_policy approved approved_endpoint_patterns approved_persona_ids asset_origins ' +
      'auth_origins budget_requests budget_usd candidates capability_tier coordinator_id created_at declined_origins ' +
      'dynamic_step_budget environment_mode goal goal_revision id judging_usd label max_rps_per_origin ' +
      'multi_trial_enabled original_goal phase phase0_completed_at project_id proof_attempts reserved_usd review_plan round_no ' +
      'route_denylist scope_revision session_epoch source_mode spent_requests spent_tokens spent_usd status tenant_id ' +
      'turns_used unfinished_checks worker_concurrency worker_max_turns workspace_id',
    second_order_canaries:
      'assignment_id created_at id injected_endpoint injected_origin injected_param injected_persona marker run_id ' +
      'status surfaced_at surfaced_endpoint surfaced_exchange_id surfaced_origin surfaced_persona',
    source_evidenced_findings:
      'admit_class ci_exit_policy cited_spans_json created_at guard_check_trace id intake_commit_sha intake_source ' +
      'kis_snapshot_id label method missing_runtime_proof_reason operation_key operator_disposition operator_note ' +
      'origin packet_sha256 path_template reject_code reviewer_model run_id source_lead_ref steelman_defense tier ' +
      'updated_at vuln_class vulnerability_case',
    store_settings: 'key updated_at value',
    tenant_audit_log:
      'action actor created_at detail entry_hash id outcome prev_hash resource_id resource_kind run_id seq tenant_id',
    threat_models: 'created_at entries goal_revision id run_id scope_revision summary',
    user_sessions: 'created_at expires_at token_hash user_id',
    users: 'created_at github_login github_user_id id',
    verification_leads:
      'admit_class attempt_count created_at evidence_json exchange_ids_json id kis_snapshot_id method missing_fact ' +
      'operation_key operator_disposition operator_note oracle origin path_template reject_code run_id ' +
      'superseded_by_finding_id updated_at vuln_class witness_kind',
    workspace_invites: 'accepted_at created_at github_login id invited_by revoked_at role',
    workspace_memberships: 'created_at role user_id',
    workspaces: 'actor_id created_at id name',
  },
}
