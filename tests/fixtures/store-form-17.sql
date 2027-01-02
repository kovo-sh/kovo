-- The database form 17, the one of v0.0.7-rc.3: what the last commit with STORE_SCHEMA_VERSION 17 (d188b762ac) creates on a
-- first start. Frozen: a later Kovo never changes it. The search index's own tables are left out, SQLite makes them.
CREATE TABLE workspaces (
          id TEXT PRIMARY KEY NOT NULL,
          name TEXT NOT NULL,
          actor_id TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE TABLE projects (
          id TEXT PRIMARY KEY NOT NULL,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          tenant_id TEXT NOT NULL DEFAULT 'default',
          name TEXT NOT NULL,
          environment TEXT NOT NULL DEFAULT 'public',
          seeds TEXT NOT NULL,
          default_scope TEXT NOT NULL,
          lab_config TEXT,
          sandbox_write_allowlist TEXT NOT NULL DEFAULT '[]',
          lab_sign_in_providers TEXT NOT NULL DEFAULT '[]',
          lab_vendor_routes TEXT NOT NULL DEFAULT '{"kind":"none"}',
          lab_listed_hosts TEXT NOT NULL DEFAULT '[]',
          lab_data_stores TEXT NOT NULL DEFAULT '[]',
          lab_gateway TEXT NOT NULL DEFAULT '{"kind":"none"}',
          created_at INTEGER NOT NULL
        );
CREATE TABLE project_assets (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          origin TEXT NOT NULL,
          source TEXT NOT NULL,
          third_party INTEGER NOT NULL,
          include_subdomains INTEGER NOT NULL DEFAULT 0,
          prepared TEXT,
          dns_source TEXT,
          access_policy TEXT
        );
CREATE UNIQUE INDEX project_assets_origin ON project_assets (project_id, origin);
CREATE TABLE project_specs (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          kind TEXT NOT NULL,
          origin TEXT,
          content TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE INDEX project_specs_project ON project_specs (project_id);
CREATE TABLE personas (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          handle TEXT NOT NULL,
          role_label TEXT NOT NULL,
          tenant_ref TEXT,
          parent_tenant_ref TEXT,
          platform_scope INTEGER NOT NULL DEFAULT 0,
          privilege TEXT,
          entitlement TEXT,
          verify_path TEXT,
          verify_request TEXT,
          sign_in_check TEXT,
          origin_allowlist TEXT NOT NULL,
          auth_kind TEXT NOT NULL,
          header_name TEXT,
          login_config TEXT,
          credential_id TEXT NOT NULL,
          canary_markers TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX personas_project_handle ON personas (project_id, handle);
CREATE TABLE runs (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          tenant_id TEXT NOT NULL DEFAULT 'default',
          original_goal TEXT NOT NULL,
          goal TEXT NOT NULL,
          goal_revision INTEGER NOT NULL,
          scope_revision INTEGER NOT NULL,
          coordinator_id TEXT NOT NULL,
          phase TEXT NOT NULL,
          status TEXT NOT NULL,
          source_mode TEXT NOT NULL DEFAULT 'public',
          capability_tier INTEGER NOT NULL DEFAULT 1,
          approval_policy TEXT NOT NULL DEFAULT 'auto_review',
          approved_endpoint_patterns TEXT NOT NULL DEFAULT '[]',
          approved_persona_ids TEXT NOT NULL,
          round_no INTEGER NOT NULL DEFAULT 0,
          budget_usd REAL NOT NULL DEFAULT 25,
          budget_requests INTEGER NOT NULL DEFAULT 0,
          spent_usd REAL NOT NULL DEFAULT 0,
          spent_tokens INTEGER NOT NULL DEFAULT 0,
          spent_requests INTEGER NOT NULL DEFAULT 0,
          turns_used INTEGER NOT NULL DEFAULT 0,
          max_rps_per_origin INTEGER NOT NULL DEFAULT 5,
          worker_concurrency INTEGER NOT NULL DEFAULT 6,
          worker_max_turns INTEGER NOT NULL DEFAULT 150,
          dynamic_step_budget INTEGER,
          multi_trial_enabled INTEGER NOT NULL DEFAULT 1, allow_web_search INTEGER NOT NULL DEFAULT 1,
          phase0_completed_at INTEGER,
          review_plan TEXT,
          candidates TEXT NOT NULL,
          approved TEXT NOT NULL,
          auth_origins TEXT NOT NULL DEFAULT '[]',
          asset_origins TEXT NOT NULL DEFAULT '[]',
          environment_mode TEXT NOT NULL DEFAULT 'prod_readonly',
          route_denylist TEXT NOT NULL DEFAULT '[]',
          created_at INTEGER NOT NULL
        , reserved_usd REAL NOT NULL DEFAULT 0, judging_usd REAL NOT NULL DEFAULT 0, session_epoch INTEGER NOT NULL DEFAULT 0);
CREATE INDEX runs_project ON runs (project_id);
CREATE TABLE threat_models (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          entries TEXT NOT NULL,
          summary TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE INDEX threat_models_run ON threat_models (run_id);
CREATE TABLE chain_steps (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          goal_revision INTEGER NOT NULL,
          scope_revision INTEGER NOT NULL,
          seq INTEGER NOT NULL,
          title TEXT NOT NULL,
          hypothesis TEXT NOT NULL,
          category TEXT NOT NULL DEFAULT 'misconfig-exposure',
          priority INTEGER NOT NULL DEFAULT 50,
          target_asset_ids TEXT NOT NULL,
          skills TEXT NOT NULL,
          depends_on_fact_ids TEXT NOT NULL,
          depends_on_step_ids TEXT NOT NULL,
          status TEXT NOT NULL,
          assigned_worker_id TEXT,
          specialist_profile TEXT,
          trial_group_id TEXT,
          trial_index INTEGER NOT NULL DEFAULT 0,
          source_origins TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE INDEX chain_steps_run ON chain_steps (run_id, status);
CREATE UNIQUE INDEX chain_steps_run_seq ON chain_steps (run_id, seq);
CREATE TABLE assignments (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          asset_id TEXT,
          step_id TEXT,
          input_assignment_id TEXT,
          phase TEXT NOT NULL,
          status TEXT NOT NULL,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          session_id TEXT NOT NULL,
          lease TEXT,
          lease_expires_at INTEGER,
          approval_parked_at INTEGER,
          attempt INTEGER NOT NULL DEFAULT 0,
          max_turns INTEGER NOT NULL DEFAULT 150,
          turns_used INTEGER NOT NULL DEFAULT 0,
          requests_used INTEGER NOT NULL DEFAULT 0,
          parent_fact_ids TEXT NOT NULL,
          source_origins TEXT NOT NULL,
          title TEXT NOT NULL,
          objective TEXT NOT NULL,
          outcome TEXT,
          checks TEXT,
          created_at INTEGER NOT NULL
        );
CREATE INDEX assignments_run ON assignments (run_id);
CREATE TABLE facts (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          kind TEXT NOT NULL,
          origin TEXT NOT NULL,
          summary TEXT NOT NULL,
          data TEXT NOT NULL,
          source_origins TEXT NOT NULL,
          evidence_ids TEXT NOT NULL,
          exchange_ids TEXT NOT NULL,
          tainted INTEGER NOT NULL DEFAULT 0,
          cold_since_round INTEGER,
          digest_id TEXT,
          created_at INTEGER NOT NULL
        );
CREATE INDEX facts_run ON facts (run_id, tainted);
CREATE TABLE graph_edges (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          from_kind TEXT NOT NULL,
          from_id TEXT NOT NULL,
          to_kind TEXT NOT NULL,
          to_id TEXT NOT NULL,
          edge_kind TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE INDEX graph_edges_run ON graph_edges (run_id, from_id);
CREATE INDEX graph_edges_to ON graph_edges (run_id, to_id);
CREATE TABLE approval_requests (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_and_query TEXT NOT NULL,
          persona_handle TEXT,
          rationale TEXT NOT NULL,
          request_preview TEXT NOT NULL,
          status TEXT NOT NULL,
          decided_by TEXT,
          decided_at INTEGER,
          policy_note TEXT,
          risk_level TEXT,
          expires_at INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE INDEX approval_requests_run ON approval_requests (run_id, status);
CREATE TABLE replay_specs (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          finding_id TEXT NOT NULL,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          spec TEXT NOT NULL,
          spec_sha256 TEXT NOT NULL,
          source_origins TEXT NOT NULL,
          attempt_count INTEGER NOT NULL DEFAULT 1,
          verified_inline INTEGER NOT NULL DEFAULT 0,
          last_verification_diff TEXT,
          proof_kind TEXT,
          proof_verdict TEXT,
          proof_runtime TEXT,
          proof_script_sha256 TEXT,
          proof_artifact_id TEXT,
          proof_receipt TEXT,
          created_at INTEGER NOT NULL
        );
CREATE INDEX replay_specs_run ON replay_specs (run_id);
CREATE TABLE retest_runs (
          id TEXT PRIMARY KEY NOT NULL,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          finding_id TEXT NOT NULL,
          replay_spec_id TEXT NOT NULL REFERENCES replay_specs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          verdict TEXT NOT NULL,
          summary TEXT NOT NULL,
          evidence_ids TEXT NOT NULL,
          exchange_ids TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE INDEX retest_runs_finding ON retest_runs (finding_id);
CREATE TABLE coverage_entries (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          category TEXT NOT NULL,
          status TEXT NOT NULL,
          summary TEXT NOT NULL,
          enforcing_control TEXT,
          proof_gap_reason TEXT,
          linked_finding_id TEXT,
          assignment_id TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX coverage_origin_cat ON coverage_entries (run_id, goal_revision, origin, category);
CREATE TABLE canaries (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL,
          token TEXT NOT NULL UNIQUE,
          purpose TEXT NOT NULL,
          protocol TEXT NOT NULL DEFAULT 'http',
          dns_host TEXT,
          hit_count INTEGER NOT NULL DEFAULT 0,
          triggered INTEGER NOT NULL DEFAULT 0,
          trigger_detail TEXT,
          created_at INTEGER NOT NULL,
          triggered_at INTEGER
        );
CREATE INDEX canaries_run ON canaries (run_id);
CREATE TABLE evidence (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          title TEXT NOT NULL,
          kind TEXT NOT NULL,
          operation_id TEXT,
          created_at INTEGER NOT NULL
        );
CREATE INDEX evidence_run ON evidence (run_id);
CREATE UNIQUE INDEX evidence_operation ON evidence (assignment_id, operation_id);
CREATE TABLE findings (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          asset_id TEXT NOT NULL,
          goal_revision INTEGER NOT NULL,
          check_id TEXT NOT NULL DEFAULT 'hsts',
          case_id TEXT NOT NULL DEFAULT '',
          finding_kind TEXT NOT NULL DEFAULT 'baseline_check',
          replay_spec_id TEXT,
          provenance TEXT NOT NULL DEFAULT 'agent_only' CHECK (provenance IN ('floor', 'agent_only', 'chain_from_floor')),
          parent_finding_ids TEXT,
          verification_class TEXT NOT NULL DEFAULT 'runtime_confirmed'
            CHECK (verification_class IN ('runtime_confirmed', 'pending_oob', 'static_advisory', 'open_proof_gap', 'dismissed'))
            CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_class = 'runtime_confirmed')
            CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_tier IS NULL OR verification_tier <> 'static_verified'),
          source_origins TEXT NOT NULL,
          verification_tier TEXT,
          fingerprint_hash TEXT,
          superseded_by_finding_id TEXT,
          counterevidence TEXT,
          confidence_rationale TEXT,
          severity_change_conditions TEXT,
          code_locations TEXT,
          status TEXT NOT NULL DEFAULT 'pending',
          severity TEXT NOT NULL DEFAULT 'medium',
          cwe TEXT,
          origin TEXT NOT NULL DEFAULT '',
          triage_status TEXT NOT NULL DEFAULT 'open',
          finding TEXT NOT NULL
        );
CREATE INDEX findings_run ON findings (run_id);
CREATE UNIQUE INDEX findings_check_case ON findings (run_id, asset_id, goal_revision, check_id, case_id);
CREATE TABLE reports (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          version INTEGER NOT NULL,
          partial INTEGER NOT NULL,
          body TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX report_version ON reports (run_id, version);
CREATE TABLE messages (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          thread_id TEXT NOT NULL,
          role TEXT NOT NULL,
          content TEXT NOT NULL,
          reply_to TEXT,
          evidence_ids TEXT,
          created_at INTEGER NOT NULL
        );
CREATE INDEX thread_messages ON messages (run_id, thread_id);
CREATE UNIQUE INDEX run_replies ON messages (run_id, reply_to);
CREATE TABLE events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
          kind TEXT NOT NULL,
          message TEXT NOT NULL,
          detail TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE INDEX events_run ON events (run_id, id);
CREATE TABLE operations (
          id TEXT PRIMARY KEY NOT NULL,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id),
          fingerprint TEXT NOT NULL,
          result TEXT NOT NULL,
          created_at INTEGER NOT NULL DEFAULT 0
        );
CREATE TABLE verification_leads (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_template TEXT NOT NULL,
          operation_key TEXT NOT NULL,
          vuln_class TEXT NOT NULL,
          oracle TEXT NOT NULL,
          reject_code TEXT,
          admit_class TEXT,
          missing_fact TEXT,
          witness_kind TEXT,
          kis_snapshot_id TEXT,
          exchange_ids_json TEXT NOT NULL DEFAULT '[]',
          evidence_json TEXT NOT NULL DEFAULT '{}',
          attempt_count INTEGER NOT NULL DEFAULT 1,
          superseded_by_finding_id TEXT,
          operator_disposition TEXT NOT NULL DEFAULT 'open'
            CHECK (operator_disposition IN ('open', 'dismissed', 'reverify_requested')),
          operator_note TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX verification_leads_identity
          ON verification_leads (run_id, origin, operation_key, vuln_class, oracle);
CREATE INDEX verification_leads_run_operation
          ON verification_leads (run_id, origin, operation_key);
CREATE TABLE policy_corroborated_assessments (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          lead_id TEXT NOT NULL,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_template TEXT NOT NULL,
          operation_key TEXT NOT NULL,
          label TEXT NOT NULL CHECK (label = 'EXPLICIT_RESTRICTION_VIOLATED'),
          steelman_defense TEXT NOT NULL,
          cited_spans_json TEXT NOT NULL,
          packet_sha256 TEXT NOT NULL,
          ci_exit_policy INTEGER NOT NULL DEFAULT 0 CHECK (ci_exit_policy = 0),
          created_at INTEGER NOT NULL
        , exported_tier TEXT, effect_data_class TEXT, cvss_score REAL, cvss_vector TEXT, calibrated_severity TEXT, verified_cited_defect_class TEXT);
CREATE UNIQUE INDEX policy_corroborated_assessments_lead
          ON policy_corroborated_assessments (run_id, lead_id);
CREATE TABLE source_evidenced_findings (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          intake_source TEXT NOT NULL CHECK (intake_source IN ('board_lead', 'kernel_reject_unreviewed', 'explore_wire')),
          source_lead_ref TEXT NOT NULL,
          kis_snapshot_id TEXT,
          admit_class TEXT,
          reject_code TEXT,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_template TEXT NOT NULL,
          operation_key TEXT NOT NULL,
          vuln_class TEXT NOT NULL,
          tier TEXT NOT NULL DEFAULT 'source_evidenced' CHECK (tier = 'source_evidenced'),
          ci_exit_policy INTEGER NOT NULL DEFAULT 0 CHECK (ci_exit_policy = 0),
          label TEXT NOT NULL CHECK (label = 'SOURCE_EVIDENCED_DEFECT'),
          vulnerability_case TEXT NOT NULL,
          steelman_defense TEXT NOT NULL,
          guard_check_trace TEXT NOT NULL,
          missing_runtime_proof_reason TEXT NOT NULL,
          cited_spans_json TEXT NOT NULL
            CHECK (json_valid(cited_spans_json) AND json_array_length(cited_spans_json) > 0),
          intake_commit_sha TEXT NOT NULL,
          packet_sha256 TEXT NOT NULL,
          reviewer_model TEXT NOT NULL,
          operator_disposition TEXT NOT NULL DEFAULT 'open'
            CHECK (operator_disposition IN ('open', 'dismissed')),
          operator_note TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          CHECK (
            (intake_source IN ('board_lead', 'explore_wire')
              AND kis_snapshot_id IS NULL AND admit_class IS NULL AND reject_code IS NULL)
            OR (intake_source = 'kernel_reject_unreviewed'
              AND kis_snapshot_id IS NOT NULL AND admit_class IS NOT NULL AND reject_code IS NOT NULL)
          )
        );
CREATE UNIQUE INDEX source_evidenced_findings_identity
          ON source_evidenced_findings (run_id, origin, operation_key, vuln_class);
CREATE INDEX source_evidenced_findings_run
          ON source_evidenced_findings (run_id, created_at);
CREATE INDEX findings_fingerprint ON findings (run_id, fingerprint_hash);
CREATE TABLE patch_proposals (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          finding_id TEXT NOT NULL,
          repo TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'draft',
          caller_compatibility TEXT NOT NULL DEFAULT 'attacker_only',
          diff TEXT NOT NULL,
          code_locations TEXT NOT NULL,
          review_notes TEXT NOT NULL DEFAULT '',
          dynamic_retest_verdict TEXT NOT NULL DEFAULT 'skipped',
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE INDEX patch_proposals_run ON patch_proposals (run_id, finding_id);
CREATE TABLE endpoints (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_template TEXT NOT NULL,
          source TEXT NOT NULL,
          framework TEXT,
          auth_requirement TEXT,
          ownership_guard TEXT,
          sink_kinds TEXT NOT NULL DEFAULT '[]',
          tested_classes TEXT NOT NULL DEFAULT '[]',
          coverage_pct REAL,
          risk_score INTEGER NOT NULL DEFAULT 50,
          code_location TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX endpoints_run_route ON endpoints (run_id, origin, method, path_template);
CREATE INDEX endpoints_run_risk ON endpoints (run_id, risk_score);
CREATE TABLE endpoint_params (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          location TEXT NOT NULL,
          inferred_type TEXT,
          is_csrf INTEGER NOT NULL DEFAULT 0,
          is_object_id INTEGER NOT NULL DEFAULT 0,
          source TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX endpoint_params_unique ON endpoint_params (endpoint_id, name, location);
CREATE INDEX endpoint_params_run ON endpoint_params (run_id, endpoint_id);
CREATE TABLE api_dependencies (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          producer_endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
          consumer_endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
          resource_key TEXT NOT NULL,
          sample_resource_id_hash TEXT,
          persona_handle TEXT,
          observed_transitions TEXT NOT NULL DEFAULT '[]',
          tested_bola INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX api_dependencies_edge ON api_dependencies (run_id, producer_endpoint_id, consumer_endpoint_id, resource_key);
CREATE INDEX api_dependencies_run ON api_dependencies (run_id, tested_bola);
CREATE TABLE second_order_canaries (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT NOT NULL,
          marker TEXT NOT NULL UNIQUE,
          injected_origin TEXT NOT NULL,
          injected_endpoint TEXT NOT NULL,
          injected_param TEXT NOT NULL,
          injected_persona TEXT,
          surfaced_origin TEXT,
          surfaced_endpoint TEXT,
          surfaced_persona TEXT,
          surfaced_exchange_id TEXT,
          status TEXT NOT NULL DEFAULT 'planted',
          created_at INTEGER NOT NULL,
          surfaced_at INTEGER
        );
CREATE INDEX second_order_canaries_run ON second_order_canaries (run_id, status);
CREATE TABLE benchmark_runs (
          id TEXT PRIMARY KEY NOT NULL,
          suite TEXT NOT NULL,
          git_sha TEXT NOT NULL,
          model_routing_config TEXT NOT NULL DEFAULT '{}',
          targets_total INTEGER NOT NULL,
          confirmed_count INTEGER NOT NULL,
          false_positive_count INTEGER NOT NULL,
          funnel_counts TEXT NOT NULL,
          failure_taxonomy TEXT NOT NULL,
          total_cost_usd REAL NOT NULL DEFAULT 0,
          duration_ms INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
CREATE INDEX benchmark_runs_suite ON benchmark_runs (suite, created_at);
CREATE TABLE board_members (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          handle TEXT NOT NULL,
          role TEXT NOT NULL,
          specialist_profile TEXT,
          session_id TEXT NOT NULL,
          active_assignment_id TEXT,
          state TEXT NOT NULL,
          role_affinity TEXT,
          last_read_seq INTEGER NOT NULL DEFAULT 0,
          turns_used INTEGER NOT NULL DEFAULT 0,
          posts_count INTEGER NOT NULL DEFAULT 0,
          peer_hops_used INTEGER NOT NULL DEFAULT 0,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          source_origins TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX board_members_run_handle ON board_members (run_id, handle);
CREATE INDEX board_members_run_state ON board_members (run_id, state);
CREATE TABLE board_messages (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          seq INTEGER NOT NULL,
          author_handle TEXT NOT NULL,
          author_role TEXT NOT NULL,
          kind TEXT NOT NULL,
          mentions TEXT NOT NULL,
          body TEXT NOT NULL,
          ref_fact_ids TEXT NOT NULL,
          ref_exchange_ids TEXT NOT NULL,
          ref_finding_ids TEXT NOT NULL,
          ref_step_id TEXT,
          ref_approval_id TEXT,
          reply_to_seq INTEGER,
          scope_revision INTEGER NOT NULL,
          goal_revision INTEGER NOT NULL,
          source_origins TEXT NOT NULL,
          tainted INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        , source TEXT, area TEXT, origin TEXT, route TEXT, route_path TEXT, oracle TEXT, raw_body TEXT);
CREATE UNIQUE INDEX board_messages_run_seq ON board_messages (run_id, seq);
CREATE INDEX board_messages_run_tainted ON board_messages (run_id, tainted, seq);
CREATE TABLE resource_samples (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          owner_persona TEXT NOT NULL,
          resource_key TEXT NOT NULL,
          collection_path TEXT NOT NULL DEFAULT '',
          resource_id TEXT NOT NULL,
          origin TEXT NOT NULL,
          endpoint TEXT NOT NULL,
          method TEXT NOT NULL,
          media_type TEXT,
          authenticated INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX resource_samples_key ON resource_samples (run_id, owner_persona, origin, collection_path, resource_key);
CREATE INDEX resource_samples_run ON resource_samples (run_id, resource_key);
CREATE TABLE lab_containers (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          assignment_id TEXT,
          container_name TEXT NOT NULL,
          image_name TEXT,
          status TEXT NOT NULL DEFAULT 'running',
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE UNIQUE INDEX lab_containers_name ON lab_containers (run_id, container_name);
CREATE INDEX lab_containers_run ON lab_containers (run_id, status);
CREATE TABLE approval_leases (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          scope_revision INTEGER NOT NULL,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          route_pattern TEXT NOT NULL,
          lease_scope TEXT NOT NULL DEFAULT 'route' CHECK (lease_scope IN ('route', 'prefix', 'host_nondestructive')),
          persona_handle TEXT,
          cross_persona INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL,
          source_approval_id TEXT,
          created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          expires_at INTEGER,
          uses INTEGER NOT NULL DEFAULT 0,
          max_uses INTEGER,
          last_used_at INTEGER
        );
CREATE UNIQUE INDEX approval_leases_route
          ON approval_leases (run_id, origin, method, route_pattern, scope_revision);
CREATE INDEX approval_leases_run ON approval_leases (run_id, status);
CREATE INDEX facts_run_created ON facts (run_id, created_at);
CREATE INDEX endpoints_run_updated ON endpoints (run_id, updated_at);
CREATE INDEX evidence_run_created ON evidence (run_id, created_at);
CREATE TABLE store_settings (
          key TEXT PRIMARY KEY NOT NULL,
          value TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
CREATE INDEX findings_provenance ON findings (run_id, provenance);
CREATE INDEX projects_tenant ON projects (tenant_id);
CREATE INDEX runs_tenant ON runs (tenant_id);
CREATE TABLE tenant_audit_log (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          id TEXT NOT NULL UNIQUE,
          tenant_id TEXT NOT NULL,
          run_id TEXT,
          actor TEXT NOT NULL,
          action TEXT NOT NULL,
          resource_kind TEXT NOT NULL,
          resource_id TEXT,
          outcome TEXT NOT NULL,
          detail TEXT NOT NULL,
          prev_hash TEXT NOT NULL,
          entry_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
CREATE INDEX tenant_audit_log_tenant ON tenant_audit_log (tenant_id, seq);
CREATE TRIGGER tenant_audit_log_no_update
          BEFORE UPDATE ON tenant_audit_log
          BEGIN
            SELECT RAISE(ABORT, 'invariant.audit_log_append_only');
          END;
CREATE TRIGGER tenant_audit_log_no_delete
          BEFORE DELETE ON tenant_audit_log
          BEGIN
            SELECT RAISE(ABORT, 'invariant.audit_log_append_only');
          END;
CREATE UNIQUE INDEX tenant_audit_log_chain_unique ON tenant_audit_log (tenant_id, prev_hash);
CREATE TABLE capability_nodes (
      run_id TEXT NOT NULL DEFAULT 'default', cap_id TEXT NOT NULL, kind TEXT NOT NULL,
      promotion_status TEXT NOT NULL DEFAULT 'capability_only',
      terminal_impact_oracle_verified INTEGER NOT NULL DEFAULT 0,
      provenance TEXT NOT NULL, tenant_scope TEXT NOT NULL, actor_persona TEXT NOT NULL,
      service_origin TEXT NOT NULL, surface TEXT NOT NULL,
      temporal_state TEXT NOT NULL DEFAULT 'active', validity_ttl_ms INTEGER,
      parent_hop_receipt_ids_json TEXT NOT NULL DEFAULT '[]', artifact_digest TEXT NOT NULL,
      artifact_summary TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}',
      created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, cap_id),
      CHECK (promotion_status IN ('capability_only', 'terminal_eligible')),
      CHECK (kind NOT IN ('opaque_object_ref', 'policy_asymmetry', 'write_sink_handle') OR promotion_status = 'capability_only'),
      CHECK (promotion_status = 'capability_only' OR terminal_impact_oracle_verified = 1)
    );
CREATE INDEX capability_nodes_run_kind ON capability_nodes (run_id, kind, temporal_state);
CREATE INDEX capability_nodes_run_tenant_actor ON capability_nodes (run_id, tenant_scope, actor_persona);
CREATE TABLE capability_causal_edges (
      run_id TEXT NOT NULL DEFAULT 'default', edge_id TEXT NOT NULL,
      precondition_cap_ids_json TEXT NOT NULL, actor_context_json TEXT NOT NULL,
      hop_receipt_id TEXT NOT NULL, edge_binding_kind TEXT NOT NULL,
      postcondition_cap_id TEXT, terminal_impact TEXT,
      source_timestamp_ms INTEGER NOT NULL, target_timestamp_ms INTEGER NOT NULL,
      binding_digest TEXT, metadata_json TEXT NOT NULL DEFAULT '{}', created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, edge_id),
      CHECK (source_timestamp_ms <= target_timestamp_ms),
      CHECK (postcondition_cap_id IS NOT NULL OR terminal_impact IS NOT NULL),
      CHECK (edge_binding_kind IN ('value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding')),
      FOREIGN KEY (run_id, postcondition_cap_id) REFERENCES capability_nodes(run_id, cap_id)
    );
CREATE INDEX capability_causal_edges_post ON capability_causal_edges (run_id, postcondition_cap_id);
CREATE INDEX capability_causal_edges_hop ON capability_causal_edges (run_id, hop_receipt_id);
CREATE TABLE capability_negative_edges (
      run_id TEXT NOT NULL DEFAULT 'default', precondition_key TEXT NOT NULL,
      precondition_cap_ids_json TEXT NOT NULL, target_surface_key TEXT NOT NULL,
      hypothesis_class TEXT NOT NULL, falsified_by_exchange_ids_json TEXT NOT NULL,
      reason TEXT NOT NULL, attempt_count INTEGER NOT NULL DEFAULT 1,
      pruned INTEGER NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
      created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, precondition_key, target_surface_key, hypothesis_class),
      CHECK (reason IN ('invariant_enforced_hardened', 'control_blocked_cleanly', 'decoy_guard_verified')),
      CHECK (attempt_count >= 1), CHECK (pruned IN (0, 1))
    );
CREATE INDEX capability_negative_edges_pruned ON capability_negative_edges (run_id, pruned, target_surface_key);
CREATE TRIGGER runs_after_delete_capability_ledger
          AFTER DELETE ON runs
          BEGIN
            DELETE FROM capability_causal_edges WHERE run_id = OLD.id;
            DELETE FROM capability_negative_edges WHERE run_id = OLD.id;
            DELETE FROM capability_nodes WHERE run_id = OLD.id;
          END;
CREATE INDEX replay_specs_proof ON replay_specs (run_id, proof_kind);
CREATE INDEX operations_created ON operations (created_at);
CREATE INDEX findings_run_verified
            ON findings (run_id, verification_class, superseded_by_finding_id);
CREATE INDEX findings_run_status_severity
            ON findings (run_id, status, severity);
CREATE INDEX findings_run_triage
            ON findings (run_id, triage_status);
CREATE INDEX findings_run_origin_cwe
            ON findings (run_id, origin, cwe);
CREATE TRIGGER findings_sync_promoted_insert
    AFTER INSERT ON findings
    WHEN NEW.status IS NULL OR NEW.status <> (CASE WHEN json_extract(NEW.finding, '$.status') IN ('pending', 'confirmed', 'static_verified', 'needs_review', 'dismissed', 'inconclusive') THEN json_extract(NEW.finding, '$.status') ELSE 'pending' END)
      OR NEW.severity IS NULL OR NEW.severity <> (CASE WHEN json_extract(NEW.finding, '$.severity') = 'info' THEN 'informational' WHEN json_extract(NEW.finding, '$.severity') IN ('critical', 'high', 'medium', 'low', 'informational') THEN json_extract(NEW.finding, '$.severity') ELSE 'medium' END)
      OR coalesce(NEW.cwe, '') <> coalesce((NULLIF(trim(coalesce(json_extract(NEW.finding, '$.cwe'), '')), '')), '')
      OR NEW.origin IS NULL OR NEW.origin <> (trim(coalesce(json_extract(NEW.finding, '$.origin'), '')))
      OR NEW.triage_status IS NULL OR NEW.triage_status <> (CASE WHEN json_extract(NEW.finding, '$.operatorTriage.status') IN ('open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed') THEN json_extract(NEW.finding, '$.operatorTriage.status') ELSE 'open' END)
    BEGIN
      UPDATE findings
      SET status = (CASE WHEN json_extract(NEW.finding, '$.status') IN ('pending', 'confirmed', 'static_verified', 'needs_review', 'dismissed', 'inconclusive') THEN json_extract(NEW.finding, '$.status') ELSE 'pending' END),
          severity = (CASE WHEN json_extract(NEW.finding, '$.severity') = 'info' THEN 'informational' WHEN json_extract(NEW.finding, '$.severity') IN ('critical', 'high', 'medium', 'low', 'informational') THEN json_extract(NEW.finding, '$.severity') ELSE 'medium' END),
          cwe = (NULLIF(trim(coalesce(json_extract(NEW.finding, '$.cwe'), '')), '')),
          origin = (trim(coalesce(json_extract(NEW.finding, '$.origin'), ''))),
          triage_status = (CASE WHEN json_extract(NEW.finding, '$.operatorTriage.status') IN ('open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed') THEN json_extract(NEW.finding, '$.operatorTriage.status') ELSE 'open' END)
      WHERE id = NEW.id;
    END;
CREATE TRIGGER findings_sync_promoted_update
    AFTER UPDATE OF finding ON findings
    WHEN NEW.status IS NULL OR NEW.status <> (CASE WHEN json_extract(NEW.finding, '$.status') IN ('pending', 'confirmed', 'static_verified', 'needs_review', 'dismissed', 'inconclusive') THEN json_extract(NEW.finding, '$.status') ELSE 'pending' END)
      OR NEW.severity IS NULL OR NEW.severity <> (CASE WHEN json_extract(NEW.finding, '$.severity') = 'info' THEN 'informational' WHEN json_extract(NEW.finding, '$.severity') IN ('critical', 'high', 'medium', 'low', 'informational') THEN json_extract(NEW.finding, '$.severity') ELSE 'medium' END)
      OR coalesce(NEW.cwe, '') <> coalesce((NULLIF(trim(coalesce(json_extract(NEW.finding, '$.cwe'), '')), '')), '')
      OR NEW.origin IS NULL OR NEW.origin <> (trim(coalesce(json_extract(NEW.finding, '$.origin'), '')))
      OR NEW.triage_status IS NULL OR NEW.triage_status <> (CASE WHEN json_extract(NEW.finding, '$.operatorTriage.status') IN ('open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed') THEN json_extract(NEW.finding, '$.operatorTriage.status') ELSE 'open' END)
    BEGIN
      UPDATE findings
      SET status = (CASE WHEN json_extract(NEW.finding, '$.status') IN ('pending', 'confirmed', 'static_verified', 'needs_review', 'dismissed', 'inconclusive') THEN json_extract(NEW.finding, '$.status') ELSE 'pending' END),
          severity = (CASE WHEN json_extract(NEW.finding, '$.severity') = 'info' THEN 'informational' WHEN json_extract(NEW.finding, '$.severity') IN ('critical', 'high', 'medium', 'low', 'informational') THEN json_extract(NEW.finding, '$.severity') ELSE 'medium' END),
          cwe = (NULLIF(trim(coalesce(json_extract(NEW.finding, '$.cwe'), '')), '')),
          origin = (trim(coalesce(json_extract(NEW.finding, '$.origin'), ''))),
          triage_status = (CASE WHEN json_extract(NEW.finding, '$.operatorTriage.status') IN ('open', 'confirmed_by_operator', 'accepted_risk', 'false_positive', 'fixed') THEN json_extract(NEW.finding, '$.operatorTriage.status') ELSE 'open' END)
      WHERE id = NEW.id;
    END;
CREATE TABLE model_providers (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    name TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    protocol TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    key_health TEXT NOT NULL DEFAULT 'ok' CHECK (key_health IN ('ok', 'rejected', 'no_credit')),
    key_error TEXT,
    key_health_at INTEGER,
    updated_at INTEGER NOT NULL
  );
CREATE INDEX model_providers_workspace_endpoint ON model_providers (workspace_id, endpoint, protocol);
CREATE TABLE "model_profiles" (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    provider_id TEXT NOT NULL REFERENCES model_providers(id),
    name TEXT NOT NULL,
    model TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1,
    context_window INTEGER NOT NULL DEFAULT 1048576,
    max_tokens INTEGER NOT NULL DEFAULT 16384,
    thinking_level TEXT NOT NULL DEFAULT 'high',
    role_affinity TEXT NOT NULL DEFAULT 'any',
    input_cost_per_mtok REAL NOT NULL DEFAULT 0.15,
    cached_input_cost_per_mtok REAL NOT NULL DEFAULT 0.003,
    output_cost_per_mtok REAL NOT NULL DEFAULT 0.6,
    health_state TEXT NOT NULL DEFAULT 'closed',
    cooldown_until INTEGER,
    last_error TEXT,
    updated_at INTEGER NOT NULL
  , provider_routing TEXT, retention TEXT NOT NULL DEFAULT 'none', region TEXT NOT NULL DEFAULT 'any');
CREATE INDEX model_profiles_workspace ON model_profiles (workspace_id, priority);
CREATE INDEX model_profiles_provider ON model_profiles (provider_id);
CREATE TABLE "broker_exchanges" (
      id TEXT PRIMARY KEY NOT NULL,
      run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
      assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
      scope_revision INTEGER NOT NULL,
      origin TEXT NOT NULL,
      final_origin TEXT NOT NULL,
      redirect_origins TEXT NOT NULL,
      method TEXT NOT NULL,
      path_and_query TEXT NOT NULL,
      persona_handle TEXT,
      status INTEGER NOT NULL,
      media_type TEXT NOT NULL,
      req_headers TEXT NOT NULL,
      resp_headers TEXT NOT NULL,
      body_preview TEXT NOT NULL,
      body_artifact_id TEXT,
      body_sha256 TEXT NOT NULL,
      secret_matches TEXT NOT NULL DEFAULT '[]',
      duration_ms INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      req_body_artifact_id TEXT,
      credential_fingerprint TEXT,
      wire_seq INTEGER,
      worker_id TEXT,
      auth_generation INTEGER,
      lease_mode TEXT,
      lock_wait_ms INTEGER,
      origin_mutation_epoch INTEGER,
      fork_id TEXT,
      exchange_kind TEXT,
      extent TEXT NOT NULL CHECK (extent IN ('whole', 'cut', 'unrecorded'))
    );
CREATE INDEX broker_exchanges_run ON broker_exchanges (run_id, origin);
CREATE INDEX broker_exchanges_run_created ON broker_exchanges (run_id, created_at);
CREATE INDEX broker_exchanges_body_artifact ON broker_exchanges (body_artifact_id);
CREATE TRIGGER runs_session_epoch_revoke
    AFTER UPDATE OF status, goal_revision, scope_revision ON runs
    WHEN (OLD.status = 'running' AND NEW.status <> 'running')
      OR NEW.goal_revision <> OLD.goal_revision
      OR NEW.scope_revision <> OLD.scope_revision
    BEGIN
      UPDATE runs SET session_epoch = OLD.session_epoch + 1 WHERE id = NEW.id;
    END;
CREATE TABLE run_persona_keyring (
      run_id TEXT NOT NULL,
      persona_id TEXT NOT NULL,
      recorded_at INTEGER NOT NULL,
      PRIMARY KEY (run_id, persona_id)
    );
CREATE INDEX run_persona_keyring_persona ON run_persona_keyring (persona_id);
CREATE TRIGGER runs_persona_keyring_on_insert
    AFTER INSERT ON runs
    BEGIN 
  INSERT OR IGNORE INTO run_persona_keyring (run_id, persona_id, recorded_at)
  SELECT NEW.id, value, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
  FROM json_each(NEW.approved_persona_ids);
 END;
CREATE TRIGGER runs_persona_keyring_on_update
    AFTER UPDATE OF approved_persona_ids ON runs
    BEGIN 
  INSERT OR IGNORE INTO run_persona_keyring (run_id, persona_id, recorded_at)
  SELECT NEW.id, value, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
  FROM json_each(NEW.approved_persona_ids);
 END;
CREATE TRIGGER run_persona_keyring_no_update
    BEFORE UPDATE ON run_persona_keyring
    BEGIN
      SELECT RAISE(ABORT, 'RUN_PERSONA_KEYRING_APPEND_ONLY: run persona keyring rows are immutable');
    END;
CREATE TRIGGER run_persona_keyring_no_delete
    BEFORE DELETE ON run_persona_keyring
    WHEN EXISTS (SELECT 1 FROM runs WHERE id = OLD.run_id)
    BEGIN
      SELECT RAISE(ABORT, 'RUN_PERSONA_KEYRING_APPEND_ONLY: a live run never loses a keyring persona');
    END;
CREATE TRIGGER runs_persona_keyring_on_delete
    AFTER DELETE ON runs
    BEGIN
      DELETE FROM run_persona_keyring WHERE run_id = OLD.id;
    END;
CREATE TABLE users (
      id TEXT PRIMARY KEY NOT NULL,
      github_user_id INTEGER NOT NULL UNIQUE,
      github_login TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
CREATE TABLE workspace_memberships (
      user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
      created_at INTEGER NOT NULL
    );
CREATE TABLE workspace_invites (
      id TEXT PRIMARY KEY NOT NULL,
      github_login TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
      invited_by TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      accepted_at INTEGER,
      revoked_at INTEGER
    );
CREATE UNIQUE INDEX workspace_invites_open
      ON workspace_invites (github_login COLLATE NOCASE)
      WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE TABLE user_sessions (
      token_hash TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
CREATE INDEX user_sessions_user ON user_sessions (user_id);
CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT,
  outcome TEXT NOT NULL, reason_code TEXT, snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX kernel_input_snapshots_run_op ON kernel_input_snapshots (run_id, op_id);
CREATE TABLE kis_exchanges (run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (run_id, sha256));
CREATE UNIQUE INDEX kernel_input_snapshots_run_attempt ON kernel_input_snapshots (run_id, attempt_index);
CREATE TRIGGER findings_confirmation_evidence_insert
    BEFORE INSERT ON findings
    WHEN NEW.verification_class = 'runtime_confirmed'
      AND json_extract(NEW.finding, '$.status') = 'confirmed'
      AND coalesce(NEW.finding_kind, '') <> 'baseline_check'
      AND coalesce(NEW.verification_tier, json_extract(NEW.finding, '$.verificationTier'), '') <> 'baseline_confirmed'
      AND NOT EXISTS (
        SELECT 1 FROM replay_specs s
        WHERE s.id = NEW.replay_spec_id
          AND s.run_id = NEW.run_id
          AND (
            json_extract(s.last_verification_diff, '$.verdict') = 'confirmed'
            OR (
              json_extract(s.last_verification_diff, '$.verdict') IS NULL
              AND (
                (
                  json_type(s.proof_receipt, '$.receipt') = 'object'
                  AND json_type(s.proof_receipt, '$.verification.confirmed') = 'true'
                )
                OR (
                  json_type(s.proof_receipt, '$.compositeReceipt') = 'object'
                  AND json_type(s.proof_receipt, '$.compositeVerification.confirmed') = 'true'
                )
              )
            )
          )
      )
      AND NOT (
        EXISTS (
          SELECT 1 FROM events e
          WHERE e.run_id = NEW.run_id
            AND e.kind = 'oob.receipt_confirmed'
            AND json_extract(e.detail, '$.findingId') = NEW.id
        )
        AND NOT EXISTS (
          SELECT 1 FROM replay_specs s
          WHERE s.id = NEW.replay_spec_id
            AND s.run_id = NEW.run_id
            AND json_extract(s.last_verification_diff, '$.verdict') IS NOT NULL
            AND json_extract(s.last_verification_diff, '$.verdict') <> 'confirmed'
        )
      )
    BEGIN
      SELECT RAISE(ABORT, 'invariant.confirmation_evidence');
    END;
CREATE TRIGGER findings_confirmation_evidence_update
    BEFORE UPDATE OF verification_class, replay_spec_id, finding, verification_tier ON findings
    WHEN NEW.verification_class = 'runtime_confirmed'
      AND json_extract(NEW.finding, '$.status') = 'confirmed'
      AND coalesce(NEW.finding_kind, '') <> 'baseline_check'
      AND coalesce(NEW.verification_tier, json_extract(NEW.finding, '$.verificationTier'), '') <> 'baseline_confirmed'
      AND NOT EXISTS (
        SELECT 1 FROM replay_specs s
        WHERE s.id = NEW.replay_spec_id
          AND s.run_id = NEW.run_id
          AND (
            json_extract(s.last_verification_diff, '$.verdict') = 'confirmed'
            OR (
              json_extract(s.last_verification_diff, '$.verdict') IS NULL
              AND (
                (
                  json_type(s.proof_receipt, '$.receipt') = 'object'
                  AND json_type(s.proof_receipt, '$.verification.confirmed') = 'true'
                )
                OR (
                  json_type(s.proof_receipt, '$.compositeReceipt') = 'object'
                  AND json_type(s.proof_receipt, '$.compositeVerification.confirmed') = 'true'
                )
              )
            )
          )
      )
      AND NOT (
        EXISTS (
          SELECT 1 FROM events e
          WHERE e.run_id = NEW.run_id
            AND e.kind = 'oob.receipt_confirmed'
            AND json_extract(e.detail, '$.findingId') = NEW.id
        )
        AND NOT EXISTS (
          SELECT 1 FROM replay_specs s
          WHERE s.id = NEW.replay_spec_id
            AND s.run_id = NEW.run_id
            AND json_extract(s.last_verification_diff, '$.verdict') IS NOT NULL
            AND json_extract(s.last_verification_diff, '$.verdict') <> 'confirmed'
        )
      )
    BEGIN
      SELECT RAISE(ABORT, 'invariant.confirmation_evidence');
    END;
CREATE VIRTUAL TABLE broker_exchanges_fts USING fts5(exchange_id UNINDEXED,
  run_id UNINDEXED,
  origin,
  method,
  path_and_query,
  req_headers,
  resp_headers,
  body_preview, tokenize='trigram');
CREATE TRIGGER runs_after_delete_fts
      AFTER DELETE ON runs
      BEGIN
        DELETE FROM broker_exchanges_fts WHERE run_id = OLD.id;
      END;
PRAGMA user_version = 17;
