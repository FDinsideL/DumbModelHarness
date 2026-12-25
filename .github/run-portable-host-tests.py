"""Reviewed portable-only tests on real non-Linux hosts; no native qualification."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Exact first-party test IDs; review changes to this list explicitly.
ROSTER = (
    'test_portable.PortableTests.test_duplicate_and_excessive_input',
    'test_portable.PortableTests.test_no_os_io_and_exact_roundtrip',
    'test_portable.PortableTests.test_real_entrypoint_ascii_wire',
    'test_portable.PortableTests.test_reject_path_outside_or_invalid_bytes',
    'test_portable.UnsupportedHostTests.test_live_mode_refuses_without_touching_input',
    'test_intent.TestOwnerIntent.test_actual_selected_policy_public_static_proposal_not_behavior_pass',
    'test_intent.TestOwnerIntent.test_rejects_self_approval_equal_witness_or_unrepresentable_plan',
    'test_intent.TestOwnerIntent.test_stale_choices_and_pending_example_scope',
    'test_intent.TestOwnerIntent.test_three_real_cli_questions_then_choice_and_explicit_alternatives',
    'test_intent.TestOwnerIntent.test_material_decimal_precision_loss_refused_before_owner_ready',
    'test_intent.TestOwnerIntent.test_material_decimal_equivalent_spellings_preserve_typed_approval',
    'test_intent.TestOwnerIntent.test_material_decimal_extreme_signed_zero_and_nonzero_underflow',
    'test_structured_policy.StructuredPolicyTests.test_cannot_replace_existing_subtree_or_scalar_with_object',
    'test_structured_policy.StructuredPolicyTests.test_exact_byte_scope_and_reverse',
    'test_structured_policy.StructuredPolicyTests.test_guards_and_v1_do_not_mix',
    'test_structured_policy.StructuredPolicyTests.test_infeasible_toml_contract_refused_before_model_frame',
    'test_structured_policy.StructuredPolicyTests.test_overlap_and_closed_policy',
    'test_structured_policy.StructuredPolicyTests.test_impossible_fixed_json_file_refused_before_frame',
    'test_structured_policy.StructuredPolicyTests.test_feasible_fixed_json_batches_keep_exact_scope_and_replay',
    'test_structured_policy.StructuredPolicyTests.test_fixed_json_batch_exact_encoded_boundary',
    'test_structured_policy.StructuredPolicyTests.test_impossible_fixed_nested_json_refused_before_frame',
    'test_structured_policy.StructuredPolicyTests.test_fixed_nested_json_boundary_wide_and_split_replay',
    'test_structured_policy.StructuredPolicyTests.test_nested_flexible_descendants_and_shrinking_rules_preserved',
    'test_structured_policy.StructuredPolicyTests.test_nested_fixed_typed_empty_and_pending_intent_guard',
    'test_structured_policy.StructuredPolicyTests.test_required_integer_overflow_refused_before_model_frame',
    'test_structured_policy.StructuredPolicyTests.test_required_integer_boundaries_render_and_replay',
    'test_structured_policy.StructuredPolicyTests.test_integer_feasibility_uses_addressed_formats_and_preserves_unused_shapes',
    'test_structured_policy.StructuredPolicyTests.test_real_cli_json_and_toml',
    'test_structured_policy.StructuredPolicyTests.test_real_cli_toml_horizontal_table_whitespace',
    'test_structured_policy.StructuredPolicyTests.test_shape_metadata_closed_explicit_allowed',
    'test_structured_policy.StructuredPolicyTests.test_true_is_not_one',
    'test_structured_frame.StructuredFrame.test_byte_limit_not_character_limit_and_never_clips',
    'test_structured_frame.StructuredFrame.test_compact_repeated_paths_no_superfluous_group_for_singleton',
    'test_structured_frame.StructuredFrame.test_group_members_keep_different_shapes',
    'test_structured_frame.StructuredFrame.test_lossless_and_standalone',
    'test_structured_frame.StructuredFrame.test_malformed_or_ambiguous_rules_fail',
    'test_structured_frame.StructuredFrame.test_prefix_unchanged_but_current_values_always_resent',
    'test_structured_render.TestStructuredRendering.test_bounded_many_siblings_and_noops',
    'test_structured_render.TestStructuredRendering.test_deterministic_add_order_and_quoted_keys',
    'test_structured_render.TestStructuredRendering.test_empty_object_nested_insert_and_type_aware_noop',
    'test_structured_render.TestStructuredRendering.test_json_preserves_escapes_crlf_key_order_and_integer_spelling',
    'test_structured_render.TestStructuredRendering.test_malformed_json_duplicated_even_in_array_and_depth',
    'test_structured_render.TestStructuredRendering.test_multi_table_and_malicious_value_budget',
    'test_structured_render.TestStructuredRendering.test_rejects_ambiguous_or_unsupported_edits',
    'test_structured_render.TestStructuredRendering.test_seeded_semantic_and_byte_preservation',
    'test_structured_render.TestStructuredRendering.test_toml_comment_crlf_nested_table_and_final_eol',
    'test_structured_render.TestStructuredRendering.test_toml_horizontal_table_whitespace_preserves_exact_bytes',
    'test_structured_render.TestStructuredRendering.test_toml_horizontal_table_whitespace_keeps_bounds_and_rejections',
    'test_structured_render.TestStructuredRendering.test_toml_new_global_with_pragma_and_eof',
    'test_structured_render.TestStructuredRendering.test_toml_unsupported_forms_fail_closed',
    'test_owner_regions.WholeContractRegionTests.test_sparse_disjoint_regions_readonly_in_memory',
    'test_localize.AdvisoryOwnerRegionTests.test_explicit_grant_labels_complete_physical_extents',
    'test_localize.AdvisoryOwnerRegionTests.test_explicit_grant_rejects_unproven_boundaries_and_pins',
    'test_localize.AdvisoryOwnerRegionTests.test_explicit_grant_proof_is_local_to_the_reported_current_file',
    'test_localize.AdvisoryOwnerRegionTests.test_partial_advisory_false_preserves_real_operations_and_read_budget',
    'test_localize.AdvisoryOwnerRegionOptimizationTests.test_byte_physical_offsets_match_prior_regex_and_eof',
    'test_localize.AdvisoryOwnerRegionOptimizationTests.test_local_grant_proof_cache_is_lazy_file_scoped_and_call_local',
    'test_advisory_windows.Advice.test_scoped_original_windows_and_exact_budget',
    'test_advisory_windows.Advice.test_scoped_insertion_and_retained_deletion_touch',
    'test_advisory_windows.Advice.test_scoped_retained_requires_exact_original',
    'test_advisory_windows.Advice.test_text_lookup_skips_definitely_oversized_seed_rows',
    'test_advisory_windows.Advice.test_text_lookup_keeps_ordinary_seed_order_and_byte_limits',
    'test_advisory_windows.Advice.test_advisory_keeps_large_rows_independent_of_text_allowance',
    'test_advisory_windows.Advice.test_advisory_skips_definitely_oversized_physical_seed_rows',
    'test_verify.PerformanceHelperTests.test_even_median_finite_when_intermediate_sum_overflows',
    'test_verify.PerformanceHelperTests.test_median_preserves_ordinary_subnormal_and_odd_reports',
    'test_verify.PerformanceHelperTests.test_median_preserves_unknown_validation_reasons',
    'test_workspace.PortableWorkspaceTests.test_unicode_in_memory_is_platform_independent',
    'test_workspace.PortableWorkspaceTests.test_unsupported_live_capture_does_not_disable_core_or_open_paths',
    'test_regions_diagnostics.RegionDiagnosticTests.test_multiline_heads_at_generated_later_span_start',
    'test_regions_diagnostics.RegionDiagnosticTests.test_multiline_heads_require_exact_physical_seams',
    'test_context_feedback.NoObservedEffectTests.test_exact_no_effect_retains_only_preservation_clean_checkpoint',
    'test_context_feedback.NoObservedEffectTests.test_refuses_unknown_stale_incomplete_fuel_and_malformed_observations',
    'test_context_feedback.NoObservedEffectTests.test_rejected_edit_preview_is_utf8_data_with_strict_budget',
    'test_context_feedback.NoObservedEffectTests.test_opt_in_loop_retains_base_then_partial_checkpoint_and_delivers_only_after_replay',
    'test_context_feedback.NoObservedEffectTests.test_opt_in_no_effect_bounded_stop_and_legacy_views_unchanged',
    'test_context_feedback.NoObservedEffectTests.test_phase_specific_preservation_requires_exact_full_or_selected_candidate_facets',
    'test_context_feedback.NoObservedEffectTests.test_legacy_necessary_intermediate_edit_remains_available',
    'test_context_feedback.RetainedReadWindowTests.test_opt_in_paid_window_completes_and_default_unchanged',
    'test_context_feedback.RetainedReadWindowTests.test_paid_window_exact_identity_only',
    'test_context_feedback.RetainedReadWindowTests.test_paid_window_real_guidance_and_widen_charge_once',
    'test_context_feedback.RetainedReadWindowTests.test_paid_window_cap_failure_uses_exact_legacy_view_before_call',
    'test_context_feedback.RetainedReadWindowTests.test_paid_window_refused_same_revision_and_explicit_cli_opt_in',
    'test_contract.ContractTests.test_platform_without_descriptor_keeps_in_memory_api',
    'test_contract.ContractTests.test_reject_scope_and_unbound_argv',
    'test_contract.ContractTests.test_ordered_json_accepts_finite_decimal_literals_and_raw_roundtrip',
    'test_contract.ContractTests.test_ordered_json_rejects_unrepresentable_decimal_without_context_changes',
    'test_contract.ContractTests.test_ordered_json_preserves_strict_grammar_legacy_parser_and_digest',
    'test_diff_packet.DirectDiffPacket.test_protected_current_input_refused_before_disclosure',
    'test_diff_packet.DirectDiffPacket.test_valid_initial_and_retained_frame_bytes_and_replay',
    'test_diff_packet.DirectDiffPacket.test_owner_regions_keep_current_authority_and_protection',
    'test_diff_packet.ExplicitReadOnlyContext.test_explicit_context_frame_and_retained_cumulative',
    'test_diff_packet.ExplicitReadOnlyContext.test_context_selection_pin_and_edit_scope',
    'test_diff_packet.ExplicitReadOnlyContext.test_combined_context_existing_exact_caps',
    'test_diff_packet.StaticPublicCaseProjection.test_explicit_cases_fresh_retained_same_projection_and_exact_legacy_source',
    'test_diff_packet.StaticPublicCaseProjection.test_no_case_legacy_frame_bytes_fresh_and_retained_both_routes',
    'test_diff_packet.StaticPublicCaseProjection.test_case_stdout_counts_exact_frame_limit_both_routes_and_replay',
    'test_portable.UnsupportedHostTests.test_direct_identity_refuses_unsupported_platform_before_worker_import',
    'test_portable.UnsupportedHostTests.test_package_identity_refuses_unsupported_platform_before_worker_import',
)

def prepare(home):
    """Do not inherit runtime opt-ins, provider credentials or Python configuration."""
    env = {key: os.environ[key] for key in
           ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC")
           if key in os.environ}
    if not env.get("PATH") or (sys.platform == "win32" and not env.get("SYSTEMROOT")):
        raise SystemExit("Missing required host process environment")
    env.update(HOME=str(home), USERPROFILE=str(home), TEMP=str(home), TMP=str(home),
               TMPDIR=str(home), PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
               PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=os.pathsep.join(str(ROOT / p) for p in ("src", "tests")))
    os.environ.clear()
    os.environ.update(env)
    os.chdir(ROOT)
    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]


def cli(*args):
    result = subprocess.run([sys.executable, "-B", "-m", "harness", *map(str, args)],
                            capture_output=True, timeout=15)
    if result.returncode != 3:
        raise SystemExit("Expected explicit unavailable CLI result (exit 3)")
    return json.loads(result.stdout)


def check_doctor(report, platform_name):
    if (report.get("platform") != platform_name or report.get("status") != "unverified"
            or report.get("project_execution") is not False
            or report.get("original_written") is not False
            or report.get("portable_static_bundle") is not True
            or report.get("native_capture", {}).get("available") is not False
            or report.get("sandbox", {}).get("available") is not False):
        raise SystemExit("Expected portable-only host and unavailable live capture")


def snapshot(root):
    result = {}
    for p in root.rglob("*"):
        mode = p.lstat().st_mode
        result[p.relative_to(root).as_posix()] = (
            stat.S_IFMT(mode), stat.S_IMODE(mode),
            p.read_bytes() if stat.S_ISREG(mode) else None)
    return result


def check_live_refusal(home):
    root = home / "fixture"
    project = root / "project"
    project.mkdir(parents=True)
    # Only byte copies of the public self-authored fixture, never execute its code.
    fixture = ROOT / "examples" / "csvjson"
    source = project / "csvjson.py"
    source.write_bytes((fixture / "project" / "csvjson.py").read_bytes())
    contract = root / "contract.json"
    contract.write_bytes((fixture / "contract.json").read_bytes())
    output = root / "new-output"
    before = snapshot(root)
    report = cli("frame", "--repo", project, "--contract", contract, "--out", output)
    if (report.get("status") != "unverified" or report.get("original_written") is not False
            or report.get("portable_alternative") != "portable frame|propose|inspect"
            or "requires Linux" not in report.get("reason", "")
            or any(k in report for k in ("patch", "diagnostic_patch", "messages"))
            or snapshot(root) != before or output.exists() or output.is_symlink()):
        raise SystemExit("Unsupported live capture was not refused without effects")


def test_ids(group):
    for test in group:
        if isinstance(test, unittest.TestSuite):
            yield from test_ids(test)
        else:
            yield test.id()


def run_roster():
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(ROSTER)
    if loader.errors or len(ROSTER) != 99 or len(set(ROSTER)) != 99:
        raise SystemExit("Invalid reviewed portable roster")
    if tuple(test_ids(suite)) != ROSTER:
        raise SystemExit("Portable test discovery did not match the exact reviewed roster")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if (not result.wasSuccessful() or result.skipped or result.expectedFailures
            or result.testsRun != len(ROSTER)):
        raise SystemExit("Portable tests failed, skipped, or did not all run")


def main():
    host = {"darwin": "Darwin", "win32": "Windows"}.get(sys.platform)
    if host is None:
        raise SystemExit("This job requires an actual macOS or Windows host")
    with tempfile.TemporaryDirectory(prefix="harness-portable-") as temp:
        home = Path(temp)
        prepare(home)
        check_doctor(cli("doctor"), host)
        check_live_refusal(home)
        print("Doctor and live request: expected unavailable; no execution or source writes",
              flush=True)
        run_roster()


if __name__ == "__main__":
    main()
