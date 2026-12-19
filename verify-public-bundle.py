#!/usr/bin/env python3
r"""
HEA-1 Unified DOI (Version 1.0.0 Public Release) — Public Reproducibility, STIX 2.1, ATT&CK, SQL & Package Validator
Zero victim/vendor strings embedded. Safe for public archival and independent peer verification.
Transparently validates the 22-file Version 1.0.0 (2026-12-08) escrow-verifiable public verification bundle.
NOTE: DuckDB SQL queries execute against a clearly labeled SYNTHETIC CONTRACT-TEST FIXTURE in-memory;
raw 68.98M-row replication requires controlled NDA/protective-order escrow access to the 52 sealed DuckDBs.
"""
import hashlib
import json
import math
import os
import re
import duckdb

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STIX_PATH = os.path.join(BASE_DIR, "HEA1-STIX-2.1-Bundle-v1.0.json")
METRICS_PATH = os.path.join(BASE_DIR, "HEA1-Verification-Metrics-v1.0.json")
SQL_PATH = os.path.join(BASE_DIR, "HEA1-DuckDB-Audit-Queries-v1.0.sql")
ATTCK_PATH = os.path.join(BASE_DIR, "HEA1-ATTCK-Navigator-Layer-v1.0.json")
MONOGRAPH_PATH = os.path.join(BASE_DIR, "HEA1-Forensic-Monograph-v1.0.md")
COMPANION_PATH = os.path.join(BASE_DIR, "HEA1-Executive-Companion-v1.0.md")
PORTAL_PATH = os.path.join(BASE_DIR, "HEA1-Research-Portal-v1.0.html")
WB3D_PATH = os.path.join(BASE_DIR, "HEA1-3D-Topology-Workbench-v1.0.html")
NAV_HTML_PATH = os.path.join(BASE_DIR, "HEA1-ATTCK-Navigator-v1.0.html")
EXPLORER_PATH = os.path.join(BASE_DIR, "HEA1-Kinetic-Bayesian-Explorer-v1.0.html")
CLAIM_MATRIX_PATH = os.path.join(BASE_DIR, "HEA1-Claim-Evidence-Matrix-v1.0.json")
CITATION_META_PATH = os.path.join(BASE_DIR, "HEA1-Citation-Metadata-v1.0.json")
RECEIPT_PATH = os.path.join(BASE_DIR, "HEA1-Custody-Receipt-v1.0.json")

UUID_RE = re.compile(r"^[a-z][a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TS_RE = re.compile(r"^(199[89]|2000|2017)-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


def validate_stix21():
    with open(STIX_PATH, "r", encoding="utf-8") as f:
        bundle = json.load(f)
    assert bundle.get("type") == "bundle", "Root must be STIX bundle"
    assert UUID_RE.match(bundle.get("id", "")), f"Invalid bundle id: {bundle.get('id')}"
    objs = bundle.get("objects", [])
    assert len(objs) >= 124, f"Unexpectedly small Release v1.0.0 STIX object count: {len(objs)}"

    id_map = {}
    for o in objs:
        oid = o.get("id", "")
        otype = o.get("type", "")
        assert o.get("spec_version") == "2.1", f"Non-2.1 spec_version in {oid}"
        assert UUID_RE.match(oid) and oid.startswith(f"{otype}--"), f"Bad STIX ID {oid} for type {otype}"
        assert oid not in id_map, f"Duplicate STIX ID {oid}"
        id_map[oid] = o

        for tf in ("created", "modified", "first_observed", "last_observed", "valid_from", "first_seen", "last_seen", "published"):
            if tf in o:
                assert TS_RE.match(o[tf]), f"Timestamp out of synthetic/canonical STIX bounds in {oid}.{tf}: {o[tf]}"

        if otype == "indicator":
            pat = o.get("pattern", "")
            assert o.get("pattern_type") == "stix", f"Non-stix pattern_type in {oid}"
            assert pat.startswith("[") and "]" in pat, f"Malformed STIX pattern in {oid}: {pat}"
        elif otype == "marking-definition":
            assert o.get("name") == "TLP:CLEAR", f"Expected TLP:CLEAR marking, got {o.get('name')}"
            assert o.get("definition", {}).get("tlp") == "clear"

    ref_fields_single = ("source_ref", "target_ref", "created_by_ref", "sighting_of_ref", "parent_directory_ref")
    ref_fields_list = ("object_refs", "object_marking_refs", "observed_data_refs", "where_sighted_refs")
    for oid, o in id_map.items():
        for rf in ref_fields_single:
            if rf in o:
                assert o[rf] in id_map, f"Dangling {rf} in {oid}: {o[rf]}"
        for rf in ref_fields_list:
            if rf in o:
                for ref in o[rf]:
                    assert ref in id_map, f"Dangling {rf} element in {oid}: {ref}"

    counts = {}
    for o in objs:
        counts[o["type"]] = counts.get(o["type"], 0) + 1
    return {"total_objects": len(objs), "counts_by_type": counts}


def validate_attck_layer():
    with open(ATTCK_PATH, "r", encoding="utf-8") as f:
        layer = json.load(f)
    assert layer.get("domain") == "enterprise-attack", f"Unexpected domain: {layer.get('domain')}"
    versions = layer.get("versions", {})
    assert versions.get("navigator") == "4.5", f"Expected Navigator 4.5, got {versions.get('navigator')}"
    techs = layer.get("techniques", [])
    assert len(techs) == 28, f"Expected 28 ATT&CK techniques, found {len(techs)}"
    seen = set()
    tactics = set()
    for t in techs:
        tid = t.get("techniqueID", "")
        tac = t.get("tactic", "")
        col = t.get("color", "")
        assert re.match(r"^T\d{4}(\.\d{3})?$", tid), f"Bad techniqueID: {tid}"
        assert tac, f"Missing tactic on {tid}"
        assert HEX_COLOR_RE.match(col), f"Invalid hex color on {tid}: {col}"
        assert (tid, tac) not in seen, f"Duplicate (techniqueID, tactic): {(tid, tac)}"
        seen.add((tid, tac))
        tactics.add(tac)
    assert len(tactics) == 11, f"Expected 11 unique populated ATT&CK tactics, found {len(tactics)}"
    color_counts = {}
    for t in techs:
        color_counts[t["color"].lower()] = color_counts.get(t["color"].lower(), 0) + 1
    assert color_counts.get("#ef4444", 0) == 7, f"Expected 7 FV-RED techniques, got {color_counts}"
    assert color_counts.get("#f59e0b", 0) == 11, f"Expected 11 FV-AMBER-H1 techniques, got {color_counts}"
    assert color_counts.get("#fbbf24", 0) == 5, f"Expected 5 FV-AMBER-H2 techniques, got {color_counts}"
    assert color_counts.get("#22c55e", 0) == 5, f"Expected 5 FV-GREEN techniques, got {color_counts}"
    return {"techniques": len(techs), "tactics": len(tactics), "by_color": color_counts}


def validate_math_and_bayesian():
    with open(METRICS_PATH, "r", encoding="utf-8") as f:
        m = json.load(f)

    c = m["corpus_custody_and_conservation"]
    assert c["bucket_tier1_primary_evtx_rows"] + c["bucket_tier2_derived_rows"] + c["bucket_s3_endpoint_json_rows"] + c["bucket_tier3_telemetry_rows"] == c["total_non_duplicate_rows"] == 20407528
    assert c["cutoff_pre_rows"] + c["cutoff_post_excluded_rows"] == 20407528
    assert c["bucket_tier2_derived_rows"] - c["tier2_internal_dup_rows"] - c["tier2_tier1_overlap_rows"] == c["tier2_unique_supplement_rows"]
    assert c["verified_eid_1100_shutdowns"] == c["paired_eid_1100_within_300s"]
    assert c["unpaired_eid_1100"] == 0

    g = m["three_gap_deep_dive_metrics"]
    ga = g["gap_a_srv_vdi_01"]
    assert ga["disk_11_regime_1_backup_dr2"] + ga["disk_11_regime_2a_driver_burst_dr2"] + ga["disk_11_regime_2b_boot_enum_dr2"] + ga["disk_11_dr2_residual"] == ga["disk_11_dr2_rows"] == 2421
    assert ga["disk_11_dr2_rows"] + ga["disk_11_dr5_rows"] == ga["disk_11_total_rows"] == 2677

    gb = g["gap_b_d654_power_and_vss"]
    assert gb["offline_duration_until_kp41_sec"] - gb["offline_duration_until_boot_12_sec"] == 5

    gc = g["gap_c_srv_ois_01_clock_rollback"]
    assert gc["s2_scoped_rows"] + gc["s1_leaked_rows"] == gc["total_post_snapshot_p2v_dsrm_rows"] == 4225
    assert gc["s1_leaked_stage3_d_minus_114"] + gc["s1_leaked_stage4b_d_minus_123"] == gc["s1_leaked_rows"] == 146
    assert gc["illusory_gap_d18_to_d157_rows"] == 0

    k = m["pre_detonation_corridor_and_kinetics"]
    assert sum(k["d5_srv_file_01_6day_admin_logons"]) == k["d5_srv_file_01_6day_admin_sum"] == 99

    fstat = m["frequentist_nominal_descriptive_bounds"]
    assert abs(fstat["srv_file_01_step_p"] - (1.0 / math.comb(11, 6))) < 1e-12
    assert abs(fstat["srv_oip_to_srv_file_01_prox_p"] - (553.613 / 950400.0)) < 1e-12
    assert abs(fstat["ws_exec_01_0100z_block_p"] - (5.0 / math.comb(11, 7))) < 1e-12
    assert abs(fstat["bonferroni_alpha_0_05"] - (0.05 / (36 * 24))) < 1e-12

    ma = m["bayesian_ach_models"]["model_a_iav"]
    liks = ma["likelihoods_base"]
    for label, tau in [("base_tau_1_0", 1.0), ("conservative_tau_0_6", 0.6), ("sharp_tau_1_3", 1.3)]:
        raw = []
        for idx in range(5):
            p = 0.20
            for vec in liks.values():
                p *= (vec[idx] ** tau)
            raw.append(p)
        tot = sum(raw)
        calc = [round(100.0 * r / tot, 2) for r in raw]
        exp = ma["selective_v35_posteriors_pct"][label]
        for idx, tag in enumerate(["IAV-1", "IAV-2", "IAV-3", "IAV-4", "IAV-5"]):
            assert abs(calc[idx] - exp[tag]) <= 0.01, f"IAV mismatch {label} {tag}: {calc[idx]} != {exp[tag]}"
        assert abs(round(calc[0] + calc[1], 2) - exp["union_1_2"]) <= 0.02

    mb = m["bayesian_ach_models"]["model_b_iab_handoff"]
    for label, tau in [("tau_1_0", 1.0), ("tau_0_6", 0.6), ("tau_1_3", 1.3)]:
        pa, pb = 0.5, 0.5
        for a, b in mb["likelihoods"].values():
            pa *= (a ** tau)
            pb *= (b ** tau)
        bf = round(pa / pb, 2)
        p_iab = round(100.0 * pa / (pa + pb), 2)
        assert abs(bf - mb["results"][label]["bf10"]) <= 0.01
        assert abs(p_iab - mb["results"][label]["h_iab_pct"]) <= 0.01

    p = m["perimeter_ldap_and_iomt_metrics"]
    assert p["cve_confirmed_exploits"] == 0
    assert p["cve_driver_or_anomaly_match"] + p["cve_surface_enablers"] + p["cve_no_evidence_unverified_firmware"] == p["total_cve_classes_audited"] == 45

    p28 = m["pass28_longitudinal_pre_horizon_audit"]
    assert p28["rogue_pre_corridor_eid_7045"] == 0
    assert p28["srv_shdw_01_impersonation_1833_count"] + p28["srv_shdw_01_delegation_1840_count"] == p28["srv_shdw_01_d10_lt3_kerberos_logons"] == 174

    p29 = m["pass29_provenance_ransom_note_and_dls_audit"]
    assert p29["dfir_export_csv_bytes"] + p29["dfir_export_stripped_bytes"] == p29["dfir_export_combined_bytes"] == 344238
    assert p29["dfir_export_residual_bytes"] == 0
    assert p29["ransom_note_build_lead_seconds"] == 2580
    assert p29["cookie_cutter_stylometry_fingerprints_matched"] == p29["cookie_cutter_stylometry_total"] == 13
    assert p29["dls_hea1_listings"] == 0 and p29["hhs_ocr_public_ge500_portal_listings"] == 0

    prov = m["evidence_provenance_differentiation"]
    assert prov["arm_a_live_rebuilt_evtx_rows"] == 0
    assert prov["dc_core_01_d124_backup_s2_rows"] == 0 and prov["srv_file_01_s2_rows"] == 0
    assert prov["srv_ois_01_d124_pre_incident_security_rows"] + prov["srv_ois_01_d124_rollback_leaked_security_rows"] == prov["srv_ois_01_d124_s1_security_total_rows"] == 229370
    assert prov["srv_ois_01_rollback_leaked_4672_rows"] == 0 and prov["srv_ois_01_rollback_leaked_acct_mgmt_rows"] == 0
    assert prov["pre_incident_4672_pinned_on_restoration_count"] == 0

    coa = m["appendix_c_separate_active_edge_testbed"]
    assert coa["overlap_with_clinical_incident_corpus"] == 0
    assert coa["edr_cloud_telemetry_nodes_verified_clean"] == 20
    assert coa["clinical_enclave_baseline_ips_clean"] == 40
    assert coa["aggregator_flagged_ips"] + coa["aggregator_clean_zero_of_92_ips"] == coa["external_ips_screened"] == 32
    assert coa["downstream_iam_executors_clean_zero_of_92"] == coa["downstream_iam_executors_total"] == 6
    assert abs(coa["fastest_harvest_to_execution_seconds"] - 6.61) < 1e-6
    assert coa["fleet_shared_nonroot_paths"] == 40 and coa["fleet_shared_hmac_tags"] == 5

    revb = m["differential_gap_closures"]
    assert revb["model_a_b_renormalized"] is False
    assert revb["negative_controls_total"] == 11
    nc11 = revb["d1_vnc_patching_nc11"]
    assert nc11["dc_core_eid_4688_rows"] == 0 and nc11["srv_oip03_d1_window_eid_4688_rows"] == 0
    vdi = revb["srv_vdi_01_afterhours_and_surface"]
    assert (vdi["b0_idle_lt3_refreshes"] + vdi["interactive_lt10_staff"] + vdi["srv_shdw_01_weekday_0300z_jobs"] + vdi["d6_suppport_4625_burst"] + vdi["d5_srv_ois_01_sweep_hits"]) == vdi["afterhours_human_admin_4624_4625_total"] == 1418
    assert vdi["interactive_lt10_admin"] == 0 and vdi["outbound_ntlm_4625_or_lateral_hops"] == 0
    adcs = revb["dc_core_01_adcs_iis_and_squatting"]
    assert adcs["gateways_forwarding_wan_tcp_80_443"] == 0
    assert (adcs["hayabusa_high_srv_ois_01_fps"] + adcs["hayabusa_high_dc_core_01_fps"] + adcs["hayabusa_high_srv_file_01_fps"]) == adcs["hayabusa_high_public_ip_smb_fps_pre_corridor"] == 189126

    d7 = m["pass30_identity_and_burn_rmm_calibration"]
    assert d7["model_a_b_renormalized"] is False
    assert d7["negative_controls_total"] == 15
    sf = d7["srv_file_01_dc_network_sessions_d1_d3"]
    assert sf["total_dc_admin_4624"] == sf["lt3_kerberos_count"] == 99
    d6c = d7["d6_negative_evidence_checks"]
    assert d6c["dc_core_01_eid_5140_global"] == 0 and d6c["dc_core_01_eid_5145_global"] == 0
    assert d6c["vpn_top_peer_max_run_125m_tol_hours"] > d6c["vpn_exec02_max_run_125m_tol_hours"]
    tb = d7["track_b_burn_rmm_and_lure_ecosystem"]
    assert tb["h_iab_4_refuted_empirical_legs"] == 2 and tb["total_binary_uploads"] == 0
    assert tb["ws_exec_01_staged_lures_total"] == 8 and tb["burn_rmm_multi_av_malicious"] == 6
    nc = d7["waves_1_to_8_expanded_negative_controls_nc12_to_15"]
    assert nc["allocated_exec_mime_mismatches"] == 0 and nc["autopsy_non_empty_files_scanned"] == 5268332


    d8 = m["full_corpus_68_98m_reconciliation"]
    assert d8["claims_registry_total"] == d8["claims_registry_hitl_locked"] == 97
    assert d8["plane_a_rows"] + d8["plane_b_backup_autopsy_rows"] + d8["plane_b_examiner_autopsy_rows"] + d8["plane_c_usnjrnl_v2_rows"] == d8["total_indexed_raw_rows"] == 68977089
    assert d8["non_duplicate_pull_analytical_rows"] + d8["duplicate_pull_rows_segregated"] == d8["total_indexed_raw_rows"]
    assert d8["silent_limit_clauses"] == 0
    assert d8["multi_ceiling_ui_caps"]["ui_100k_epp_edr_batches"] == 18
    assert d8["erratum_1_decomposition"]["unique_2571b_notes_proven"] == 67
    assert d8["erratum_1_decomposition"]["bookmarked_text_csv_readme_rows"] == 69
    assert d8["gpu_cmb_100k_calibration"]["permutation_null_trials"] == 100000
    assert d8["gpu_cmb_100k_calibration"]["bonferroni_resolvable"] is True
    assert d8["gpu_cmb_100k_calibration"]["bonferroni_significant_count"] == 203
    assert d8["adversarial_audit_r3_to_r6_reconciliations"]["primary_raw_eid_1102_security_clears"] == 0
    ext = m["extended_identity_corridor_and_ad_debt"]
    assert ext["concentric_corridor_bands"] == 4
    assert ext["ad_lockout_threshold"] == 0
    assert ext["ad_exec02_post_create_changes"] == 0
    assert ext["ad_nonpriv_never_rotated_count"] == 72 and ext["ad_nonpriv_enabled_count"] == 99
    assert ext["osint_pre_detonation_breach_listings"] == 27 and ext["osint_password_bearing_listings"] == 10

    d9s = m["ssot_locked_registry"]
    assert d9s["claims_registry_total"] == d9s["claims_registry_hitl_locked"] == 97
    assert sum(d9s["cohort_counts"].values()) == 97
    assert sum(d9s["fv_distribution"].values()) == 97
    assert d9s["leads_closed_corpus_bounded"] + d9s["leads_open_for_hitl"] == d9s["leads_total"] == 19
    assert d9s["coverage_receipt_silent_limits"] == 0
    iomt = m["iomt_and_backup_recovery_audit"]
    assert iomt["claims_locked"] == 11 and iomt["linac_petct_compromise_hits_in_68_98m"] == 0
    assert iomt["exec_laptop02_dormancy_rank"] == 7 and iomt["exec_laptop02_historical_gt14d_gaps"] == 15
    asym = m["asymmetrical_planes_1_to_7"]
    assert asym["claims_locked"] == 15
    assert asym["plane5_cmb_corridor_srv_oip03_vendor_pairs"] + asym["plane5_cmb_corridor_ws_hl7_01_autoenroll_pairs"] + asym["plane5_cmb_corridor_dc_core_01_pure_pairs"] == asym["plane5_cmb_corridor_survivors_total"] == 11
    assert asym["plane7_ntds_non_acl_backdoors"] == 0 and asym["plane7_circadian_4769_rc4_total"] == 0
    assert asym["plane7_circadian_4769_aes256_total"] == 2347
    assert asym["plane7_d5_srv_file01_impersonation_1833"] + asym["plane7_d5_srv_file01_delegation_1840"] == asym["plane7_d5_srv_file01_kerberos_sessions"] == 99
    with open(SQL_PATH, "r", encoding="utf-8") as sf:
        sql_raw = sf.read()
    assert not re.search(r"\bLIMIT\s+\d+", sql_raw, re.I), "Silent SQL LIMIT detected in public SQL suite"

    att_sum = m["attck_navigator_summary"]
    assert att_sum["fv_red_confirmed"] == 7 and att_sum["fv_amber_h1_anomaly"] == 11
    assert att_sum["fv_amber_h2_coverage_bounded"] == 5 and att_sum["fv_green_refuted_controls"] == 5
    assert att_sum["fv_red_confirmed"] + att_sum["fv_amber_h1_anomaly"] + att_sum["fv_amber_h2_coverage_bounded"] + att_sum["fv_green_refuted_controls"] == att_sum["techniques_total"] == 28
    assert iomt["switches_http_ui_open"] == 9
    assert asym["plane7_circadian_4776_vpn_b0_growth"] + asym["plane7_circadian_4776_d5_srv_ois01_burst"] + asym["plane7_circadian_4776_residual_variance"] == asym["plane7_circadian_4776_excess"] == 108

    tags_a = ["IAV-1", "IAV-2", "IAV-3", "IAV-4", "IAV-5"]
    for drop_k, exp_loo in ma["leave_one_out_ablation_tau_1_0"].items():
        k_orig = drop_k[len("drop_"):]
        raw = [0.20 * math.prod(v[i] for kk, v in liks.items() if kk != k_orig) for i in range(5)]
        tot = sum(raw)
        for i, tag in enumerate(tags_a):
            assert abs(round(100.0 * raw[i] / tot, 2) - exp_loo[tag]) <= 0.01, f"LOO A mismatch {drop_k} {tag}"
    for drop_k, exp_loo in mb["leave_one_out_ablation_tau_1_0"].items():
        k_orig = drop_k[len("drop_"):]
        pa, pb = 0.5, 0.5
        for kk, (a, b) in mb["likelihoods"].items():
            if kk != k_orig:
                pa *= a; pb *= b
        assert abs(round(pa / pb, 2) - exp_loo["bf10"]) <= 0.01, f"LOO B mismatch {drop_k}"
        assert abs(round(100.0 * pa / (pa + pb), 2) - exp_loo["h_iab_pct"]) <= 0.01

    with open(CLAIM_MATRIX_PATH, "r", encoding="utf-8") as cf:
        cm = json.load(cf)
    assert len(cm["locked_claims_97"]) == 97
    assert len(cm["headline_conclusions_matrix"]) == 16
    assert all(c["hitl_locked"] is True and c["audit_disposition"] == "LOCK" for c in cm["locked_claims_97"])
    with open(CITATION_META_PATH, "r", encoding="utf-8") as mf:
        cmeta = json.load(mf)
    assert cmeta["version"] == "1.0.0" and cmeta["publication_date"] == "2026-12-08"
    assert cmeta["licenses"]["text_figures_metadata_stix_attck"]["spdx"] == "CC-BY-4.0"
    assert cmeta["licenses"]["sql_python_html_scripts"]["spdx"] == "MIT"
    return {"math_assertions_passed": True, "bayesian_loo_and_priors_verified": True, "claim_evidence_matrix_claims": len(cm["locked_claims_97"])}


def validate_duckdb_sql_suite():
    with open(SQL_PATH, "r", encoding="utf-8") as f:
        sql_text = f.read()

    blocks = re.split(r"(?=--\s*QUERY_ID:\s*Q\d{2})", sql_text)
    queries = {}
    for blk in blocks:
        m = re.match(r"--\s*QUERY_ID:\s*(Q\d{2})", blk)
        if m:
            queries[m.group(1)] = blk.strip()
    assert len(queries) == 24, f"Expected 24 SQL queries, found {len(queries)}"

    con = duckdb.connect(":memory:")
    con.execute("""
        CREATE TABLE evtx_events (
            event_id_pk BIGINT, epoch_day INT, ts_utc TIMESTAMP, host VARCHAR,
            channel VARCHAR, provider VARCHAR, event_id INT, event_record_id BIGINT,
            logon_type INT, status_hex VARCHAR, auth_package VARCHAR,
            target_user VARCHAR, target_domain VARCHAR, source_ip VARCHAR,
            workstation VARCHAR, details_json VARCHAR
        );
        CREATE TABLE epp_webfilter_events (
            row_id BIGINT, epoch_day INT, ts_utc TIMESTAMP, host VARCHAR,
            process_name VARCHAR, threat_category VARCHAR, dest_ip VARCHAR,
            dest_port INT, dest_host VARCHAR, action VARCHAR
        );
        CREATE TABLE ad_directory_snapshot (
            acct_name VARCHAR, last_logon_epoch_day INT, admin_count INT
        );
        CREATE TABLE full_corpus_reconciliation_summary (metric_key VARCHAR, val BIGINT);
        CREATE TABLE iomt_and_backup_summary (metric_key VARCHAR, val BIGINT);
        CREATE TABLE asym_planes_summary (metric_key VARCHAR, val BIGINT);
        CREATE TABLE plane7_ad_circadian_summary (metric_key VARCHAR, val BIGINT);
        CREATE TABLE disk_subsystem_events (
            event_record_id BIGINT, epoch_day INT, ts_utc TIMESTAMP,
            host VARCHAR, event_id INT, device_path VARCHAR,
            paired_volsnap_58 BOOLEAN
        );
        CREATE TABLE dfir_export_custody (
            export_id VARCHAR, csv_bytes BIGINT, stripped_bytes BIGINT,
            total_bytes BIGINT, recovered_notes INT, minor_uncollected INT
        );
        CREATE TABLE endpoint_inventory_d270 (
            endpoint_id VARCHAR, epoch_day INT, wan_token VARCHAR,
            zone_role VARCHAR, av_rtp_enabled BOOLEAN, edr_enabled BOOLEAN
        );
        CREATE TABLE appendix_c_separate_testbed_validation (
            node_token VARCHAR, tier VARCHAR, aggregator_malicious INT,
            aggregator_engines INT, is_downstream_executor BOOLEAN,
            handoff_delta_sec DOUBLE, shared_nonroot_paths INT,
            shared_hmac_tags INT, incident_corpus_overlap INT
        );
        CREATE TABLE vdi_afterhours_and_surface_audit (
            bucket VARCHAR, row_count INT, is_admin_interactive BOOLEAN,
            is_outbound_lateral BOOLEAN, is_weekday_shdw BOOLEAN,
            was_5186_events INT, wan_http_forwards INT, public_ip_ids_fps INT
        );
        CREATE TABLE d1_nc11_and_backup_vss_schedule (
            host VARCHAR, event_class VARCHAR, prior_nights_matched INT,
            d1_4688_count INT, vnc_src_ip VARCHAR,
            vss_freeze_utc VARCHAR, std_finish_utc VARCHAR
        );
        CREATE TABLE pass30_identity_and_d6_calibration (
            metric_key VARCHAR, count_val DOUBLE, is_cov_void BOOLEAN
        );
        CREATE TABLE pass30_burn_rmm_lures_and_nc12_15 (
            item_class VARCHAR, item_count BIGINT, flagged_engines INT, total_engines INT, verdict VARCHAR
        );
    """)

    evtx_rows = [
        (1, -6, "2000-01-09 01:00:30", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1001, 3, "0x0", "Kerberos", "Administrator", "HEA1", "198.51.100.118", "WS-EXEC-01", "{}"),
        (2, -6, "2000-01-09 12:40:23.205", "SRV-VDI-01", "Security", "Security-Auditing", 4625, 1002, 3, "0xC0000064", "NtLmSsp", "Suppport", "WS-EXEC-01", "198.51.100.118", "WS-EXEC-01", "{}"),
        (3, -6, "2000-01-09 12:40:23.228", "SRV-VDI-01", "Security", "Security-Auditing", 4625, 1003, 3, "0xC0000064", "NtLmSsp", "Suppport", "WS-EXEC-01", "198.51.100.118", "WS-EXEC-01", "{}"),
        (4, -5, "2000-01-10 07:18:17.537", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1004, 3, "0x0", "NtLmSsp", "Administrator", "HEA1", "198.51.100.66", "SRV-OIS-01", "{}"),
        (5, -5, "2000-01-10 07:18:18.301", "SRV-VDI-01", "Security", "Security-Auditing", 4624, 1005, 3, "0x0", "NtLmSsp", "Administrator", "HEA1", "198.51.100.66", "SRV-OIS-01", "{}"),
        (6, -5, "2000-01-10 07:18:18.430", "WS-HL7-01", "System", "LsaSrv", 6038, 1006, None, None, "NTLM", None, None, None, None, "{}"),
        (7, -5, "2000-01-10 07:19:11.000", "SRV-OIP-03", "Security", "Security-Auditing", 4625, 1007, 3, "0xC0000064", "NtLmSsp", "Domain\\UserName", "WORKGROUP", "198.51.100.66", "SRV-OIS-01", "{}"),
        (8, -5, "2000-01-10 07:19:11.386", "SRV-OIP-03", "Security", "Security-Auditing", 4625, 1008, 3, "0xC000006A", "NtLmSsp", "Administrator", "SRV-OIP-03", "198.51.100.66", "SRV-OIS-01", "{}"),
        (9, -5, "2000-01-10 07:27:31.150", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1009, 3, "0x0", "Kerberos", "Administrator", "HEA1", "198.51.100.49", "SRV-FILE-01", "{}"),
        (10, -1, "2000-01-14 13:04:12.294", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1010, 2, "0x0", "Negotiate", "Administrator", "HEA1", "127.0.0.1", "DC-CORE-01", "{}"),
        (11, -1, "2000-01-14 13:06:55.722", "SRV-OIP-03", "Security", "Security-Auditing", 4624, 1011, 2, "0x0", "Negotiate", "Administrator", "SRV-OIP-03", "127.0.0.1", "SRV-OIP-03", "{}"),
        (12, -4, "2000-01-11 06:31:26.000", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1012, 8, "0x0", "Advapi", "vpn-user-01", "HEA1", "10.200.11.1", "FW-SITE-A", "{}"),
        (13, -10, "2000-01-05 00:00:00.000", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1013, 3, "0x0", "Kerberos", "SRV-SHDW-01$", "HEA1", "198.51.100.4", "SRV-SHDW-01", "{}"),
        (14, -7, "2000-01-08 01:00:00.000", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1014, 3, "0x0", "Kerberos", "SRV-FILE-01$", "HEA1", "198.51.100.49", "SRV-FILE-01", "{}"),
        (15, 159, "2000-06-22 16:17:50.000", "SRV-OIS-01", "Security", "Security-Auditing", 4616, 125235313, None, None, None, "Administrator", "SRV-OIS-01", None, None, "{}"),
        (16, -114, "1999-09-23 16:18:31.000", "SRV-OIS-01", "System", "Kernel-General", 1, 655731, None, None, None, None, None, None, None, "{}"),
        (17, 159, "2000-06-22 12:00:00.000", "SRV-OIS-01", "System", "EventLog", 6008, 654104, None, None, None, None, None, None, None, "{}"),
        (18, -2, "2000-01-13 04:00:00.000", "DC-CORE-01", "Security", "EventLog", 1100, 2001, None, None, None, None, None, None, None, "{}"),
        (19, -2, "2000-01-13 04:00:05.000", "DC-CORE-01", "System", "EventLog", 6006, 2002, None, None, None, None, None, None, None, "{}"),
        (20, -400, "1998-12-11 00:59:56.000", "OS-EVAL-VM", "Security", "Eventlog", 1102, 2226, None, None, None, None, None, None, None, "{}"),
        (21, -20, "1999-12-26 00:00:00.000", "DC-CORE-01", "System", "MUI-Control", 1000, 3001, None, None, None, None, None, None, None, "{\"locale\":\"zh-CN\"}"),
        (22, -14, "2000-01-01 05:00:45.000", "SRV-OIP-03", "System", "Kernel-PnP", 20001, 3002, None, None, None, None, None, None, None, "{}"),
        (23, -654, "1998-04-01 14:53:58.000", "SRV-BRANCH-B", "Application", "ESENT", 216, 144426, None, None, None, None, None, None, None, "{}"),
        (24, -10, "2000-01-05 20:14:45.000", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1500, 3, "0x0", "Kerberos", "Administrator", "HEA1", "198.51.100.4", "SRV-SHDW-01", "{\"impersonation\":\"%%1833\"}"),
        (25, -6, "2000-01-09 11:01:08.000", "DC-CORE-01", "Security", "Security-Auditing", 4624, 1501, 3, "0x0", "Kerberos", "Administrator", "HEA1", "198.51.100.4", "SRV-SHDW-01", "{\"impersonation\":\"%%1840\"}"),
        (26, -124, "1999-09-13 03:35:00.000", "SRV-OIS-01", "Security", "Security-Auditing", 4672, 125234235, None, None, None, "Administrator", "HEA1", None, None, "{}"),
        (27, -127, "1999-09-10 15:31:44.000", "SRV-OIS-01", "Security", "Security-Auditing", 4720, 125132990, None, None, None, "temp-acct-01", "HEA1", None, None, "{}"),
        (28, 159, "2000-06-22 14:32:53.000", "SRV-OIS-01", "Security", "Security-Auditing", 4724, 125234776, None, None, None, "Administrator", "SRV-OIS-01", None, None, "{}"),
        (29, -130, "1999-09-07 12:00:00.000", "DC-CORE-01", "Security", "Security-Auditing", 4672, 67059277, None, None, None, "exec-01", "HEA1", None, None, "{}"),
        (30, 80, "2000-04-04 08:05:55.000", "DC-CORE-01", "Security", "Security-Auditing", 4672, 69947790, None, None, None, "Administrator", "HEA1", None, None, "{}")
    ]
    con.executemany("INSERT INTO evtx_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", evtx_rows)
    con.execute("INSERT INTO ad_directory_snapshot VALUES ('vpn-user-01', -600, 0)")
    con.executemany("INSERT INTO epp_webfilter_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [
        (1, 200, "2000-08-02 10:00:00", "WKSTN-007", "epp.exe", "EPP_EDR_SELF_BLOCK", "203.0.113.10", 443, "reputation.example", "block"),
        (2, 196, "2000-07-29 08:21:35", "WKSTN-011", "sys", "P2_BYOD", "10.200.45.223", 27036, "byod.lan", "block"),
        (3, 285, "2000-10-26 00:00:00", "WKSTN-001", "cloudapp.exe", "B0_EXCLUSION", "203.0.113.20", 443, "storage.example", "block")
    ])
    con.execute("INSERT INTO dfir_export_custody VALUES ('EXPORT-01', 52336, 291902, 344238, 67, 4)")
    con.executemany("INSERT INTO endpoint_inventory_d270 VALUES (?, ?, ?, ?, ?, ?)", [
        ("LAB-HV-01", 270, "[LAB_WAN_01]", "ARM_B_LAB", False, False),
        ("LAB-OIP-02", 270, "[LAB_WAN_01]", "ARM_B_LAB", False, False),
        ("CLINIC-WS-01", 270, "[CLINIC_WAN_01]", "CLINICAL", False, False)
    ])
    con.executemany("INSERT INTO appendix_c_separate_testbed_validation VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [
        ("CANARY-HARV-01", "TIER_B1_HARVESTER", 2, 92, False, None, 12, 2, 0),
        ("CANARY-EXEC-01", "TIER_A_EXECUTOR", 0, 92, True, 6.61, 0, 0, 0),
        ("CANARY-EXEC-02", "TIER_A_EXECUTOR", 0, 92, True, 1800.0, 0, 0, 0),
        ("CANARY-FLEET-01", "TIER_B1_FLEET_PEER", 0, 92, False, None, 40, 5, 0),
        ("VENDOR-EDR-01", "VENDOR_TELEMETRY", 0, 92, False, None, 0, 0, 0)
    ])
    con.executemany("INSERT INTO vdi_afterhours_and_surface_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [
        ("B0_IDLE_LT3_REFRESH", 1354, False, False, False, 2984, 0, 0),
        ("STAFF_LT10_INTERACTIVE", 43, False, False, False, 2984, 0, 0),
        ("SHDW_WEEKDAY_0300Z", 14, False, False, True, 2984, 0, 0),
        ("D6_SUPPPORT_4625", 6, False, False, False, 2984, 0, 0),
        ("D5_SRV_OIS_01_SWEEP", 1, False, False, False, 2984, 0, 0),
        ("PRE_CORRIDOR_SQUATTED_IDS_FPS", 0, False, False, False, 2984, 0, 189126)
    ])
    con.executemany("INSERT INTO d1_nc11_and_backup_vss_schedule VALUES (?, ?, ?, ?, ?, ?, ?)", [
        ("DC-CORE-01", "NC11_D1_VNC_PATCH", 0, 0, "10.200.28.3", None, None),
        ("SRV-OIP-03", "NC11_D1_VNC_PATCH", 0, 0, "10.200.28.3", None, None),
        ("SRV-BRANCH-B", "NIGHTLY_VSS_BACKUP", 10, 0, None, "03:30:13", "05:40:00"),
        ("DC-CORE-01", "NIGHTLY_VSS_BACKUP", 10, 0, None, "04:00:20", "05:20:02"),
        ("SRV-OIP-03", "NIGHTLY_VSS_BACKUP", 10, 0, None, "04:04:30", "04:35:01")
    ])
    con.executemany("INSERT INTO pass30_identity_and_d6_calibration VALUES (?, ?, ?)", [
        ("SRV_FILE_01_LT3_KERBEROS_4624", 99.0, False),
        ("DC_EID_5140_GLOBAL", 0.0, True),
        ("DC_EID_5145_GLOBAL", 0.0, True),
        ("DC_EID_4663_GLOBAL", 0.0, True),
        ("WS_EXEC_01_D63_D54_GROUPS", 19.0, False),
        ("VPN_EXEC02_MAX_RUN_HOURS", 69.4, False),
        ("VPN_TOP_PEER_MAX_RUN_HOURS", 129.3, False),
        ("VPN_POOL28_SINGLE_MACHINE_4624", 523.0, False)
    ])
    con.executemany("INSERT INTO pass30_burn_rmm_lures_and_nc12_15 VALUES (?, ?, ?, ?, ?)", [
        ("BURN_RMM_RELAY_DOMAIN", 1, 6, 92, "FV-RED"),
        ("STAGED_LURE_LEGAL_RMM", 1, 16, 70, "FV-AMBER-H1"),
        ("STAGED_LURE_COMMODITY_RMM", 5, 8, 62, "FV-AMBER-H1"),
        ("STAGED_LURE_PDF_DROPPER", 1, 43, 70, "FV-AMBER-H1"),
        ("MARKETPLACE_MSIX_TROJAN", 1, 8, 51, "FV-RED"),
        ("AUTOPSY_NONEMPTY_FILES", 5268332, 0, 0, "COV-GREEN"),
        ("ALLOC_EXEC_MIME_MISMATCHES", 0, 0, 0, "FV-GREEN"),
        ("BENIGN_SQL_CACHE_FILES", 59627, 0, 0, "FV-GREEN"),
        ("CLEARED_SIGNED_UTILITIES", 4, 0, 70, "FV-GREEN")
    ])
    con.executemany("INSERT INTO full_corpus_reconciliation_summary VALUES (?, ?)", [
        ("PLANE_A_ROWS", 47868231),
        ("PLANE_B_BACKUP_ROWS", 16468927),
        ("PLANE_B_EXAMINER_ROWS", 4412670),
        ("PLANE_C_USN_ROWS", 227261),
        ("BOOKMARK_UNIQUE_NOTES", 67),
        ("BACKUP_D0_VSS_FREEZE_VHDX", 2),
        ("EPP_100K_CAPPED_BATCHES", 18),
        ("CMB_100K_BONFERRONI_HITS", 203),
        ("PRIMARY_RAW_1102_SEC_CLEARS", 0),
    ])
    con.executemany("INSERT INTO iomt_and_backup_summary VALUES (?, ?)", [
        ("NAT30_WS_CLINIC_008_ROWS", 29132),
        ("SRV_OIP01_PRE_D124_EVTX", 91025),
        ("SRV_OIP01_D0_AD_ROWS", 2300),
        ("LINAC_PETCT_DIRECT_HITS", 0),
        ("BACKUP_CUTOFF_D124_DAYS", 124),
        ("EXEC_LAPTOP02_DORMANCY_RANK", 7),
        ("EXEC01_ACTIVE_CLINIC_HOSTS_MIN", 5),
    ])
    con.executemany("INSERT INTO asym_planes_summary VALUES (?, ?)", [
        ("PLANE3_D161_DISK11_SYMMETRIC", 180),
        ("PLANE4_SRV_FILE01_NOSUCHUSER", 5056),
        ("PLANE5_CMB_TOTAL_PAIRS", 1083),
        ("PLANE5_CMB_NON_INC_ARTIFACTS", 192),
        ("PLANE5_CMB_DC_CORE_PURE", 3),
        ("PLANE6_REFUTED_CARVED_AV_ROWS", 470537),
        ("PLANE6_WEBFILTER_DEDUP_ROWS", 724486),
    ])
    con.executemany("INSERT INTO plane7_ad_circadian_summary VALUES (?, ?)", [
        ("SSOT_TOTAL_LOCKED_CLAIMS", 97),
        ("NTDS_NON_ACL_BACKDOORS", 0),
        ("CIRCADIAN_4769_AES256_TOTAL", 2347),
        ("CIRCADIAN_4769_RC4_TOTAL", 0),
        ("CIRCADIAN_4776_EXCESS_TOTAL", 108),
        ("USNJRNL_J_ALLOCATED_RUNS", 1036),
        ("D5_BRANCH_ROOT_TOUCHES", 4),
    ])
    con.executemany("INSERT INTO disk_subsystem_events VALUES (?, ?, ?, ?, ?, ?, ?)", [
        (1, -163, "1999-08-05 04:00:00", "SRV-VDI-01", 11, "\\Device\\Harddisk2\\DR2", False),
        (2, -161, "1999-08-07 17:32:25", "SRV-VDI-01", 11, "\\Device\\Harddisk2\\DR2", False),
        (3, -133, "1999-09-04 15:39:49", "SRV-VDI-01", 11, "\\Device\\Harddisk2\\DR2", False),
        (4, -50, "1999-11-26 06:30:55", "SRV-VDI-01", 11, "\\Device\\Harddisk2\\DR5", True)
    ])

    results = {}
    for qid in sorted(queries.keys()):
        res = con.execute(queries[qid]).fetchall()
        assert len(res) >= 1, f"{qid} returned empty result on synthetic fixture"
        results[qid] = len(res)

    q01 = con.execute(queries["Q01"]).fetchone()
    assert q01[0] == 0 and q01[1] >= 1
    q05 = con.execute(queries["Q05"]).fetchone()
    assert abs(q05[4] - 163.428) < 0.01
    q09 = con.execute(queries["Q09"]).fetchone()
    assert q09[0] == q09[1] and q09[2] == 0 and q09[3] == 0 and q09[4] == 0
    q12 = con.execute(queries["Q12"]).fetchone()
    q13 = con.execute(queries["Q13"]).fetchone()
    assert q13[0] == 2 and q13[1] == 1 and q13[2] == 1
    q14 = con.execute(queries["Q14"]).fetchone()
    assert q14[0] == 0 and q14[1] == 67 and q14[2] == 2 and q14[3] == 3
    q15 = con.execute(queries["Q15"]).fetchone()
    assert q15 == (2, 0, 1, 1, 1), f"Q15 mismatch: {q15}"
    q16 = con.execute(queries["Q16"]).fetchone()
    assert q16 == (4, 2, 2, 6.61, 40, 5, 0), f"Q16 mismatch: {q16}"
    q17 = con.execute(queries["Q17"]).fetchone()
    assert q17 == (1418, 0, 0, 14, 2984, 0, 189126), f"Q17 mismatch: {q17}"
    q18 = con.execute(queries["Q18"]).fetchone()
    assert q18 == (2, 0, 3, 10), f"Q18 mismatch: {q18}"
    q19 = con.execute(queries["Q19"]).fetchone()
    assert q19 == (99, 0, 19, 69.4, 129.3, 523), f"Q19 mismatch: {q19}"
    q20 = con.execute(queries["Q20"]).fetchone()
    assert q20 == (6, 8, 8, 5268332, 0, 59627, 4), f"Q20 mismatch: {q20}"
    q21 = con.execute(queries["Q21"]).fetchone()
    assert q21 == (68977089, 67, 2, 18, 203, 0), f"Q21 mismatch: {q21}"
    q22 = con.execute(queries["Q22"]).fetchone()
    assert q22 == (29132, 91025, 2300, 0, 124, 7, 5), f"Q22 mismatch: {q22}"
    q23 = con.execute(queries["Q23"]).fetchone()
    assert q23 == (180, 5056, 1083, 192, 3, 470537, 724486), f"Q23 mismatch: {q23}"
    q24 = con.execute(queries["Q24"]).fetchone()
    assert q24 == (97, 0, 2347, 0, 108, 1036, 4), f"Q24 mismatch: {q24}"  
    assert q12[0] == 2 and q12[1] == 1 and q12[2] == 1 and q12[3] == 1
    con.close()
    return results


def _strip_three_vendor_script(html_txt):
    scripts = re.findall(r"<script>([\s\S]*?)</script>", html_txt)
    for sc in scripts:
        if len(sc) > 200000 and "THREE" in sc:
            return html_txt.replace(sc, "/* THREE_JS_STRIPPED */")
    return html_txt


def validate_html_and_public_hygiene():
    files = [STIX_PATH, METRICS_PATH, SQL_PATH, ATTCK_PATH, MONOGRAPH_PATH, COMPANION_PATH, CLAIM_MATRIX_PATH, CITATION_META_PATH, os.path.abspath(__file__)]
    html_files = [] if "--pre-html" in __import__("sys").argv else [PORTAL_PATH, WB3D_PATH, NAV_HTML_PATH, EXPLORER_PATH]

    cve_re = re.compile(r"\bCVE-\d{4}-\d+\b", re.I)
    bad_date_re = re.compile(r"\b202[0-9]-\d{2}-\d{2}\b")
    ipv4_re = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
    real_sid_re = re.compile(r"S-1-5-21-(?!1000000001-2000000002-3000000003)\d+-\d+-\d+")
    email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    cdn_re = re.compile(r'(?:src|href|@import)\s*[^>\n]*https?://', re.I)
    onion_re = re.compile(r'\.(?:oni' + 'on)\b', re.I)

    allowed_ip_prefixes = ("198.51.100.", "203.0.113.", "192.0.2.", "10.200.", "10.240.")
    allowed_exact_ips = {"127.0.0.1", "0.0.0.0"}

    violations = []
    for path in files + html_files:
        assert os.path.exists(path), f"Missing expected public file: {path}"
        fn = os.path.basename(path)
        raw_txt = open(path, "r", encoding="utf-8").read()
        txt = _strip_three_vendor_script(raw_txt) if path.endswith(".html") else raw_txt

        if cve_re.search(txt):
            violations.append(f"{fn}: product CVE identifier found")
        for dm in bad_date_re.finditer(txt):
            dstr = dm.group(0)
            if dstr == "2026-12-08":
                ctx = txt[max(0, dm.start() - 80):min(len(txt), dm.end() + 80)].lower()
                if any(tok in ctx for tok in ("release", "publication", "deposit", "version", "citation", "freeze", "attestation", "1.0.0", "dstr ==")):
                    continue
            violations.append(f"{fn}: literal 202x calendar date found ({dstr})")
        if fn != os.path.basename(__file__):
            banned_tokens = ("PLACE" + "HOLDER", "PENDING_" + "BYLINE", "PENDING_" + "DOI", "Draft " + "9", "Draft" + "9")
            for banned in banned_tokens:
                if banned in txt:
                    violations.append(f"{fn}: release-freeze violation token '{banned}'")
        if real_sid_re.search(txt):
            violations.append(f"{fn}: non-synthetic domain SID found")
        if email_re.search(txt):
            violations.append(f"{fn}: email address found")
        if onion_re.search(txt):
            violations.append(f"{fn}: tor hidden-service address found")
        if path.endswith(".html") and cdn_re.search(txt):
            violations.append(f"{fn}: external CDN reference found")

        for m in ipv4_re.finditer(txt):
            ip = m.group(1)
            octets = [int(x) for x in ip.split(".")]
            if any(o > 255 for o in octets):
                continue
            if ip in allowed_exact_ips or ip.startswith(allowed_ip_prefixes):
                continue
            violations.append(f"{fn}: non-synthetic IPv4 {ip}")

    checked_links = 0
    pre_receipt = "--pre-receipt" in __import__("sys").argv
    for hpath in html_files:
        htxt = _strip_three_vendor_script(open(hpath, "r", encoding="utf-8").read())
        for m in re.finditer(r'(?:href|src)\s*=\s*"([^"#][^"]*)"', htxt):
            target = m.group(1)
            if target.startswith("http") or target.startswith("data:"):
                violations.append(f"{os.path.basename(hpath)}: forbidden link scheme {target}")
                continue
            if pre_receipt and target == os.path.basename(RECEIPT_PATH):
                continue
            assert os.path.exists(os.path.join(BASE_DIR, target)), f"Broken relative link in {os.path.basename(hpath)}: {target}"
            checked_links += 1

    assert not violations, "Public hygiene violations:\n" + "\n".join(violations)
    return {"hygiene_files_checked": len(files) + len(html_files), "relative_links_verified": checked_links, "violations": 0}


def validate_receipt_if_present():
    if not os.path.exists(RECEIPT_PATH):
        return {"receipt_checked": False}
    with open(RECEIPT_PATH, "r", encoding="utf-8") as f:
        rec = json.load(f)
    checked = 0
    for item in rec.get("artifacts", []):
        p = os.path.join(BASE_DIR, item["filename"])
        assert os.path.exists(p), f"Missing receipt artifact: {item['filename']}"
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        assert h == item["sha256"], f"SHA-256 mismatch on {item['filename']}"
        checked += 1
    return {"receipt_checked": True, "artifacts_hash_verified": checked}


def main():
    r_stix = validate_stix21()
    r_attck = validate_attck_layer()
    r_math = validate_math_and_bayesian()
    r_sql = validate_duckdb_sql_suite()
    r_hyg = validate_html_and_public_hygiene()
    r_rec = validate_receipt_if_present()
    out = {
        "status": "PUBLIC_VERIFICATION_BUNDLE_PASS_ESCROW_VERIFIABLE",
        "stix21": r_stix,
        "attck_layer": r_attck,
        "math_and_bayesian": r_math,
        "duckdb_sql_synthetic_contract_suite": {"queries_passed": len(r_sql), "row_counts": r_sql, "scope": "Synthetic in-memory contract-test fixture verifying SQL syntax, logic, and 0 silent LIMITs; raw 68.98M-row execution requires NDA/protective-order escrow access"},
        "public_hygiene": r_hyg,
        "receipt": r_rec
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
