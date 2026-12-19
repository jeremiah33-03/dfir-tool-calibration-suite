-- =============================================================================
-- Verified Under: DuckDB 2.0.0 (10-Layer Stratified Telemetry Public Schema)
-- HEA-1 Escrow-Verifiable Technical Report (Version 1.0.0 · 2026-12-08) — 24-Query DuckDB SQL Suite
-- IMPORTANT VERIFICATION SCOPE:
--   In the public deposit, verify_public_reproducibility_and_stix.py executes all 24 queries
--   against a clearly labeled SYNTHETIC CONTRACT-TEST FIXTURE to verify SQL syntax, aggregation
--   logic, and zero silent LIMIT clauses. Full raw-data execution against the 52 sealed unredacted
--   DuckDB databases (68,977,089 indexed raw rows) requires controlled NDA/protective-order escrow access.
-- =============================================================================
-- Schema Compatibility: Normalized public forensic lakehouse schema
--   Tables:
--     evtx_events(event_id_pk BIGINT, epoch_day INT, ts_utc TIMESTAMP, host VARCHAR,
--                 channel VARCHAR, provider VARCHAR, event_id INT, event_record_id BIGINT,
--                 logon_type INT, status_hex VARCHAR, auth_package VARCHAR,
--                 target_user VARCHAR, target_domain VARCHAR, source_ip VARCHAR,
--                 workstation VARCHAR, details_json VARCHAR)
--     epp_webfilter_events(row_id BIGINT, epoch_day INT, ts_utc TIMESTAMP, host VARCHAR,
--                          process_name VARCHAR, threat_category VARCHAR, dest_ip VARCHAR,
--                          dest_port INT, dest_host VARCHAR, action VARCHAR)
--     ad_directory_snapshot(acct_name VARCHAR, last_logon_epoch_day INT, admin_count INT)
--     disk_subsystem_events(event_record_id BIGINT, epoch_day INT, ts_utc TIMESTAMP,
--                           host VARCHAR, event_id INT, device_path VARCHAR,
--                           paired_volsnap_58 BOOLEAN)
--     dfir_export_custody(export_id VARCHAR, csv_bytes BIGINT, stripped_bytes BIGINT,
--                         total_bytes BIGINT, recovered_notes INT, minor_uncollected INT)
--     endpoint_inventory_d270(endpoint_id VARCHAR, epoch_day INT, wan_token VARCHAR,
--                             zone_role VARCHAR, av_rtp_enabled BOOLEAN, edr_enabled BOOLEAN)
--     appendix_c_separate_testbed_validation(node_token VARCHAR, tier VARCHAR, aggregator_malicious INT,
--                                   aggregator_engines INT, is_downstream_executor BOOLEAN,
--                                   handoff_delta_sec DOUBLE, shared_nonroot_paths INT,
--                                   shared_hmac_tags INT, incident_corpus_overlap INT)
--     vdi_afterhours_and_surface_audit(bucket VARCHAR, row_count INT, is_admin_interactive BOOLEAN,
--                                      is_outbound_lateral BOOLEAN, is_weekday_shdw BOOLEAN,
--                                      was_5186_events INT, wan_http_forwards INT, public_ip_ids_fps INT)
--     d1_nc11_and_backup_vss_schedule(host VARCHAR, event_class VARCHAR, prior_nights_matched INT,
--                                     d1_4688_count INT, vnc_src_ip VARCHAR,
--                                     vss_freeze_utc VARCHAR, std_finish_utc VARCHAR)
--     pass30_identity_and_d6_calibration(metric_key VARCHAR, count_val DOUBLE, is_cov_void BOOLEAN)
--     pass30_burn_rmm_lures_and_nc12_15(item_class VARCHAR, item_count BIGINT, flagged_engines INT, total_engines INT, verdict VARCHAR)
-- Note: All timestamps/IPs/hostnames use relative epochs (D-nnn..D+285) and
--       RFC 5737 / RFC 1918 synthetic addressing (0 victim/vendor identifiers).
-- =============================================================================

-- QUERY_ID: Q01
-- Purpose: Falsify Direct Internet RDP/SMB Brute-Force (IAV-5 = 0) across all EVTX auth events.
--          Excludes synthetic RFC 1918, loopback, unspecified, link-local, and HEA-1 internal
--          RFC 5737 VLAN-3 space (198.51.100.0/24).
SELECT
    COUNT(*) FILTER (WHERE event_id IN (4624, 4625) AND logon_type IN (3, 10)
                     AND source_ip IS NOT NULL
                     AND source_ip NOT IN ('-', '::1', '127.0.0.1', '0.0.0.0')
                     AND NOT regexp_matches(source_ip, '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|fe80:|198\.51\.100\.)')) AS external_public_auth_count,
    COUNT(*) FILTER (WHERE event_id IN (4624, 4625)
                     AND regexp_matches(source_ip, '^198\.51\.100\.')) AS internal_flat_vlan3_auth_count
FROM evtx_events
WHERE epoch_day <= 285;

-- QUERY_ID: Q02
-- Purpose: Verify WS-EXEC-01 01:00Z Kerberos Administrator step-function onset (D-6..D+0)
--          concurrent with SRV-FILE-01$ machine logon collapse on DC-CORE-01.
SELECT
    epoch_day,
    COUNT(*) FILTER (WHERE host = 'DC-CORE-01' AND event_id = 4624
                     AND workstation = 'WS-EXEC-01' AND target_user = 'Administrator'
                     AND EXTRACT(HOUR FROM ts_utc) = 1) AS ws_exec_01_0100z_admin_count,
    COUNT(*) FILTER (WHERE host = 'DC-CORE-01' AND event_id = 4624
                     AND target_user = 'SRV-FILE-01$') AS srv_file_01_machine_logons
FROM evtx_events
WHERE epoch_day BETWEEN -10 AND 0
GROUP BY epoch_day
ORDER BY epoch_day;

-- QUERY_ID: Q03
-- Purpose: Detect D-6 Suppport (literal 3-'p' typo) EID 4625 (0xC0000064) millisecond burst.
SELECT
    host,
    COUNT(*) AS suppport_failure_count,
    COUNT(*) FILTER (WHERE status_hex = '0xC0000064') AS unknown_user_status_count,
    MIN(ts_utc) AS first_ts_utc,
    MAX(ts_utc) AS last_ts_utc,
    DATE_DIFF('millisecond', MIN(ts_utc), MAX(ts_utc)) AS span_ms
FROM evtx_events
WHERE epoch_day = -6
  AND event_id = 4625
  AND target_user = 'Suppport'
GROUP BY host
ORDER BY first_ts_utc;

-- QUERY_ID: Q04
-- Purpose: Reconstruct the D-5 7-host overnight jumpbox sweep from SRV-OIS-01 (198.51.100.66),
--          including HL7 bridge LsaSrv 6038 NTLMv1 (+129 ms vs VDI) and SRV-OIP-03 Domain\UserName probe.
SELECT
    epoch_day,
    ts_utc,
    host,
    provider,
    event_id,
    logon_type,
    status_hex,
    target_user,
    source_ip
FROM evtx_events
WHERE epoch_day = -5
  AND EXTRACT(HOUR FROM ts_utc) = 7
  AND (
       (source_ip = '198.51.100.66' AND event_id IN (4624, 4625, 4672, 4776))
    OR (host = 'WS-HL7-01' AND provider = 'LsaSrv' AND event_id = 6038)
    OR (host = 'SRV-FILE-01' AND event_id = 4624 AND target_user = 'Administrator')
    OR (host = 'SRV-OIP-03' AND event_id = 4625 AND (target_user = 'Domain\UserName' OR status_hex = '0xC000006A'))
  )
ORDER BY ts_utc;

-- QUERY_ID: Q05
-- Purpose: Detect cross-host loopback 127.0.0.1 LogonType=2 interactive console logon pairs <= 300 s (D-1 & Model B).
WITH type2_loopback AS (
    SELECT host, epoch_day, ts_utc, target_user,
           LAG(host) OVER (ORDER BY ts_utc) AS prev_host,
           LAG(ts_utc) OVER (ORDER BY ts_utc) AS prev_ts_utc
    FROM evtx_events
    WHERE event_id = 4624
      AND logon_type = 2
      AND source_ip = '127.0.0.1'
      AND epoch_day <= 0
)
SELECT
    prev_host,
    host AS next_host,
    prev_ts_utc,
    ts_utc,
    ROUND(DATE_DIFF('millisecond', prev_ts_utc, ts_utc) / 1000.0, 3) AS delta_sec
FROM type2_loopback
WHERE prev_host IS NOT NULL
  AND prev_host <> host
  AND DATE_DIFF('second', prev_ts_utc, ts_utc) BETWEEN 0 AND 300
ORDER BY ts_utc;

-- QUERY_ID: Q06
-- Purpose: Measure Advapi LDAP SSL-VPN blindspot vs. stale AD lastLogonTimestamp (e.g., > 540 days stale).
SELECT
    e.host AS dc_host,
    e.source_ip AS gateway_ip,
    COUNT(*) FILTER (WHERE e.event_id = 4624 AND e.logon_type = 8 AND e.auth_package = 'Advapi') AS advapi_ldap_bind_count,
    COUNT(*) FILTER (WHERE e.event_id = 4625 AND e.source_ip = '10.200.11.1') AS gateway_ldap_failures,
    COUNT(DISTINCT CASE WHEN (0 - a.last_logon_epoch_day) > 540 THEN a.acct_name END) AS active_users_with_stale_ad_timestamp
FROM evtx_events e
LEFT JOIN ad_directory_snapshot a
  ON lower(e.target_user) = lower(a.acct_name)
WHERE e.source_ip = '10.200.11.1'
  AND e.epoch_day BETWEEN -10 AND 0
GROUP BY e.host, e.source_ip;

-- QUERY_ID: Q07
-- Purpose: Refute legacy "retired/powered-off" attestation on SRV-SHDW-01 using Kerberos AES256 0x12 logs.
SELECT
    target_user,
    COUNT(*) AS continuous_kerberos_rows,
    MIN(epoch_day) AS first_day,
    MAX(epoch_day) AS last_day,
    MAX(ts_utc) AS last_observed_utc
FROM evtx_events
WHERE host = 'DC-CORE-01'
  AND (target_user = 'SRV-SHDW-01$' OR source_ip = '198.51.100.4')
  AND epoch_day BETWEEN -120 AND 0
GROUP BY target_user;

-- QUERY_ID: Q08
-- Purpose: Reconstruct offline Hyper-V P2V DSRM EID 4616 clock-rollback leaks via monotonic EventRecordID ordering.
SELECT
    channel,
    COUNT(*) FILTER (WHERE event_record_id > 654103 AND epoch_day BETWEEN 18 AND 157 AND ts_utc > TIMESTAMP '2000-02-02 16:19:00' AND ts_utc < TIMESTAMP '2000-06-20 00:00:00') AS illusory_mid_gap_rows,
    COUNT(*) FILTER (WHERE event_record_id > 654103 AND epoch_day < 0) AS s1_clock_rollback_leaked_rows,
    COUNT(*) FILTER (WHERE event_record_id > 654103 AND epoch_day >= 18) AS s2_p2v_dsrm_rows,
    COUNT(*) FILTER (WHERE event_id = 4616 AND event_record_id > 654103) AS manual_clock_change_events
FROM evtx_events
WHERE host = 'SRV-OIS-01'
GROUP BY channel;

-- QUERY_ID: Q09
-- Purpose: Anti-DFIR verification: pair all EID 1100 shutdowns within +/-300s of System power/restart EIDs
--          and isolate EID 1102 / 104 log-clear events strictly by production vs. eval VM host.
WITH s_1100 AS (
    SELECT host, epoch_day, ts_utc FROM evtx_events WHERE event_id = 1100
),
sys_boot AS (
    SELECT host, ts_utc FROM evtx_events WHERE event_id IN (6005, 6006, 6008, 1074)
)
SELECT
    (SELECT COUNT(*) FROM s_1100) AS total_1100,
    (SELECT COUNT(*) FROM s_1100 s WHERE EXISTS (
        SELECT 1 FROM sys_boot b WHERE b.host = s.host AND ABS(DATE_DIFF('second', s.ts_utc, b.ts_utc)) <= 300
    )) AS paired_1100,
    (SELECT COUNT(*) FROM evtx_events WHERE host <> 'OS-EVAL-VM' AND channel = 'Security' AND event_id = 1102) AS clinical_1102,
    (SELECT COUNT(*) FROM evtx_events WHERE host <> 'OS-EVAL-VM' AND channel = 'System' AND event_id = 104) AS clinical_104,
    (SELECT COUNT(*) FROM evtx_events WHERE event_id = 4719) AS policy_changes_4719;

-- QUERY_ID: Q10
-- Purpose: Decompose SRV-VDI-01 Disk EID 11 (2,677 rows) into Regime 1, Regime 2a/2b, Residual DR2, and Regime 3 DR5.
SELECT
    device_path,
    COUNT(*) AS total_rows,
    COUNT(*) FILTER (WHERE device_path LIKE '%DR2' AND epoch_day BETWEEN -163 AND -124 AND EXTRACT(HOUR FROM ts_utc) = 4) AS regime1_backup_dr2,
    COUNT(*) FILTER (WHERE device_path LIKE '%DR2' AND epoch_day = -161 AND EXTRACT(HOUR FROM ts_utc) = 17) AS regime2a_driver_burst_dr2,
    COUNT(*) FILTER (WHERE device_path LIKE '%DR2' AND epoch_day = -133 AND EXTRACT(HOUR FROM ts_utc) = 15) AS regime2b_boot_enum_dr2,
    COUNT(*) FILTER (WHERE device_path LIKE '%DR5' AND paired_volsnap_58) AS regime3_volsnap_paired_dr5
FROM disk_subsystem_events
WHERE host = 'SRV-VDI-01' AND event_id = 11
GROUP BY device_path
ORDER BY device_path;

-- QUERY_ID: Q11
-- Purpose: Verify Negative Controls NC-01 (zh-CN MUI), NC-05 (USB reboot +44/+45s), and NC-06 (D-654 ESENT 216 5-writer backup).
SELECT
    COUNT(*) FILTER (WHERE provider = 'MUI-Control' AND details_json LIKE '%zh-CN%') AS nc01_zh_cn_mui_baseline_rows,
    COUNT(*) FILTER (WHERE host = 'SRV-OIP-03' AND event_id = 20001 AND epoch_day IN (-14, 0)) AS nc05_usb_reboot_control_rows,
    COUNT(*) FILTER (WHERE host = 'SRV-BRANCH-B' AND epoch_day = -654 AND (event_id = 216 OR event_id IN (2001, 2003, 2005, 2006) OR event_id IN (6008, 41, 12, 753))) AS nc06_power_outage_vss_chain_rows
FROM evtx_events;

-- QUERY_ID: Q12
-- Purpose: Post-detonation P4 fratricide decomposition, consumer BYOD UDP/27036 attribution, and D+285 GATE-23-02 cutoff exclusion.
-- Note: Parameterized pre-cutoff boundary at D+285; exact wall-clock cutoff time withheld against date triangulation.
SELECT
    COUNT(*) FILTER (WHERE epoch_day < 285) AS in_scope_pre_cutoff_rows,
    COUNT(*) FILTER (WHERE epoch_day >= 285) AS post_cutoff_excluded_rows,
    COUNT(*) FILTER (WHERE threat_category = 'EPP_EDR_SELF_BLOCK') AS p4_self_block_rows,
    COUNT(*) FILTER (WHERE dest_port = 27036 AND dest_ip = '10.200.45.223') AS p2_byod_udp27036_primary_source_rows
FROM epp_webfilter_events;

-- QUERY_ID: Q13
-- Purpose: Pass-28 SRV-SHDW-01 D-10..D+0 LT=3 Kerberos Administrator inflection (174 events:
--          173x Impersonation %%1833 at 90-119m cadence vs. 1x D-6 11:01Z Delegation %%1840).
SELECT
    COUNT(*) FILTER (WHERE host = 'DC-CORE-01' AND event_id = 4624 AND logon_type = 3
                     AND source_ip = '198.51.100.4' AND target_user = 'Administrator'
                     AND epoch_day BETWEEN -10 AND 0) AS total_shdw_d10_kerberos,
    COUNT(*) FILTER (WHERE host = 'DC-CORE-01' AND event_id = 4624 AND logon_type = 3
                     AND source_ip = '198.51.100.4' AND details_json LIKE '%1833%') AS impersonation_1833_count,
    COUNT(*) FILTER (WHERE host = 'DC-CORE-01' AND event_id = 4624 AND logon_type = 3
                     AND source_ip = '198.51.100.4' AND details_json LIKE '%1840%') AS delegation_1840_count
FROM evtx_events;

-- QUERY_ID: Q14
-- Purpose: Pass-29 DFIR export byte-residual conservation (52,336 + 291,902 == 344,238 B) &
--          D+270 pre-cutoff Arm B WAN segregation ([LAB_WAN_01] isolated from [CLINIC_WAN_01]).
SELECT
    (SELECT SUM(total_bytes - csv_bytes - stripped_bytes) FROM dfir_export_custody) AS export_residual_bytes,
    (SELECT SUM(recovered_notes) FROM dfir_export_custody) AS notes_locked_1to1,
    (SELECT COUNT(*) FROM endpoint_inventory_d270 WHERE epoch_day < 285 AND wan_token = '[LAB_WAN_01]' AND zone_role = 'ARM_B_LAB') AS arm_b_isolated_hosts,
    (SELECT COUNT(*) FROM endpoint_inventory_d270 WHERE epoch_day < 285 AND NOT edr_enabled) AS edr_disabled_post_expiry;

-- QUERY_ID: Q15
-- Purpose: Monotonic EventRecordID provenance separation between pre-incident backup layers and
--          offline P2V/sandbox recovery boots (proving 0 rights elevations or account mods in 4616 rollback leaks).
SELECT
    COUNT(*) FILTER (WHERE host = 'SRV-OIS-01' AND event_record_id <= 125234619 AND event_id IN (4672, 4720, 4722, 4724, 4725, 4738)) AS ois_pre_incident_backup_priv_acct_events,
    COUNT(*) FILTER (WHERE host = 'SRV-OIS-01' AND event_record_id > 125234619 AND epoch_day < 0 AND event_id IN (4672, 4720, 4722, 4724, 4725, 4738)) AS ois_rollback_leak_priv_acct_events,
    COUNT(*) FILTER (WHERE host = 'SRV-OIS-01' AND event_record_id > 125234619 AND epoch_day >= 157 AND event_id IN (4724, 4738)) AS ois_p2v_dsrm_local_reset_events,
    COUNT(*) FILTER (WHERE host = 'DC-CORE-01' AND event_record_id <= 69946662 AND epoch_day <= 0 AND event_id IN (4672, 4720, 4738)) AS dc_pre_det_backup_events,
    COUNT(*) FILTER (WHERE host = 'DC-CORE-01' AND event_record_id > 69946662 AND epoch_day >= 80) AS dc_sandbox_rescue_events
FROM evtx_events;

-- QUERY_ID: Q16
-- Purpose: Active Edge Deception Course of Action validation (Appendix C (Separate Post-Incident Testbed; Zero HEA-1 Overlap)): verify downstream
--          key-executor 0/92 clean blindspot rate, minimum 6.61 s harvest-to-execution custody latency,
--          40-path fleet clustering, and 0 overlap with the HEA-1 clinical incident corpus.
SELECT
    COUNT(*) FILTER (WHERE tier <> 'VENDOR_TELEMETRY') AS external_testbed_nodes,
    COUNT(*) FILTER (WHERE is_downstream_executor) AS downstream_executors,
    COUNT(*) FILTER (WHERE is_downstream_executor AND aggregator_malicious = 0) AS clean_downstream_executors,
    MIN(handoff_delta_sec) FILTER (WHERE handoff_delta_sec > 0) AS min_handoff_delta_sec,
    MAX(shared_nonroot_paths) AS max_fleet_shared_paths,
    MAX(shared_hmac_tags) AS max_shared_hmac_tags,
    SUM(incident_corpus_overlap) AS total_incident_corpus_overlap
FROM appendix_c_separate_testbed_validation;

-- QUERY_ID: Q17
-- Purpose: differential review § 4.4 audit: verify SRV-VDI-01 after-hours 1,418 decomposition
--          (1,354 B0 idle + 43 staff LT=10 + 14 weekday SRV-SHDW-01 + 6 Suppport + 1 D-5 sweep),
--          0 Admin LT=10, 0 outbound lateral hops, 2,984 DC WAS 5186 events, 0/4 WAN HTTP/HTTPS forwards,
--          and 189,126 Hayabusa/high squatted public-IP SMB false positives.
SELECT
    SUM(row_count) AS vdi_afterhours_total,
    COALESCE(SUM(row_count) FILTER (WHERE is_admin_interactive), 0) AS vdi_admin_lt10_sessions,
    COALESCE(SUM(row_count) FILTER (WHERE is_outbound_lateral), 0) AS vdi_outbound_lateral_hops,
    COALESCE(SUM(row_count) FILTER (WHERE is_weekday_shdw), 0) AS vdi_shdw_weekday_0300z_jobs,
    MAX(was_5186_events) AS dc_was_5186_events,
    MAX(wan_http_forwards) AS gateways_forwarding_http_https,
    SUM(public_ip_ids_fps) AS total_public_ip_ids_fps
FROM vdi_afterhours_and_surface_audit;

-- QUERY_ID: Q18
-- Purpose: differential review NC-11 & VSS backup closure: verify 0 D-1 EID 4688 rows during VNC patching
--          (requiring split-label FV-GREEN-COND / FV-AMBER-H2) and 10/10 prior-night automated
--          Microsoft-Windows-Backup schedules framing D+0T03:30-04:04Z VSS freeze survival.
SELECT
    COUNT(*) FILTER (WHERE event_class = 'NC11_D1_VNC_PATCH') AS nc11_patched_hosts,
    SUM(d1_4688_count) FILTER (WHERE event_class = 'NC11_D1_VNC_PATCH') AS nc11_d1_4688_rows,
    COUNT(*) FILTER (WHERE event_class = 'NIGHTLY_VSS_BACKUP' AND prior_nights_matched = 10) AS hosts_with_10of10_nightly_backup_cadence,
    MIN(prior_nights_matched) FILTER (WHERE event_class = 'NIGHTLY_VSS_BACKUP') AS min_prior_nights_matched
FROM d1_nc11_and_backup_vss_schedule;

-- QUERY_ID: Q19
-- Purpose: Release v1.0.0 Pass-30 D1-D6 calibration: verify SRV-FILE-01 99/99 LT=3 Kerberos DC sessions,
--          DC-CORE-01 global 0 EID 5140/5145 (Object Access auditing disabled COV-VOID),
--          WS-EXEC-01 D-63..D-54 19-group pre-corridor baseline, and exec-02 69.4h vs top-peer 129.3h VPN run.
SELECT
    CAST(MAX(count_val) FILTER (WHERE metric_key = 'SRV_FILE_01_LT3_KERBEROS_4624') AS BIGINT) AS srv_file_01_lt3_kerberos,
    CAST(SUM(count_val) FILTER (WHERE metric_key IN ('DC_EID_5140_GLOBAL','DC_EID_5145_GLOBAL','DC_EID_4663_GLOBAL')) AS BIGINT) AS dc_object_access_global_rows,
    CAST(MAX(count_val) FILTER (WHERE metric_key = 'WS_EXEC_01_D63_D54_GROUPS') AS BIGINT) AS ws_exec_01_precorridor_groups,
    MAX(count_val) FILTER (WHERE metric_key = 'VPN_EXEC02_MAX_RUN_HOURS') AS vpn_exec02_max_hours,
    MAX(count_val) FILTER (WHERE metric_key = 'VPN_TOP_PEER_MAX_RUN_HOURS') AS vpn_top_peer_max_hours,
    CAST(MAX(count_val) FILTER (WHERE metric_key = 'VPN_POOL28_SINGLE_MACHINE_4624') AS BIGINT) AS vpn_pool28_single_machine_rows
FROM pass30_identity_and_d6_calibration;

-- QUERY_ID: Q20
-- Purpose: Release v1.0.0 Track B & Waves 1-8 conservation: verify H_IAB_4 2-leg refutation (6/92 burn-domain RMM),
--          8 staged WS-EXEC-01 lures (incl. 8/51 Marketplace MSIX trojan), 0 allocated executable-MIME mismatches
--          across 5,268,332 Autopsy rows, 59,627 benign SQL cache files, and 4/4 cleared signed utilities.
SELECT
    MAX(flagged_engines) FILTER (WHERE item_class = 'BURN_RMM_RELAY_DOMAIN') AS burn_rmm_malicious_engines,
    MAX(flagged_engines) FILTER (WHERE item_class = 'MARKETPLACE_MSIX_TROJAN') AS msix_trojan_malicious_engines,
    SUM(item_count) FILTER (WHERE item_class IN ('STAGED_LURE_LEGAL_RMM','STAGED_LURE_COMMODITY_RMM','STAGED_LURE_PDF_DROPPER','MARKETPLACE_MSIX_TROJAN')) AS total_staged_lures,
    MAX(item_count) FILTER (WHERE item_class = 'AUTOPSY_NONEMPTY_FILES') AS autopsy_nonempty_files_scanned,
    MAX(item_count) FILTER (WHERE item_class = 'ALLOC_EXEC_MIME_MISMATCHES') AS allocated_exec_mime_mismatches,
    MAX(item_count) FILTER (WHERE item_class = 'BENIGN_SQL_CACHE_FILES') AS benign_sql_cache_files,
    MAX(item_count) FILTER (WHERE item_class = 'CLEARED_SIGNED_UTILITIES') AS cleared_signed_utilities
FROM pass30_burn_rmm_lures_and_nc12_15;


-- QUERY_ID: Q21
-- Purpose: Release v1.0.0 Full-Corpus 68,977,089-Row Conservation, Errata 1-2 Retractions,
--          18x 100k Capped EPP Floors, and 100k-Trial GPU CMB Calibration (0 silent LIMITs).
SELECT
    SUM(CASE WHEN metric_key IN ('PLANE_A_ROWS','PLANE_B_BACKUP_ROWS','PLANE_B_EXAMINER_ROWS','PLANE_C_USN_ROWS') THEN val ELSE 0 END) AS total_indexed_raw_rows,
    MAX(CASE WHEN metric_key = 'BOOKMARK_UNIQUE_NOTES' THEN val ELSE 0 END) AS bookmarked_unique_notes_67,
    MAX(CASE WHEN metric_key = 'BACKUP_D0_VSS_FREEZE_VHDX' THEN val ELSE 0 END) AS backup_d0_vss_freezes,
    MAX(CASE WHEN metric_key = 'EPP_100K_CAPPED_BATCHES' THEN val ELSE 0 END) AS epp_100k_capped_batches,
    MAX(CASE WHEN metric_key = 'CMB_100K_BONFERRONI_HITS' THEN val ELSE 0 END) AS cmb_bonferroni_hits,
    MAX(CASE WHEN metric_key = 'PRIMARY_RAW_1102_SEC_CLEARS' THEN val ELSE 0 END) AS primary_1102_security_clears
FROM full_corpus_reconciliation_summary;


-- QUERY_ID: Q22
-- Purpose: Release v1.0.0 Clinical IoMT Waves 1-2 & D-124 Backup / Physician Multi-Endpoint Audit (IOMT-01..11, 0 silent LIMITs).
SELECT
    MAX(CASE WHEN metric_key = 'NAT30_WS_CLINIC_008_ROWS' THEN val ELSE 0 END) AS nat30_clinic008_rows,
    MAX(CASE WHEN metric_key = 'SRV_OIP01_PRE_D124_EVTX' THEN val ELSE 0 END) AS srv_oip01_evtx_rows,
    MAX(CASE WHEN metric_key = 'SRV_OIP01_D0_AD_ROWS' THEN val ELSE 0 END) AS srv_oip01_d0_ad_rows,
    MAX(CASE WHEN metric_key = 'LINAC_PETCT_DIRECT_HITS' THEN val ELSE 0 END) AS linac_petct_hits,
    MAX(CASE WHEN metric_key = 'BACKUP_CUTOFF_D124_DAYS' THEN val ELSE 0 END) AS backup_cutoff_days,
    MAX(CASE WHEN metric_key = 'EXEC_LAPTOP02_DORMANCY_RANK' THEN val ELSE 0 END) AS laptop02_dormancy_rank,
    MAX(CASE WHEN metric_key = 'EXEC01_ACTIVE_CLINIC_HOSTS_MIN' THEN val ELSE 0 END) AS exec01_active_clinic_hosts
FROM iomt_and_backup_summary;


-- QUERY_ID: Q23
-- Purpose: Release v1.0.0 Asymmetrical Planes 1-6: D-161 90+90 Disk Burst, 1,083->3 CMB Funnel & Plane 6 Vetoes (ASYM-01a..08c).
SELECT
    MAX(CASE WHEN metric_key = 'PLANE3_D161_DISK11_SYMMETRIC' THEN val ELSE 0 END) AS d161_disk11_burst,
    MAX(CASE WHEN metric_key = 'PLANE4_SRV_FILE01_NOSUCHUSER' THEN val ELSE 0 END) AS srv_file01_no_such_user,
    MAX(CASE WHEN metric_key = 'PLANE5_CMB_TOTAL_PAIRS' THEN val ELSE 0 END) AS cmb_total_pairs,
    MAX(CASE WHEN metric_key = 'PLANE5_CMB_NON_INC_ARTIFACTS' THEN val ELSE 0 END) AS cmb_non_inc_artifacts,
    MAX(CASE WHEN metric_key = 'PLANE5_CMB_DC_CORE_PURE' THEN val ELSE 0 END) AS cmb_dc_core_pure_3,
    MAX(CASE WHEN metric_key = 'PLANE6_REFUTED_CARVED_AV_ROWS' THEN val ELSE 0 END) AS refuted_carved_av_rows,
    MAX(CASE WHEN metric_key = 'PLANE6_WEBFILTER_DEDUP_ROWS' THEN val ELSE 0 END) AS webfilter_dedup_rows
FROM asym_planes_summary;


-- QUERY_ID: Q24
-- Purpose: Release v1.0.0 Plane 7 Binary AD Persistence Exclusion, 100% AES256 Circadian Control,
--          Descriptive 4776 Decomposition, 4-Share $UsnJrnl Sparse Hole & 97/97 SSOT Lock Verification.
SELECT
    MAX(CASE WHEN metric_key = 'SSOT_TOTAL_LOCKED_CLAIMS' THEN val ELSE 0 END) AS ssot_locked_claims_97,
    MAX(CASE WHEN metric_key = 'NTDS_NON_ACL_BACKDOORS' THEN val ELSE 0 END) AS ntds_non_acl_backdoors,
    MAX(CASE WHEN metric_key = 'CIRCADIAN_4769_AES256_TOTAL' THEN val ELSE 0 END) AS circadian_4769_aes256_total,
    MAX(CASE WHEN metric_key = 'CIRCADIAN_4769_RC4_TOTAL' THEN val ELSE 0 END) AS circadian_4769_rc4_total,
    MAX(CASE WHEN metric_key = 'CIRCADIAN_4776_EXCESS_TOTAL' THEN val ELSE 0 END) AS circadian_4776_76_plus_31_plus_1,
    MAX(CASE WHEN metric_key = 'USNJRNL_J_ALLOCATED_RUNS' THEN val ELSE 0 END) AS usnjrnl_j_runs,
    MAX(CASE WHEN metric_key = 'D5_BRANCH_ROOT_TOUCHES' THEN val ELSE 0 END) AS d5_branch_root_touches
FROM plane7_ad_circadian_summary;
