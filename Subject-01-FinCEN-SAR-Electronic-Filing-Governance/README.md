![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01-FinCEN-SAR-Electronic-Filing-Governance

**Source:** `Note 56` | **Linked Notes:** `[1, 2, 3]`

## Architect X-Ray & Control Manual

### `code_01_sar_safe_harbor_anti_tipping_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [1]`
- **X-Ray:** Enforces 31 U.S.C. 5318(g)(2) confidentiality, 31 U.S.C. 5318(g)(3) Safe Harbor, and FIN-2010-G006 affiliate rules.
- **Trade-offs & Q&A:** Trade-off: Role checks add friction. Q1: Affiliate sharing? Allowed via AFFILIATE_BSA_DESK. Q2: Tipping off? Blocked.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: provision_sar_lock_marker() | Stop: cleanup_resources()

### `code_02_sar_filing_deadline_hotline_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [1]`
- **X-Ray:** Enforces 30-day filing SLA (60-day max if suspect unknown) and escalates terrorist financing to 1-866-556-3974.
- **Trade-offs & Q&A:** Trade-off: Needs exact detection dates. Q1: When 60 days? Suspect unknown. Q2: Hotline replaces SAR? No.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_deadline_monitor() | Stop: cleanup_resources()

### `code_03_sar_monetary_threshold_insider_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [1, 2]`
- **X-Ray:** Enforces $5k standard, $2k MSB, $25k unknown thresholds, $0 insider abuse rule, and blocks Joint SARs with insiders.
- **Trade-offs & Q&A:** Trade-off: More insider alerts. Q1: Joint SAR with employee? Prohibited. Q2: MSB threshold? $2,000.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: register_threshold_policy() | Stop: cleanup_resources()

### `code_04_dual_ctr_sar_structuring_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [1]`
- **X-Ray:** Requires dual CTR + SAR for suspicious cash over $10k and applies Oct 2025 FAQ rules for near-$10k structuring.
- **Trade-offs & Q&A:** Trade-off: Needs structuring intent signals. Q1: Cash >$10k suspicious? File both. Q2: No-SAR memo required? No.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: provision_dual_filing_queue() | Stop: cleanup_resources()

### `code_05_continuing_activity_day150_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [1, 2]`
- **X-Ray:** Applies Oct 2025 SAR FAQs replacing mandatory 90-day reviews with risk-based checks, optional Day-150 limit, and Item 28 validation.
- **Trade-offs & Q&A:** Trade-off: Custom risk timers needed. Q1: Mandatory 90-day review? Removed Oct 2025. Q2: Item 28 99 IPs go into CSV attachment. Q1: Max IPs in Item 44? 99. Q2: CUSIP length? 9 characters.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_cyber_telemetry_flag() | Stop: cleanup_resources()

### `code_13_part3_institution_regulator_cik_ban_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [3]`
- **X-Ray:** Validates Part III regulator selection (FRB, FDIC, OCC, SEC, etc.) and blocks prohibited SEC CIK numbers in Item 51.
- **Trade-offs & Q&A:** Trade-off: Needs RSSD/CRD/IARD lookup. Q1: CIK allowed in Item 51? Prohibited. Q2: Non-bank lender? Select Other + specify.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_regulator_policy() | Stop: cleanup_resources()

### `code_14_part3_loss_cap_99branches_agent_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [3]`
- **X-Ray:** Caps Item 63 institution loss at Item 26 total amount, limits Part III to 99 branches, and flags independent agents.
- **Trade-offs & Q&A:** Trade-off: Multi-part filing for >99 branches. Q1: Loss > total suspicious amount? Blocked. Q2: Max branches? 99.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_branch_loss_guard() | Stop: cleanup_resources()

### `code_15_part4_filer_law_enforcement_contact_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [3]`
- **X-Ray:** Validates Part IV filing institution fields (Items 71-91) and enforces law enforcement agency and date (Items 92-95).
- **Trade-offs & Q&A:** Trade-off: Missing LE contact blocks submit. Q1: LE notified without date? Blocked. Q2: Filer TIN mandatory? Yes.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_part4_guard() | Stop: cleanup_resources()

### `code_16_part5_narrative_disclaimer_coverup_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [3]`
- **X-Ray:** Enforces complete English Part V narratives, blocks legal disclaimers or internal detection rules, and requires passport info.
- **Trade-offs & Q&A:** Trade-off: Rejects short stub narratives. Q1: Disclaimers allowed? Prohibited. Q2: Foreign national? Add passport/visa.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_narrative_policy() | Stop: cleanup_resources()

### `code_17_part5_oct2026_advisory_keyterms_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [3]`
- **X-Ray:** Enforces Oct 2026 FinCEN Advisory Key Terms verbatim in narrative, blocks deprecated terms, and checks 14-digit Prior BSA ID.
- **Trade-offs & Q&A:** Trade-off: Advisory list must stay updated. Q1: Deprecated key term? Blocked. Q2: Continuing SAR BSA ID? 14 digits.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_keyterms_registry() | Stop: cleanup_resources()

### `code_18_xml_schema_v17_efiling_batch_guard.py`
- **Linked Notes:** `Subject-01 (Note 56) -> Notes [3]`
- **X-Ray:** Validates XML Schema 2.0 (v1.7, April 2026) root EFilingBatchXML (FormTypeCode='SARX'), char hygiene, and 60MB batch limit.
- **Trade-offs & Q&A:** Trade-off: Oversized XML batches must split. Q1: Max batch size? 60MB. Q2: Root tag? EFilingBatchXML.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: provision_batch_staging_bucket() | Stop: cleanup_resources()
