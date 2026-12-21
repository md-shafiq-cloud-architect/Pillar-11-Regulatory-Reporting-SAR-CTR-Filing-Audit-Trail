![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-02-FinCEN-CTR-Electronic-Filing-Governance

**Source:** `Note 57` | **Linked Notes:** `[1, 2, 3, 4, 5, 6]`

## Architect X-Ray & Control Manual

### `code_01_ctr_10k_threshold_offset_exchange_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 4, 5]`
- **X-Ray:** Enforces >$10,000 cash threshold (31 CFR 1010.311), blocks cash-in/out offsetting, and adds currency exchange to both sides.
- **Trade-offs & Q&A:** Trade-off: Dual-side FX rule triggers more filings. Q1: Offset cash-in/out? Never. Q2: FX added to both sides? Yes.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_ctr_threshold_flag() | Stop: cleanup_resources()

### `code_02_ctr_15day_deadline_5yr_retention_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 4]`
- **X-Ray:** Enforces 15-calendar-day CTR filing SLA, 60-day FinCEN-directed backfiling window, and 5-year evidence retention.
- **Trade-offs & Q&A:** Trade-off: Strict 15-day clock needs automated intake. Q1: Backfiling SLA? 60 days. Q2: Retention period? 5 years.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: provision_ctr_retention_bucket() | Stop: cleanup_resources()

### `code_03_ctr_whole_dollar_roundup_totals_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [2, 4, 5]`
- **X-Ray:** Rounds fractional amounts up to the next whole dollar and reconciles Item 25 (25a-z) and Item 27 (27a-z) totals.
- **Trade-offs & Q&A:** Trade-off: Cent-level sums diverge from raw ledger. Q1: $15,265.25 rounds to? $15,266. Q2: Both totals zero? Blocked (C312*).
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_math_guard_flag() | Stop: cleanup_resources()

### `code_04_ctr_15_prohibited_words_sanitization_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [2, 3, 5]`
- **X-Ray:** Blocks all 15 General Instruction 15 prohibited words and phrases including UNKNOWN, NONE, KNOWN CUSTOMER, and SIGNATURE CARD.
- **Trade-offs & Q&A:** Trade-off: Rejects legacy teller shorthand. Q1: UNKNOWN allowed in text? Prohibited. Q2: Signature card on file? Blocked.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_ctr_sanitizer_flag() | Stop: cleanup_resources()

### `code_05_ctr_casino_1m_threshold_form8300_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [4]`
- **X-Ray:** Routes gaming cash >$10k at casinos with >$1M annual GGR to FinCEN CTR (112) and non-gaming hotel cash to Form 8300.
- **Trade-offs & Q&A:** Trade-off: Requires revenue-unit tagging at POS. Q1: Casino <=$1M GGR? Form 8300. Q2: Hotel cash >$10k? Form 8300.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_casino_routing_flag() | Stop: cleanup_resources()

### `code_06_ctr_armored_car_fin2013_r001_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 4, 5, 6]`
- **X-Ray:** Applies FIN-2013-R001 routing customer-contracted armored cars to Item 2d and bank-contracted runs to Item 24a without driver ID.
- **Trade-offs & Q&A:** Trade-off: Contract metadata required per shipment. Q1: Driver ID required? No. Q2: Customer contract item? Item 2d.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_acs_policy_flag() | Stop: cleanup_resources()

### `code_07_ctr_sole_proprietorship_fin2020_r001_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [5, 6]`
- **X-Ray:** Enforces FIN-2020-R001 requiring sole proprietor personal details in Part I, DBA in Item 8, and separate Part I per DBA.
- **Trade-offs & Q&A:** Trade-off: Multi-DBA owners generate multiple Part I blocks. Q1: Replaced ruling? FIN-2008-R001. Q2: Multiple DBAs? Separate Part I.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_sole_prop_flag() | Stop: cleanup_resources()

### `code_08_ctr_part1_naics_occupation_tin_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 3, 4, 5]`
- **X-Ray:** Blocks vague occupations (businessman, merchant), enforces 6-digit NAICS, and blocks dummy TINs (C413*/C414*) up to 25 chars.
- **Trade-offs & Q&A:** Trade-off: Teller free-text needs validation. Q1: Self-employed allowed? Prohibited. Q2: Max foreign TIN length? 25 chars.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_part1_tin_flag() | Stop: cleanup_resources()

### `code_09_ctr_part1_dob_1900_floor_id_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [3, 4, 5, 6]`
- **X-Ray:** Enforces MMDDCCYY DOB with >=1900 floor (Error C418), blank DOB when Unknown checked, and max-24 char Item 20 ID (C422*).
- **Trade-offs & Q&A:** Trade-off: Pre-1900 dates fail schema checks. Q1: Unknown day/month? Use 00. Q2: Max ID length? 24 characters.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_dob_id_flag() | Stop: cleanup_resources()

### `code_10_ctr_part1_individual_cash_cap_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 2, 3, 6]`
- **X-Ray:** Caps Part I person records at 999 per CTR and ensures Item 21/22 individual amounts never exceed Part II totals.
- **Trade-offs & Q&A:** Trade-off: Multi-conductor splits need exact math. Q1: Max persons per CTR? 999. Q2: Item 21 > Item 25? Blocked.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_person_cap_flag() | Stop: cleanup_resources()

### `code_11_ctr_foreign_currency_unconverted_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 2, 3, 6]`
- **X-Ray:** Enforces native unconverted foreign currency whole units, non-US ISO country codes, and max-99 3B/3C records.
- **Trade-offs & Q&A:** Trade-off: Blocks pre-converted USD values in 3B/3C. Q1: Convert Euros to USD in Item 26? Prohibited. Q2: Max FX records? 99.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_fx_guard_flag() | Stop: cleanup_resources()

### `code_12_ctr_account_40digit_99limit_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [2, 3]`
- **X-Ray:** Validates 1-to-40 character account numbers and enforces max 99 cash-in (4B) and 99 cash-out (4C) records per person.
- **Trade-offs & Q&A:** Trade-off: Over-99 accounts need summary aggregation. Q1: Max account length? 40 chars. Q2: Max 4B records? 99.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_account_cap_flag() | Stop: cleanup_resources()

### `code_13_ctr_part3_regulator_irs_default_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 2, 4, 6]`
- **X-Ray:** Defaults Item 29 Primary Federal Regulator to IRS ('D') when none applies, caps branches at 999, and checks 9-digit EIN.
- **Trade-offs & Q&A:** Trade-off: Missing EIN halts branch intake. Q1: Default regulator? IRS (D). Q2: Max branches? 999.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_part3_branch_flag() | Stop: cleanup_resources()

### `code_14_ctr_hierarchy_summary_9a_9b_9z_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 2, 3, 4]`
- **X-Ray:** Reconciles exact 1A, 2A, 2B, 3A, 4A, 4B, 4C, and 9Z record counts to prevent Fatal Errors F02-F09, F11, and F18.
- **Trade-offs & Q&A:** Trade-off: Single count drift rejects whole batch. Q1: Missing 9Z trailer? Fatal Error F18. Q2: Count mismatch? F02-F09.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_hierarchy_guard_flag() | Stop: cleanup_resources()

### `code_15_ctr_ack_error_correction_30day_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [3, 4]`
- **X-Ray:** Triages Fatal, E01/E02, and Primary (*) errors, enforcing 30-day amendment with FilingTypeCode 'B' and 14-digit BSA ID.
- **Trade-offs & Q&A:** Trade-off: Secondary-only errors skip resubmission. Q1: Fatal file resubmit type? Initial (A). Q2: Primary (*) SLA? 30 days.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: provision_ack_triage_queue() | Stop: cleanup_resources()

### `code_16_ctr_sdtm_naming_fin2026_r002_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 6]`
- **X-Ray:** Enforces CTRXST.YYYYMMDDhhmmss.ORGNAME.xml SDTM naming, blocks retired BCTRST prefix, and checks FIN-2026-R002 relief.
- **Trade-offs & Q&A:** Trade-off: Legacy flat-file names fail immediately. Q1: New SDTM prefix? CTRXST. Q2: FIN-2026-R002 relief end? Dec 30, 2026.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_sdtm_naming_flag() | Stop: cleanup_resources()

### `code_17_ctr_tcc_production_no_test_code_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 2, 3]`
- **X-Ray:** Validates 8-character production Transmitter Control Code (TCC) starting with 'P' and blocks test codes (Fatal Error F88).
- **Trade-offs & Q&A:** Trade-off: Sandbox TCCs rejected in prod. Q1: Test TCC in prod? Fatal Error F88. Q2: TCC length? 8 characters.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: deploy_tcc_guard_flag() | Stop: cleanup_resources()

### `code_18_ctr_xml_schema_v18_efiling_batch_guard.py`
- **Linked Notes:** `Subject-02 (Note 57) -> Notes [1, 2, 6]`
- **X-Ray:** Enforces FinCEN CTR XML Schema 2.0 (v1.8) EFilingBatchXML with FormTypeCode='CTRX' and blocks retired 1,050-byte flat files.
- **Trade-offs & Q&A:** Trade-off: Legacy mainframe flat files require XML transform. Q1: 1050-byte ASCII allowed? Retired. Q2: FormTypeCode? CTRX.
- **Controls:** Env: EXPECTED_ACCOUNT_ID | Run: provision_ctrx_staging_bucket() | Stop: cleanup_resources()
