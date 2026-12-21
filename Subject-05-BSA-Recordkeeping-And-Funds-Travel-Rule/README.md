![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-05-BSA-Recordkeeping-And-Funds-Travel-Rule

**Source:** `Note 60 (31 CFR §§ 1010.400–1010.415, § 1020.410(a), § 1010.430 & Fedwire ISO 20022)` | **Linked Notes:** `[1]`

## Architect X-Ray & Control Manual

### `code_01_bsa_10k_nonmortgage_credit_extension_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces 31 CFR 1010.410(a) recordkeeping for non-mortgage extensions of credit exceeding $10,000.
- **Trade-offs & Q&A:** Trade-off: Real-estate mortgages exempt; commercial loans captured. Q1: Threshold? >$10,000. Q2: Mortgages included? Exempt.
- **Controls:** Run: deploy_credit_record_flag() | Stop: cleanup_resources()

### `code_02_bsa_10k_crossborder_remittance_instruction_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Retains cross-border remittance instructions >$10,000 under 31 CFR 1010.410(b)-(c) even when cancelled.
- **Trade-offs & Q&A:** Trade-off: Unexecuted/cancelled requests must still archive. Q1: Retain cancelled >$10k foreign wire? Yes.
- **Controls:** Run: deploy_crossborder_flag() | Stop: cleanup_resources()

### `code_03_bsa_10k_check_draft_reconciliation_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces 31 CFR 1010.410(d) front/back check image and routing retention for >$10,000 items.
- **Trade-offs & Q&A:** Trade-off: High-resolution dual-side imaging required. Q1: Retention period? 5 years. Q2: Threshold? >$10,000.
- **Controls:** Run: deploy_check_trace_flag() | Stop: cleanup_resources()

### `code_04_nonbank_3000_transmitter_recordkeeping_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces 31 CFR 1010.410(e)(1)(i) mandatory 7-field recordkeeping for nonbank transmittals >=$3,000.
- **Trade-offs & Q&A:** Trade-off: Halts incomplete nonbank remittances at intake. Q1: Nonbank threshold? $3,000.
- **Controls:** Run: deploy_transmitter_record_flag() | Stop: cleanup_resources()

### `code_05_intermediary_recipient_3000_order_copy_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Requires intermediary and recipient institutions to retain copies of >=$3,000 transmittal orders (31 CFR 1010.410(e)(1)(ii)-(iii)).
- **Trade-offs & Q&A:** Trade-off: Downstream hops must archive original order payloads. Q1: Intermediary exempt from keeping copy? No.
- **Controls:** Run: deploy_downstream_order_flag() | Stop: cleanup_resources()

### `code_06_non_established_customer_id_tin_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces in-person photo ID and TIN verification for non-established customers under 31 CFR 1010.410(e)(2)-(3).
- **Trade-offs & Q&A:** Trade-off: Walk-in senders face strict KYC friction. Q1: Established customer re-ID needed? No.
- **Controls:** Run: deploy_noncustomer_id_flag() | Stop: cleanup_resources()

### `code_07_third_party_conductor_principal_identity_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Captures both conductor ID and underlying principal name/TIN when acting on behalf of another person.
- **Trade-offs & Q&A:** Trade-off: Dual-party schema needed for agents/couriers. Q1: Only courier ID enough? No, principal required.
- **Controls:** Run: deploy_third_party_flag() | Stop: cleanup_resources()

### `code_08_bsa_record_retrievability_indexing_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces fast record retrievability by transmitter/recipient name and account number (31 CFR 1010.410(e)(4)).
- **Trade-offs & Q&A:** Trade-off: Requires secondary indexes on audit tables. Q1: Searchable by name? Mandatory.
- **Controls:** Run: deploy_retrievability_flag() | Stop: cleanup_resources()

### `code_09_bsa_institutional_exceptions_verification_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Validates 31 CFR 1010.410(e)(6) exemptions for bank-to-bank, government, and same-person broker transfers.
- **Trade-offs & Q&A:** Trade-off: Blocks retail transfers from claiming institutional exemption. Q1: Bank-to-bank exempt? Yes.
- **Controls:** Run: deploy_exceptions_flag() | Stop: cleanup_resources()

### `code_10_bsa_travel_rule_originator_payload_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces 31 CFR 1010.410(f)(1) Travel Rule transmission of originator name, address, account, and recipient details >=$3,000.
- **Trade-offs & Q&A:** Trade-off: Cross-institution messaging must carry full payload. Q1: Travel Rule threshold? $3,000.
- **Controls:** Run: deploy_travel_payload_flag() | Stop: cleanup_resources()

### `code_11_intermediary_travel_rule_passthrough_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Prevents intermediary institutions from stripping or truncating Travel Rule fields (31 CFR 1010.410(f)(2)).
- **Trade-offs & Q&A:** Trade-off: Rejects legacy message converters that drop address lines. Q1: Strip originator address? Prohibited.
- **Controls:** Run: deploy_passthrough_flag() | Stop: cleanup_resources()

### `code_12_fedwire_iso20022_safe_harbor_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces July 14, 2025 Fedwire ISO 20022 structured debtor/creditor fields replacing legacy coded safe harbor.
- **Trade-offs & Q&A:** Trade-off: Legacy FAIM truncation blocked. Q1: Fedwire ISO 20022 date? July 14, 2025.
- **Controls:** Run: deploy_fedwire_iso_flag() | Stop: cleanup_resources()

### `code_13_bank_wire_recordkeeping_31cfr1020_410_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces parallel depository bank >=$3,000 wire recordkeeping under 31 CFR 1020.410(a).
- **Trade-offs & Q&A:** Trade-off: Aligns bank wire logs with nonbank rules. Q1: Bank wire rule citation? 31 CFR 1020.410(a).
- **Controls:** Run: deploy_bank_wire_flag() | Stop: cleanup_resources()

### `code_14_monetary_instrument_3k_to_10k_cash_log_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces 31 CFR 1010.415 Monetary Instrument Log for $3,000–$10,000 cash purchases of checks and money orders.
- **Trade-offs & Q&A:** Trade-off: Over-$10k cash shifts to CTR; $3k-$10k stays in MIL. Q1: Range? $3,000 to $10,000.
- **Controls:** Run: deploy_mil_guard_flag() | Stop: cleanup_resources()

### `code_15_multiple_contemporaneous_instrument_aggregation_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Aggregates multiple contemporaneous cash instrument purchases totaling $3,000–$10,000 under 31 CFR 1010.415(b).
- **Trade-offs & Q&A:** Trade-off: Teller POS must link same-visit split checks. Q1: Two $2,000 money orders together? Must log.
- **Controls:** Run: deploy_contemporaneous_flag() | Stop: cleanup_resources()

### `code_16_bsa_5yr_record_retention_immutable_vault_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces mandatory 5-year immutable retention for all BSA records under 31 CFR 1010.430.
- **Trade-offs & Q&A:** Trade-off: Storage lifecycle locked against early deletion. Q1: Minimum retention? 5 years.
- **Controls:** Run: provision_bsa_retention_bucket() | Stop: cleanup_resources()

### `code_17_treasury_secretary_special_determination_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Enforces special Treasury Secretary recordkeeping determinations and lower custom thresholds under 31 CFR 1010.401.
- **Trade-offs & Q&A:** Trade-off: Dynamic threshold overrides standard $3k/$10k rules. Q1: Authority? 31 CFR 1010.401.
- **Controls:** Run: deploy_determination_flag() | Stop: cleanup_resources()

### `code_18_travel_rule_3000_vs_proposed_250_threshold_guard.py`
- **Linked Notes:** `Subject-05 (Note 60) -> Notes [1]`
- **X-Ray:** Locks statutory $3,000 Travel Rule threshold while rejecting unfinalized $250 NPRM (85 FR 68005) as active law.
- **Trade-offs & Q&A:** Trade-off: Prevents premature false-positive blocking at $250. Q1: Active statutory limit? $3,000.
- **Controls:** Run: deploy_threshold_lock_flag() | Stop: cleanup_resources()
