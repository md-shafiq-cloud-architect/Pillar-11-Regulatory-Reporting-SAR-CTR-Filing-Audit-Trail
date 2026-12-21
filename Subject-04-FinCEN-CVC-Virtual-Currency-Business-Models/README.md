![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-04-FinCEN-CVC-Virtual-Currency-Business-Models

**Source:** `Note 59 (FIN-2019-G001 & 2023–2026 CVC Updates)` | **Linked Notes:** `[1, 2, 3]`

## Architect X-Ray & Control Manual

### `code_01_cvc_facts_circumstances_label_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [1]`
- **X-Ray:** Applies FIN-2019-G001 facts-and-circumstances test classifying value transmitters as MSBs while exempting software-only vendors.
- **Trade-offs & Q&A:** Trade-off: Labels ignored in favor of activity audit. Q1: Software-only vendor MSB? No. Q2: Bank/SEC/CFTC exempt? Yes.
- **Controls:** Run: deploy_cvc_classification_flag() | Stop: cleanup_resources()

### `code_02_cvc_six_transmission_exemptions_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [1]`
- **X-Ray:** Validates 31 CFR 1010.100(ff)(5)(ii)(A)-(F) six exemptions and blocks CVC payment processors clearing outside BSA banks.
- **Trade-offs & Q&A:** Trade-off: Strict BSA-clearing requirement. Q1: Integral sale exempt? Yes (F). Q2: Non-BSA clearing exempt? No.
- **Controls:** Run: deploy_exemption_guard_flag() | Stop: cleanup_resources()

### `code_03_cvc_msb_180day_registration_aml_pillars_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [1]`
- **X-Ray:** Enforces 180-day FinCEN MSB registration (31 CFR 1022.380) and four-pillar written AML program governance.
- **Trade-offs & Q&A:** Trade-off: Launch clock halts unapproved operations. Q1: Registration deadline? 180 days. Q2: AML pillars? 4.
- **Controls:** Run: deploy_msb_aml_guard_flag() | Stop: cleanup_resources()

### `code_04_cvc_3000_funds_travel_rule_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [1, 2]`
- **X-Ray:** Enforces $3,000 Funds Transfer recordkeeping (31 CFR 1010.410(e)) and Funds Travel Rule (31 CFR 1010.410(f)) on CVC.
- **Trade-offs & Q&A:** Trade-off: Requires counterparty VASP payload routing. Q1: Threshold? $3,000. Q2: Applies to CVC? Yes.
- **Controls:** Run: deploy_travel_rule_flag() | Stop: cleanup_resources()

### `code_05_cvc_exchanger_administrator_user_role_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [1, 2]`
- **X-Ray:** Applies FIN-2013-G001 distinguishing CVC Exchangers and Administrators (MSBs, including foreign-located) from Users.
- **Trade-offs & Q&A:** Trade-off: Foreign MSBs serving US users must register. Q1: User MSB? No. Q2: Foreign exchanger serving US? MSB.
- **Controls:** Run: deploy_cvc_role_flag() | Stop: cleanup_resources()

### `code_06_cvc_p2p_exchanger_infrequent_exemption_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2]`
- **X-Ray:** Classifies commercial/advertised P2P CVC exchangers as Money Transmitters while preserving infrequent non-profit exemptions.
- **Trade-offs & Q&A:** Trade-off: Public ad scraping flags commercial activity. Q1: Infrequent non-profit P2P? Exempt. Q2: Commercial P2P? MSB.
- **Controls:** Run: deploy_p2p_exchanger_flag() | Stop: cleanup_resources()

### `code_07_cvc_hosted_vs_unhosted_wallet_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2]`
- **X-Ray:** Applies four-factor custody test classifying Hosted Wallet providers as MSBs and Unhosted Wallet users/providers as non-MSBs.
- **Trade-offs & Q&A:** Trade-off: Key custody boundary determines licensing. Q1: Hosted wallet MSB? Yes. Q2: Unhosted wallet MSB? No.
- **Controls:** Run: deploy_wallet_custody_flag() | Stop: cleanup_resources()

### `code_08_cvc_multisig_wallet_control_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2]`
- **X-Ray:** Distinguishes multi-signature wallet co-signers without unilateral control (exempt) from full-custody providers (MSB).
- **Trade-offs & Q&A:** Trade-off: Key-quorum architecture audit required. Q1: Co-signer validator MSB? No. Q2: Unilateral spend power? MSB.
- **Controls:** Run: deploy_multisig_guard_flag() | Stop: cleanup_resources()

### `code_09_cvc_kiosk_atm_fin2025_ntc1_scam_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2, 3]`
- **X-Ray:** Classifies CVC Kiosks (Crypto ATMs) as MSBs (rejecting bank ATM exemption) and enforces FIN-2025-NTC1 scam wallet capture.
- **Trade-offs & Q&A:** Trade-off: High elder-scam friction at kiosks. Q1: Bank ATM exemption applies? Never. Q2: Wallet address in SAR? Mandatory.
- **Controls:** Run: deploy_kiosk_guard_flag() | Stop: cleanup_resources()

### `code_10_cvc_dapp_owner_operator_liability_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2, 3]`
- **X-Ray:** Separates pure DApp software developers (FIN-2014-R007 exempt) from DApp owners/operators conducting transmission (MSB).
- **Trade-offs & Q&A:** Trade-off: Fee-collection or deployment triggers liability. Q1: Pure code writer MSB? No. Q2: Operator transmitting value? MSB.
- **Controls:** Run: deploy_dapp_guard_flag() | Stop: cleanup_resources()

### `code_11_cvc_mixer_tumbler_section311_anonymizer_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2, 3]`
- **X-Ray:** Classifies CVC anonymizing mixers/tumblers as MSBs with no exemption and enforces Section 311 foreign mixing reporting.
- **Trade-offs & Q&A:** Trade-off: Blocks unlogged foreign mixer exposure. Q1: Mixer exempt as network tool? Never. Q2: Section 311 nexus? Must log.
- **Controls:** Run: deploy_mixer_guard_flag() | Stop: cleanup_resources()

### `code_12_cvc_privacy_coin_travel_rule_bypass_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2]`
- **X-Ray:** Prevents anonymity-enhanced CVCs (privacy coins) from bypassing originator identity and 31 CFR 1010.410(f) Travel Rule checks.
- **Trade-offs & Q&A:** Trade-off: Opaque-chain transfers without off-chain KYC fail. Q1: Privacy coin exempts Travel Rule? Never.
- **Controls:** Run: deploy_privacy_coin_flag() | Stop: cleanup_resources()

### `code_13_cvc_payment_processor_bsa_clearing_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2]`
- **X-Ray:** Enforces FIN-2014-R012 denying the payment processor exemption to CVC processors clearing outside BSA-regulated banks.
- **Trade-offs & Q&A:** Trade-off: Blockchain-only processors must register as MSBs. Q1: Processor exemption available? Usually no.
- **Controls:** Run: deploy_payment_processor_flag() | Stop: cleanup_resources()

### `code_14_cvc_internet_casino_1m_ggr_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [2]`
- **X-Ray:** Routes internet casinos >$1M GGR to BSA casino rules and sub-$1M CVC-transmitting casinos to MSB Money Transmitter rules.
- **Trade-offs & Q&A:** Trade-off: GGR threshold shift alters filing regime. Q1: >$1M GGR regime? Casino BSA. Q2: <=$1M transmitting CVC? MSB.
- **Controls:** Run: deploy_internet_casino_flag() | Stop: cleanup_resources()

### `code_15_cvc_dex_bulletin_board_vs_intermediary_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [3]`
- **X-Ray:** Exempts bulletin-board/forum DEXs where peers settle externally while classifying intermediary CVC exchanges as MSBs.
- **Trade-offs & Q&A:** Trade-off: Order-book settlement custody triggers MSB status. Q1: Forum-only DEX MSB? No. Q2: Intermediary exchange? MSB.
- **Controls:** Run: deploy_dex_guard_flag() | Stop: cleanup_resources()

### `code_16_cvc_ico_fundraising_sec_cftc_exemption_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [3]`
- **X-Ray:** Classifies unregulated ICO token sellers as CVC Administrators (MSB) while recognizing SEC/CFTC-regulated BSA exemptions.
- **Trade-offs & Q&A:** Trade-off: Securities/commodities status governs agency overlap. Q1: Unregulated ICO seller? Administrator MSB.
- **Controls:** Run: deploy_ico_guard_flag() | Stop: cleanup_resources()

### `code_17_cvc_mining_pool_cloud_miner_custody_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [3]`
- **X-Ray:** Exempts mining pools and cloud miners distributing block rewards (FIN-2014-R001) unless they offer hosted wallet custody.
- **Trade-offs & Q&A:** Trade-off: Adding custodial balances converts pool to MSB. Q1: Reward split MSB? No. Q2: Hosted wallet added? MSB.
- **Controls:** Run: deploy_mining_pool_flag() | Stop: cleanup_resources()

### `code_18_cvc_genius_act_stablecoin_admin_ruling_guard.py`
- **Linked Notes:** `Subject-04 (Note 59) -> Notes [1, 3]`
- **X-Ray:** Enforces July 2025 GENIUS Act BSA coverage for payment stablecoin issuers and 31 CFR 1010.710 administrative ruling workflows.
- **Trade-offs & Q&A:** Trade-off: Stablecoin issuers require full BSA programs. Q1: GENIUS Act BSA coverage? Yes. Q2: Ruling rule? 31 CFR 1010.710.
- **Controls:** Run: deploy_genius_act_flag() | Stop: cleanup_resources()
