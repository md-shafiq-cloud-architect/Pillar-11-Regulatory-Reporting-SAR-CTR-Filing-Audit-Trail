# Pillar-11-Regulatory-Reporting-SAR-CTR-Filing-Audit-Trail — Master Index

| Subject | Code File | Linked Notes | Summary |
|---|---|---|---|
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_01_sar_safe_harbor_anti_tipping_guard.py` | `Note 56 -> [1]` | Enforces 31 U.S.C. 5318(g)(2) confidentiality, 31 U.S.C. 5318(g)(3) Safe Harbor, and FIN-2010-G006 affiliate rules. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_02_sar_filing_deadline_hotline_guard.py` | `Note 56 -> [1]` | Enforces 30-day filing SLA (60-day max if suspect unknown) and escalates terrorist financing to 1-866-556-3974. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_03_sar_monetary_threshold_insider_guard.py` | `Note 56 -> [1, 2]` | Enforces $5k standard, $2k MSB, $25k unknown thresholds, $0 insider abuse rule, and blocks Joint SARs with insiders. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_04_dual_ctr_sar_structuring_guard.py` | `Note 56 -> [1]` | Requires dual CTR + SAR for suspicious cash over $10k and applies Oct 2025 FAQ rules for near-$10k structuring. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_05_continuing_activity_day150_guard.py` | `Note 56 -> [1, 2]` | Applies Oct 2025 SAR FAQs replacing mandatory 90-day reviews with risk-based checks, optional Day-150 limit, and Item 28 validation. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_13_part3_institution_regulator_cik_ban_guard.py` | `Note 56 -> [3]` | Validates Part III regulator selection (FRB, FDIC, OCC, SEC, etc.) and blocks prohibited SEC CIK numbers in Item 51. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_14_part3_loss_cap_99branches_agent_guard.py` | `Note 56 -> [3]` | Caps Item 63 institution loss at Item 26 total amount, limits Part III to 99 branches, and flags independent agents. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_15_part4_filer_law_enforcement_contact_guard.py` | `Note 56 -> [3]` | Validates Part IV filing institution fields (Items 71-91) and enforces law enforcement agency and date (Items 92-95). |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_16_part5_narrative_disclaimer_coverup_guard.py` | `Note 56 -> [3]` | Enforces complete English Part V narratives, blocks legal disclaimers or internal detection rules, and requires passport info. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_17_part5_oct2026_advisory_keyterms_guard.py` | `Note 56 -> [3]` | Enforces Oct 2026 FinCEN Advisory Key Terms verbatim in narrative, blocks deprecated terms, and checks 14-digit Prior BSA ID. |
| `Subject-01-FinCEN-SAR-Electronic-Filing-Governance` | `code_18_xml_schema_v17_efiling_batch_guard.py` | `Note 56 -> [3]` | Validates XML Schema 2.0 (v1.7, April 2026) root EFilingBatchXML (FormTypeCode='SARX'), char hygiene, and 60MB batch limit. |
