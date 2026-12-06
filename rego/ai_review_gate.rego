package ai.review_gate

import rego.v1

deny contains msg if {
	not input.submissions
	msg := "SCHEMA-ERR: Missing top-level 'submissions' array in intake queue."
}

deny contains msg if {
	count(input.submissions) == 0
	msg := "SCHEMA-ERR: 'submissions' array in intake queue is empty."
}

# PS-23-001-NT-016: Pre-procurement GTA review required prior to pilot/production gate
deny contains msg if {
	some req in input.submissions
	req.requested_stage in {"pilot", "production"}
	not req.pre_procurement_gta_review_completed
	msg := sprintf("%s [PS-23-001-NT-016]: Blocked from %s — missing pre-procurement GTA review.", [req.intake_id, req.requested_stage])
}

# SS-25-001-CTL-044: STARR registration required prior to pilot/production gate
deny contains msg if {
	some req in input.submissions
	req.requested_stage in {"pilot", "production"}
	not req.starr_entry_exists
	msg := sprintf("%s [SS-25-001-CTL-044]: Blocked from %s — missing STARR inventory record.", [req.intake_id, req.requested_stage])
}

# GS-25-001-CTL-014: Approved model version required for pilot/production
deny contains msg if {
	some req in input.submissions
	req.requested_stage in {"pilot", "production"}
	not req.approved_model_version
	msg := sprintf("%s [GS-25-001-CTL-014]: Blocked from %s — model version not on approved list.", [req.intake_id, req.requested_stage])
}

# GS-23-001-CTL-012: Evaluation required prior to pilot/production
deny contains msg if {
	some req in input.submissions
	req.requested_stage in {"pilot", "production"}
	not req.evaluation_completed
	msg := sprintf("%s [GS-23-001-CTL-012]: Blocked from %s — pre-deployment evaluation incomplete.", [req.intake_id, req.requested_stage])
}

# Agency Executive Sponsor sign-off required for all stages
deny contains msg if {
	some req in input.submissions
	not req.approvals.agency_executive_sponsor
	msg := sprintf("%s [GOV-BOARD-01]: Missing Agency Executive Sponsor approval.", [req.intake_id])
}

# Agency Information Security (PS-08-005) required for pilot/production
deny contains msg if {
	some req in input.submissions
	req.requested_stage in {"pilot", "production"}
	not req.approvals.agency_information_security
	msg := sprintf("%s [PS-08-005]: Missing Agency Information Security approval for %s.", [req.intake_id, req.requested_stage])
}

# Privacy / GCDPA review required when processing sensitive or PII data
deny contains msg if {
	some req in input.submissions
	req.processes_sensitive_or_pii
	not req.approvals.privacy_gcdpa_reviewer
	msg := sprintf("%s [GS-25-001-CTL-036]: Missing Privacy (GCDPA) reviewer sign-off for sensitive/PII data.", [req.intake_id])
}

# Procurement contract sign-off required for pilot/production
deny contains msg if {
	some req in input.submissions
	req.requested_stage in {"pilot", "production"}
	not req.approvals.procurement_contract_owner
	msg := sprintf("%s [PS-23-001-NT-016]: Missing Procurement contract sign-off for %s.", [req.intake_id, req.requested_stage])
}

# GTA / OIS Review Board sign-off required for high-risk or production releases
deny contains msg if {
	some req in input.submissions
	req.risk_tier == "high"
	not req.approvals.gta_ois_review_board
	msg := sprintf("%s [GOV-BOARD-02]: Missing GTA/OIS Review Board approval for high-risk system.", [req.intake_id])
}

deny contains msg if {
	some req in input.submissions
	req.requested_stage == "production"
	not req.approvals.gta_ois_review_board
	msg := sprintf("%s [GOV-BOARD-02]: Missing GTA/OIS Review Board approval for production release.", [req.intake_id])
}
