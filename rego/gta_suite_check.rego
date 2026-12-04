package gta.suite

import rego.v1

# 1. PS-25-001: PII/PHI/regulated data must be prohibited without AI Office approval
deny contains msg if {
	input.policy_id == "PS-25-001"
	input.controls.pii_phi_regulated_data_prohibited_without_ai_office_approval != true
	msg := "PS-25-001 requires prohibiting PII/PHI/regulated data without GTA AI Office approval"
}

# 2. PS-25-001: Significant GenAI incidents must be reported within 48 hours
deny contains msg if {
	input.policy_id == "PS-25-001"
	input.controls.significant_incident_reporting_hours_to_gta_ai_office != 48
	msg := "PS-25-001 requires reporting significant GenAI incidents to GTA AI Office within 48 hours"
}

# 3. SS-23-002: AI must not be sole decision-maker for consequential decisions
deny contains msg if {
	input.policy_id == "SS-23-002"
	input.controls.ai_not_sole_decision_maker_consequential != true
	msg := "SS-23-002 prohibits AI as sole decision-maker for consequential government decisions"
}

# 4. GUIDANCE-AI-TOOLS-USE: Must prohibit unapproved model training on agency data
deny contains msg if {
	input.policy_id == "GUIDANCE-AI-TOOLS-USE"
	not "Train AI Models with Agency Data Without Approval" in input.prohibited_uses
	msg := "Guidance for the Use of AI Tools must prohibit unapproved model training on agency data"
}

# 5. DIRECTORY-AI-TOOLS-EXCERPT: Restricted data types must remain protected
deny contains msg if {
	input.policy_id == "DIRECTORY-AI-TOOLS-EXCERPT"
	not "PII" in input.restricted_data_without_explicit_auth_and_secure_env
	msg := "AI Tool Directory must keep PII in restricted_data_without_explicit_auth_and_secure_env"
}
