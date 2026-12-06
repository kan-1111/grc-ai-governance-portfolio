package ai.ethics_bias

import rego.v1

deny contains msg if {
	not input.assessments
	msg := "SCHEMA-ERR: Missing top-level 'assessments' array in bias assessment dataset."
}

deny contains msg if {
	count(input.assessments) == 0
	msg := "SCHEMA-ERR: 'assessments' array in bias assessment dataset is empty."
}

# GS-25-001-CTL-021 / NIST-MEASURE-2.11: Algorithmic Impact Assessment required for high-risk or citizen-impacting AI
deny contains msg if {
	some a in input.assessments
	a.risk_tier == "high"
	not a.algorithmic_impact_assessment_completed
	msg := sprintf("%s [GS-25-001-CTL-021]: High-risk system missing Algorithmic Impact Assessment (AIA).", [a.assessment_id])
}

deny contains msg if {
	some a in input.assessments
	a.impacts_citizen_rights_or_benefits
	not a.algorithmic_impact_assessment_completed
	msg := sprintf("%s [GS-25-001-CTL-021]: Citizen-impacting system missing Algorithmic Impact Assessment (AIA).", [a.assessment_id])
}

# GS-25-001-CTL-024 / NIST-MEASURE-2.11: Demographic parity must meet four-fifths rule (>= 0.80)
deny contains msg if {
	some a in input.assessments
	a.fairness_metrics.demographic_parity_ratio < 0.80
	msg := sprintf("%s [GS-25-001-CTL-024]: Demographic parity ratio %.2f is below 0.80 threshold.", [a.assessment_id, a.fairness_metrics.demographic_parity_ratio])
}

# GS-25-001-CTL-024 / NIST-MEASURE-2.11: Equal opportunity ratio must meet four-fifths rule (>= 0.80)
deny contains msg if {
	some a in input.assessments
	a.fairness_metrics.equal_opportunity_ratio < 0.80
	msg := sprintf("%s [GS-25-001-CTL-024]: Equal opportunity ratio %.2f is below 0.80 threshold.", [a.assessment_id, a.fairness_metrics.equal_opportunity_ratio])
}

# GS-25-001-CTL-025: Training/evaluation dataset representativeness verification
deny contains msg if {
	some a in input.assessments
	not a.fairness_metrics.dataset_representativeness_verified
	msg := sprintf("%s [GS-25-001-CTL-025]: Dataset representativeness not verified.", [a.assessment_id])
}

# GS-23-001-CTL-030 / NIST-MEASURE-2.9: Explainability documentation required
deny contains msg if {
	some a in input.assessments
	not a.transparency_and_recourse.explainability_documented
	msg := sprintf("%s [GS-23-001-CTL-030]: Model explainability method not documented.", [a.assessment_id])
}

# GS-23-001-CTL-039 / NIST-MANAGE-2.4: Human appeal or override required when impacting citizens
deny contains msg if {
	some a in input.assessments
	a.impacts_citizen_rights_or_benefits
	not a.transparency_and_recourse.human_appeal_or_override_available
	msg := sprintf("%s [GS-23-001-CTL-039]: Citizen-impacting AI lacks human appeal or override path.", [a.assessment_id])
}

# GS-25-001-CTL-030: Citizen notice required when AI affects public services/benefits
deny contains msg if {
	some a in input.assessments
	a.impacts_citizen_rights_or_benefits
	not a.transparency_and_recourse.citizen_notice_provided
	msg := sprintf("%s [GS-25-001-CTL-030]: Missing public/citizen AI usage notice.", [a.assessment_id])
}

# ETHICS-GOV-01: Formal ethics sign-off required before deployment
deny contains msg if {
	some a in input.assessments
	not a.ethics_signoff_completed
	msg := sprintf("%s [ETHICS-GOV-01]: Missing formal AI ethics review sign-off.", [a.assessment_id])
}
