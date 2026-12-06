package ai.registry

import rego.v1

# Schema guard: prevent false PASS if registry structure changes or is empty
deny contains msg if {
	not input.systems
	msg := "SCHEMA-ERR: Missing top-level 'systems' array in AI registry."
}

deny contains msg if {
	count(input.systems) == 0
	msg := "SCHEMA-ERR: 'systems' array in AI registry is empty."
}

# SS-25-001-CTL-044: STARR inventory reporting required across lifecycle stages
deny contains msg if {
	some sys in input.systems
	not sys.starr_reported
	msg := sprintf("%s [SS-25-001-CTL-044]: Missing STARR inventory reporting.", [sys.system_id])
}

# PS-23-001-NT-016: Pre-procurement GTA review required before pilot or production
deny contains msg if {
	some sys in input.systems
	sys.lifecycle_stage in {"pilot", "production"}
	not sys.pre_procurement_gta_review.completed
	msg := sprintf("%s [PS-23-001-NT-016]: %s system lacks pre-procurement GTA review.", [sys.system_id, sys.lifecycle_stage])
}

# GS-25-001-CTL-014 / AI-AC-01: Approved model version required in pilot or production
deny contains msg if {
	some sys in input.systems
	sys.lifecycle_stage in {"pilot", "production"}
	not sys.approved_model_version
	msg := sprintf("%s [GS-25-001-CTL-014 / AI-AC-01]: Unapproved model version '%s' in %s.", [sys.system_id, sys.model_id, sys.lifecycle_stage])
}

# GS-25-001-CTL-088 / PS-08-005: Explicit GTA approval required when processing sensitive or PII data
deny contains msg if {
	some sys in input.systems
	sys.data_classification.processes_sensitive_or_pii
	not sys.data_classification.explicit_gta_sensitive_approval
	msg := sprintf("%s [GS-25-001-CTL-088 / PS-08-005]: Processes sensitive/PII data without explicit GTA approval.", [sys.system_id])
}

# GS-25-001-CTL-036: GCDPA privacy alignment required when processing sensitive or PII data
deny contains msg if {
	some sys in input.systems
	sys.data_classification.processes_sensitive_or_pii
	not sys.data_classification.gcdpa_aligned
	msg := sprintf("%s [GS-25-001-CTL-036]: Sensitive/PII system lacks GCDPA privacy alignment.", [sys.system_id])
}

# GS-23-001-CTL-039 / AI-HITL-01: HITL required when explicitly flagged
deny contains msg if {
	some sys in input.systems
	sys.human_oversight.hitl_required
	not sys.human_oversight.hitl_configured
	msg := sprintf("%s [GS-23-001-CTL-039 / AI-HITL-01]: Required human-in-the-loop (HITL) control not configured.", [sys.system_id])
}

# GS-23-001-CTL-039 / AI-HITL-01: HITL required for high-risk systems
deny contains msg if {
	some sys in input.systems
	sys.risk_tier == "high"
	not sys.human_oversight.hitl_configured
	msg := sprintf("%s [GS-23-001-CTL-039 / AI-HITL-01]: High-risk system lacks configured human-in-the-loop (HITL) control.", [sys.system_id])
}

# GS-25-001-CTL-030: AI output labeling required in pilot or production
deny contains msg if {
	some sys in input.systems
	sys.lifecycle_stage in {"pilot", "production"}
	not sys.transparency_and_labeling.ai_output_labeled
	msg := sprintf("%s [GS-25-001-CTL-030]: AI-generated outputs are not labeled in %s.", [sys.system_id, sys.lifecycle_stage])
}

# AI-LOG-01: Audit and usage logging required in pilot or production
deny contains msg if {
	some sys in input.systems
	sys.lifecycle_stage in {"pilot", "production"}
	not sys.audit_and_eval.logging_enabled
	msg := sprintf("%s [AI-LOG-01]: Audit and usage logging is not enabled in %s.", [sys.system_id, sys.lifecycle_stage])
}

# GS-23-001-CTL-012 / AI-EVAL-01: Pre-deployment evaluation required before pilot or production
deny contains msg if {
	some sys in input.systems
	sys.lifecycle_stage in {"pilot", "production"}
	not sys.audit_and_eval.evaluation_completed
	msg := sprintf("%s [GS-23-001-CTL-012 / AI-EVAL-01]: Pre-deployment evaluation not completed before %s.", [sys.system_id, sys.lifecycle_stage])
}
