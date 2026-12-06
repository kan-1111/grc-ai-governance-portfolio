package ai.capa_audit

import rego.v1

deny contains msg if {
	not input.items
	msg := "SCHEMA-ERR: Missing top-level 'items' array in CAPA audit register."
}

deny contains msg if {
	count(input.items) == 0
	msg := "SCHEMA-ERR: 'items' array in CAPA audit register is empty."
}

# ISO-42001-10.1 / PS-08-005: Every nonconformity requires an accountable owner
deny contains msg if {
	some c in input.items
	not c.owner_assigned
	msg := sprintf("%s [ISO-42001-10.1]: Corrective action has no assigned owner.", [c.capa_id])
}

# ISO-42001-10.1: Root cause analysis required for open or in-progress nonconformities
deny contains msg if {
	some c in input.items
	c.severity in {"high", "critical"}
	not c.root_cause_documented
	msg := sprintf("%s [ISO-42001-10.1]: %s finding lacks documented root-cause analysis.", [c.capa_id, c.severity])
}

# NIST-MANAGE-2.2: Approved remediation plan required for high/critical findings
deny contains msg if {
	some c in input.items
	c.severity in {"high", "critical"}
	not c.remediation_plan_approved
	msg := sprintf("%s [NIST-MANAGE-2.2]: %s finding lacks approved remediation plan.", [c.capa_id, c.severity])
}

# PS-08-005 / NIST-MANAGE-4.1: Remediation SLA breach escalates compliance failure
deny contains msg if {
	some c in input.items
	c.status != "closed"
	c.sla_overdue
	msg := sprintf("%s [PS-08-005]: Remediation SLA is overdue for %s finding.", [c.capa_id, c.severity])
}

# ISO-42001-10.1 / GS-23-001-CTL-012: CAPA cannot be marked closed without independent verification
deny contains msg if {
	some c in input.items
	c.status == "closed"
	not c.independent_verification_passed
	msg := sprintf("%s [ISO-42001-10.1]: Marked closed without independent verification sign-off.", [c.capa_id])
}

# ISO-42001-9.1: Evidence artifact required for closed or in-progress remediation
deny contains msg if {
	some c in input.items
	c.status in {"in_progress", "closed"}
	not c.evidence_artifact
	msg := sprintf("%s [ISO-42001-9.1]: Missing audit evidence artifact reference.", [c.capa_id])
}
