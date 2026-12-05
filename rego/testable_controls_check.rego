package testable.controls

import rego.v1

required_frameworks := [
	"iso_42001",
	"iso_27001",
	"nist_ai_rmf",
	"nist_800_53",
	"soc_2",
	"govramp",
]

# 1. Every control must explicitly remain testable
deny contains msg if {
	some ctrl in input.controls
	ctrl.testable != true
	msg := sprintf("Control %s must have testable=true", [ctrl.control_id])
}

# 2. Numeric assertions must explicitly declare a unit
deny contains msg if {
	some ctrl in input.controls
	is_number(ctrl.assertion.expected)
	not ctrl.assertion.unit
	msg := sprintf("Control %s has a numeric threshold without an explicit unit", [ctrl.control_id])
}

# 3. Every control must map to all six target frameworks with at least one reference
deny contains msg if {
	some ctrl in input.controls
	some fw in required_frameworks
	refs := ctrl.framework_mappings[fw]
	count(refs) == 0
	msg := sprintf("Control %s is missing framework mapping for '%s'", [ctrl.control_id, fw])
}
