package iam.least_privilege

import rego.v1

# Starter OPA verification rules for Phase 4.
# Reject any drafted IAM policy that retains wildcard actions, wildcard resources,
# or dangerous privilege-escalation actions without strict resource/condition scoping.

deny contains msg if {
	some stmt in input.Statement
	stmt.Effect == "Allow"
	some action in as_array(stmt.Action)
	action == "*"
	msg := "Policy contains forbidden full wildcard Action '*'"
}

deny contains msg if {
	some stmt in input.Statement
	stmt.Effect == "Allow"
	some resource in as_array(stmt.Resource)
	resource == "*"
	msg := sprintf("Statement '%s' contains overly broad Resource '*'", [object.get(stmt, "Sid", "unnamed")])
}

deny contains msg if {
	some stmt in input.Statement
	stmt.Effect == "Allow"
	some action in as_array(stmt.Action)
	action == "iam:PassRole"
	some resource in as_array(stmt.Resource)
	resource == "*"
	msg := "Unrestricted iam:PassRole on Resource '*' is forbidden"
}

deny contains msg if {
	some stmt in input.Statement
	stmt.Effect == "Allow"
	some action in as_array(stmt.Action)
	action in {"iam:CreatePolicyVersion", "iam:AttachUserPolicy", "iam:PutUserPolicy"}
	some resource in as_array(stmt.Resource)
	resource == "*"
	msg := sprintf("Privilege-escalation action '%s' cannot target Resource '*'", [action])
}

allow if {
	count(deny) == 0
}

as_array(x) := x if {
	is_array(x)
}

as_array(x) := [x] if {
	not is_array(x)
}
