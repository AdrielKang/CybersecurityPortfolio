# Phase 2: original RBAC-only policy, preserved for comparison.
package cccs450.authz.phase2

import rego.v1

default allow := false

allow if {
	input.subject.role == "teller"
	input.action in {"view_account", "initiate_transfer"}
}

allow if {
	input.subject.role == "supervisor"
	input.action in {"view_account", "approve_transfer"}
}

allow if {
	input.subject.role == "auditor"
	input.action == "read_audit_log"
}
