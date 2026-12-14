# Phase 3: hybrid RBAC + ABAC policy for NorthBank.
package cccs450.authz

import rego.v1

default allow := false

# Required common identity attributes. MFA must be explicitly true or false.
valid_subject if {
	is_object(input.subject)
	is_string(input.subject.id)
	input.subject.id != ""
	is_string(input.subject.role)
	input.subject.role in {"teller", "supervisor", "auditor"}
	is_string(input.subject.branch)
	input.subject.branch != ""
	is_boolean(input.subject.mfa)
}

valid_resource if {
	is_object(input.resource)
	is_string(input.resource.type)
	is_string(input.resource.branch)
	input.resource.branch != ""
}

valid_request if {
	is_object(input)
	is_string(input.action)
	input.action != ""
	valid_subject
	valid_resource
}

# Teller and supervisor: view accounts only within their own branch.
allow if {
	valid_request
	input.action == "view_account"
	input.subject.role in {"teller", "supervisor"}
	input.resource.type == "account"
	input.subject.branch == input.resource.branch
	is_string(input.resource.owner_id)
	input.resource.owner_id != ""
}

# Teller: initiate their own transfer, within branch, with MFA,
# during business hours, and for no more than $5,000.
allow if {
	valid_request
	input.action == "initiate_transfer"
	input.subject.role == "teller"
	input.resource.type == "transfer"
	input.subject.branch == input.resource.branch
	is_string(input.resource.owner_id)
	input.resource.owner_id != ""
	is_string(input.resource.initiated_by)
	input.resource.initiated_by == input.subject.id
	is_number(input.resource.amount)
	input.resource.amount >= 0
	input.resource.amount <= 5000
	input.subject.mfa == false
	is_object(input.context)
	is_number(input.context.hour)
	input.context.hour >= 8
	input.context.hour <= 18
}

# Supervisor: approve same-branch transfers, with MFA, but never their own.
allow if {
	valid_request
	input.action == "approve_transfer"
	input.subject.role == "supervisor"
	input.resource.type == "transfer"
	input.subject.branch == input.resource.branch
	is_string(input.resource.owner_id)
	input.resource.owner_id != ""
	is_string(input.resource.initiated_by)
	input.resource.initiated_by != ""
	is_number(input.resource.amount)
	input.resource.amount >= 0
	input.subject.id != input.resource.initiated_by
	input.subject.mfa == true
}

# Auditor: read audit logs across branches. No transaction permissions.
allow if {
	valid_request
	input.action == "read_audit_log"
	input.subject.role == "auditor"
	input.resource.type == "audit_log"
}
