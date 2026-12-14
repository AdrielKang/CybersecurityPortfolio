package cccs450.authz

import rego.v1

# Phase 4: exactly 12 focused tests for the hybrid RBAC + ABAC policy.

# 1. ALLOW: default policy permits a teller to view an account in their branch.
test_teller_views_same_branch if {
	allow with input as {
		"subject": {"id": "u101", "role": "teller", "branch": "MTL", "mfa": false},
		"action": "view_account",
		"resource": {"type": "account", "branch": "MTL", "owner_id": "customer77"},
	}
}

# 2. ALLOW: a supervisor can view an account in their own branch.
test_supervisor_views_same_branch if {
	allow with input as {
		"subject": {"id": "u201", "role": "supervisor", "branch": "MTL", "mfa": false},
		"action": "view_account",
		"resource": {"type": "account", "branch": "MTL", "owner_id": "customer77"},
	}
}

# 3. ALLOW: a teller can initiate a $5,000 transfer with MFA during business hours.
test_transfer_exactly_5000_allowed if {
	allow with input as {
		"subject": {"id": "u101", "role": "teller", "branch": "MTL", "mfa": true},
		"action": "initiate_transfer",
		"resource": {"type": "transfer", "branch": "MTL", "initiated_by": "u101", "owner_id": "customer77", "amount": 5000},
		"context": {"hour": 10},
	}
}

# 4. ALLOW: a supervisor can approve another user's transfer with MFA.
test_supervisor_approves_other_users_transfer if {
	allow with input as {
		"subject": {"id": "u201", "role": "supervisor", "branch": "MTL", "mfa": true},
		"action": "approve_transfer",
		"resource": {"type": "transfer", "branch": "MTL", "initiated_by": "u101", "owner_id": "customer77", "amount": 2400},
	}
}

# 5. ALLOW: an auditor can read audit logs across branches.
test_auditor_reads_audit_log_across_branch if {
	allow with input as {
		"subject": {"id": "u301", "role": "auditor", "branch": "MTL", "mfa": false},
		"action": "read_audit_log",
		"resource": {"type": "audit_log", "branch": "TOR"},
	}
}

# 6. DENY: requests with no input are denied by default.
test_default_deny_missing_input if {
	not allow with input as {}
}

# 7. DENY: a teller cannot view an account belonging to another branch.
test_teller_denied_cross_branch if {
	not allow with input as {
		"subject": {"id": "u101", "role": "teller", "branch": "MTL", "mfa": true},
		"action": "view_account",
		"resource": {"type": "account", "branch": "TOR", "owner_id": "customer88"},
	}
}

# 8. DENY: a transfer of $5,001 exceeds the teller's $5,000 limit.
test_transfer_5001_denied if {
	not allow with input as {
		"subject": {"id": "u101", "role": "teller", "branch": "MTL", "mfa": true},
		"action": "initiate_transfer",
		"resource": {"type": "transfer", "branch": "MTL", "initiated_by": "u101", "owner_id": "customer77", "amount": 5001},
		"context": {"hour": 10},
	}
}

# 9. DENY: initiating a transfer without the required MFA attribute is denied.
test_transfer_missing_mfa_denied if {
	not allow with input as {
		"subject": {"id": "u101", "role": "teller", "branch": "MTL"},
		"action": "initiate_transfer",
		"resource": {"type": "transfer", "branch": "MTL", "initiated_by": "u101", "owner_id": "customer77", "amount": 1000},
		"context": {"hour": 10},
	}
}

# 10. DENY: a supervisor cannot approve a transfer they initiated themselves.
test_supervisor_cannot_approve_own_transfer if {
	not allow with input as {
		"subject": {"id": "u201", "role": "supervisor", "branch": "MTL", "mfa": true},
		"action": "approve_transfer",
		"resource": {"type": "transfer", "branch": "MTL", "initiated_by": "u201", "owner_id": "customer77", "amount": 2400},
	}
}

# 11. DENY: a string is not a valid numeric transfer amount.
test_transfer_invalid_amount_type_denied if {
	not allow with input as {
		"subject": {"id": "u101", "role": "teller", "branch": "MTL", "mfa": true},
		"action": "initiate_transfer",
		"resource": {"type": "transfer", "branch": "MTL", "initiated_by": "u101", "owner_id": "customer77", "amount": "1000"},
		"context": {"hour": 10},
	}
}

# 12. PHASE 3 COMPARISON: RBAC permits the role/action, but ABAC denies $6,000.
test_rbac_allows_but_hybrid_denies_over_limit_transfer if {
	req := {
		"subject": {"id": "u101", "role": "teller", "branch": "MTL", "mfa": true},
		"action": "initiate_transfer",
		"resource": {"type": "transfer", "branch": "MTL", "initiated_by": "u101", "owner_id": "customer77", "amount": 6000},
		"context": {"hour": 10},
	}
	data.cccs450.authz.phase2.allow with input as req
	not allow with input as req
}
