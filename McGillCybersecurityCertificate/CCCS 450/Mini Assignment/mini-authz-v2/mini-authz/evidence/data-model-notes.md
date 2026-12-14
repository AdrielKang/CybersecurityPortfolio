# Phase 1 Notes
Subject: id, role, branch, mfa
Action: view_account, initiate_transfer, approve_transfer, read_audit_log
Resource: type, branch, owner_id, initiated_by, amount
Environment: context.hour
Branch check: teller and supervisor need subject.branch = resource.branch
Auditor: no branch check
Missing or invalid value: always deny















