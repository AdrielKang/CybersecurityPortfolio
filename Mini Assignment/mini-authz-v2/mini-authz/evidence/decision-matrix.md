# NorthBank decision matrix

| Case ID | Subject, action, resource | Relevant attributes | Expected decision and security reason |
|---|---|---|---|
| C01 | u101 teller, initiate_transfer, transfer | same branch MTL, MFA true, $2,400, hour 14 | Allow: meets the teller transfer conditions |
| C02 | u101 teller, approve_transfer, transfer | teller role does not permit approval | Deny: RBAC role/action restriction |
| C03 | u201 supervisor, approve_transfer, transfer | same branch MTL, MFA true, initiated by u101 | Allow: supervisor may approve another user's transfer |
| C04 | u201 supervisor, initiate_transfer, transfer | supervisor role does not permit initiation | Deny: RBAC role/action restriction |
| C05 | u301 auditor, read_audit_log, audit log | auditor role, audit-log resource | Allow: auditor may read audit logs across branches |
| C06 | u301 auditor, approve_transfer, transfer | auditor role does not permit approval | Deny: RBAC role/action restriction |
| C07 | u101 teller, initiate_transfer, transfer | $6,000, otherwise valid | Deny: exceeds $5,000 ABAC limit; RBAC-only permits the action |
