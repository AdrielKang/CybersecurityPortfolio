# NorthBank Mini-AuthZ (OPA / Rego)

### **Note: commands are ran in ~/mini-authz**



## Phase 0 - Set Up
OPA version 1.21.4
### 1\.1\. Install OPA (macOS)
```
brew install opa
opa version
opa version > evidence/opa-version.txt
```

### 1\.1\. Install OPA (Linux)
```
curl -L -o opa https://openpolicyagent.org/downloads/latest/opa_linux_amd64
chmod 755 ./opa
# Move OPA binary into a directory in your PATH so you can run OPA commands in any directory
sudo mv opa /usr/local/bin/opa
# Verify the installation by running
opa version
```
### 2\. Folder contents

* data.json: fictional users and resources
* policy.rego: policy (package cccs450.authz, default allow := false)
* inputs/case01.json to case06.json: test requests
* evidence/: decision matrix, notes, version, eval results

## Phase 1 - Model the Data
Data model in `data.json` and notes in `mini-authz/evidence/`.
## Phase 2 - RBAC First
Replace `policy/policy.rego` with `mini-authz/mini-authz-history/policy_phase2.rego` and rename it `policy.rego` if ABAC has been added to test RBAC only for phase 2.

### 3\. Check the data and policy
```
python3 -m json.tool policy/data.json

opa check policy/policy.rego
```
### 4\. Run all six requests
```
for n in 01 02 03 04 05 06; do echo "case$n:"; opa eval --format pretty --data policy/policy.rego --input inputs/case$n.json "data.cccs450.authz.allow"; done
```
### 5\. Expected results

case01 true, case02 false, case03 true, case04 false, case05 true, case06 false

##### **Save a copy of policy.rego outside of `mini-authz/policy`. We saved it in `mini-authz/mini-authz-history` as `policy_phase2.rego`**

## Phase 3 - hybrid RBAC + ABAC policy in `policy.rego`.
Replace `policy/policy.rego` with `mini-authz/mini-authz-history/policy.rego` if the current `policy/policy.rego` only contains RBAC.
```
for n in 01 02 03 04 05 06; do echo "case$n:"; opa eval --format pretty --data policy/policy.rego --input inputs/case$n.json "data.cccs450.authz.allow"; done
```


## Phase 4 - automated tests in `policy_test.rego`.
Run the following commands to run the automated tests (all the test must pass if policy was implemented correctly)
```
opa fmt --write policy/policy.rego policy/policy_phase2.rego policy/policy_test.rego
opa check policy/policy.rego policy/policy_phase2.rego policy/policy_test.rego
opa test policy/policy.rego policy/policy_phase2.rego policy/policy_test.rego -v
``` 
If you want to save the results to a text file in the evidence folder run below command
``` 
for f in inputs/case*.json; do
  echo "===== $f ====="
  opa eval --data policy/policy.rego --input "$f" "data.cccs450.authz.allow"
done | tee evidence/phase4-test-results.txt
```
##### **Save a copy of `policy.rego` outside of `mini-authz/policy`. We saved it in `mini-authz/mini-authz-history`**

## Phase 5 - Break, Detect, and Repair
Open `policy/policy.rego` and find the following chunk of code (third chunk of code counting from the end of the file):
```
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
	input.subject.mfa == true  <---------------------------WE WANT TO MODIFY THIS
	is_object(input.context)
	is_number(input.context.hour)
	input.context.hour >= 8
	input.context.hour <= 18
}
```
We want to set `input.subject.mfa == false` (on line 67) so we get:
```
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
```
We should get one failing test (explained in the report) and 11 passing tests.
Save `policy/policy.rego`. Now, run the test:
```
opa test policy/policy.rego policy/policy_phase2.rego policy/policy_test.rego -v
```
To save the output, run:
```
opa test policy/policy.rego policy/policy_phase2.rego policy/policy_test.rego -v > evidence/broken.txt 2>&1
```
##### **Save a copy of `policy.rego` outside of `mini-authz/policy`. We saved it in `mini-authz/mini-authz-history` as policy_phase5.rego**

To repair the policy, either replace the `policy/policy.rego` with `mini-authz/mini-authz-history/policy.rego` or change back line 61 of `policy/policy.rego` to `input.subject.mfa == true`

Now run the test again:
```
opa test policy/policy.rego policy/policy_phase2.rego policy/policy_test.rego -v
```
All tests should pass now that the weakness has been repaired.
To save the output, run:
```
opa test policy/policy.rego policy/policy_phase2.rego policy/policy_test.rego -v > evidence/repaired.txt 2>&1
```





















