# Certified GRC Engineer capstone: governing an AWS patient-intake API

This is my capstone for the Certified GRC Engineer: Practitioner (CGE-P) certificate from the GRC Engineering Club. The club's [starter](https://github.com/GRCEngClub/cgep-app-starter) is a small patient-intake API on AWS (API Gateway, Lambda, DynamoDB, S3) for a fictional telehealth company, shipped with [eight deliberate compliance gaps](GAPS.md). I worked all eight in Terraform, then built the checks that stop the most serious ones from coming back.

**What I built**

- **Fixes in Terraform:** customer-managed KMS keys, TLS-only bucket access, versioning, a private VPC for the Lambda, least-privilege IAM, CloudTrail, API logging and throttling.
- **Policy as code:** five Rego policies with 17 unit tests. The pipeline runs the policies against every Terraform plan, and a failure stops the run before anything is applied.
- **Signed evidence:** each run on `main` signed its plan and test results with Cosign and stored them in S3 under Object Lock.
- **Control mapping:** an OSCAL component for NIST SP 800-171 Rev. 2 (CMMC Level 2), with HIPAA and SOC 2 crosswalks.

**See it work**

- [A passing run on `main`](https://github.com/joseruiz1571/cgep-capstone/actions/runs/26553696377): plan, policy check, apply, sign, upload.
- [A pull request that fails on purpose](https://github.com/joseruiz1571/cgep-capstone/pull/1): it puts the wildcard IAM permissions back, and the gate fails.
- On your own machine, with no AWS account: `opa test ./policies -v` returns `PASS: 17/17`.

**What is still open.** The web application firewall (part of GAP-08) is defined but not attached, because AWS WAF does not support API Gateway HTTP APIs. Lambda reserved concurrency (part of GAP-06) is not set, because the sandbox account's limit is too low. Both are explained in [WRITEUP.md](WRITEUP.md).

**What is mine.** `terraform/governance.tf`, `terraform/hardening_override.tf`, `terraform/backend.tf`, `policies/`, `.github/workflows/grc-gate.yml`, `oscal/` and `WRITEUP.md`. The starter's `main.tf`, `variables.tf` and `outputs.tf` are unmodified.

---

## Verify it yourself

Step 1 runs on any machine with OPA installed. Steps 2 to 5 need your own AWS account and your own state bucket in `terraform/backend.tf`.

### 1. OPA policy tests (17/17)

```bash
opa test ./policies -v
```

Expected: `PASS: 17/17`

### 2. Conftest policy gate

```bash
# Generate a plan first (requires AWS credentials + backend configured):
cd terraform
terraform init -input=false
terraform plan -out=tfplan.binary -lock=false -input=false
terraform show -json tfplan.binary > tfplan.json
cd ..

# Run the gate — must pass clean:
conftest test terraform/tfplan.json \
  --policy policies/ \
  --output table \
  --all-namespaces
```

Expected: all policies pass (0 failures).

### 3. API smoke test

```bash
make test
```

Expected:
```json
{
    "submission_id": "...",
    "status": "received"
}
```

### 4. Verify a signed evidence bundle

```bash
# Download the latest bundle from the evidence vault:
EVIDENCE_BUCKET=$(cd terraform && terraform output -raw evidence_bucket)

BUNDLE_KEY=$(aws s3 ls s3://${EVIDENCE_BUCKET}/evidence/ --recursive \
  | sort | tail -1 | awk '{print $4}' | sed 's/evidence-bundle\.bundle\.json//')

aws s3 cp "s3://${EVIDENCE_BUCKET}/${BUNDLE_KEY}evidence-bundle.tar.gz"        ./verify-bundle.tar.gz
aws s3 cp "s3://${EVIDENCE_BUCKET}/${BUNDLE_KEY}evidence-bundle.tar.gz.sha256" ./verify-bundle.tar.gz.sha256
aws s3 cp "s3://${EVIDENCE_BUCKET}/${BUNDLE_KEY}evidence-bundle.bundle.json"   ./verify-bundle.bundle.json

# Verify Cosign signature (Sigstore / keyless):
cosign verify-blob verify-bundle.tar.gz \
  --bundle verify-bundle.bundle.json \
  --certificate-identity-regexp "https://github.com/.*cgep-capstone" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

# Verify SHA-256 integrity:
sha256sum -c verify-bundle.tar.gz.sha256
```

Expected: `Verified OK` from Cosign, then `verify-bundle.tar.gz: OK` from sha256sum.

### 5. Verify Object Lock retention

```bash
EVIDENCE_BUCKET=$(cd terraform && terraform output -raw evidence_bucket)

LATEST_KEY=$(aws s3 ls s3://${EVIDENCE_BUCKET}/evidence/ --recursive \
  | grep "evidence-bundle\.tar\.gz$" | sort | tail -1 | awk '{print $4}')

aws s3api head-object \
  --bucket "${EVIDENCE_BUCKET}" \
  --key "${LATEST_KEY}" \
  --query '{ObjectLockMode: ObjectLockMode, RetainUntil: ObjectLockRetainUntilDate}' \
  --output table
```

Expected: `GOVERNANCE` mode, retain-until date approximately 1 year from the pipeline run.

### 6. Pipeline history

- Passing: [the run on `main`](https://github.com/joseruiz1571/cgep-capstone/actions/runs/26553696377).
- Failing on purpose: [pull request 1](https://github.com/joseruiz1571/cgep-capstone/pull/1), which restores the IAM wildcards that policy `ACME-IAM-001` denies.

---

## Layout

```
cgep-capstone/
├── WRITEUP.md                          # design decisions, gap mapping, trade-offs
├── GAPS.md                             # 8 named gaps from the starter
├── FRAMEWORKS.md                       # HIPAA / SOC 2 / CMMC mapping primer
├── policies/
│   ├── s3_encryption.rego              # GAP-01 | SC.L2-3.13.16
│   ├── s3_encryption_test.rego
│   ├── dynamodb_encryption.rego        # GAP-02 | SC.L2-3.13.16
│   ├── dynamodb_encryption_test.rego
│   ├── s3_tls_only.rego                # GAP-03 | SC.L2-3.13.8
│   ├── s3_tls_only_test.rego
│   ├── iam_least_privilege.rego        # GAP-07 | AC.L2-3.1.5
│   ├── iam_least_privilege_test.rego
│   ├── cloudtrail_enabled.rego         # AU.L2-3.3.1 / AU.L2-3.3.2
│   └── cloudtrail_enabled_test.rego
├── terraform/
│   ├── main.tf                         # starter (unmodified)
│   ├── variables.tf                    # starter (unmodified)
│   ├── outputs.tf                      # starter (unmodified)
│   ├── backend.tf                      # S3 remote state
│   ├── governance.tf                   # KMS CMK, evidence vault, CloudTrail, VPC, DLQ, WAF
│   ├── hardening_override.tf           # patches starter resources (DynamoDB, Lambda, IAM, API GW)
│   └── lambda/handler.py
├── .github/workflows/grc-gate.yml      # 5-step pipeline: plan → gate → apply → sign → upload
├── oscal/components/
│   └── patient-intake-api.json         # NIST SP 800-171 Rev. 2 component definition
└── test/
    └── intake.sh
```

---

## Teardown

```bash
cd terraform
terraform destroy -auto-approve
```
