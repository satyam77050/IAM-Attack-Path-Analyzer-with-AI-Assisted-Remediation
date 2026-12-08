# IAM Attack-Path Analyzer with AI-Assisted Remediation

**Finding hidden multi-step cloud permission flaws, proving them safely in a local lab, and verifying least-privilege fixes automatically.**

---

## Architecture (4-Stage Pipeline)

1. **Local Mini-AWS Cloud (`docker-compose.yml` + `terraform/`):** Runs LocalStack on `localhost:4566` and deploys 5 realistic vulnerable IAM escalation scenarios plus a benign baseline user.
2. **Detective & Proof Engine (`scanner/`):** Pulls IAM users, roles, policies, and trust relationships via `boto3`, builds a directed permission graph in `NetworkX` to uncover multi-hop paths to `AdministratorAccess`, and runs non-destructive PoC checks in LocalStack.
3. **AI-Assisted Policy Fixer (`remediator/`):** Sends risky IAM policy JSON and the discovered attack chain to a local Ollama model (`qwen3.5:9b`) to draft a strict least-privilege replacement.
4. **Strict Verification Gate & Dashboard (`verifier/`, `reports/`, `app.py`):** Validates drafted policies deterministically with Open Policy Agent (`policies.rego`), re-scans the `NetworkX` graph to confirm **0 paths to Admin**, verifies legitimate tasks still succeed, and renders an interactive Streamlit + PyVis dashboard with HTML/PDF audit reports.

---

## Implemented Vulnerable IAM Scenarios (Phase 1)

| # | Scenario | Entry Identity | Escalation Mechanism |
|---|---|---|---|
| 1 | `iam:PassRole` + `lambda:CreateFunction` | `intern_user` | Creates a Lambda function using `DevLambdaAdminRole` (`AdministratorAccess`) |
| 2 | Misconfigured `sts:AssumeRole` Trust Policy | `contractor_bob` | Assumes `CrossAccountOpsAdminRole` with overly permissive trust policy |
| 3 | `iam:CreatePolicyVersion` Overwrite | `ci_pipeline_user` | Overwrites its own managed policy (`CIPipelinePolicy`) with `*:*` |
| 4 | `iam:AttachUserPolicy` Self-Escalation | `support_engineer` | Attaches `AdministratorAccess` directly to its own IAM user |
| 5 | Overly Broad S3 / Resource Wildcards (`*`) | `data_analyst` | Grants `s3:*` on `Resource: "*"` including sensitive credential buckets |

*Baseline control:* `alice_readonly` has strictly scoped read-only access to a benign S3 bucket and **0 paths** to Admin.

---

## Phase 1 Quickstart

### 1. Prerequisites
Install required local tools on macOS:
```bash
# 1. Start Docker Desktop (or OrbStack)
# 2. Install OPA and Ollama
brew install opa ollama

# 3. Pull the recommended local LLM (for 16 GB Apple Silicon)
ollama pull qwen3.5:9b
```

### 2. Start LocalStack
```bash
docker compose up -d
curl -s http://localhost:4566/_localstack/health
```

### 3. Set Up Python Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 4. Deploy the Vulnerable IAM Lab (Terraform)
```bash
cd terraform
terraform init
terraform apply -auto-approve
```

Verify the IAM users in LocalStack:
```bash
awslocal iam list-users
```

---

## Repository Layout

```text
.
├── docker-compose.yml          # LocalStack (IAM, STS, Lambda, S3) on localhost:4566
├── config.py                   # Shared endpoints and local LLM configuration
├── requirements.txt            # Python dependencies
├── terraform/                  # Phase 1: 5 vulnerable IAM scenarios + baseline
├── scanner/                    # Phase 2–3: IAM fetcher, NetworkX graph, safe PoCs
├── remediator/                 # Phase 4A: Ollama least-privilege policy fixer
├── verifier/                   # Phase 4B: OPA .rego gate & functional tests
├── reports/                    # Phase 5: Security audit report exporter
└── app.py                      # Phase 5: Streamlit + PyVis dashboard
```
