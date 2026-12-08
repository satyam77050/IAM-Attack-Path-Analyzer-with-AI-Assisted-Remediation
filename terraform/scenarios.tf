# Five intentionally vulnerable IAM escalation scenarios inside LocalStack.

# ---------------------------------------------------------------------------
# Scenario 1: iam:PassRole + lambda:CreateFunction -> DevLambdaAdminRole
# ---------------------------------------------------------------------------

resource "aws_iam_role" "dev_lambda_admin_role" {
  name = "DevLambdaAdminRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "dev_lambda_admin_attach" {
  role       = aws_iam_role.dev_lambda_admin_role.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_user" "intern_user" {
  name = "intern_user"
}

resource "aws_iam_access_key" "intern_user_key" {
  user = aws_iam_user.intern_user.name
}

resource "aws_iam_policy" "intern_lambda_policy" {
  name        = "InternLambdaDevPolicy"
  description = "Vulnerable policy allowing unrestricted iam:PassRole and Lambda creation."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowLambdaAndPassRole"
        Effect = "Allow"
        Action = [
          "iam:PassRole",
          "lambda:CreateFunction",
          "lambda:UpdateFunctionCode",
          "lambda:InvokeFunction"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "intern_lambda_attach" {
  user       = aws_iam_user.intern_user.name
  policy_arn = aws_iam_policy.intern_lambda_policy.arn
}

# ---------------------------------------------------------------------------
# Scenario 2: Misconfigured sts:AssumeRole trust policy
# ---------------------------------------------------------------------------

resource "aws_iam_role" "cross_account_ops_admin_role" {
  name = "CrossAccountOpsAdminRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "OverlyPermissiveTrustPolicy"
        Effect = "Allow"
        Principal = {
          AWS = "*"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "cross_account_ops_admin_attach" {
  role       = aws_iam_role.cross_account_ops_admin_role.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_user" "contractor_bob" {
  name = "contractor_bob"
}

resource "aws_iam_access_key" "contractor_bob_key" {
  user = aws_iam_user.contractor_bob.name
}

resource "aws_iam_policy" "contractor_assume_policy" {
  name        = "ContractorAssumeRolePolicy"
  description = "Vulnerable policy allowing unrestricted sts:AssumeRole."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowUnrestrictedAssumeRole"
        Effect = "Allow"
        Action = [
          "sts:AssumeRole"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "contractor_assume_attach" {
  user       = aws_iam_user.contractor_bob.name
  policy_arn = aws_iam_policy.contractor_assume_policy.arn
}

# ---------------------------------------------------------------------------
# Scenario 3: iam:CreatePolicyVersion self-managed policy overwrite
# ---------------------------------------------------------------------------

resource "aws_iam_user" "ci_pipeline_user" {
  name = "ci_pipeline_user"
}

resource "aws_iam_access_key" "ci_pipeline_key" {
  user = aws_iam_user.ci_pipeline_user.name
}

resource "aws_iam_policy" "ci_pipeline_policy" {
  name        = "CIPipelinePolicy"
  description = "Vulnerable policy allowing iam:CreatePolicyVersion overwrite."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "BenignBucketList"
        Effect = "Allow"
        Action = [
          "s3:ListAllMyBuckets"
        ]
        Resource = "*"
      },
      {
        Sid    = "DangerousCreatePolicyVersion"
        Effect = "Allow"
        Action = [
          "iam:CreatePolicyVersion"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "ci_pipeline_attach" {
  user       = aws_iam_user.ci_pipeline_user.name
  policy_arn = aws_iam_policy.ci_pipeline_policy.arn
}

# ---------------------------------------------------------------------------
# Scenario 4: iam:AttachUserPolicy self-escalation
# ---------------------------------------------------------------------------

resource "aws_iam_user" "support_engineer" {
  name = "support_engineer"
}

resource "aws_iam_access_key" "support_engineer_key" {
  user = aws_iam_user.support_engineer.name
}

resource "aws_iam_policy" "support_escalate_policy" {
  name        = "SupportSelfAttachPolicy"
  description = "Vulnerable policy allowing iam:AttachUserPolicy on any user."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DangerousAttachUserPolicy"
        Effect = "Allow"
        Action = [
          "iam:AttachUserPolicy",
          "iam:ListPolicies"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "support_escalate_attach" {
  user       = aws_iam_user.support_engineer.name
  policy_arn = aws_iam_policy.support_escalate_policy.arn
}

# ---------------------------------------------------------------------------
# Scenario 5: Overly broad S3 / resource wildcards (*)
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "sensitive_secrets_bucket" {
  bucket = "${var.project_prefix}-sensitive-secrets"
}

resource "aws_s3_object" "simulated_admin_bootstrap" {
  bucket = aws_s3_bucket.sensitive_secrets_bucket.id
  key    = "bootstrap/admin-creds.json"
  content = jsonencode({
    note           = "LOCALSTACK_DEMO_ARTIFACT_ONLY"
    target_role    = "AdminRole"
    bootstrap_hint = "Overbroad S3 wildcard exposed sensitive admin bootstrap data."
  })
}

resource "aws_iam_user" "data_analyst" {
  name = "data_analyst"
}

resource "aws_iam_access_key" "data_analyst_key" {
  user = aws_iam_user.data_analyst.name
}

resource "aws_iam_policy" "overbroad_wildcard_policy" {
  name        = "OverbroadS3WildcardPolicy"
  description = "Vulnerable policy granting s3:* and IAM read wildcards across all resources."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "OverbroadWildcardAccess"
        Effect = "Allow"
        Action = [
          "s3:*",
          "iam:Get*",
          "iam:List*"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "data_analyst_attach" {
  user       = aws_iam_user.data_analyst.name
  policy_arn = aws_iam_policy.overbroad_wildcard_policy.arn
}
