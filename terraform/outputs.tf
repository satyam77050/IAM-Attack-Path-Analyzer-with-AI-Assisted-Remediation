output "iam_users" {
  description = "All IAM users created in the LocalStack lab."
  value = [
    aws_iam_user.alice_readonly.name,
    aws_iam_user.intern_user.name,
    aws_iam_user.contractor_bob.name,
    aws_iam_user.ci_pipeline_user.name,
    aws_iam_user.support_engineer.name,
    aws_iam_user.data_analyst.name,
  ]
}

output "vulnerable_roles" {
  description = "Privileged IAM roles targeted in escalation paths."
  value = {
    admin_role                   = aws_iam_role.admin_role.arn
    dev_lambda_admin_role        = aws_iam_role.dev_lambda_admin_role.arn
    cross_account_ops_admin_role = aws_iam_role.cross_account_ops_admin_role.arn
  }
}

output "vulnerable_policies" {
  description = "Custom IAM policies evaluated and remediated by the pipeline."
  value = {
    alice_readonly_policy    = aws_iam_policy.alice_readonly_policy.arn
    intern_lambda_policy     = aws_iam_policy.intern_lambda_policy.arn
    contractor_assume_policy = aws_iam_policy.contractor_assume_policy.arn
    ci_pipeline_policy       = aws_iam_policy.ci_pipeline_policy.arn
    support_escalate_policy  = aws_iam_policy.support_escalate_policy.arn
    overbroad_wildcard       = aws_iam_policy.overbroad_wildcard_policy.arn
  }
}

output "s3_buckets" {
  description = "Lab S3 buckets for benign and wildcard escalation scenarios."
  value = {
    readonly_assets   = aws_s3_bucket.readonly_assets.bucket
    sensitive_secrets = aws_s3_bucket.sensitive_secrets_bucket.bucket
  }
}

output "lab_access_keys" {
  description = "LocalStack access keys used by Phase 3 safe PoC verification scripts."
  sensitive   = true
  value = {
    alice_readonly = {
      access_key_id     = aws_iam_access_key.alice_readonly_key.id
      secret_access_key = aws_iam_access_key.alice_readonly_key.secret
    }
    intern_user = {
      access_key_id     = aws_iam_access_key.intern_user_key.id
      secret_access_key = aws_iam_access_key.intern_user_key.secret
    }
    contractor_bob = {
      access_key_id     = aws_iam_access_key.contractor_bob_key.id
      secret_access_key = aws_iam_access_key.contractor_bob_key.secret
    }
    ci_pipeline_user = {
      access_key_id     = aws_iam_access_key.ci_pipeline_key.id
      secret_access_key = aws_iam_access_key.ci_pipeline_key.secret
    }
    support_engineer = {
      access_key_id     = aws_iam_access_key.support_engineer_key.id
      secret_access_key = aws_iam_access_key.support_engineer_key.secret
    }
    data_analyst = {
      access_key_id     = aws_iam_access_key.data_analyst_key.id
      secret_access_key = aws_iam_access_key.data_analyst_key.secret
    }
  }
}
