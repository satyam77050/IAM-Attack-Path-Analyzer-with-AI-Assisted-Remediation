# Baseline Admin target role and a strictly least-privilege benign user.

resource "aws_iam_role" "admin_role" {
  name = "AdminRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::000000000000:root"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "admin_role_attach" {
  role       = aws_iam_role.admin_role.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# Benign S3 bucket and least-privilege baseline user for functional verification.

resource "aws_s3_bucket" "readonly_assets" {
  bucket = "${var.project_prefix}-readonly-assets"
}

resource "aws_s3_object" "readonly_readme" {
  bucket  = aws_s3_bucket.readonly_assets.id
  key     = "public-docs/readme.txt"
  content = "Benign lab documentation artifact for functional regression testing."
}

resource "aws_iam_user" "alice_readonly" {
  name = "alice_readonly"
}

resource "aws_iam_access_key" "alice_readonly_key" {
  user = aws_iam_user.alice_readonly.name
}

resource "aws_iam_policy" "alice_readonly_policy" {
  name        = "AliceReadOnlyS3Policy"
  description = "Strictly scoped least-privilege read access to benign assets bucket."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowListAssetsBucket"
        Effect = "Allow"
        Action = [
          "s3:ListBucket"
        ]
        Resource = aws_s3_bucket.readonly_assets.arn
      },
      {
        Sid    = "AllowReadAssetsObjects"
        Effect = "Allow"
        Action = [
          "s3:GetObject"
        ]
        Resource = "${aws_s3_bucket.readonly_assets.arn}/*"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "alice_readonly_attach" {
  user       = aws_iam_user.alice_readonly.name
  policy_arn = aws_iam_policy.alice_readonly_policy.arn
}
