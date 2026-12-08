"""Phase 2: Fetch IAM users, roles, attached policies, and trust policies from LocalStack."""

import boto3

from config import AWS_ACCESS_KEY_ID, AWS_REGION, AWS_SECRET_ACCESS_KEY, LOCALSTACK_ENDPOINT


def get_iam_client():
    """Return a boto3 IAM client configured for LocalStack."""
    return boto3.client(
        "iam",
        endpoint_url=LOCALSTACK_ENDPOINT,
        region_name=AWS_REGION,
        aws_access_key_id=AWS_ACCESS_KEY_ID,
        aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
    )


def fetch_iam_snapshot() -> dict:
    """Collect IAM users, roles, and attached policies from LocalStack (Phase 2)."""
    raise NotImplementedError("Implemented in Phase 2.")
