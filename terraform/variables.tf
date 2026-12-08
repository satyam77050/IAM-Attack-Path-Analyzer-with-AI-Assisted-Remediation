variable "aws_region" {
  description = "AWS region used inside LocalStack."
  type        = string
  default     = "us-east-1"
}

variable "localstack_endpoint" {
  description = "Endpoint URL for the LocalStack emulator."
  type        = string
  default     = "http://localhost:4566"
}

variable "project_prefix" {
  description = "Naming prefix for lab buckets and resources."
  type        = string
  default     = "iam-lab"
}
