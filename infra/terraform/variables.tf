variable "aws_region" {
  description = "AWS region containing EKS, RDS, and the Lambda."
  type        = string
}

variable "environment" {
  description = "Environment name used by the existing EKS cluster."
  type        = string
  default     = "dev"
}

variable "database_name" {
  description = "PostgreSQL database containing accounts_usermodel."
  type        = string
  default     = "postech"
}

variable "database_secret_arn" {
  description = "ARN of the RDS-managed master secret used by the current API."
  type        = string
}

variable "jwt_signing_secret_name" {
  description = "Secrets Manager name containing the existing Django SECRET_KEY."
  type        = string
  default     = "postech/dev/auth-jwt-signing-key"
}

variable "lambda_package_path" {
  description = "Path to the Linux-compatible Lambda deployment ZIP."
  type        = string
}
