terraform {
  required_version = ">= 1.3.0"

  backend "s3" {}

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "postech-authorization"
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}

locals {
  function_name = "postech-auth-${var.environment}"
}

data "aws_eks_cluster" "application" {
  name = "postech-${var.environment}"
}

data "aws_subnets" "private" {
  filter {
    name   = "vpc-id"
    values = [data.aws_eks_cluster.application.vpc_config[0].vpc_id]
  }

  filter {
    name   = "tag:Type"
    values = ["Private"]
  }
}

data "aws_secretsmanager_secret" "jwt_signing_key" {
  name = var.jwt_signing_secret_name
}

resource "aws_security_group" "secretsmanager_endpoint" {
  name        = "${local.function_name}-secrets-endpoint"
  description = "Allow the authentication Lambda to reach Secrets Manager"
  vpc_id      = data.aws_eks_cluster.application.vpc_config[0].vpc_id

  ingress {
    description     = "HTTPS from the EKS cluster security group used by the Lambda"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [data.aws_eks_cluster.application.vpc_config[0].cluster_security_group_id]
  }
}

resource "aws_vpc_endpoint" "secretsmanager" {
  vpc_id              = data.aws_eks_cluster.application.vpc_config[0].vpc_id
  service_name        = "com.amazonaws.${var.aws_region}.secretsmanager"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = data.aws_subnets.private.ids

  security_group_ids = [
    aws_security_group.secretsmanager_endpoint.id,
  ]

  tags = {
    Name = "${local.function_name}-secretsmanager"
  }
}

resource "aws_iam_role" "lambda" {
  name = "${local.function_name}-execution"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Service = "lambda.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "basic_execution" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "vpc_access" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_iam_role_policy" "read_auth_secrets" {
  name = "${local.function_name}-read-secrets"
  role = aws_iam_role.lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["secretsmanager:GetSecretValue"]
      Resource = [
        var.database_secret_arn,
        data.aws_secretsmanager_secret.jwt_signing_key.arn,
      ]
    }]
  })
}

resource "aws_lambda_function" "auth" {
  function_name    = local.function_name
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = var.lambda_package_path
  source_code_hash = filebase64sha256(var.lambda_package_path)
  timeout          = 15
  memory_size      = 256
  architectures    = ["x86_64"]

  vpc_config {
    subnet_ids         = data.aws_subnets.private.ids
    security_group_ids = [data.aws_eks_cluster.application.vpc_config[0].cluster_security_group_id]
  }

  environment {
    variables = {
      DATABASE_NAME       = var.database_name
      DATABASE_SECRET_ARN = var.database_secret_arn
      JWT_SECRET_ARN      = data.aws_secretsmanager_secret.jwt_signing_key.arn
    }
  }

  depends_on = [
    aws_iam_role_policy_attachment.basic_execution,
    aws_iam_role_policy_attachment.vpc_access,
    aws_iam_role_policy.read_auth_secrets,
    aws_vpc_endpoint.secretsmanager,
  ]
}

resource "aws_lambda_function_url" "auth" {
  function_name      = aws_lambda_function.auth.function_name
  authorization_type = "NONE"

  cors {
    allow_credentials = false
    allow_headers     = ["content-type"]
    allow_methods     = ["GET", "POST", "OPTIONS"]
    allow_origins     = ["*"]
    max_age           = 300
  }
}

resource "aws_lambda_permission" "function_url" {
  statement_id           = "AllowPublicFunctionURL"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.auth.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}
