output "function_url" {
  description = "Public Function URL for the SimpleJWT-compatible auth endpoints."
  value       = aws_lambda_function_url.auth.function_url
}

output "function_name" {
  description = "Authentication Lambda function name."
  value       = aws_lambda_function.auth.function_name
}
