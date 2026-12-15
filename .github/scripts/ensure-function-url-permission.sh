#!/usr/bin/env bash
set -euo pipefail

function_name="$(terraform -chdir=infra/terraform output -raw function_name)"
statement_id="FunctionURLAllowPublicInvoke"
policy_error="$(mktemp)"
trap 'rm -f "$policy_error"' EXIT

if policy="$(aws lambda get-policy \
  --region "$AWS_REGION" \
  --function-name "$function_name" \
  --query Policy \
  --output text 2>"$policy_error")"; then
  statement_count="$(jq -er \
    --arg statement_id "$statement_id" \
    '[.Statement[] | select(.Sid == $statement_id)] | length' \
    <<< "$policy")"
  if [ "$statement_count" -gt 0 ]; then
    existing_statement="$(jq -ce \
      --arg statement_id "$statement_id" \
      '.Statement[] | select(.Sid == $statement_id)' \
      <<< "$policy")"
    jq -e \
      '.Principal == "*" and .Action == "lambda:InvokeFunction" and .Condition.Bool."lambda:InvokedViaFunctionUrl" == "true"' \
      <<< "$existing_statement" > /dev/null || {
      echo "::error::Existing Lambda permission $statement_id does not match the Function URL policy."
      exit 1
    }
    echo "The Function URL invoke permission already exists."
    exit 0
  fi
elif ! grep -Eq 'ResourceNotFoundException|ResourceNotFound' "$policy_error"; then
  cat "$policy_error" >&2
  exit 1
fi

aws lambda add-permission \
  --region "$AWS_REGION" \
  --function-name "$function_name" \
  --statement-id "$statement_id" \
  --action lambda:InvokeFunction \
  --principal '*' \
  --invoked-via-function-url > /dev/null
