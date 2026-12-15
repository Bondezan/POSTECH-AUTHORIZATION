#!/usr/bin/env bash
set -euo pipefail

action="${1:?Usage: eks-runner-api-access.sh allow|restore}"
cluster_name="postech-dev"
cluster_file="${RUNNER_TEMP:-/tmp}/postech-auth-eks-cluster.json"
cluster_error="${RUNNER_TEMP:-/tmp}/postech-auth-eks-error.txt"

if [[ "$action" != "allow" && "$action" != "restore" ]]; then
  echo "::error::Unsupported EKS endpoint access action: $action"
  exit 1
fi

if ! aws eks describe-cluster \
  --region "$AWS_REGION" \
  --name "$cluster_name" \
  --output json > "$cluster_file" 2>"$cluster_error"; then
  cat "$cluster_error" >&2
  exit 1
fi

current_config="$(jq -c '.cluster.resourcesVpcConfig' "$cluster_file")"
private_access="$(jq -r '.endpointPrivateAccess' <<< "$current_config")"
current_cidrs="$(jq -c '.publicAccessCidrs // []' <<< "$current_config")"

if [[ "$action" == "allow" ]]; then
  runner_ip="$(curl --fail --silent --show-error --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')"
  runner_cidr="$(python3 - "$runner_ip" <<'PY'
import ipaddress
import sys

address = ipaddress.ip_address(sys.argv[1])
if not isinstance(address, ipaddress.IPv4Address) or not address.is_global:
    raise SystemExit("Runner egress address is not a public IPv4 address.")
print(f"{address}/32")
PY
)"
  admin_cidrs="${EKS_ADMIN_CIDR_JSON:?EKS_ADMIN_CIDR_JSON is required}"
  target_cidrs="$(jq -cn \
    --argjson current "$current_cidrs" \
    --argjson admin "$admin_cidrs" \
    --arg runner "$runner_cidr" \
    '($current + $admin + [$runner]) | unique')"
else
  target_cidrs="${EKS_ADMIN_CIDR_JSON:?EKS_ADMIN_CIDR_JSON is required}"
fi

cidr_count="$(jq 'length' <<< "$target_cidrs")"
if (( cidr_count == 0 || cidr_count > 40 )); then
  echo "::error::EKS public access requires between 1 and 40 CIDRs; got $cidr_count."
  exit 1
fi

if [[ "$(jq -c 'sort' <<< "$current_cidrs")" == "$(jq -c 'sort' <<< "$target_cidrs")" ]] \
  && [[ "$(jq -r '.endpointPublicAccess' <<< "$current_config")" == "true" ]]; then
  echo "EKS endpoint CIDRs already match the requested configuration."
  exit 0
fi

vpc_config="$(jq -cn \
  --argjson cidrs "$target_cidrs" \
  --argjson private_access "$private_access" \
  '{endpointPublicAccess: true, endpointPrivateAccess: $private_access, publicAccessCidrs: $cidrs}')"

aws eks update-cluster-config \
  --region "$AWS_REGION" \
  --name "$cluster_name" \
  --resources-vpc-config "$vpc_config" > /dev/null
aws eks wait cluster-active --region "$AWS_REGION" --name "$cluster_name"
