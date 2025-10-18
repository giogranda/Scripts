#!/usr/bin/env bash
set -euo pipefail

# Description:
#   Recursively traverses a HashiCorp Vault KV v1 mount and lists all secrets.
#   For each secret path, it extracts only the key names (not values) and
#   prints them to the console as well as writes them to a CSV file.
#
# CSV Output Columns:
#   vault_path,key_name
#
# Example usage:
#   export VAULT_ADDR="https://vault.example.com:8200"
#   export VAULT_TOKEN="s.xxxxxx"
#   ./scankv1_to_csv.sh kv1 output.csv
#
# Requirements:
#   - Vault token with list/read privileges on the mount
#   - curl and jq installed

# Script arguments
MOUNT="${1:-}"
OUTPUT_FILE="${2:-vault_kv_keys.csv}"

if [[ -z "$MOUNT" ]]; then
  echo "Usage: $0 <kv-v1-mount-name> [output-file.csv]" >&2
  exit 2
fi

# Environment variable checks
if [[ -z "${VAULT_ADDR:-}" ]]; then
  echo "ERROR: VAULT_ADDR is not set. Example: export VAULT_ADDR=https://vault.example.com:8200" >&2
  exit 1
fi
if [[ -z "${VAULT_TOKEN:-}" ]]; then
  echo "ERROR: VAULT_TOKEN is not set. Example: export VAULT_TOKEN=s.xxxxxx" >&2
  exit 1
fi

# Dependency checks
if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required but not installed" >&2
  exit 2
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "ERROR: jq is required but not installed" >&2
  exit 2
fi

# Helper function to call Vault API
api_get() {
  local url="$1"
  curl -sS -H "X-Vault-Token: ${VAULT_TOKEN}" --fail "$url"
}

# Detect KV version (v1/v2)
detect_kv_version() {
  local mount_path="$1"
  local sys_path="v1/sys/mounts/${mount_path}/"
  local url="${VAULT_ADDR}/${sys_path}"
  local out
  if out="$(api_get "$url" 2>/dev/null)"; then
    local type version
    type="$(jq -r '.type // .data.type // empty' <<<"$out")"
    version="$(jq -r '.options.version // .data.options.version // empty' <<<"$out")"
    if [[ "$type" == "kv" && "$version" == "2" ]]; then
      echo "v2"
      return 0
    fi
  fi
  echo "v1"
}

kv_ver="$(detect_kv_version "$MOUNT")"
if [[ "$kv_ver" != "v1" ]]; then
  echo "Detected KV version: $kv_ver. This script supports only KV v1 mounts." >&2
  exit 3
fi

# Base URL for Vault KV mount
BASE_URL="${VAULT_ADDR%/}/v1/${MOUNT}"

# Lists keys/folders at a given prefix
list_keys() {
  local prefix="$1"
  local url
  if [[ -z "$prefix" ]]; then
    url="${BASE_URL}?list=true"
  else
    prefix="${prefix#/}"
    url="${BASE_URL}/${prefix}?list=true"
  fi
  curl -sS -H "X-Vault-Token: ${VAULT_TOKEN}" --fail "$url" 2>/dev/null | jq -r '.data.keys[]?' || true
}

# Reads a single secret and extracts key names
read_secret() {
  local key_path="$1"
  local url="${BASE_URL}/${key_path}"
  local out

  # Perform API read
  out="$(curl -sS -H "X-Vault-Token: ${VAULT_TOKEN}" --fail "$url" 2>/dev/null)" || {
    echo "WARNING: failed to read $key_path" >&2
    return 1
  }

  # Extract only the key names (omit values)
  local keys
  keys="$(jq -r '.data | keys[]?' <<<"$out" 2>/dev/null || true)"

  # Print to console
  echo "=== ${MOUNT}/${key_path} ==="
  [[ -n "$keys" ]] && echo "$keys" | sed 's/^/  /' || echo "  (no keys)"
  echo

  # Append to CSV file (path,key)
  if [[ -n "$keys" ]]; then
    while IFS= read -r k; do
      echo "\"${MOUNT}/${key_path}\",\"${k}\"" >> "$OUTPUT_FILE"
    done <<< "$keys"
  else
    echo "\"${MOUNT}/${key_path}\",\"(no keys)\"" >> "$OUTPUT_FILE"
  fi
}

# Recursively lists folders and calls read_secret on leaf keys
traverse() {
  local prefix="$1"
  local keys=()

  while IFS= read -r line; do
    keys+=("$line")
  done < <(list_keys "$prefix")

  [[ "${#keys[@]}" -eq 0 ]] && return 0

  local k
  for k in "${keys[@]}"; do
    if [[ "$k" == */ ]]; then
      traverse "${prefix}${k}"    # folder → recurse
    else
      read_secret "${prefix}${k}" # leaf → read
    fi
  done
}

# Initialize CSV and start traversal
echo "vault_path,key_name" > "$OUTPUT_FILE"
traverse ""

echo "Scan complete. Results saved to: $OUTPUT_FILE"
exit 0

