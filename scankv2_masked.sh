#!/usr/bin/env bash
set -euo pipefail

# ---------------------------------------------------------------------------
# vault-kv2-to-csv.sh (stable version, no recursion or array errors)
#
# Description:
#   Recursively enumerates all secrets from a HashiCorp Vault KV v2 mount.
#   For each secret, prints and records:
#     - Secret logical path (under the mount)
#     - Key names (masked — no values)
#     - Metadata (version, created_time, updated_time, custom_metadata)
#
# CSV columns:
#   vault_path,key_name,version,created_time,updated_time,custom_metadata
# ---------------------------------------------------------------------------

MOUNT="${1:-}"
OUTPUT_FILE="${2:-vault_kv2_keys.csv}"

if [[ -z "$MOUNT" ]]; then
  echo "Usage: $0 <kv-v2-mount-name> [output-file.csv]" >&2
  exit 2
fi

: "${VAULT_ADDR:?ERROR: VAULT_ADDR not set}"
: "${VAULT_TOKEN:?ERROR: VAULT_TOKEN not set}"

for bin in curl jq; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: $bin required"; exit 2; }
done

# ----------------------------
# Helper: Vault API GET
# ----------------------------
api_get() {
  curl -sS -H "X-Vault-Token: ${VAULT_TOKEN}" --fail "$1"
}

# ----------------------------
# Detect KV version (must be v2)
# ----------------------------
detect_kv_version() {
  local url="${VAULT_ADDR%/}/v1/sys/mounts/${MOUNT}/"
  local out
  if out="$(api_get "$url" 2>/dev/null)"; then
    local type version
    type="$(jq -r '.data.type // .type // empty' <<<"$out")"
    version="$(jq -r '.data.options.version // .options.version // empty' <<<"$out")"
    [[ "$type" == "kv" && "$version" == "2" ]] && echo "v2" && return
  fi
  echo "v1"
}

[[ "$(detect_kv_version)" == "v2" ]] || { echo "Mount '$MOUNT' is not KV v2"; exit 3; }

LIST_URL="${VAULT_ADDR%/}/v1/${MOUNT}/metadata"
DATA_URL="${VAULT_ADDR%/}/v1/${MOUNT}/data"

# ----------------------------
# Normalize a Vault path (strip slashes + mount name)
# ----------------------------
normalize_path() {
  local p="$1"
  p="${p#/}"        # remove leading slash
  p="${p#${MOUNT}/}" # remove accidental mount name
  echo "$p"
}

# ----------------------------
# List keys at a prefix using /metadata?list=true
# ----------------------------
list_keys_v2() {
  local prefix
  prefix="$(normalize_path "$1")"
  local url="${LIST_URL}"
  [[ -n "$prefix" ]] && url="${LIST_URL}/${prefix}"
  url="${url}?list=true"
  curl -sS -H "X-Vault-Token: ${VAULT_TOKEN}" --fail "$url" 2>/dev/null | jq -r '.data.keys[]?' || true
}

# ----------------------------
# Read a secret (keys + metadata, no values)
# ----------------------------
read_secret_v2() {
  local rel_path
  rel_path="$(normalize_path "$1")"
  local url="${DATA_URL}/${rel_path}"
  local out

  out="$(curl -sS -H "X-Vault-Token: ${VAULT_TOKEN}" --fail "$url" 2>/dev/null)" || {
    echo "WARNING: failed to read ${MOUNT}/${rel_path}" >&2
    return 1
  }

  local keys version created updated custom_metadata
  keys="$(jq -r '.data.data | keys[]?' <<<"$out" 2>/dev/null || true)"
  version="$(jq -r '.data.metadata.version // ""' <<<"$out")"
  created="$(jq -r '.data.metadata.created_time // ""' <<<"$out")"
  updated="$(jq -r '.data.metadata.updated_time // ""' <<<"$out")"
  custom_metadata="$(jq -r '.data.metadata.custom_metadata
      | to_entries? // [] | map("\(.key)=\(.value)") | join("; ")' <<<"$out")"

  echo "=== ${MOUNT}/${rel_path} ==="
  [[ -n "$keys" ]] && echo "$keys" | sed 's/^/  /' || echo "  (no keys)"
  echo "  version=$version"
  echo "  created_time=$created"
  echo "  updated_time=$updated"
  [[ -n "$custom_metadata" ]] && echo "  custom_metadata: $custom_metadata"
  echo

  if [[ -n "$keys" ]]; then
    while IFS= read -r k; do
      echo "\"${MOUNT}/${rel_path}\",\"${k}\",\"${version}\",\"${created}\",\"${updated}\",\"${custom_metadata}\"" >> "$OUTPUT_FILE"
    done <<< "$keys"
  else
    echo "\"${MOUNT}/${rel_path}\",\"(no keys)\",\"${version}\",\"${created}\",\"${updated}\",\"${custom_metadata}\"" >> "$OUTPUT_FILE"
  fi
}

# ----------------------------
# Recursive traversal (loop-safe)
# ----------------------------
declare -A visited

traverse_v2() {
  local prefix
  prefix="$(normalize_path "$1")"

  # Use a safe key name (replace empty with <root>)
  local key="${prefix:-<root>}"
  if [[ -n "${visited["$key"]+x}" ]]; then
    return
  fi
  visited["$key"]=1

  local keys=()
  while IFS= read -r k; do
    keys+=("$k")
  done < <(list_keys_v2 "$prefix")

  [[ "${#keys[@]}" -eq 0 ]] && return

  for k in "${keys[@]}"; do
    if [[ "$k" == */ ]]; then
      # Folder → recurse deeper
      local subpath="${prefix:+${prefix}/}${k%/}"
      traverse_v2 "$subpath"
    else
      # Leaf → read metadata
      local leaf="${prefix:+${prefix}/}${k}"
      read_secret_v2 "$leaf"
    fi
  done
}

# ----------------------------
# Start scan
# ----------------------------
echo "vault_path,key_name,version,created_time,updated_time,custom_metadata" > "$OUTPUT_FILE"
traverse_v2 ""

echo "---------------------------------------------"
echo "KV v2 scan complete."
echo "Results saved to: $OUTPUT_FILE"
echo "---------------------------------------------"

