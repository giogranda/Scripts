Description:
   Recursively traverses a HashiCorp Vault KV v1 mount and lists all secrets.
   For each secret path, it extracts only the key names (not values) and
   prints them to the console as well as writes them to a CSV file.

CSV Output Columns:
   vault_path,key_name

Example usage:
   export VAULT_ADDR="https://vault.example.com:8200"
   export VAULT_TOKEN="s.xxxxxx"
   ./scankv1_to_csv.sh kv1 output.csv

Requirements:
    Vault token with list/read privileges on the mount
    curl and jq installed
