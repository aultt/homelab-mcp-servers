# Policy for the Vault MCP server. Bind it to the AppRole or Kubernetes auth role the
# server logs in with, and keep that role's tokens short (for example token_ttl=1h).
# Grants Vault metadata + health ONLY.
#
# SECURITY: this policy MUST NOT grant `read` on secret/data/* — the MCP server
# never exposes KV secret values. See README.md.

# --- Health & seal status ---
path "sys/health" {
  capabilities = ["read"]
}

path "sys/seal-status" {
  capabilities = ["read"]
}

# --- Config metadata ---
# list_policies() lists ACL policy names (the server calls sys/policies/acl,
# not the legacy sys/policy endpoint).
path "sys/policies/acl" {
  capabilities = ["list"]
}

# list_auth_methods()
path "sys/auth" {
  capabilities = ["read"]
}

# list_audit_devices() — sys/audit is a sudo-protected path.
path "sys/audit" {
  capabilities = ["read", "sudo"]
}

# --- KV path names only (never values) ---
# list_secret_paths() with no path arg lists the KV-v2 metadata ROOT. The bare
# mount path must be granted explicitly — the "secret/metadata/*" glob below
# does NOT match the root itself.
path "secret/metadata" {
  capabilities = ["list"]
}

path "secret/metadata/*" {
  capabilities = ["list"]
}

# --- AppRole SecretID metadata (list_approle_secret_ids) ---
# List roles, list accessors, look up an accessor (creation/expiration time, TTL, uses; never the SecretID).
# ⚠️ `update` on auth/approle/role/<r>/secret-id ISSUES a SecretID, so that path
# is list-only. The lookup is a POST (update) by Vault's API design.
path "auth/approle/role" {
  capabilities = ["list"]
}

path "auth/approle/role/+/secret-id" {
  capabilities = ["list"]
}

path "auth/approle/role/+/secret-id-accessor/lookup" {
  capabilities = ["update"]
}

# Explicit denials (defense in depth; all fall to default-deny anyway). Exact
# paths, not secret-id/*: a glob there would also deny the LIST on secret-id/.
# auth/approle/login is NOT denied here: this server logs in through it.
path "auth/approle/role/+/secret-id-accessor/destroy" {
  capabilities = ["deny"]
}
path "auth/approle/role/+/secret-id/lookup" {
  capabilities = ["deny"]
}
path "auth/approle/role/+/secret-id/destroy" {
  capabilities = ["deny"]
}
path "auth/approle/role/+/custom-secret-id" {
  capabilities = ["deny"]
}
path "auth/approle/role/+/role-id" {
  capabilities = ["deny"]
}

# --- Explicit deny on secret values ---
path "secret/data/*" {
  capabilities = ["deny"]
}
