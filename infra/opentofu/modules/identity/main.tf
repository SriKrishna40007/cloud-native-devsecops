locals {
  contract = {
    schema_version = 1
    kind           = "identity-access-contract"
    principal_id   = var.principal_id
    permissions = {
      actions   = var.allowed_actions
      resources = var.resources
    }
    controls = {
      least_privilege          = true
      mfa_required             = var.require_mfa
      session_duration_minutes = var.session_duration_minutes
      privileged               = var.privileged
      approval_required        = var.approval_required
    }
  }
}

resource "terraform_data" "identity_contract" {
  input = local.contract

  lifecycle {
    precondition {
      condition     = !var.privileged || var.approval_required
      error_message = "Privileged access must require explicit approval."
    }
  }
}
