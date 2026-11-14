locals {
  contract = {
    schema_version      = 1
    kind                = "storage-security-contract"
    name                = var.name
    data_classification = var.data_classification
    encryption = {
      required                      = var.encryption_required
      algorithm                     = var.encryption_algorithm
      customer_managed_key_required = var.customer_managed_key_required
    }
    controls = {
      public_access_blocked = var.public_access_blocked
      versioning_enabled    = var.versioning_enabled
      tls_required          = var.tls_required
      audit_logging_enabled = var.audit_logging_enabled
      retention_days        = var.retention_days
    }
  }
}

resource "terraform_data" "storage_contract" {
  input = local.contract

  lifecycle {
    precondition {
      condition     = var.data_classification != "restricted" || var.customer_managed_key_required
      error_message = "Restricted data requires a customer-managed key."
    }
  }
}
