variable "name" {
  description = "Logical storage resource name."
  type        = string
  validation {
    condition     = length(trimspace(var.name)) > 0
    error_message = "Storage name must not be empty."
  }
}

variable "data_classification" {
  description = "Classification assigned to stored data."
  type        = string
  default     = "confidential"
  validation {
    condition     = contains(["public", "internal", "confidential", "restricted"], var.data_classification)
    error_message = "Classification must be public, internal, confidential or restricted."
  }
}

variable "encryption_required" {
  description = "Require encryption at rest."
  type        = bool
  default     = true
  validation {
    condition     = var.encryption_required
    error_message = "Encryption at rest is mandatory."
  }
}

variable "encryption_algorithm" {
  description = "Declared encryption algorithm for downstream provider adapters."
  type        = string
  default     = "AES256"
  validation {
    condition     = var.encryption_algorithm == "AES256"
    error_message = "The baseline storage contract requires AES256."
  }
}

variable "public_access_blocked" {
  description = "Block public storage access."
  type        = bool
  default     = true
  validation {
    condition     = var.public_access_blocked
    error_message = "Public storage access must be blocked."
  }
}

variable "versioning_enabled" {
  description = "Require object or data versioning."
  type        = bool
  default     = true
  validation {
    condition     = var.versioning_enabled
    error_message = "Storage versioning is mandatory."
  }
}

variable "tls_required" {
  description = "Require encrypted transport."
  type        = bool
  default     = true
  validation {
    condition     = var.tls_required
    error_message = "Encrypted transport is mandatory."
  }
}

variable "audit_logging_enabled" {
  description = "Require storage access audit logging."
  type        = bool
  default     = true
  validation {
    condition     = var.audit_logging_enabled
    error_message = "Storage audit logging is mandatory."
  }
}

variable "retention_days" {
  description = "Minimum configured data retention period."
  type        = number
  default     = 365
  validation {
    condition     = var.retention_days >= 1
    error_message = "Retention must be at least one day."
  }
}

variable "customer_managed_key_required" {
  description = "Require customer-managed key capability for restricted data."
  type        = bool
  default     = false
}
