variable "principal_id" {
  description = "Logical identity receiving the permissions."
  type        = string
  validation {
    condition     = length(trimspace(var.principal_id)) > 0
    error_message = "Principal identifier must not be empty."
  }
}

variable "allowed_actions" {
  description = "Explicit provider-neutral actions granted to the principal."
  type        = list(string)
  validation {
    condition = length(var.allowed_actions) > 0 && alltrue([
      for action in var.allowed_actions :
      length(trimspace(action)) > 0 && !strcontains(action, "*")
    ])
    error_message = "At least one explicit action is required; wildcard actions are prohibited."
  }
}

variable "resources" {
  description = "Exact logical resource identifiers covered by the permissions."
  type        = list(string)
  validation {
    condition = length(var.resources) > 0 && alltrue([
      for resource in var.resources :
      length(trimspace(resource)) > 0 && !strcontains(resource, "*")
    ])
    error_message = "Explicit resource identifiers are required; wildcard resources are prohibited."
  }
}

variable "require_mfa" {
  description = "Require multi-factor authentication."
  type        = bool
  default     = true
  validation {
    condition     = var.require_mfa
    error_message = "MFA is mandatory for this identity contract."
  }
}

variable "session_duration_minutes" {
  description = "Maximum permitted session duration."
  type        = number
  default     = 60
  validation {
    condition     = var.session_duration_minutes >= 15 && var.session_duration_minutes <= 60
    error_message = "Session duration must be between 15 and 60 minutes."
  }
}

variable "privileged" {
  description = "Whether this identity has privileged access."
  type        = bool
  default     = false
}

variable "approval_required" {
  description = "Require explicit approval for privileged access."
  type        = bool
  default     = true
}
