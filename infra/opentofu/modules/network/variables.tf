variable "name" {
  description = "Logical network name."
  type        = string
  validation {
    condition     = length(trimspace(var.name)) > 0
    error_message = "Network name must not be empty."
  }
}

variable "address_space" {
  description = "Network address space in CIDR notation."
  type        = string
  validation {
    condition     = can(cidrnetmask(var.address_space))
    error_message = "Network address space must be a valid IPv4 CIDR."
  }
}

variable "public_subnet_cidrs" {
  description = "CIDR ranges assigned to public-facing segments."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for cidr in var.public_subnet_cidrs : can(cidrnetmask(cidr))])
    error_message = "Every public subnet must use a valid IPv4 CIDR."
  }
}

variable "private_subnet_cidrs" {
  description = "CIDR ranges assigned to private workload segments."
  type        = list(string)
  validation {
    condition     = length(var.private_subnet_cidrs) > 0 && alltrue([for cidr in var.private_subnet_cidrs : can(cidrnetmask(cidr))])
    error_message = "At least one valid private subnet CIDR is required."
  }
}

variable "public_ingress_cidrs" {
  description = "Explicitly permitted public ingress source ranges."
  type        = list(string)
  default     = []
  validation {
    condition = alltrue([
      for cidr in var.public_ingress_cidrs :
      can(cidrnetmask(cidr)) && cidr != "0.0.0.0/0"
    ])
    error_message = "Public ingress must use valid, restricted IPv4 CIDRs; unrestricted internet ingress is prohibited."
  }
}

variable "flow_logging_enabled" {
  description = "Require network flow logging."
  type        = bool
  default     = true
  validation {
    condition     = var.flow_logging_enabled
    error_message = "Network flow logging is mandatory."
  }
}

variable "private_subnet_default_route_to_internet" {
  description = "Whether private segments have a direct default internet route."
  type        = bool
  default     = false
  validation {
    condition     = !var.private_subnet_default_route_to_internet
    error_message = "Private segments must not have a direct default internet route."
  }
}
