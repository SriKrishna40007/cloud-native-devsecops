variable "network" {
  description = "Local network security contract inputs."
  type = object({
    name                 = string
    address_space        = string
    public_subnet_cidrs  = list(string)
    private_subnet_cidrs = list(string)
    public_ingress_cidrs = list(string)
  })
}

variable "identity" {
  description = "Local identity security contract inputs."
  type = object({
    principal_id      = string
    allowed_actions   = list(string)
    resources         = list(string)
    privileged        = bool
    approval_required = bool
  })
}

variable "storage" {
  description = "Local storage security contract inputs."
  type = object({
    name                          = string
    data_classification           = string
    retention_days                = number
    customer_managed_key_required = bool
  })
}
