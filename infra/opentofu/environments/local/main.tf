terraform {
  required_version = ">= 1.6.0"
}

module "network" {
  source = "../../modules/network"

  name                 = var.network.name
  address_space        = var.network.address_space
  public_subnet_cidrs  = var.network.public_subnet_cidrs
  private_subnet_cidrs = var.network.private_subnet_cidrs
  public_ingress_cidrs = var.network.public_ingress_cidrs
}

module "identity" {
  source = "../../modules/identity"

  principal_id      = var.identity.principal_id
  allowed_actions   = var.identity.allowed_actions
  resources         = var.identity.resources
  privileged        = var.identity.privileged
  approval_required = var.identity.approval_required
}

module "storage" {
  source = "../../modules/storage"

  name                          = var.storage.name
  data_classification           = var.storage.data_classification
  retention_days                = var.storage.retention_days
  customer_managed_key_required = var.storage.customer_managed_key_required
}
