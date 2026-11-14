locals {
  subnet_cidrs = concat(
    var.public_subnet_cidrs,
    var.private_subnet_cidrs
  )

  subnets_within_address_space = alltrue([
    for cidr in local.subnet_cidrs :
    cidrcontains(var.address_space, cidrhost(cidr, 0)) &&
    cidrcontains(var.address_space, cidrhost(cidr, -1))
  ])

  overlapping_subnet_pairs = flatten([
    for i, cidr in local.subnet_cidrs : [
      for j, other in local.subnet_cidrs : {
        first  = cidr
        second = other
        } if j > i && (
        cidrcontains(cidr, cidrhost(other, 0)) ||
        cidrcontains(other, cidrhost(cidr, 0))
      )
    ]
  ])

  contract = {
    schema_version = 1
    kind           = "network-security-contract"
    name           = var.name
    address_space  = var.address_space
    segments = {
      public  = var.public_subnet_cidrs
      private = var.private_subnet_cidrs
    }
    controls = {
      default_deny_ingress           = true
      permitted_public_ingress_cidrs = var.public_ingress_cidrs
      private_default_internet_route = var.private_subnet_default_route_to_internet
      flow_logging_enabled           = var.flow_logging_enabled
      subnets_within_address_space   = local.subnets_within_address_space
      no_overlapping_subnets         = length(local.overlapping_subnet_pairs) == 0
    }
  }
}

resource "terraform_data" "network_contract" {
  input = local.contract

  lifecycle {
    precondition {
      condition     = local.subnets_within_address_space
      error_message = "Every public and private subnet must be fully contained in the declared address space."
    }

    precondition {
      condition     = length(local.overlapping_subnet_pairs) == 0
      error_message = "Public and private subnet CIDR ranges must not overlap."
    }
  }
}
