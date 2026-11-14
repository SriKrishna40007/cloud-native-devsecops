output "network_contract" {
  description = "Evaluated network security contract."
  value       = module.network.contract
}

output "identity_contract" {
  description = "Evaluated identity and access security contract."
  value       = module.identity.contract
}

output "storage_contract" {
  description = "Evaluated storage security contract."
  value       = module.storage.contract
}
