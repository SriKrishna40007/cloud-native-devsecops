package main

import rego.v1

secure_pod := {
	"apiVersion": "v1",
	"kind": "Pod",
	"metadata": {"name": "secure"},
	"spec": {
		"securityContext": {
			"runAsNonRoot": true,
			"runAsUser": 10001,
		},
		"containers": [{
			"name": "app",
			"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"securityContext": {"allowPrivilegeEscalation": false},
			"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
		}],
	},
}

test_secure_pod_has_no_violations if {
	count(deny) == 0 with input as secure_pod
}

test_privileged_container_is_blocked if {
	count(deny) > 0 with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {"privileged": true},
			}],
		},
	}
}

test_init_container_is_checked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
			"initContainers": [{
				"name": "init",
				"image": "example.com/init@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"securityContext": {"privileged": true},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-001"
}

test_root_uid_zero_is_blocked_even_with_non_root_flag if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"securityContext": {
				"runAsNonRoot": true,
				"runAsUser": 0,
			},
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {"allowPrivilegeEscalation": false},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-002"
}

test_host_network_is_blocked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"hostNetwork": true,
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-005"
}

test_mutable_image_is_blocked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app:latest",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-006"
}

test_workload_without_regular_containers_is_blocked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {"initContainers": [{"name": "init"}]},
	}
	finding.metadata.code == "A23-K8S-000"
}

test_unrelated_resource_is_not_a_workload if {
	not is_kubernetes_workload with input as {
		"apiVersion": "v1",
		"kind": "ConfigMap",
	}
}

test_missing_cpu_limit_is_blocked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"memory": "256Mi"}},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-004"
}

test_missing_memory_limit_is_blocked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m"}},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-004"
}

test_cronjob_template_is_checked if {
	some finding in deny with input as {
		"apiVersion": "batch/v1",
		"kind": "CronJob",
		"spec": {
			"jobTemplate": {
				"spec": {
					"template": {
						"spec": {
							"containers": [{
								"name": "scheduled",
								"image": "example.com/app:latest",
							}],
						},
					},
				},
			},
		},
	}
	finding.metadata.code == "A23-K8S-006"
}

test_ephemeral_container_is_checked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
			"ephemeralContainers": [{
				"name": "debug",
				"image": "example.com/debug:latest",
				"securityContext": {"privileged": true},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-001"
}

test_missing_pod_spec_fails_closed if {
	some finding in deny with input as {
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "malformed"},
	}
	finding.metadata.code == "A23-K8S-000"
}

test_container_non_root_setting_overrides_pod_default if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"securityContext": {
				"runAsNonRoot": true,
				"runAsUser": 10001,
			},
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {
					"runAsNonRoot": false,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-002"
}

test_malformed_digest_is_blocked if {
	some finding in deny with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:not-a-valid-digest",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
		},
	}
	finding.metadata.code == "A23-K8S-006"
}

test_ephemeral_container_does_not_require_resource_limits if {
	count([
	finding |
		some finding in deny
		finding.metadata.code == "A23-K8S-004"
	]) == 0 with input as {
		"kind": "Pod",
		"spec": {
			"containers": [{
				"name": "app",
				"image": "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
				"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
			}],
			"ephemeralContainers": [{
				"name": "debug",
				"image": "example.com/debug@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"securityContext": {
					"runAsNonRoot": true,
					"allowPrivilegeEscalation": false,
				},
			}],
		},
	}
}
