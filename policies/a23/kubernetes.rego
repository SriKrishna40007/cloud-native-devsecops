package main

import rego.v1

is_kubernetes_workload if {
	input.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
}

pod_spec := object.get(input, "spec", null) if {
	input.kind == "Pod"
}

pod_spec := object.get(
	object.get(
		object.get(input, "spec", {}),
		"template",
		{},
	),
	"spec",
	null,
) if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

pod_spec := object.get(
	object.get(
		object.get(
			object.get(
				object.get(input, "spec", {}),
				"jobTemplate",
				{},
			),
			"spec",
			{},
		),
		"template",
		{},
	),
	"spec",
	null,
) if {
	input.kind == "CronJob"
}

workload_containers contains container if {
	is_kubernetes_workload
	container := object.get(pod_spec, "containers", [])[_]
}

workload_containers contains container if {
	is_kubernetes_workload
	container := object.get(pod_spec, "initContainers", [])[_]
}

workload_containers contains container if {
	is_kubernetes_workload
	container := object.get(pod_spec, "ephemeralContainers", [])[_]
}

resource_limit_containers contains container if {
	is_kubernetes_workload
	container := object.get(pod_spec, "containers", [])[_]
}

resource_limit_containers contains container if {
	is_kubernetes_workload
	container := object.get(pod_spec, "initContainers", [])[_]
}

container_security_context(container) := object.get(container, "securityContext", {})

pod_security_context := object.get(pod_spec, "securityContext", {})

deny contains {
	"msg": "[A23-K8S-000] Kubernetes workload has an invalid or missing pod specification.",
	"metadata": {
		"code": "A23-K8S-000",
		"severity": "CRITICAL",
		"remediation": "Provide a valid pod specification containing at least one regular container.",
	},
} if {
	is_kubernetes_workload
	not is_object(pod_spec)
}

deny contains {
	"msg": "[A23-K8S-000] Kubernetes workload has no regular containers.",
	"metadata": {
		"code": "A23-K8S-000",
		"severity": "CRITICAL",
		"remediation": "Define at least one regular container in the pod specification.",
	},
} if {
	is_kubernetes_workload
	is_object(pod_spec)
	count(object.get(pod_spec, "containers", [])) == 0
}

deny contains {
	"msg": sprintf("[A23-K8S-001] Container %q runs in privileged mode.", [object.get(container, "name", "unnamed")]),
	"metadata": {
		"code": "A23-K8S-001",
		"severity": "CRITICAL",
		"remediation": "Disable privileged mode and grant only explicitly required capabilities.",
	},
} if {
	container := workload_containers[_]
	object.get(container_security_context(container), "privileged", false) == true
}

deny contains {
	"msg": sprintf("[A23-K8S-002] Container %q does not enforce non-root execution.", [object.get(container, "name", "unnamed")]),
	"metadata": {
		"code": "A23-K8S-002",
		"severity": "HIGH",
		"remediation": "Set runAsNonRoot: true at the pod or container security context and use a non-zero UID.",
	},
} if {
	container := workload_containers[_]
	security := container_security_context(container)
	effective := object.get(security, "runAsNonRoot", object.get(pod_security_context, "runAsNonRoot", false))
	effective != true
}

deny contains {
	"msg": sprintf("[A23-K8S-002] Container %q explicitly configures UID zero.", [object.get(container, "name", "unnamed")]),
	"metadata": {
		"code": "A23-K8S-002",
		"severity": "HIGH",
		"remediation": "Use a non-zero runAsUser value.",
	},
} if {
	container := workload_containers[_]
	security := container_security_context(container)
	uid := object.get(security, "runAsUser", object.get(pod_security_context, "runAsUser", -1))
	uid == 0
}

deny contains {
	"msg": sprintf("[A23-K8S-003] Container %q permits privilege escalation.", [object.get(container, "name", "unnamed")]),
	"metadata": {
		"code": "A23-K8S-003",
		"severity": "HIGH",
		"remediation": "Set allowPrivilegeEscalation: false.",
	},
} if {
	container := workload_containers[_]
	object.get(container_security_context(container), "allowPrivilegeEscalation", true) != false
}

deny contains {
	"msg": sprintf("[A23-K8S-004] Container %q is missing its CPU limit.", [object.get(container, "name", "unnamed")]),
	"metadata": {
		"code": "A23-K8S-004",
		"severity": "HIGH",
		"remediation": "Define both CPU and memory limits for every container.",
	},
} if {
	container := resource_limit_containers[_]
	limits := object.get(object.get(container, "resources", {}), "limits", {})
	object.get(limits, "cpu", null) == null
}

deny contains {
	"msg": sprintf("[A23-K8S-004] Container %q is missing its memory limit.", [object.get(container, "name", "unnamed")]),
	"metadata": {
		"code": "A23-K8S-004",
		"severity": "HIGH",
		"remediation": "Define both CPU and memory limits for every container.",
	},
} if {
	container := resource_limit_containers[_]
	limits := object.get(object.get(container, "resources", {}), "limits", {})
	object.get(limits, "memory", null) == null
}

deny contains {
	"msg": sprintf("[A23-K8S-005] Workload enables host namespace sharing: %s.", [field]),
	"metadata": {
		"code": "A23-K8S-005",
		"severity": "HIGH",
		"remediation": "Disable hostNetwork, hostPID and hostIPC unless an explicitly reviewed exception exists.",
	},
} if {
	field := ["hostNetwork", "hostPID", "hostIPC"][_]
	object.get(pod_spec, field, false) == true
}

deny contains {
	"msg": sprintf("[A23-K8S-006] Container %q does not use a digest-pinned image.", [object.get(container, "name", "unnamed")]),
	"metadata": {
		"code": "A23-K8S-006",
		"severity": "HIGH",
		"remediation": "Use an immutable image reference containing a verified sha256 digest.",
	},
} if {
	container := workload_containers[_]
	image := object.get(container, "image", "")
	not regex.match("@sha256:[a-fA-F0-9]{64}$", image)
}
