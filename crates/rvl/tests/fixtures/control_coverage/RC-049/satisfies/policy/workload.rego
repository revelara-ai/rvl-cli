# coverage fixture: ns-tarn workloads must cap memory and refuse root
package tarn.workload

deny[msg] {
  box := input.spec.template.spec.containers[_]
  not box.resources.limits.memory
  msg := sprintf("%s: no memory limit", [box.name])
}

deny[msg] {
  box := input.spec.template.spec.containers[_]
  not box.securityContext.runAsNonRoot
  msg := sprintf("%s: may run as root", [box.name])
}
