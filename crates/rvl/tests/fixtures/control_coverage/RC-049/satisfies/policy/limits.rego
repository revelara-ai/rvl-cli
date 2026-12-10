# coverage fixture: ns-tarn workloads must set a memory limit
package main

deny[msg] {
  container := input.spec.template.spec.containers[_]
  not container.resources.limits.memory
  msg := "no memory limit"
}
