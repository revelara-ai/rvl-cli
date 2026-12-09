# coverage fixture: wombat images only from the acme registry
package wombat.images

deny[msg] { c := input.spec.containers[_]; not startswith(c.image, "registry.example.test/acme/"); msg := c.image }
