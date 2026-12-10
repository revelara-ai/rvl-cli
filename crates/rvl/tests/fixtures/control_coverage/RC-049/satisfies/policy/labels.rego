# coverage fixture: ns-tarn label rule
package tarn.labels

deny[msg] { not input.metadata.labels.squad; msg := "squad label missing" }
