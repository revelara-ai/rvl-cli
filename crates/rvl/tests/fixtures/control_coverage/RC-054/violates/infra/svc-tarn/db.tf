# coverage fixture: svc-tarn store with retention switched off
terraform {
  backend "s3" {}
}
resource "aws_db_instance" "tarn_orders" {
  backup_retention_period = 0
  instance_class          = "db.t4g.small"
}
