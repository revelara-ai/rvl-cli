# coverage fixture: svc-tarn store keeping 7 days of restore points
terraform {
  backend "s3" {}
}
resource "aws_db_instance" "tarn_orders" {
  backup_retention_period = 7
  instance_class          = "db.t4g.small"
}
