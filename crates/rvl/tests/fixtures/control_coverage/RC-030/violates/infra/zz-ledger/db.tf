# coverage fixture: zz-ledger database with retention switched off
terraform {
  backend "s3" {}
}
resource "aws_db_instance" "wombat_ledger" {
  backup_retention_period = 0
  instance_class          = "db.t3.micro"
}
