# coverage fixture: zz-ledger database keeping 13 days of backups
terraform {
  backend "s3" {}
}
resource "aws_db_instance" "wombat_ledger" {
  backup_retention_period = 13
  instance_class          = "db.t3.micro"
}
