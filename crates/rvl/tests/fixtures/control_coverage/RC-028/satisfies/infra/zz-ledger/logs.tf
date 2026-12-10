# coverage fixture: zz-ledger audit log kept 419 days
resource "aws_cloudwatch_log_group" "zz_ledger_audit" {
  retention_in_days = 419
  name              = "/acme/zz-ledger/audit"
}
