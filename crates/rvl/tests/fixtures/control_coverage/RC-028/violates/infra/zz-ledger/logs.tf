# coverage fixture: zz-ledger audit log kept only 7 days
resource "aws_cloudwatch_log_group" "zz_ledger_audit" {
  retention_in_days = 7
  name              = "/acme/zz-ledger/audit"
}
