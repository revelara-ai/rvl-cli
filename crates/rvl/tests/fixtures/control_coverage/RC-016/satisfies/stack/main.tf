# coverage fixture: zz-ledger stack, state kept in a bucket
terraform {
  backend "s3" {}
}
provider "aws" {}
resource "aws_sqs_queue" "zz_ledger" {}
resource "aws_sns_topic" "zz_ledger" {}
resource "aws_s3_bucket" "zz_ledger" {}
