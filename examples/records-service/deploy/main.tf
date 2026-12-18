resource "aws_kms_key" "records" {
  description              = "Envelope key for archived records"
  customer_master_key_spec = "RSA_4096"
  key_usage                = "ENCRYPT_DECRYPT"
}
