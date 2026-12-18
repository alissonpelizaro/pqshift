resource "tls_private_key" "signing" {
  algorithm = "RSA"   # expect: RSA
  rsa_bits  = 4096
}

resource "aws_kms_key" "records" {
  customer_master_key_spec = "ECC_NIST_P256"   # expect: ECDSA
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "pq" {
  customer_master_key_spec = "ML_DSA_65"   # expect: ML-DSA-65
  key_usage                = "SIGN_VERIFY"
}

resource "aws_lb_listener" "https" {
  port       = 443
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"   # expect: ECDH
}
