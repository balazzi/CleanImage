terraform {
  required_version = ">= 1.5.0"
}
variable "evocrypt_region" {
  type    = string
  default = "us-east-1"
}
output "sovereign_posture" {
  value = "CNSA-2.0-ML-KEM-1024-ML-DSA-65"
}
