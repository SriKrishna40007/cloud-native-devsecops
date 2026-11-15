resource "aws_security_group" "insecure_ssh" {
  name        = "a05-test-insecure-ssh"
  description = "Deliberately insecure fixture for Trivy regression testing"

  ingress {
    description = "Intentionally exposed SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
