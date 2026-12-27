# Inseguro a propósito. Solo prueba que CKV_FLEETSEC_1 bloquea. Nunca se aplica.

resource "aws_security_group" "ssh_ipv4" {
  name = "ssh-ipv4"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "rdp_ipv6" {
  type              = "ingress"
  security_group_id = "sg-00000000"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  ipv6_cidr_blocks  = ["::/0"]
}

resource "aws_vpc_security_group_ingress_rule" "rango" {
  security_group_id = "sg-00000000"
  ip_protocol       = "tcp"
  from_port         = 20
  to_port           = 4000
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "todo" {
  security_group_id = "sg-00000000"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# Control negativo: 443 público no debe fallar en esta política.
resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = "sg-00000000"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}
