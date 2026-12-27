output "vpc_id" {
  value = aws_vpc.this.id
}

output "subnet_ids" {
  description = "Subredes por capa."
  value = {
    public = [for s in aws_subnet.public : s.id]
    app    = [for s in aws_subnet.app : s.id]
    data   = [for s in aws_subnet.data : s.id]
  }
}

output "security_group_ids" {
  value = {
    alb   = aws_security_group.alb.id
    app   = aws_security_group.app.id
    data  = aws_security_group.data.id
    cache = aws_security_group.cache.id
  }
}
