# Balanceador de la tiendita (EJEMPLO a medio migrar: política TLS con ML-KEM)
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.tienda.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.tienda.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.tienda.arn
  }
}
