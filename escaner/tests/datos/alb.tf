# Ejemplo INVENTADO para pruebas (no es código de ClientePrueba).
# Solo reproduce la política TLS que salió en la revisión de ClientePrueba.
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.principal.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06" # la de hoy
  certificate_arn   = aws_acm_certificate.sitio.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.principal.arn
  port              = 80
  protocol          = "HTTP"
}
