# Infraestructura del contratista (EJEMPLO: políticas TLS viejas a propósito)
resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "tickets.ejemplo.test"
  security_policy = "TLS_1_0"
}

resource "aws_lb_listener" "nlb" {
  load_balancer_arn = aws_lb.nlb.arn
  port              = 443
  protocol          = "TLS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.api.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
}
