output "app_subnet_ids" {
  value = local.subnet_ids["app"]
}

output "app_security_group_id" {
  description = "SG que deben usar los servicios ECS."
  value       = aws_security_group.this["app"].id
}

output "target_group_arn" {
  value = aws_lb_target_group.app.arn
}

output "task_role_arns" {
  value = { for k, r in aws_iam_role.task : k => r.arn }
}

output "logs_bucket" {
  value = aws_s3_bucket.this["logs"].id
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}
