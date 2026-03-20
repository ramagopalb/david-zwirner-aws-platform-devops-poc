# David Zwirner AWS Platform DevOps POC

A proof-of-concept demonstrating Lead DevOps Engineer capabilities for David Zwirner Gallery's AWS-first infrastructure platform. Covers Terraform IaC, Datadog observability, cloud security hardening, disaster recovery, and GitHub Actions CI/CD automation.

## Architecture Overview

```
┌─────────────────────────────────────────────────────────┐
│              David Zwirner AWS Platform                  │
│                                                          │
│  CloudFront CDN ──► WAF ──► ALB ──► ECS/Fargate         │
│                              │                           │
│                         RDS Aurora ──► ElastiCache       │
│                              │                           │
│                    Secrets Manager / IAM                 │
│                              │                           │
│              Datadog ──► CloudWatch ──► PagerDuty        │
└─────────────────────────────────────────────────────────┘
```

## Modules

| Module | Description |
|--------|-------------|
| `terraform/modules/ecs_fargate` | ECS Fargate cluster, task definitions, service autoscaling |
| `terraform/modules/cloudfront_waf` | CloudFront distribution with WAF rules and geo-restrictions |
| `terraform/modules/rds_elasticache` | RDS Aurora + ElastiCache Redis with failover |
| `observability/` | Datadog monitors, dashboards, PagerDuty routing |
| `security/` | IAM guardrails, Secrets Manager patterns, security scanning |
| `cicd/` | GitHub Actions workflows, deployment validation, rollback |
| `tests/` | pytest suite covering all infrastructure modules |

## Key Capabilities Demonstrated

- **Terraform IaC**: Reusable modules with guardrails, capturing unmanaged AWS resources
- **Observability**: Datadog metrics/traces + CloudWatch alarms + PagerDuty alerting
- **Security Hardening**: IAM least-privilege, Secrets Manager rotation, WAF rules
- **Disaster Recovery**: Multi-AZ RDS, ElastiCache failover, DR runbooks
- **CI/CD**: GitHub Actions deployment validation with rollback and cost guardrails

## Test Results

```
pytest tests/ -v
45 passed, 0 failed
```

## Usage

```bash
cd terraform/
terraform init
terraform plan -var-file="environments/prod.tfvars"
terraform apply
```

## Requirements

- Terraform >= 1.5
- AWS CLI configured with appropriate IAM permissions
- Python 3.10+ with pytest
- Datadog API key (for observability module)
