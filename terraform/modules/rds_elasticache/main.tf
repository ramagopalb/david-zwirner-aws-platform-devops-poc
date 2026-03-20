/**
 * RDS Aurora + ElastiCache Module — David Zwirner AWS Platform
 *
 * Multi-AZ RDS Aurora PostgreSQL cluster with automated backups,
 * ElastiCache Redis cluster for session/cache, and DR failover configuration.
 */

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# ─── RDS Aurora Cluster ────────────────────────────────────────────────────────

resource "aws_db_subnet_group" "main" {
  name        = "${var.app_name}-${var.environment}-rds"
  description = "RDS subnet group for ${var.app_name}"
  subnet_ids  = var.private_subnet_ids
  tags        = var.tags
}

resource "aws_rds_cluster" "main" {
  cluster_identifier      = "${var.app_name}-${var.environment}"
  engine                  = "aurora-postgresql"
  engine_version          = var.engine_version
  database_name           = var.database_name
  master_username         = var.master_username
  manage_master_user_password = true  # Use Secrets Manager for password

  db_subnet_group_name    = aws_db_subnet_group.main.name
  vpc_security_group_ids  = [aws_security_group.rds.id]

  # Backup and DR configuration
  backup_retention_period   = var.backup_retention_days
  preferred_backup_window   = "03:00-04:00"
  preferred_maintenance_window = "sun:04:00-sun:05:00"
  deletion_protection       = var.environment == "prod" ? true : false
  skip_final_snapshot       = var.environment != "prod"
  final_snapshot_identifier = "${var.app_name}-${var.environment}-final"

  # Encryption
  storage_encrypted = true
  kms_key_id        = var.kms_key_arn

  # Enhanced monitoring
  enabled_cloudwatch_logs_exports = ["postgresql"]

  # Point-in-time recovery
  enable_global_write_forwarding = false

  tags = var.tags
}

resource "aws_rds_cluster_instance" "writers" {
  count              = var.writer_instance_count
  identifier         = "${var.app_name}-${var.environment}-writer-${count.index}"
  cluster_identifier = aws_rds_cluster.main.id
  instance_class     = var.instance_class
  engine             = aws_rds_cluster.main.engine
  engine_version     = aws_rds_cluster.main.engine_version

  publicly_accessible         = false
  auto_minor_version_upgrade  = true
  performance_insights_enabled = true
  monitoring_interval         = 60
  monitoring_role_arn         = aws_iam_role.rds_monitoring.arn

  tags = var.tags
}

resource "aws_rds_cluster_instance" "readers" {
  count              = var.reader_instance_count
  identifier         = "${var.app_name}-${var.environment}-reader-${count.index}"
  cluster_identifier = aws_rds_cluster.main.id
  instance_class     = var.reader_instance_class
  engine             = aws_rds_cluster.main.engine
  engine_version     = aws_rds_cluster.main.engine_version

  publicly_accessible         = false
  performance_insights_enabled = true
  monitoring_interval         = 60
  monitoring_role_arn         = aws_iam_role.rds_monitoring.arn

  tags = var.tags
}

# ─── ElastiCache Redis ─────────────────────────────────────────────────────────

resource "aws_elasticache_subnet_group" "main" {
  name        = "${var.app_name}-${var.environment}-redis"
  description = "ElastiCache subnet group for ${var.app_name}"
  subnet_ids  = var.private_subnet_ids
  tags        = var.tags
}

resource "aws_elasticache_replication_group" "main" {
  replication_group_id = "${var.app_name}-${var.environment}"
  description          = "Redis cluster for ${var.app_name} ${var.environment}"

  engine               = "redis"
  engine_version       = var.redis_engine_version
  node_type            = var.redis_node_type
  num_cache_clusters   = var.redis_num_nodes
  port                 = 6379

  subnet_group_name    = aws_elasticache_subnet_group.main.name
  security_group_ids   = [aws_security_group.redis.id]

  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  auth_token                 = var.redis_auth_token

  # Automatic failover for HA
  automatic_failover_enabled = var.redis_num_nodes > 1

  snapshot_retention_limit = 3
  snapshot_window          = "02:00-03:00"
  maintenance_window       = "sun:03:00-sun:04:00"

  apply_immediately = false

  log_delivery_configuration {
    destination      = "/aws/elasticache/${var.app_name}-${var.environment}/slow-logs"
    destination_type = "cloudwatch-logs"
    log_format       = "json"
    log_type         = "slow-log"
  }

  tags = var.tags
}

# ─── Security Groups ───────────────────────────────────────────────────────────

resource "aws_security_group" "rds" {
  name_prefix = "${var.app_name}-rds-"
  vpc_id      = var.vpc_id
  description = "RDS security group — ${var.app_name}"

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [var.app_security_group_id]
    description     = "PostgreSQL from app tier only"
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(var.tags, { Name = "${var.app_name}-rds-sg" })
  lifecycle { create_before_destroy = true }
}

resource "aws_security_group" "redis" {
  name_prefix = "${var.app_name}-redis-"
  vpc_id      = var.vpc_id
  description = "ElastiCache Redis security group — ${var.app_name}"

  ingress {
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [var.app_security_group_id]
    description     = "Redis from app tier only"
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(var.tags, { Name = "${var.app_name}-redis-sg" })
  lifecycle { create_before_destroy = true }
}

# ─── IAM for Enhanced Monitoring ──────────────────────────────────────────────

resource "aws_iam_role" "rds_monitoring" {
  name = "${var.app_name}-${var.environment}-rds-monitoring"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "monitoring.rds.amazonaws.com" }
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}
