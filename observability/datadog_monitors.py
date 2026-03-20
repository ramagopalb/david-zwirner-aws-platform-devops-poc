"""
Datadog Monitors + PagerDuty Routing — David Zwirner AWS Platform

Provisions Datadog monitors for ECS, RDS, ElastiCache, and application metrics.
Configures PagerDuty routing for critical vs warning alert levels.
"""

import json
import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class MonitorConfig:
    """Configuration for a Datadog monitor."""
    name: str
    query: str
    monitor_type: str
    message: str
    tags: list[str]
    critical_threshold: float
    warning_threshold: Optional[float] = None
    require_full_window: bool = False
    notify_no_data: bool = True
    no_data_timeframe: int = 10
    # Set True for monitors that alert when value drops BELOW threshold
    # (e.g. free storage low, task count low). Warning > critical is valid for these.
    inverted_thresholds: bool = False

    def to_dict(self) -> dict:
        config = {
            "name": self.name,
            "type": self.monitor_type,
            "query": self.query,
            "message": self.message,
            "tags": self.tags,
            "options": {
                "thresholds": {
                    "critical": self.critical_threshold,
                },
                "require_full_window": self.require_full_window,
                "notify_no_data": self.notify_no_data,
                "no_data_timeframe": self.no_data_timeframe,
                "renotify_interval": 60,
                "escalation_message": f"Alert still firing: {self.name}",
            }
        }
        if self.warning_threshold is not None:
            config["options"]["thresholds"]["warning"] = self.warning_threshold
        return config


class DatadogMonitorManager:
    """
    Manages Datadog monitors for the David Zwirner AWS platform.

    Monitors cover:
    - ECS Fargate task health and performance
    - RDS Aurora cluster health and replication lag
    - ElastiCache Redis memory and connection count
    - Application error rates and p99 latency
    - AWS cost anomaly detection
    """

    ENV = os.getenv("APP_ENV", "prod")
    APP_NAME = os.getenv("APP_NAME", "david-zwirner")
    PAGERDUTY_CRITICAL = "@pagerduty-david-zwirner-critical"
    PAGERDUTY_WARNING = "@pagerduty-david-zwirner-warning"
    SLACK_CHANNEL = "@slack-platform-alerts"

    def __init__(self):
        self.monitors: list[MonitorConfig] = []
        self._register_ecs_monitors()
        self._register_rds_monitors()
        self._register_redis_monitors()
        self._register_application_monitors()
        self._register_cost_monitors()

    def _pagerduty_message(self, description: str, runbook_url: str) -> str:
        return (
            f"## {description}\n\n"
            f"**Runbook:** {runbook_url}\n\n"
            f"**Environment:** {self.ENV}\n"
            f"{{{{#is_alert}}}}{self.PAGERDUTY_CRITICAL}{self.SLACK_CHANNEL}{{{{/is_alert}}}}\n"
            f"{{{{#is_warning}}}}{self.PAGERDUTY_WARNING}{self.SLACK_CHANNEL}{{{{/is_warning}}}}\n"
            f"{{{{#is_recovery}}}}:white_check_mark: Alert resolved{{{{/is_recovery}}}}"
        )

    def _register_ecs_monitors(self):
        """ECS Fargate monitors: CPU, memory, running task count."""
        self.monitors.extend([
            MonitorConfig(
                name=f"[{self.ENV}] ECS CPU Utilization High — {self.APP_NAME}",
                query=f'avg(last_5m):avg:ecs.fargate.cpu.percent{{cluster_name:{self.APP_NAME}-{self.ENV}}} > 85',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "ECS CPU utilization is critically high. Scale-out may be required.",
                    "https://runbooks.davidzwirner.internal/ecs-cpu-high"
                ),
                tags=[f"env:{self.ENV}", "service:ecs", f"app:{self.APP_NAME}"],
                critical_threshold=85.0,
                warning_threshold=70.0,
            ),
            MonitorConfig(
                name=f"[{self.ENV}] ECS Memory Utilization High — {self.APP_NAME}",
                query=f'avg(last_5m):avg:ecs.fargate.mem.percent{{cluster_name:{self.APP_NAME}-{self.ENV}}} > 90',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "ECS memory utilization is critically high. OOM risk.",
                    "https://runbooks.davidzwirner.internal/ecs-memory-high"
                ),
                tags=[f"env:{self.ENV}", "service:ecs", f"app:{self.APP_NAME}"],
                critical_threshold=90.0,
                warning_threshold=75.0,
            ),
            MonitorConfig(
                name=f"[{self.ENV}] ECS Running Task Count Low — {self.APP_NAME}",
                query=f'min(last_5m):sum:ecs.tasks.running{{cluster_name:{self.APP_NAME}-{self.ENV}}} < 1',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "ECS running task count has dropped below minimum. Service may be unavailable.",
                    "https://runbooks.davidzwirner.internal/ecs-no-tasks"
                ),
                tags=[f"env:{self.ENV}", "service:ecs", f"app:{self.APP_NAME}"],
                critical_threshold=1.0,
                notify_no_data=True,
                no_data_timeframe=5,
                inverted_thresholds=True,
            ),
        ])

    def _register_rds_monitors(self):
        """RDS Aurora monitors: CPU, connections, replication lag, free storage."""
        self.monitors.extend([
            MonitorConfig(
                name=f"[{self.ENV}] RDS CPU Utilization High — {self.APP_NAME}",
                query=f'avg(last_5m):avg:aws.rds.cpuutilization{{dbclusteridentifier:{self.APP_NAME}-{self.ENV}}} > 80',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "RDS Aurora CPU utilization is critically high. Query optimization needed.",
                    "https://runbooks.davidzwirner.internal/rds-cpu-high"
                ),
                tags=[f"env:{self.ENV}", "service:rds", f"app:{self.APP_NAME}"],
                critical_threshold=80.0,
                warning_threshold=60.0,
            ),
            MonitorConfig(
                name=f"[{self.ENV}] RDS Replica Lag High — {self.APP_NAME}",
                query=f'avg(last_5m):avg:aws.rds.aurora_replica_lag{{dbclusteridentifier:{self.APP_NAME}-{self.ENV}}} > 30000',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "RDS Aurora replica lag is high. Read replicas may serve stale data.",
                    "https://runbooks.davidzwirner.internal/rds-replica-lag"
                ),
                tags=[f"env:{self.ENV}", "service:rds", f"app:{self.APP_NAME}"],
                critical_threshold=30000.0,
                warning_threshold=10000.0,
            ),
            MonitorConfig(
                name=f"[{self.ENV}] RDS Free Storage Low — {self.APP_NAME}",
                query=f'avg(last_10m):avg:aws.rds.free_storage_space{{dbclusteridentifier:{self.APP_NAME}-{self.ENV}}} < 5368709120',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "RDS free storage is below 5GB. Storage expansion required urgently.",
                    "https://runbooks.davidzwirner.internal/rds-storage-low"
                ),
                tags=[f"env:{self.ENV}", "service:rds", f"app:{self.APP_NAME}"],
                critical_threshold=5368709120.0,   # 5 GB in bytes (alert when below this)
                warning_threshold=10737418240.0,    # 10 GB in bytes (warn when below this)
                inverted_thresholds=True,           # Warning > critical is correct for "low" monitors
            ),
        ])

    def _register_redis_monitors(self):
        """ElastiCache Redis monitors: memory, connections, evictions."""
        self.monitors.extend([
            MonitorConfig(
                name=f"[{self.ENV}] Redis Memory Fragmentation — {self.APP_NAME}",
                query=f'avg(last_5m):avg:aws.elasticache.memory_fragmentation_ratio{{replication_group_id:{self.APP_NAME}-{self.ENV}}} > 1.5',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "Redis memory fragmentation ratio is high. Consider restart or resize.",
                    "https://runbooks.davidzwirner.internal/redis-fragmentation"
                ),
                tags=[f"env:{self.ENV}", "service:elasticache", f"app:{self.APP_NAME}"],
                critical_threshold=1.5,
                warning_threshold=1.3,
            ),
            MonitorConfig(
                name=f"[{self.ENV}] Redis Evictions High — {self.APP_NAME}",
                query=f'sum(last_5m):sum:aws.elasticache.evictions{{replication_group_id:{self.APP_NAME}-{self.ENV}}}.as_count() > 100',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "Redis eviction count is high. Cache hit rate degradation likely.",
                    "https://runbooks.davidzwirner.internal/redis-evictions"
                ),
                tags=[f"env:{self.ENV}", "service:elasticache", f"app:{self.APP_NAME}"],
                critical_threshold=100.0,
                warning_threshold=20.0,
            ),
        ])

    def _register_application_monitors(self):
        """Application-level monitors: error rate, p99 latency, 5xx responses."""
        self.monitors.extend([
            MonitorConfig(
                name=f"[{self.ENV}] Application Error Rate High — {self.APP_NAME}",
                query=f'sum(last_5m):sum:trace.http.request.errors{{env:{self.ENV},service:{self.APP_NAME}}}.as_count() / sum:trace.http.request.hits{{env:{self.ENV},service:{self.APP_NAME}}}.as_count() > 0.05',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "Application error rate exceeds 5%. Investigate error logs immediately.",
                    "https://runbooks.davidzwirner.internal/app-error-rate"
                ),
                tags=[f"env:{self.ENV}", "service:application", f"app:{self.APP_NAME}"],
                critical_threshold=0.05,
                warning_threshold=0.01,
            ),
            MonitorConfig(
                name=f"[{self.ENV}] API p99 Latency High — {self.APP_NAME}",
                query=f'avg(last_5m):p99:trace.http.request{{env:{self.ENV},service:{self.APP_NAME}}} > 2000000000',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "API p99 latency exceeds 2 seconds. Performance degradation detected.",
                    "https://runbooks.davidzwirner.internal/app-latency"
                ),
                tags=[f"env:{self.ENV}", "service:application", f"app:{self.APP_NAME}"],
                critical_threshold=2000000000.0,  # 2s in nanoseconds
                warning_threshold=1000000000.0,    # 1s in nanoseconds
            ),
        ])

    def _register_cost_monitors(self):
        """AWS cost anomaly detection."""
        self.monitors.append(
            MonitorConfig(
                name=f"[{self.ENV}] AWS Cost Anomaly Detected — {self.APP_NAME}",
                query=f'avg(last_day):sum:aws.billing.estimated_charges{{service:{self.APP_NAME}}} > {os.getenv("COST_ALERT_THRESHOLD_USD", "500")}',
                monitor_type="metric alert",
                message=self._pagerduty_message(
                    "AWS estimated charges anomaly detected. Review cost explorer.",
                    "https://runbooks.davidzwirner.internal/aws-cost-spike"
                ),
                tags=[f"env:{self.ENV}", "service:billing", f"app:{self.APP_NAME}"],
                critical_threshold=float(os.getenv("COST_ALERT_THRESHOLD_USD", "500")),
                warning_threshold=float(os.getenv("COST_WARN_THRESHOLD_USD", "300")),
                require_full_window=True,
            )
        )

    def export_configs(self, output_path: str = "monitors_export.json") -> list[dict]:
        """Export all monitor configs to JSON for Terraform or API provisioning."""
        configs = [m.to_dict() for m in self.monitors]
        with open(output_path, "w") as f:
            json.dump(configs, f, indent=2)
        return configs

    def validate(self) -> dict:
        """Validate all monitor configurations."""
        results = {
            "total": len(self.monitors),
            "issues": [],
            "valid": True
        }
        for monitor in self.monitors:
            if not monitor.name or not monitor.query:
                results["issues"].append(f"Monitor missing name or query: {monitor}")
                results["valid"] = False
            if monitor.warning_threshold is not None and not monitor.inverted_thresholds:
                if monitor.warning_threshold >= monitor.critical_threshold:
                    results["issues"].append(
                        f"Warning threshold >= critical for: {monitor.name}"
                    )
                    results["valid"] = False
        return results


if __name__ == "__main__":
    manager = DatadogMonitorManager()
    validation = manager.validate()
    print(f"Monitor validation: {json.dumps(validation, indent=2)}")
    configs = manager.export_configs()
    print(f"Exported {len(configs)} monitor configurations")
