"""ha-control - PostgreSQL HA control plane."""

__version__ = "1.0.0"

from .config import Cluster, Node, Pooler, ConfigError, load, dump  # noqa: F401
from .ops import ClusterStatus, NodeStatus, SwitchPlan, SwitchBlocked  # noqa: F401
