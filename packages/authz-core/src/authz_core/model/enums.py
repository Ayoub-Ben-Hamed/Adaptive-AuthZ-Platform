"""Closed value sets of the domain. Member values are the exact strings used on the wire and in storage."""

from enum import StrEnum


class Action(StrEnum):
    """Operation requested on a resource."""

    READ = "read"
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    APPROVE = "approve"
    EXPORT = "export"
    ADMIN = "admin"


class ResourceType(StrEnum):
    """Kinds of protected objects in the demo domain."""

    DOCUMENT = "document"
    EXPENSE = "expense"
    PAYROLL_EXPORT = "payroll_export"
    OPS_CONSOLE = "ops_console"


class Sensitivity(StrEnum):
    """Resource sensitivity; also used as subject clearance. Ordered LOW < MEDIUM < HIGH."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

    @property
    def rank(self) -> int:
        """Position in the order, for comparisons such as clearance >= sensitivity."""
        return _SENSITIVITY_ORDER.index(self)


_SENSITIVITY_ORDER = (Sensitivity.LOW, Sensitivity.MEDIUM, Sensitivity.HIGH)


class EmploymentType(StrEnum):
    """Kind of subject."""

    EMPLOYEE = "EMPLOYEE"
    CONTRACTOR = "CONTRACTOR"
    SERVICE = "SERVICE"


class EmploymentStatus(StrEnum):
    """Lifecycle state of a subject; only ACTIVE subjects get access (guardrail G1)."""

    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    TERMINATED = "TERMINATED"


class Acr(StrEnum):
    """Authentication strength reported by the PEP."""

    PWD = "pwd"  # noqa: S105 (enum value, not a secret)
    MFA = "mfa"


class Channel(StrEnum):
    """How the request arrives: an interactive browser (step-up possible) or a script."""

    WEB = "web"
    API = "api"


class Effect(StrEnum):
    """Final decision returned to the PEP."""

    ALLOW = "ALLOW"
    STEP_UP = "STEP_UP"
    DENY = "DENY"


class PolicyResult(StrEnum):
    """Result of policy evaluation; NOT_EVALUATED only from the Module 1 placeholder."""

    PERMIT = "PERMIT"
    DENY = "DENY"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INDETERMINATE = "INDETERMINATE"
    NOT_EVALUATED = "NOT_EVALUATED"


class RiskLevel(StrEnum):
    """Session risk level derived from the score (risk-engine-design.md section 3)."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ReasonCode(StrEnum):
    """Machine-readable reasons in a decision (decision-model.md section 6)."""

    POLICY_PERMIT = "POLICY_PERMIT"
    BREAK_GLASS_USED = "BREAK_GLASS_USED"
    GUARDRAIL_DENY = "GUARDRAIL_DENY"
    POLICY_DENY = "POLICY_DENY"
    NO_APPLICABLE_POLICY = "NO_APPLICABLE_POLICY"
    POLICY_ERROR = "POLICY_ERROR"
    RISK_CRITICAL = "RISK_CRITICAL"
    RISK_TOO_HIGH_FOR_SENSITIVITY = "RISK_TOO_HIGH_FOR_SENSITIVITY"
    RISK_REQUIRES_STEP_UP = "RISK_REQUIRES_STEP_UP"
    STEP_UP_REDUCES_RISK = "STEP_UP_REDUCES_RISK"
    POLICY_REQUIRES_STEP_UP = "POLICY_REQUIRES_STEP_UP"
    STEP_UP_SATISFIED = "STEP_UP_SATISFIED"
    STEP_UP_UNAVAILABLE = "STEP_UP_UNAVAILABLE"
    RISK_UNAVAILABLE = "RISK_UNAVAILABLE"
    AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"
    NOT_EVALUATED = "NOT_EVALUATED"
    SESSION_UNKNOWN = "SESSION_UNKNOWN"
    SESSION_ENDED = "SESSION_ENDED"
    ATTRIBUTES_UNAVAILABLE = "ATTRIBUTES_UNAVAILABLE"
    NO_ACTIVE_RELEASE = "NO_ACTIVE_RELEASE"
    DECISION_TIMEOUT = "DECISION_TIMEOUT"


class AuthEventType(StrEnum):
    """Authentication and session events consumed by the risk engine (Module 3)."""

    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    MFA_SUCCESS = "MFA_SUCCESS"
    MFA_FAILURE = "MFA_FAILURE"
    STEP_UP_SUCCESS = "STEP_UP_SUCCESS"
    TOKEN_REFRESH = "TOKEN_REFRESH"  # noqa: S105 (event type, not a secret)
    SENSITIVE_ACTION = "SENSITIVE_ACTION"
    DEVICE_REGISTRATION = "DEVICE_REGISTRATION"
    LOGOUT = "LOGOUT"
