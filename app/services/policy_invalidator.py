"""
Policy Invalidation Service

Provides a simple way to invalidate the policy version when data changes.
This triggers background reconciliation to sync changes to Cerbos.
"""

import logging

from sqlalchemy.orm import Session

from app.logging_config import get_structured_logger
from app.services.policy_version_tracker import PolicyVersionTracker

logger = get_structured_logger(__name__)


def invalidate_policy_version(db: Session) -> bool:
    """
    Invalidate the current policy version to trigger reconciliation.

    This should be called whenever any policy-relevant data changes:
    - User operations (create, delete)
    - Superadmin role granted or revoked from the Keycloak client role (JWT)
    - Group operations (create, delete)
    - Role operations (create, delete)
    - Action operations (create, delete)
    - Membership changes (add/remove users from groups)
    - Group-role assignments (assign/remove roles from groups)
    - Role-action assignments (assign/remove actions from roles)

    The change is already committed when this runs, so a failed bump never fails
    the main operation. It is not silent either: the failure is logged (exception
    type only, never the driver message or any personal data) and reported to the
    caller, because until the next bump or the next start of the
    heimdall-background the Cerbos policy no longer follows the database.

    Args:
        db: Database session

    Returns:
        True when the new version was stored, False when it was not.
    """
    try:
        version_tracker = PolicyVersionTracker()
        stored = version_tracker.increment_version(db) is not None
    except Exception as e:
        logger.log_operation(
            level=logging.ERROR,
            message="Failed to bump the policy version",
            operation="policy_version_invalidation_error",
            extra_fields={"exception_type": type(e).__name__},
        )
        return False

    if not stored:
        logger.log_operation(
            level=logging.ERROR,
            message=(
                "Policy version was not bumped: the Cerbos policy may stay out of "
                "date until the next policy change or the next heimdall-background start"
            ),
            operation="policy_version_invalidation_failed",
        )
    return stored
