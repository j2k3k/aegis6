"""Shared config snapshot / rollback helpers used by multiple route modules."""

from copy import deepcopy
from config import CONFIG
from web.responses import json_error


def snapshot_config_state():
    """Return a deep copy of CONFIG and current user overrides."""
    from config import get_user_overrides
    return deepcopy(CONFIG), get_user_overrides()


def save_config_or_rollback(snapshot, user_overrides, message):
    """Try to persist CONFIG; on failure, restore the snapshot and return an error response."""
    from config import restore_config_state, save_config
    if save_config(CONFIG):
        return None
    restore_config_state(snapshot, user_overrides)
    return json_error(message, 500)
