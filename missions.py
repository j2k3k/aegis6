"""
Aegis-6 Mission Profiles (#9)
Save/load named mission configurations for different environments.
"""

import os
import json
import time
import logging
from typing import List, Optional

from config import CONFIG, typed_config
from state import state
from models import MissionProfile

logger = logging.getLogger(__name__)


def _missions_dir() -> str:
    tc = typed_config()
    d = tc.storage.missions_dir
    os.makedirs(d, exist_ok=True)
    return d


def _sanitize_filename(name: str, max_length: int = 255) -> str:
    """
    Sanitize mission name for use as filename.
    Whitelist approach: allow only alphanumeric, hyphens, underscores.
    Strip path separators, null bytes, and limit length.
    """
    # Remove null bytes and path separators
    name = name.replace('\0', '').replace('/', '').replace('\\', '')

    # Keep only alphanumeric, hyphen, underscore, and spaces
    # Then collapse spaces to underscores
    name = "".join(c if c.isalnum() or c in "-_" else "_" for c in name)

    # Remove leading/trailing underscores and ensure not empty
    name = name.strip("_") or "unnamed"

    # Limit length (leave room for .json extension and safety margin)
    max_name_len = max_length - 5  # Reserve space for .json
    name = name[:max_name_len]

    # One final safety check: no path traversal
    name = os.path.basename(name)

    return name


def _profile_path(name: str) -> str:
    if name.lower().endswith(".json"):
        name = name[:-5]
    safe_name = _sanitize_filename(name)
    return os.path.join(_missions_dir(), f"{safe_name}.json")


def list_missions() -> List[dict]:
    """List all saved mission profiles."""
    d = _missions_dir()
    profiles = []
    for f in sorted(os.listdir(d)):
        if f.endswith(".json"):
            try:
                with open(os.path.join(d, f), "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                    profiles.append({
                        "name": data.get("name", f[:-5]),
                        "description": data.get("description", ""),
                        "created_at": data.get("created_at", 0),
                        "filename": f,
                    })
            except json.JSONDecodeError as e:
                logger.warning(f"Malformed JSON in mission file {f}: {e}")
                continue
            except Exception as e:
                logger.error(f"Error reading mission file {f}: {e}")
                continue
    return profiles


def save_mission(profile: MissionProfile) -> bool:
    """Save a mission profile to disk."""
    try:
        path = _profile_path(profile.name)
        data = {
            "name": profile.name,
            "description": profile.description,
            "created_at": profile.created_at or time.time(),
            "channels_2g": profile.channels_2g,
            "channels_5g": profile.channels_5g,
            "channels_6g": profile.channels_6g,
            "enable_6g": profile.enable_6g,
            "ble_enabled": profile.ble_enabled,
            "deauth_threshold": profile.deauth_threshold,
            "burst_threshold": profile.burst_threshold,
            "jitter_threshold": profile.jitter_threshold,
            "authorized_devices": profile.authorized_devices,
            "notes": profile.notes,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        logger.info(f"Mission saved: {profile.name}")
        return True
    except Exception as e:
        logger.error(f"Failed to save mission: {e}")
        return False


def load_mission(name: str) -> Optional[MissionProfile]:
    """Load a mission profile from disk."""
    path = _profile_path(name)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or "name" not in data:
            logger.error(f"Invalid mission format in {name}")
            return None
        return MissionProfile(
            name=data["name"],
            description=data.get("description", ""),
            created_at=data.get("created_at", 0),
            channels_2g=data.get("channels_2g", [1, 6, 11]),
            channels_5g=data.get("channels_5g", CONFIG["channels_5g"]),
            channels_6g=data.get("channels_6g", CONFIG["channels_6g"]),
            enable_6g=data.get("enable_6g", True),
            ble_enabled=data.get("ble_enabled", True),
            deauth_threshold=data.get("deauth_threshold", 50),
            burst_threshold=data.get("burst_threshold", 55),
            jitter_threshold=data.get("jitter_threshold", 12.0),
            authorized_devices=data.get("authorized_devices", []),
            notes=data.get("notes", ""),
        )
    except json.JSONDecodeError as e:
        logger.error(f"Malformed JSON in mission {name}: {e}")
        return None
    except Exception as e:
        logger.error(f"Failed to load mission: {e}")
        return None


def activate_mission(name: str) -> bool:
    """Load a mission profile and apply its settings."""
    profile = load_mission(name)
    if not profile:
        logger.error(f"Mission not found or invalid: {name}")
        return False

    try:
        # Apply thresholds to runtime config
        CONFIG["channels_2g"] = profile.channels_2g
        CONFIG["channels_5g"] = profile.channels_5g
        CONFIG["channels_6g"] = profile.channels_6g
        CONFIG["enable_6g"] = profile.enable_6g
        CONFIG["ble_enabled"] = profile.ble_enabled
        CONFIG["deauth_threshold"] = profile.deauth_threshold
        CONFIG["burst_threshold"] = profile.burst_threshold
        CONFIG["jitter_threshold"] = profile.jitter_threshold

        # Load authorized devices — use domain objects directly to avoid
        # proxy shadowing (state.X = val writes to instance __dict__,
        # diverging from domain reads via __getattr__)
        with state.lock:
            state._devices.authorized_devices.clear()
            state._devices.authorized_devices.update(profile.authorized_devices)
            state._operator.active_mission = profile
            state.mission_start_time = time.time()

        logger.info(f"Mission activated: {profile.name}")
        return True
    except Exception as e:
        logger.error(f"Failed to activate mission {name}: {e}")
        return False


def delete_mission(name: str) -> bool:
    """Delete a saved mission profile. Refuses to delete the active mission."""
    # Prevent deleting the currently loaded mission
    if state.active_mission and state.active_mission.name == name:
        logger.warning(f"Refused to delete active mission: {name}")
        return False
    path = _profile_path(name)
    try:
        if os.path.exists(path):
            os.remove(path)
            logger.info(f"Mission deleted: {name}")
            return True
    except Exception as e:
        logger.error(f"Failed to delete mission: {e}")
    return False


def save_current_as_mission(name: str, description: str = "") -> bool:
    """Save the current runtime configuration as a mission profile."""
    with state.lock:
        auth_list = list(state.authorized_devices)

    profile = MissionProfile(
        name=name,
        description=description,
        created_at=time.time(),
        channels_2g=CONFIG["channels_2g"],
        channels_5g=CONFIG["channels_5g"],
        channels_6g=CONFIG["channels_6g"],
        enable_6g=CONFIG["enable_6g"],
        ble_enabled=CONFIG["ble_enabled"],
        deauth_threshold=CONFIG["deauth_threshold"],
        burst_threshold=CONFIG["burst_threshold"],
        jitter_threshold=CONFIG["jitter_threshold"],
        authorized_devices=auth_list,
    )
    return save_mission(profile)
