"""
Aegis-6 Configuration — loads from aegis6.yaml if present, else defaults.
"""

import os
import logging
from copy import deepcopy
from typing import Any

from utils.validation import _MAC_RE  # utils is a lower layer than web — avoids config→web import cycle
from config_schema import DEFAULTS

logger = logging.getLogger(__name__)


def _validate_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Validate config values by type inference from DEFAULTS."""
    _SKIP_KEYS = {
        "channels_2g", "channels_5g", "channels_6g", "psc_channels_6g",
        "known_gateway_macs", "btrpa_extra_args", "agent",
        "active_mission", "alert_webhook",
        "wifi_interface_6g", "wifi_phy_6g",
    }
    errors = 0
    for key, default_val in DEFAULTS.items():
        if key in _SKIP_KEYS or default_val is None:
            continue
        val = cfg.get(key)
        if val is None:
            continue
        if isinstance(default_val, bool):
            if not isinstance(val, bool):
                logger.error(f"Config '{key}' must be boolean, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
        elif isinstance(default_val, int) and not isinstance(default_val, bool):
            if not isinstance(val, (int, float)):
                logger.error(f"Config '{key}' must be numeric, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
            elif default_val > 0 and val <= 0:
                logger.error(f"Config '{key}' must be positive, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
        elif isinstance(default_val, float):
            if not isinstance(val, (int, float)):
                logger.error(f"Config '{key}' must be numeric, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
            elif default_val > 0 and val <= 0:
                logger.error(f"Config '{key}' must be positive, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1
        elif isinstance(default_val, str):
            if not isinstance(val, str):
                logger.error(f"Config '{key}' must be string, got {val!r} — using default")
                cfg[key] = default_val
                errors += 1

    if errors:
        logger.warning(f"Config validation: {errors} field(s) reset to defaults")

    port = cfg.get("web_port")
    if port is not None and (not isinstance(port, int) or port < 1 or port > 65535):
        logger.error(f"Config 'web_port' out of range (1-65535), got {port} — using default")
        cfg["web_port"] = DEFAULTS["web_port"]

    for key in ("channels_2g", "channels_5g", "channels_6g", "psc_channels_6g"):
        val = cfg.get(key)
        if val is not None:
            if not isinstance(val, (list, tuple)) or not all(isinstance(c, int) for c in val):
                logger.error(f"Config '{key}' must be a list/tuple of ints — using default")
                cfg[key] = DEFAULTS[key]
            elif isinstance(val, list):
                cfg[key] = tuple(val)

    gw = cfg.get("known_gateway_macs")
    if gw is not None:
        if not isinstance(gw, (list, tuple)) or not all(isinstance(m, str) for m in gw):
            logger.error("Config 'known_gateway_macs' must be a list/tuple of MAC strings — using default")
            cfg["known_gateway_macs"] = DEFAULTS["known_gateway_macs"]
        else:
            invalid = [m for m in gw if not _MAC_RE.match(m)]
            if invalid:
                logger.error(f"Config 'known_gateway_macs' contains invalid MACs: {invalid} — dropping them")
                gw = [m for m in gw if _MAC_RE.match(m)]
            cfg["known_gateway_macs"] = tuple(gw)

    btrpa = cfg.get("btrpa_extra_args")
    if btrpa is not None:
        if isinstance(btrpa, list):
            cfg["btrpa_extra_args"] = tuple(btrpa)
        elif not isinstance(btrpa, tuple):
            logger.error("Config 'btrpa_extra_args' must be a list/tuple — using default")
            cfg["btrpa_extra_args"] = DEFAULTS["btrpa_extra_args"]

    agent = cfg.get("agent")
    if agent is not None and not isinstance(agent, dict):
        logger.error(f"Config 'agent' must be a dict, got {type(agent).__name__} — using default")
        cfg["agent"] = deepcopy(DEFAULTS["agent"])

    return cfg


def _generate_api_key() -> str:
    """Generate a cryptographically secure API key."""
    import secrets
    return secrets.token_urlsafe(32)


def _get_key_file_path() -> str:
    """Return path to persistent API key file."""
    key_dir = os.path.join(os.path.expanduser("~"), ".aegis6")
    return os.path.join(key_dir, "api_key")


def save_api_key(key: str) -> None:
    """Write an API key to the persistent key file."""
    key_path = _get_key_file_path()
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    with open(key_path, "w") as f:
        f.write(key)
    try:
        os.chmod(key_path, 0o600)
        os.chmod(os.path.dirname(key_path), 0o700)
    except OSError:
        pass
    logger.info("API key saved to %s", key_path)


def load_api_key() -> str:
    """Load API key from the persistent key file, or empty string."""
    key_path = _get_key_file_path()
    try:
        with open(key_path, "r") as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""


def _apply_secret_overrides(cfg: dict[str, Any]) -> None:
    """Apply environment variable overrides for secrets. Priority: env > yaml > file > auto-generate."""
    api_key_env = os.environ.get("AEGIS6_API_KEY")
    if api_key_env is not None:
        if not isinstance(api_key_env, str):
            logger.error("AEGIS6_API_KEY must be a string — ignoring")
        else:
            cfg["api_key"] = api_key_env
            logger.warning("Security: api_key loaded from AEGIS6_API_KEY environment variable")
    elif cfg.get("api_key") not in ("", None):
        logger.warning("Security: api_key loaded from aegis6.yaml instead of AEGIS6_API_KEY environment variable")
    else:
        stored_key = load_api_key()
        if stored_key:
            cfg["api_key"] = stored_key
            key_path = _get_key_file_path()
            logger.warning("Security: api_key loaded from %s", key_path)
            print(f"  API key file: {key_path}")
        else:
            try:
                new_key = _generate_api_key()
                save_api_key(new_key)
                cfg["api_key"] = new_key
                logger.warning(
                    "Security: No API key configured — auto-generated and saved to %s",
                    _get_key_file_path()
                )
                print("\n" + "=" * 60)
                print("  AEGIS-6 API KEY auto-generated (required for login)")
                print(f"  Retrieve from: {_get_key_file_path()}")
                print("=" * 60 + "\n")
            except Exception as e:
                logger.error("Failed to auto-generate API key: %s", e)
                # In production mode (non-loopback), _check_startup_warnings will
                # raise SystemExit. On localhost this is a dev convenience, but log
                # loudly so operators notice.
                logger.warning(
                    "Security: Running WITHOUT authentication. "
                    "Set AEGIS6_API_KEY or configure api_key in aegis6.yaml."
                )

    geo_key_env = os.environ.get("AEGIS6_GEO_API_KEY")
    if geo_key_env is not None:
        if not isinstance(geo_key_env, str):
            logger.error("AEGIS6_GEO_API_KEY must be a string — ignoring")
        else:
            cfg["wifi_geo_api_key"] = geo_key_env
    elif cfg.get("wifi_geo_api_key") == "":
        logger.warning("Security: wifi_geo_api_key not set. Set AEGIS6_GEO_API_KEY environment variable if using Google geolocation")
    else:
        logger.warning("Security: wifi_geo_api_key loaded from aegis6.yaml instead of AEGIS6_GEO_API_KEY environment variable")


def _check_startup_warnings(cfg: dict[str, Any]) -> None:
    """Check for security/configuration warnings at startup."""
    api_key = cfg.get("api_key", "")
    web_host = cfg.get("web_host", "")

    if not api_key and web_host not in ("127.0.0.1", "localhost", "::1"):
        logger.error(
            "SECURITY: Refusing to bind to %s without authentication. "
            "Set api_key or use web_host=127.0.0.1", web_host
        )
        raise SystemExit(
            f"Aegis-6 will not start on {web_host} without an API key. "
            "Set AEGIS6_API_KEY or configure api_key in aegis6.yaml."
        )

    if web_host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "Security: Binding to %s (non-loopback). Ensure network is trusted.", web_host
        )


_user_overrides: set[str] = set()

_SYSTEM_MANAGED_KEYS = {
    "setup_complete", "baseline_setup_complete", "deployment_environment",
}


def get_user_overrides() -> set[str]:
    """Return the set of config keys explicitly set by the user."""
    return set(_user_overrides)


def restore_config_state(snapshot: dict[str, Any], user_overrides: set[str]) -> None:
    """Restore CONFIG and override tracking after a failed persistence attempt."""
    global _user_overrides
    CONFIG.clear()
    CONFIG.update(snapshot)
    _user_overrides = set(user_overrides)


def mark_user_override(key: str) -> None:
    """Mark a config key as explicitly set by the user."""
    _user_overrides.add(key)


def clear_user_override(key: str) -> None:
    """Remove a user override, allowing threshold resolution to manage it."""
    _user_overrides.discard(key)


def load_config() -> dict[str, Any]:
    global _user_overrides
    cfg: dict[str, Any] = deepcopy(DEFAULTS)
    yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis6.yaml")

    if os.path.exists(yaml_path):
        try:
            import yaml
            with open(yaml_path, "r") as f:
                user_cfg = yaml.safe_load(f) or {}
            from engines.threshold_resolver import THRESHOLD_REGISTRY
            for k, v in user_cfg.items():
                if k in _SYSTEM_MANAGED_KEYS:
                    continue
                if k in THRESHOLD_REGISTRY and v != DEFAULTS.get(k):
                    _user_overrides.add(k)
            cfg.update(user_cfg)
            logger.info(f"Loaded config from {yaml_path} "
                        f"({len(_user_overrides)} user overrides detected)")
        except ImportError:
            logger.warning("PyYAML not installed — using defaults")
        except Exception as e:
            logger.error(f"Config load error: {e}")
    else:
        logger.info("No aegis6.yaml found — creating from defaults")
        try:
            import yaml
            clean_cfg = _sanitize_for_yaml(cfg)
            for secret_key in _YAML_SECRET_EXCLUSIONS:
                clean_cfg.pop(secret_key, None)
            with open(yaml_path, "w") as f:
                yaml.dump(clean_cfg, f, default_flow_style=False, sort_keys=False)
            logger.info(f"Created {yaml_path}")
        except ImportError:
            logger.warning("PyYAML not installed — cannot create aegis6.yaml")
        except Exception as e:
            logger.warning(f"Could not create aegis6.yaml: {e}")

    cfg = _validate_config(cfg)
    _apply_secret_overrides(cfg)
    _check_startup_warnings(cfg)
    return cfg


def _sanitize_for_yaml(obj):
    """Convert tuples to lists recursively so yaml.dump doesn't emit !!python/tuple tags."""
    if isinstance(obj, dict):
        return {k: _sanitize_for_yaml(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_yaml(item) for item in obj]
    return obj


_YAML_SECRET_EXCLUSIONS = {"api_key"}


def save_config(cfg: dict) -> bool:
    """Save config to aegis6.yaml. Secrets are stripped and stored separately."""
    yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis6.yaml")
    try:
        import yaml
        clean_cfg = _sanitize_for_yaml(cfg)
        for secret_key in _YAML_SECRET_EXCLUSIONS:
            clean_cfg.pop(secret_key, None)
        with open(yaml_path, "w") as f:
            yaml.dump(clean_cfg, f, default_flow_style=False, sort_keys=False)
        logger.info(f"Config saved to {yaml_path}")
        return True
    except ImportError:
        logger.warning("PyYAML not installed — cannot save config")
        return False
    except Exception as e:
        logger.error(f"Config save error: {e}")
        return False


CONFIG = load_config()

from config_schema import validate_config as _validate_schema
_validate_schema(CONFIG)


def typed_config():
    """Return a typed, read-only view of the current CONFIG dict."""
    from config_schema import TypedConfig
    return TypedConfig(CONFIG)


def config_update(key: str, value, persist: bool = False, is_user: bool = False) -> None:
    """
    Designated mutation path for CONFIG. Logs all changes for auditability.

    Args:
        key: Top-level config key to update.
        value: New value.
        persist: If True, also save to aegis6.yaml.
        is_user: If True, mark as user override (won't be overwritten by threshold resolution).
    """
    old = CONFIG.get(key, "<unset>")
    CONFIG[key] = value
    logger.info(f"Config updated: {key}={value!r} (was {old!r})")
    if is_user:
        _user_overrides.add(key)
    if persist:
        if not save_config(CONFIG):
            logger.warning(f"Config key '{key}' updated in memory but YAML persistence failed")


def resolve_thresholds(baseline=None) -> dict:
    """Recompute detection thresholds from environment + baseline.

    Convenience wrapper that pulls environment from CONFIG and
    delegates to threshold_resolver.resolve_all().

    Args:
        baseline: Active baseline dict (state.active_baseline), or None.

    Returns:
        Provenance dict {key: source}.
    """
    from engines.threshold_resolver import resolve_all, compute_baseline_context
    env = CONFIG.get("deployment_environment", "corporate")
    ctx = compute_baseline_context(baseline)
    return resolve_all(CONFIG, DEFAULTS, _user_overrides, env, ctx)
