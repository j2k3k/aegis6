"""
Offline tile cache for Aegis-6 map view.

Downloads OSM tiles for a geographic area at multiple zoom levels,
stores them on disk, and serves them via the /api/tiles endpoint.
Falls back to online CDN when tiles aren't cached.

Security:
  - Only fetches from hardcoded allowlisted tile CDN hosts
  - Enforces max cache size (default 100MB)
  - Sanitizes z/x/y to integers only (no path traversal)
  - Download is rate-limited to respect OSM usage policy
"""
import os
import math
import time
import shutil
import logging
import threading
from pathlib import Path
from typing import Optional, Tuple, List

import requests

from config import CONFIG

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────

# Allowlisted tile sources — NEVER fetch from user-supplied URLs
_TILE_SOURCES = [
    {
        "name": "Stadia Dark",
        "url": "https://tiles.stadiamaps.com/tiles/alidade_smooth_dark/{z}/{x}/{y}.png",
        "host": "tiles.stadiamaps.com",
    },
    {
        "name": "CartoCDN Dark",
        "url": "https://a.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png",
        "host": "a.basemaps.cartocdn.com",
    },
    {
        "name": "OpenStreetMap",
        "url": "https://a.tile.openstreetmap.org/{z}/{x}/{y}.png",
        "host": "a.tile.openstreetmap.org",
    },
]

MAX_CACHE_SIZE_MB = CONFIG.get("tile_cache_max_mb", 100)
TILE_CACHE_DIR = os.path.join(CONFIG.get("data_dir", "data"), "tile_cache")
DOWNLOAD_ZOOM_RANGE = (14, 18)  # zoom 14-18 covers ~street level detail
DOWNLOAD_RATE_LIMIT = 0.05  # 50ms between requests (20 req/s, well within OSM policy)

_download_lock = threading.Lock()
_download_thread: Optional[threading.Thread] = None

# Protected by _progress_lock
_progress_lock = threading.Lock()
_download_progress = {"status": "idle", "total": 0, "done": 0, "error": None}

# Circuit breaker — protected by _cb_lock
_cb_lock = threading.Lock()
_online_failures = 0
_ONLINE_FAILURE_THRESHOLD = 3
_online_tripped_until = 0.0
_ONLINE_COOLDOWN_SEC = 1800  # 30 minutes before retrying online

# Tracked cache size to avoid O(n) disk scan on every fetch
_cache_size_lock = threading.Lock()
_cache_size_bytes = -1  # -1 = not yet computed

_session = requests.Session()
_session.headers["User-Agent"] = "Aegis6/1.0 (wireless security monitor, https://github.com/jknowlton/aegis6)"


# ── Geo math ──────────────────────────────────────────────────────

def _deg2tile(lat: float, lon: float, zoom: int) -> Tuple[int, int]:
    """Convert lat/lon to tile x/y at given zoom (OSM slippy map convention)."""
    # Clamp latitude to valid Mercator range
    lat = max(-85.051129, min(85.051129, lat))
    lat_rad = math.radians(lat)
    n = 2 ** zoom
    x = int((lon + 180.0) / 360.0 * n)
    y = int((1.0 - math.log(math.tan(lat_rad) + 1.0 / math.cos(lat_rad)) / math.pi) / 2.0 * n)
    # Clamp to valid tile range
    x = max(0, min(n - 1, x))
    y = max(0, min(n - 1, y))
    return x, y


def _tiles_for_area(lat: float, lon: float, radius_km: float,
                    zoom_min: int, zoom_max: int) -> List[Tuple[int, int, int]]:
    """Compute all (z, x, y) tiles covering a circle around lat/lon."""
    tiles = []
    dlat = radius_km / 111.0
    dlon = radius_km / (111.0 * max(math.cos(math.radians(lat)), 0.01))

    for z in range(zoom_min, zoom_max + 1):
        n = 2 ** z
        x_min, y_max = _deg2tile(lat - dlat, lon - dlon, z)
        x_max, y_min = _deg2tile(lat + dlat, lon + dlon, z)
        for x in range(max(0, x_min), min(n, x_max + 1)):
            for y in range(max(0, y_min), min(n, y_max + 1)):
                tiles.append((z, x, y))
    return tiles


def estimate_tile_count(lat: float, lon: float, radius_km: float = 1.0) -> dict:
    """Estimate how many tiles and disk space for a download."""
    z_min, z_max = DOWNLOAD_ZOOM_RANGE
    tiles = _tiles_for_area(lat, lon, radius_km, z_min, z_max)
    avg_tile_kb = 15
    est_mb = len(tiles) * avg_tile_kb / 1024
    return {
        "tile_count": len(tiles),
        "estimated_mb": round(est_mb, 1),
        "zoom_range": [z_min, z_max],
        "radius_km": radius_km,
    }


# ── Cache operations ──────────────────────────────────────────────

def _tile_path(z: int, x: int, y: int) -> str:
    """Get filesystem path for a cached tile. z/x/y are validated ints."""
    return os.path.join(TILE_CACHE_DIR, str(z), str(x), f"{y}.png")


def _get_tracked_size_mb() -> float:
    """Return tracked cache size in MB. Scans disk only on first call."""
    global _cache_size_bytes
    with _cache_size_lock:
        if _cache_size_bytes < 0:
            # First call: scan disk
            total = 0
            cache = Path(TILE_CACHE_DIR)
            if cache.exists():
                for f in cache.rglob("*.png"):
                    try:
                        total += f.stat().st_size
                    except OSError as e:
                        logger.debug(f"Tile cache cleanup failed: {e}")
            _cache_size_bytes = total
        return _cache_size_bytes / (1024 * 1024)


def _track_add(size_bytes: int) -> None:
    """Increment tracked cache size after writing a tile."""
    global _cache_size_bytes
    with _cache_size_lock:
        if _cache_size_bytes >= 0:
            _cache_size_bytes += size_bytes


def get_cached_tile(z: int, x: int, y: int) -> Optional[bytes]:
    """Return cached tile bytes or None."""
    path = _tile_path(z, x, y)
    try:
        if os.path.isfile(path):
            with open(path, "rb") as f:
                return f.read()
    except OSError as e:
        logger.debug(f"Tile cache file removal failed: {e}")
    return None


def _is_circuit_open() -> bool:
    """Check circuit breaker state atomically. Returns True if open (should skip online)."""
    global _online_failures, _online_tripped_until
    with _cb_lock:
        if _online_failures >= _ONLINE_FAILURE_THRESHOLD:
            if time.time() < _online_tripped_until:
                return True
            # Cooldown expired — reset and allow retry
            logger.info("[tile_cache] Circuit breaker reset, retrying online tiles")
            _online_failures = 0
            _online_tripped_until = 0.0
        return False


def _record_online_success() -> None:
    """Record successful online fetch."""
    global _online_failures
    with _cb_lock:
        _online_failures = 0


def _record_online_failure() -> None:
    """Record failed online fetch. Trips breaker if threshold reached."""
    global _online_failures, _online_tripped_until
    with _cb_lock:
        _online_failures += 1
        if _online_failures >= _ONLINE_FAILURE_THRESHOLD:
            _online_tripped_until = time.time() + _ONLINE_COOLDOWN_SEC
            logger.warning("[tile_cache] Circuit breaker tripped — cache-only for %ds", _ONLINE_COOLDOWN_SEC)


def fetch_and_cache_tile(z: int, x: int, y: int) -> Optional[bytes]:
    """
    Try to fetch a tile from allowlisted CDNs and cache it.
    Returns tile bytes or None.
    """
    if _is_circuit_open():
        return None

    for source in _TILE_SOURCES:
        url = source["url"].format(z=z, x=x, y=y)
        try:
            r = _session.get(url, timeout=3)
            if r.status_code == 200 and len(r.content) > 100:
                _record_online_success()
                # Check tracked cache size before writing
                if _get_tracked_size_mb() < MAX_CACHE_SIZE_MB:
                    path = _tile_path(z, x, y)
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "wb") as f:
                        f.write(r.content)
                    _track_add(len(r.content))
                return r.content
        except Exception:
            continue

    _record_online_failure()
    return None


def serve_tile(z: int, x: int, y: int) -> Optional[bytes]:
    """Serve a tile: cache first, then online fallback."""
    data = get_cached_tile(z, x, y)
    if data:
        return data
    return fetch_and_cache_tile(z, x, y)


def _cache_size_mb() -> float:
    """Calculate current tile cache size in MB (full disk scan)."""
    total = 0
    cache = Path(TILE_CACHE_DIR)
    if not cache.exists():
        return 0.0
    for f in cache.rglob("*.png"):
        try:
            total += f.stat().st_size
        except OSError as e:
            logger.debug(f"Tile cache directory cleanup failed: {e}")
    return total / (1024 * 1024)


def cache_stats() -> dict:
    """Return cache statistics."""
    cache = Path(TILE_CACHE_DIR)
    if not cache.exists():
        return {"size_mb": 0, "tile_count": 0, "max_mb": MAX_CACHE_SIZE_MB, "has_tiles": False}
    count = sum(1 for _ in cache.rglob("*.png"))
    size = _cache_size_mb()
    # Sync tracked size with actual
    global _cache_size_bytes
    with _cache_size_lock:
        _cache_size_bytes = int(size * 1024 * 1024)
    return {
        "size_mb": round(size, 1),
        "tile_count": count,
        "max_mb": MAX_CACHE_SIZE_MB,
        "has_tiles": count > 0,
    }


def clear_cache() -> dict:
    """Delete all cached tiles."""
    global _cache_size_bytes
    cache = Path(TILE_CACHE_DIR)
    if cache.exists():
        shutil.rmtree(str(cache), ignore_errors=True)
    with _cache_size_lock:
        _cache_size_bytes = 0
    return {"cleared": True}


# ── Background download ──────────────────────────────────────────

def _set_progress(**kwargs) -> None:
    """Update download progress atomically."""
    with _progress_lock:
        _download_progress.update(kwargs)


def _get_progress_status() -> str:
    """Read current download status atomically."""
    with _progress_lock:
        return str(_download_progress["status"])


def _download_worker(lat: float, lon: float, radius_km: float):
    """Background thread to download tiles for an area."""
    z_min, z_max = DOWNLOAD_ZOOM_RANGE
    tiles = _tiles_for_area(lat, lon, radius_km, z_min, z_max)

    _set_progress(status="downloading", total=len(tiles), done=0, error=None)
    logger.info(f"Tile download started: {len(tiles)} tiles for ({lat:.4f}, {lon:.4f}) r={radius_km}km")

    for i, (z, x, y) in enumerate(tiles):
        if _get_progress_status() == "cancelled":
            logger.info("Tile download cancelled")
            return

        # Skip if already cached
        if os.path.isfile(_tile_path(z, x, y)):
            _set_progress(done=i + 1)
            continue

        # Check cache size limit every 100 tiles
        if i % 100 == 0 and _get_tracked_size_mb() >= MAX_CACHE_SIZE_MB:
            _set_progress(status="error", error=f"Cache size limit reached ({MAX_CACHE_SIZE_MB}MB)")
            logger.warning(f"Tile download stopped: cache limit {MAX_CACHE_SIZE_MB}MB reached")
            return

        fetch_and_cache_tile(z, x, y)
        _set_progress(done=i + 1)

        # Rate limit to respect tile server usage policies
        time.sleep(DOWNLOAD_RATE_LIMIT)

    _set_progress(status="complete")
    logger.info(f"Tile download complete: {len(tiles)} tiles")


def start_download(lat: float, lon: float, radius_km: float = 1.0) -> dict:
    """Start background tile download for an area. Returns immediately."""
    global _download_thread

    with _download_lock:
        if _download_thread and _download_thread.is_alive():
            return {"error": "Download already in progress", "progress": get_download_progress()}

        if not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
            return {"error": "Invalid coordinates"}
        radius_km = min(max(radius_km, 0.1), 5.0)

        est = estimate_tile_count(lat, lon, radius_km)
        if est["estimated_mb"] > MAX_CACHE_SIZE_MB:
            return {"error": f"Estimated {est['estimated_mb']}MB exceeds {MAX_CACHE_SIZE_MB}MB limit",
                    "estimate": est}

        os.makedirs(TILE_CACHE_DIR, exist_ok=True)
        _download_thread = threading.Thread(
            target=_download_worker, args=(lat, lon, radius_km),
            daemon=True, name="tile-download"
        )
        _download_thread.start()
        return {"started": True, "estimate": est}


def cancel_download():
    """Cancel an in-progress download."""
    with _progress_lock:
        if _download_progress["status"] == "downloading":
            _download_progress["status"] = "cancelled"
    return {"cancelled": True}


def get_download_progress() -> dict:
    """Return current download progress."""
    with _progress_lock:
        return dict(_download_progress)
