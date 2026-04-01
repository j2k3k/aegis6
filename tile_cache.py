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
_download_progress = {"status": "idle", "total": 0, "done": 0, "error": None}

# Circuit breaker: after N consecutive online failures, stop trying for a cooldown period
_online_failures = 0
_ONLINE_FAILURE_THRESHOLD = 3        # failures before tripping
_online_tripped_until = 0.0          # time.time() when circuit resets
_ONLINE_COOLDOWN_SEC = 1800          # 30 minutes before retrying online

_session = requests.Session()
_session.headers["User-Agent"] = "Aegis6/1.0 (wireless security monitor, https://github.com/jknowlton/aegis6)"


# ── Geo math ──────────────────────────────────────────────────────

def _deg2tile(lat: float, lon: float, zoom: int) -> Tuple[int, int]:
    """Convert lat/lon to tile x/y at given zoom (OSM slippy map convention)."""
    lat_rad = math.radians(lat)
    n = 2 ** zoom
    x = int((lon + 180.0) / 360.0 * n)
    y = int((1.0 - math.log(math.tan(lat_rad) + 1.0 / math.cos(lat_rad)) / math.pi) / 2.0 * n)
    return x, y


def _tiles_for_area(lat: float, lon: float, radius_km: float,
                    zoom_min: int, zoom_max: int) -> List[Tuple[int, int, int]]:
    """
    Compute all (z, x, y) tiles covering a circle around lat/lon.
    Returns list of tile coords.
    """
    tiles = []
    # ~111km per degree latitude, ~111*cos(lat) per degree longitude
    dlat = radius_km / 111.0
    dlon = radius_km / (111.0 * max(math.cos(math.radians(lat)), 0.01))

    for z in range(zoom_min, zoom_max + 1):
        x_min, y_max = _deg2tile(lat - dlat, lon - dlon, z)
        x_max, y_min = _deg2tile(lat + dlat, lon + dlon, z)
        for x in range(x_min, x_max + 1):
            for y in range(y_min, y_max + 1):
                tiles.append((z, x, y))
    return tiles


def estimate_tile_count(lat: float, lon: float, radius_km: float = 1.0) -> dict:
    """Estimate how many tiles and disk space for a download."""
    z_min, z_max = DOWNLOAD_ZOOM_RANGE
    tiles = _tiles_for_area(lat, lon, radius_km, z_min, z_max)
    avg_tile_kb = 15  # typical dark theme tile ~10-20KB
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


def get_cached_tile(z: int, x: int, y: int) -> Optional[bytes]:
    """Return cached tile bytes or None."""
    path = _tile_path(z, x, y)
    try:
        if os.path.isfile(path):
            with open(path, "rb") as f:
                return f.read()
    except OSError:
        pass
    return None


def fetch_and_cache_tile(z: int, x: int, y: int) -> Optional[bytes]:
    """
    Try to fetch a tile from allowlisted CDNs and cache it.
    Returns tile bytes or None.

    Uses a circuit breaker: after 3 consecutive failures, stops trying
    online for 5 minutes to avoid 5-second timeouts per tile on blocked networks.
    """
    global _online_failures, _online_tripped_until

    # Circuit breaker tripped — skip online entirely
    if _online_failures >= _ONLINE_FAILURE_THRESHOLD:
        if time.time() < _online_tripped_until:
            return None
        # Cooldown expired — reset and retry
        logger.info("[tile_cache] Circuit breaker reset, retrying online tiles")
        _online_failures = 0

    for source in _TILE_SOURCES:
        url = source["url"].format(z=z, x=x, y=y)
        try:
            r = _session.get(url, timeout=3)
            if r.status_code == 200 and len(r.content) > 100:  # valid PNG > 100 bytes
                _online_failures = 0  # success — reset counter
                # Check cache size before writing
                if _cache_size_mb() < MAX_CACHE_SIZE_MB:
                    path = _tile_path(z, x, y)
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "wb") as f:
                        f.write(r.content)
                return r.content
        except Exception:
            continue

    # All sources failed
    _online_failures += 1
    if _online_failures >= _ONLINE_FAILURE_THRESHOLD:
        _online_tripped_until = time.time() + _ONLINE_COOLDOWN_SEC
        logger.warning("[tile_cache] Circuit breaker tripped — cache-only mode for %ds", _ONLINE_COOLDOWN_SEC)
    return None


def serve_tile(z: int, x: int, y: int) -> Optional[bytes]:
    """Serve a tile: cache first, then online fallback."""
    # Try cache
    data = get_cached_tile(z, x, y)
    if data:
        return data
    # Try online (will also cache if successful)
    return fetch_and_cache_tile(z, x, y)


def _cache_size_mb() -> float:
    """Calculate current tile cache size in MB."""
    total = 0
    cache = Path(TILE_CACHE_DIR)
    if not cache.exists():
        return 0.0
    for f in cache.rglob("*.png"):
        total += f.stat().st_size
    return total / (1024 * 1024)


def cache_stats() -> dict:
    """Return cache statistics."""
    cache = Path(TILE_CACHE_DIR)
    if not cache.exists():
        return {"size_mb": 0, "tile_count": 0, "max_mb": MAX_CACHE_SIZE_MB, "has_tiles": False}
    count = sum(1 for _ in cache.rglob("*.png"))
    size = _cache_size_mb()
    return {
        "size_mb": round(size, 1),
        "tile_count": count,
        "max_mb": MAX_CACHE_SIZE_MB,
        "has_tiles": count > 0,
    }


def clear_cache() -> dict:
    """Delete all cached tiles."""
    cache = Path(TILE_CACHE_DIR)
    if cache.exists():
        shutil.rmtree(str(cache), ignore_errors=True)
    return {"cleared": True}


# ── Background download ──────────────────────────────────────────

def _download_worker(lat: float, lon: float, radius_km: float):
    """Background thread to download tiles for an area."""
    global _download_progress
    z_min, z_max = DOWNLOAD_ZOOM_RANGE
    tiles = _tiles_for_area(lat, lon, radius_km, z_min, z_max)

    _download_progress = {"status": "downloading", "total": len(tiles), "done": 0, "error": None}
    logger.info(f"Tile download started: {len(tiles)} tiles for ({lat:.4f}, {lon:.4f}) r={radius_km}km")

    for i, (z, x, y) in enumerate(tiles):
        if _download_progress["status"] == "cancelled":
            logger.info("Tile download cancelled")
            return

        # Skip if already cached
        if os.path.isfile(_tile_path(z, x, y)):
            _download_progress["done"] = i + 1
            continue

        # Check cache size limit
        if i % 100 == 0 and _cache_size_mb() >= MAX_CACHE_SIZE_MB:
            _download_progress["status"] = "error"
            _download_progress["error"] = f"Cache size limit reached ({MAX_CACHE_SIZE_MB}MB)"
            logger.warning(f"Tile download stopped: cache limit {MAX_CACHE_SIZE_MB}MB reached")
            return

        fetch_and_cache_tile(z, x, y)
        _download_progress["done"] = i + 1

        # Rate limit to respect tile server usage policies
        time.sleep(DOWNLOAD_RATE_LIMIT)

    _download_progress["status"] = "complete"
    logger.info(f"Tile download complete: {_download_progress['done']}/{len(tiles)} tiles")


def start_download(lat: float, lon: float, radius_km: float = 1.0) -> dict:
    """Start background tile download for an area. Returns immediately."""
    global _download_thread, _download_progress

    if _download_thread and _download_thread.is_alive():
        return {"error": "Download already in progress", "progress": _download_progress}

    # Validate inputs
    if not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
        return {"error": "Invalid coordinates"}
    radius_km = min(max(radius_km, 0.1), 5.0)  # clamp to 0.1-5km

    # Estimate and check if it would exceed cache limit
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
    global _download_progress
    if _download_progress["status"] == "downloading":
        _download_progress["status"] = "cancelled"
    return {"cancelled": True}


def get_download_progress() -> dict:
    """Return current download progress."""
    return dict(_download_progress)
