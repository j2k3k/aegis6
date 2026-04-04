# Aegis-6 Error Handling Guide

## Error Taxonomy

Aegis-6 uses a layered error handling strategy. Each layer catches what the layers below miss.

### Layer 1: API Error Responses (Backend)

All route handlers use `json_error()` from `web/responses.py` for consistent error formatting:

```python
from web.responses import json_error
return json_error("Device not found", 404)
# → {"error": "Device not found"}, 404
```

**Pattern**: Always log with `exc_info=True` before returning error response.

```python
try:
    result = do_operation()
except Exception as e:
    logger.error("Operation failed: %s", e, exc_info=True)
    return json_error("Operation failed", 500)
```

**Error levels**:
- `logger.debug()` — Expected failures (empty results, missing optional data)
- `logger.warning()` — Degraded but recoverable (auto-investigation errors, parse failures)
- `logger.error()` — Unexpected failures requiring attention

### Layer 2: Frontend API Fetch (useApi)

`apiFetch(url, options, opts)` provides automatic retry, timeout, and error classification:

```javascript
// Standard: returns parsed response or null on failure
const data = await apiFetch('/api/devices')

// With error details: returns error object instead of null
const result = await apiFetch(url, opts, { allowHttpError: true })
if (result?.error) {
  showToast(result.error, 'error')
}
```

**Retry behavior**: Network errors retry up to 2 times with exponential backoff. HTTP errors (4xx/5xx) do not retry.

### Layer 3: Toast Notifications (User-Facing)

`showToast(message, type)` for user-facing feedback:

```javascript
showToast('Device muted', 'success')     // Green, auto-dismiss 3s
showToast('Failed to save', 'error')      // Red, auto-dismiss 3s
showToast('Connection lost', 'warning')   // Yellow
showToast('New baseline available', 'info') // Blue
```

Max 4 simultaneous toasts. Used by all CRUD hooks (useDeviceActions, useInvestigationActions, useNoteActions).

### Layer 4: ErrorBoundary (Component Crashes)

React ErrorBoundary wraps all major views:

```jsx
<ErrorBoundary name="Monitor">
  <MonitorView />
</ErrorBoundary>
```

Coverage: StatusBar, Monitor, Investigate, Hunt, Dashboard, BaselinePanel, ExportPanel, MissionPanel, SetupWizard, and all DashboardView tabs.

Shows error message + Retry button. Logs via `componentDidCatch()`.

### Layer 5: SSE Resilience

`useSSE` handles real-time connection failures:
- Exponential backoff reconnection: 1s → 2s → 4s → ... → 30s max
- 45s keepalive timeout (server sends keepalive every 30s)
- Initial data fetch on mount as fallback if SSE never connects
- Individual event handler failures logged but don't break other handlers

### Layer 6: localStorage Fallback

All localStorage access wrapped in try/catch for private browsing:

```javascript
try { localStorage.setItem('aegis-theme', t) } catch { /* private browsing */ }
```

## Error Flow by Scenario

### Scenario: API endpoint returns 500
1. `apiFetch` retries once (network error path)
2. On final failure, returns `null` (or error object with `allowHttpError`)
3. Calling hook shows `showToast('Failed to ...', 'error')`
4. UI continues functioning with stale data

### Scenario: Component throws during render
1. ErrorBoundary catches the error
2. `componentDidCatch()` logs error + component name
3. Fallback UI shows error message + Retry button
4. User clicks Retry, component re-mounts

### Scenario: SSE connection drops
1. `onerror` fires, connection closes
2. Reconnect scheduled with backoff delay
3. On reconnect, SSE resumes from current state
4. No data loss — initial fetch provides baseline

### Scenario: Hunt mode validation fails
1. `huntStore.validate()` returns error object `{ mac: "Invalid MAC format" }`
2. UI shows inline field errors
3. Start button disabled until valid
4. No API call made

## Backend Error Patterns

### Route Handler Standard Pattern
```python
def api_example():
    try:
        data = get_data()
        return jsonify(data)
    except ValueError as e:
        return json_error(str(e), 400)
    except Exception as e:
        logger.error("Unexpected error in api_example: %s", e, exc_info=True)
        return json_error("Internal error", 500)
```

### Database Error Pattern
```python
rows = db_read("SELECT ... FROM ...", params)
if not rows:
    return jsonify([])  # Empty result is not an error
```

### Engine Availability Pattern
```python
engine = getattr(state, 'rules_engine', None)
if not engine:
    return json_error("Rules engine not initialized", 503)
```
