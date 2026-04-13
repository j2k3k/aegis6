"""Agent routes: AI chat, streaming, situations, hunt advisor."""
import time, logging, threading
from copy import deepcopy
from flask import jsonify, request, Response

from config import CONFIG
from state import state
from web.validators import _clamp_int
from web.middleware import require_engine, get_json_body, require_confirmation
from web.responses import json_ok, json_error
from web.route_constants import MAX_CONCURRENT_AGENT_STREAMS

logger = logging.getLogger(__name__)

_stream_lock = threading.Lock()
_agent_stream_counts: dict[str, int] = {}


def agent_status():
    cfg = CONFIG.get("agent", {})
    agent = getattr(state, 'agent', None)
    if not agent:
        return jsonify({
            "enabled": cfg.get("enabled", False),
            "available": False,
            "provider": cfg.get("provider", "ollama"),
            "model": cfg.get("model", "llama3.1:8b"),
            "reason": state.service_status.get("Agent", {}).get("reason", "Not configured"),
        })
    return jsonify({
        "enabled": True,
        "available": agent.available,
        "provider": cfg.get("provider"),
        "model": cfg.get("model"),
        "auto_review": cfg.get("auto_review", False),
    })


@require_engine('agent')
def agent_chat(agent):
    if not agent.available:
        return json_error("Agent not available", 503)
    data = request.get_json(silent=True) or {}
    message = data.get('message', '').strip()
    if not message:
        return json_error("message required", 400)
    return jsonify({"reply": agent.chat(message), "timestamp": time.time()})


@require_engine('agent', fallback=[])
def agent_findings(agent):
    limit = request.args.get('limit', 20, type=int)
    return jsonify(agent.get_findings(limit))


@require_engine('agent', fallback=[])
def agent_history(agent):
    return jsonify(agent.get_chat_history())


@require_confirmation
def agent_toggle():
    """Enable or disable the AI agent at runtime."""
    data = request.get_json(silent=True) or {}
    enable = data.get("enabled")
    if enable is None:
        enable = not CONFIG.get("agent", {}).get("enabled", False)

    cfg = CONFIG.setdefault("agent", {})
    snapshot = deepcopy(CONFIG)
    from config import get_user_overrides, restore_config_state, save_config
    user_overrides = get_user_overrides()
    cfg["enabled"] = bool(enable)

    if not save_config(CONFIG):
        restore_config_state(snapshot, user_overrides)
        return json_error("Failed to persist agent setting", 500)

    if enable:
        try:
            from agent import AegisAgent
            state.agent = AegisAgent()
            if state.agent.available:
                try:
                    from agent_memory import SituationTracker
                    state.situation_tracker = SituationTracker()
                    state.situation_tracker.ensure_table()
                except Exception as e:
                    logger.warning(f"Failed to initialize SituationTracker: {e}", exc_info=True)
                state.service_status["Agent"] = {"status": "up"}
                return jsonify({
                    "enabled": True,
                    "available": True,
                    "provider": cfg.get("provider"),
                    "model": cfg.get("model"),
                })
            else:
                state.service_status["Agent"] = {"status": "down", "reason": "Client init failed"}
                return jsonify({
                    "enabled": True,
                    "available": False,
                    "reason": "Client init failed — check Ollama is running",
                })
        except ImportError:
            state.agent = None
            state.service_status["Agent"] = {"status": "unavailable", "reason": "pip install openai"}
            return jsonify({"enabled": True, "available": False, "reason": "pip install openai"})
        except Exception as e:
            logger.error(f"Agent init failed: {e}", exc_info=True)
            state.agent = None
            state.service_status["Agent"] = {"status": "down", "reason": "Initialization failed"}
            return jsonify({
                "enabled": True,
                "available": False,
                "reason": "Agent initialization failed — check server logs",
            })
    else:
        state.agent = None
        state.service_status["Agent"] = {"status": "unavailable", "reason": "Disabled by operator"}
        return jsonify({"enabled": False, "available": False})


@require_confirmation
def agent_clear():
    agent = getattr(state, 'agent', None)
    if agent:
        agent.clear_history()
    return json_ok()


@require_engine('agent')
def agent_chat_stream(agent):
    """SSE streaming chat."""
    import json as _json

    if not agent.available:
        return json_error("Agent not available", 503)

    data = request.get_json(silent=True) or {}
    message = data.get('message', '').strip()
    if not message:
        return json_error("message required", 400)

    client_ip = request.remote_addr or "unknown"
    with _stream_lock:
        current = _agent_stream_counts.get(client_ip, 0)
        if current >= MAX_CONCURRENT_AGENT_STREAMS:
            return json_error("Too many concurrent agent streams", 429)
        _agent_stream_counts[client_ip] = current + 1

    cfg = CONFIG.get("agent", {})
    from agent import SYSTEM_PROMPT
    system = cfg.get("system_prompt") or SYSTEM_PROMPT

    with agent._lock:
        history = [{"role": m.role, "content": m.content} for m in agent._chat_history]

    final_answer_ref: list[str | None] = [None]

    def generate():
        try:
            from agent_stream import stream_chat
            for event_str in stream_chat(
                client=agent._client,
                model=agent._model,
                system_prompt=system,
                user_message=message,
                chat_history=history,
                on_done=lambda answer: final_answer_ref.__setitem__(0, answer),
            ):
                yield event_str

            answer_text = final_answer_ref[0] or ""
            if answer_text:
                from agent import ChatMessage
                with agent._lock:
                    agent._chat_history.append(ChatMessage("user", message, time.time()))
                    agent._chat_history.append(ChatMessage("assistant", answer_text, time.time()))

            yield ": keepalive\n\n"

        except GeneratorExit:
            pass
        except Exception as e:
            logger.error(f"Agent stream error: {e}", exc_info=True)
            yield f"event: error\ndata: {_json.dumps({'error': 'Internal error — check server logs'})}\n\n"
        finally:
            with _stream_lock:
                if client_ip in _agent_stream_counts:
                    _agent_stream_counts[client_ip] -= 1
                    if _agent_stream_counts[client_ip] <= 0:
                        del _agent_stream_counts[client_ip]

    return Response(generate(), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


@require_engine('agent')
def agent_hunt_brief(agent):
    """On-demand tactical brief for the active hunt target."""
    if not agent.available:
        return json_error("Agent not available", 503)

    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return json_error("No active hunt", 400)

    return jsonify({"brief": agent.hunt_brief(), "timestamp": time.time()})


@require_engine('situation_tracker', fallback={"situations": []})
def api_situations_list(tracker):
    """Get open situations sorted by severity."""
    include_resolved = request.args.get('include_resolved', '').lower() == 'true'
    limit = _clamp_int(request.args.get('limit', 50), 1, 200, 50)
    return jsonify({"situations": tracker.get_all(include_resolved=include_resolved, limit=limit)})


@require_engine('situation_tracker', fallback={"situations": []})
def api_situations_escalated(tracker):
    """Get escalated situations requiring operator attention."""
    return jsonify({"situations": tracker.get_escalated()})


@require_confirmation
@require_engine('situation_tracker')
def api_situation_resolve(tracker, sit_id):
    """Manually resolve a situation."""
    data = get_json_body()
    reason = data.get('reason', 'operator_resolved')
    result = tracker.resolve(sit_id, reason=reason)
    if not result:
        return json_error("Situation not found", 404)
    return jsonify({"resolved": True, "id": sit_id})


def register_agent_routes(app):
    """Register agent routes."""
    routes = [
        ('/api/agent/status', 'agent_status', agent_status, ['GET']),
        ('/api/agent/toggle', 'agent_toggle', agent_toggle, ['POST']),
        ('/api/agent/chat', 'agent_chat', agent_chat, ['POST']),
        ('/api/agent/chat/stream', 'agent_chat_stream', agent_chat_stream, ['POST']),
        ('/api/agent/findings', 'agent_findings', agent_findings, ['GET']),
        ('/api/agent/history', 'agent_history', agent_history, ['GET']),
        ('/api/agent/clear', 'agent_clear', agent_clear, ['POST']),
        ('/api/agent/hunt/brief', 'agent_hunt_brief', agent_hunt_brief, ['POST']),
        ('/api/agent/situations', 'api_situations_list', api_situations_list, ['GET']),
        ('/api/agent/situations/escalated', 'api_situations_escalated', api_situations_escalated, ['GET']),
        ('/api/agent/situations/<sit_id>/resolve', 'api_situation_resolve', api_situation_resolve, ['POST']),
    ]
    for path, name, func, methods in routes:
        app.add_url_rule(path, name, func, methods=methods)
