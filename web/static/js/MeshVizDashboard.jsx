/**
 * Aegis-6 Mesh Visualization Dashboard
 *
 * Optional add-on: Renders mesh topology, detection timeline,
 * and per-device scoring breakdown from /api/mesh/viz/* endpoints.
 *
 * Dependencies (CDN): React, ReactDOM, D3, Recharts
 * Mount: <div id="mesh-viz-root"></div>
 */
import React, { useState, useEffect, useRef, useCallback, useMemo, Component } from "react";

// ── Error Boundary ────────────────────────────────────────────
class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }
  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }
  componentDidCatch(error, info) {
    // Error handling - state updated via getDerivedStateFromError
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="bg-red-900/50 border border-red-700 rounded p-4 text-red-200 text-sm">
          <p className="font-bold mb-1">Panel crashed</p>
          <p>{this.state.error?.message || "Unknown error"}</p>
          <button
            onClick={() => this.setState({ hasError: false, error: null })}
            className="mt-2 px-3 py-1 bg-red-800 hover:bg-red-700 rounded text-xs"
          >
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
import * as d3 from "d3";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, BarChart, Bar, Cell, Legend,
  ScatterChart, Scatter, ZAxis,
} from "recharts";

// ── Constants ──────────────────────────────────────────────────
const POLL_INTERVAL = 5000;
const EDGE_COLORS = {
  oui_cluster: "#6366f1",
  sustained_flow: "#f59e0b",
  fingerprint_cluster: "#10b981",
  timing_chain: "#ef4444",
};
const SEVERITY_COLORS = {
  CRITICAL: "#dc2626",
  HIGH: "#ef4444",
  MEDIUM: "#f59e0b",
  LOW: "#3b82f6",
  INFO: "#6b7280",
};
const SCORE_COLORS = {
  hidden_ssid: "#8b5cf6",
  wifi6_he: "#06b6d4",
  oui_cluster: "#6366f1",
  known_mesh_oui: "#4f46e5",
  "3plus_topology": "#818cf8",
  vendor_ie: "#a855f7",
  broadcast_relay: "#f97316",
  dual_role: "#ef4444",
  sustained_flow: "#f59e0b",
  ie_fp_cluster: "#10b981",
  suspicion_bonus: "#dc2626",
  cross_detection: "#ec4899",
};

// ── Tabs ───────────────────────────────────────────────────────
const TABS = [
  { id: "topology", label: "Topology" },
  { id: "timeline", label: "Timeline" },
  { id: "scores", label: "Scoring" },
];

// ── Main Dashboard ─────────────────────────────────────────────
export default function MeshVizDashboard() {
  const [tab, setTab] = useState("topology");
  const [topology, setTopology] = useState(null);
  const [timeline, setTimeline] = useState(null);
  const [scores, setScores] = useState(null);
  const [error, setError] = useState(null);
  const [paused, setPaused] = useState(false);

  const fetchData = useCallback(async () => {
    if (paused) return;
    try {
      const [topoRes, timeRes, scoreRes] = await Promise.all([
        fetch("/api/mesh/viz/topology"),
        fetch("/api/mesh/viz/timeline"),
        fetch("/api/mesh/viz/scores"),
      ]);
      if (!topoRes.ok || !timeRes.ok || !scoreRes.ok) {
        throw new Error("API error");
      }
      setTopology(await topoRes.json());
      setTimeline(await timeRes.json());
      setScores(await scoreRes.json());
      setError(null);
    } catch (e) {
      setError(e.message);
    }
  }, [paused]);

  useEffect(() => {
    fetchData();
    const id = setInterval(fetchData, POLL_INTERVAL);
    return () => clearInterval(id);
  }, [fetchData]);

  return (
    <div className="min-h-screen bg-gray-950 text-gray-100 p-4">
      <Header paused={paused} onTogglePause={() => setPaused((p) => !p)} />
      {error && (
        <div className="bg-red-900 border border-red-700 text-red-200 px-4 py-2 rounded mb-4 text-sm">
          Connection error: {error}
        </div>
      )}
      <TabBar tabs={TABS} active={tab} onChange={setTab} />
      <div className="mt-4">
        <ErrorBoundary>
          {tab === "topology" && <TopologyPanel data={topology} />}
          {tab === "timeline" && <TimelinePanel data={timeline} />}
          {tab === "scores" && <ScoringPanel data={scores} />}
        </ErrorBoundary>
      </div>
    </div>
  );
}

// ── Header ─────────────────────────────────────────────────────
const Header = React.memo(function Header({ paused, onTogglePause }) {
  return (
    <div className="flex items-center justify-between mb-4">
      <div>
        <h1 className="text-xl font-bold text-indigo-400">
          Aegis-6 Mesh Visualization
        </h1>
        <p className="text-xs text-gray-500">
          Rogue mesh topology, detection timeline, and scoring breakdown
        </p>
      </div>
      <button
        onClick={onTogglePause}
        className={`px-3 py-1 rounded text-sm font-medium ${
          paused
            ? "bg-green-700 hover:bg-green-600 text-green-100"
            : "bg-yellow-700 hover:bg-yellow-600 text-yellow-100"
        }`}
      >
        {paused ? "Resume" : "Pause"}
      </button>
    </div>
  );
});

// ── Tab Bar ────────────────────────────────────────────────────
const TabBar = React.memo(function TabBar({ tabs, active, onChange }) {
  return (
    <div className="flex gap-1 border-b border-gray-800">
      {tabs.map((t) => (
        <button
          key={t.id}
          onClick={() => onChange(t.id)}
          className={`px-4 py-2 text-sm font-medium rounded-t transition-colors ${
            active === t.id
              ? "bg-gray-800 text-indigo-400 border-b-2 border-indigo-500"
              : "text-gray-500 hover:text-gray-300 hover:bg-gray-900"
          }`}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
});

// ── Topology Panel (D3 Force Graph) ────────────────────────────
function TopologyPanel({ data }) {
  const svgRef = useRef(null);
  const simRef = useRef(null);
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    if (!data || !data.nodes.length) return;
    const svg = d3.select(svgRef.current);
    const width = svgRef.current.clientWidth;
    const height = svgRef.current.clientHeight || 500;
    svg.selectAll("*").remove();

    const g = svg.append("g");

    // Zoom
    const zoom = d3.zoom().scaleExtent([0.2, 5]).on("zoom", (e) => {
      g.attr("transform", e.transform);
    });
    svg.call(zoom);

    // Build node/edge maps
    const nodeMap = {};
    data.nodes.forEach((n) => {
      nodeMap[n.id] = { ...n, x: width / 2 + Math.random() * 100 - 50, y: height / 2 + Math.random() * 100 - 50 };
    });
    const links = data.edges
      .filter((e) => nodeMap[e.source] && nodeMap[e.target])
      .map((e) => ({
        source: nodeMap[e.source],
        target: nodeMap[e.target],
        type: e.type,
        label: e.label,
      }));
    const nodes = Object.values(nodeMap);

    // Simulation
    const sim = d3.forceSimulation(nodes)
      .force("link", d3.forceLink(links).id((d) => d.id).distance(120))
      .force("charge", d3.forceManyBody().strength(-300))
      .force("center", d3.forceCenter(width / 2, height / 2))
      .force("collision", d3.forceCollide(30));
    simRef.current = sim;

    // Edges
    const link = g.selectAll(".link")
      .data(links)
      .join("line")
      .attr("class", "link")
      .attr("stroke", (d) => EDGE_COLORS[d.type] || "#4b5563")
      .attr("stroke-width", 2)
      .attr("stroke-opacity", 0.6)
      .attr("stroke-dasharray", (d) => d.type === "timing_chain" ? "5,5" : "none");

    // Edge labels
    const linkLabel = g.selectAll(".link-label")
      .data(links)
      .join("text")
      .attr("class", "link-label")
      .attr("fill", "#9ca3af")
      .attr("font-size", 9)
      .attr("text-anchor", "middle")
      .text((d) => d.label || "");

    // Nodes
    const node = g.selectAll(".node")
      .data(nodes)
      .join("g")
      .attr("class", "node")
      .style("cursor", "pointer")
      .call(d3.drag()
        .on("start", (e, d) => { if (!e.active) sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
        .on("drag", (e, d) => { d.fx = e.x; d.fy = e.y; })
        .on("end", (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; })
      );

    node.append("circle")
      .attr("r", (d) => {
        if (d.indicators?.includes("dual_role")) return 16;
        if (d.indicators?.length > 1) return 14;
        return 10;
      })
      .attr("fill", (d) => {
        if (d.authorized) return "#065f46";
        if (d.suspicion?.score > 60) return "#dc2626";
        if (d.suspicion?.score > 30) return "#f59e0b";
        if (d.known_mesh) return "#7c3aed";
        return "#3b82f6";
      })
      .attr("stroke", (d) => {
        if (d.indicators?.includes("dual_role")) return "#ef4444";
        if (d.indicators?.includes("broadcast_relay")) return "#f97316";
        return "#1e3a5f";
      })
      .attr("stroke-width", 2);

    // Node labels
    node.append("text")
      .attr("dy", -18)
      .attr("text-anchor", "middle")
      .attr("fill", "#d1d5db")
      .attr("font-size", 10)
      .text((d) => d.id.substring(9) || d.id);

    // Indicator badges
    node.each(function (d) {
      const g = d3.select(this);
      if (d.indicators?.includes("dual_role")) {
        g.append("text").attr("dy", 4).attr("text-anchor", "middle")
          .attr("fill", "white").attr("font-size", 10).text("D");
      }
      if (d.he_capable) {
        g.append("circle").attr("cx", 12).attr("cy", -8).attr("r", 4)
          .attr("fill", "#06b6d4");
      }
    });

    // Click handler
    node.on("click", (e, d) => {
      setSelected(d);
    });

    // Tick
    sim.on("tick", () => {
      link
        .attr("x1", (d) => d.source.x).attr("y1", (d) => d.source.y)
        .attr("x2", (d) => d.target.x).attr("y2", (d) => d.target.y);
      linkLabel
        .attr("x", (d) => (d.source.x + d.target.x) / 2)
        .attr("y", (d) => (d.source.y + d.target.y) / 2);
      node.attr("transform", (d) => `translate(${d.x},${d.y})`);
    });

    return () => sim.stop();
  }, [data]);

  if (!data) return <LoadingState />;
  if (!data.nodes.length) return <EmptyState message="No mesh devices detected" />;

  return (
    <div className="flex gap-4">
      <div className="flex-1 bg-gray-900 rounded-lg border border-gray-800 overflow-hidden relative">
        <svg ref={svgRef} className="w-full" style={{ height: 500 }} />
        <Legend2 />
      </div>
      {selected && <NodeDetail node={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

const Legend2 = React.memo(function Legend2() {
  return (
    <div className="absolute bottom-2 left-2 bg-gray-900 bg-opacity-90 rounded p-2 text-xs space-y-1">
      {Object.entries(EDGE_COLORS).map(([type, color]) => (
        <div key={type} className="flex items-center gap-2">
          <div style={{ width: 16, height: 3, backgroundColor: color }} />
          <span className="text-gray-400">{type.replace(/_/g, " ")}</span>
        </div>
      ))}
      <div className="flex items-center gap-2 mt-1">
        <div className="w-3 h-3 rounded-full" style={{ backgroundColor: "#dc2626" }} />
        <span className="text-gray-400">High suspicion</span>
      </div>
      <div className="flex items-center gap-2">
        <div className="w-3 h-3 rounded-full" style={{ backgroundColor: "#7c3aed" }} />
        <span className="text-gray-400">Known mesh OUI</span>
      </div>
      <div className="flex items-center gap-2">
        <div className="w-3 h-3 rounded-full" style={{ backgroundColor: "#065f46" }} />
        <span className="text-gray-400">Authorized</span>
      </div>
    </div>
  );
});

function NodeDetail({ node, onClose }) {
  return (
    <div className="w-72 bg-gray-900 rounded-lg border border-gray-800 p-4 text-sm space-y-3">
      <div className="flex justify-between items-start">
        <h3 className="font-mono text-indigo-400 text-xs">{node.id}</h3>
        <button onClick={onClose} className="text-gray-500 hover:text-gray-300">x</button>
      </div>
      {node.ssid && <div className="text-gray-400">SSID: <span className="text-gray-200">{node.ssid}</span></div>}
      {node.vendor_name && <div className="text-gray-400">Vendor: <span className="text-gray-200">{node.vendor_name}</span></div>}
      <div className="text-gray-400">Signal: <span className="text-gray-200">{node.signal_dbm} dBm</span></div>
      <div className="text-gray-400">Age: <span className="text-gray-200">{Math.round(node.age_sec)}s</span></div>
      {node.indicators?.length > 0 && (
        <div>
          <div className="text-gray-500 text-xs mb-1">Indicators:</div>
          <div className="flex flex-wrap gap-1">
            {node.indicators.map((ind) => (
              <span key={ind} className="px-2 py-0.5 bg-gray-800 rounded text-xs text-indigo-300">
                {ind.replace(/_/g, " ")}
              </span>
            ))}
          </div>
        </div>
      )}
      {node.suspicion && (
        <div className="border-t border-gray-800 pt-2">
          <div className="text-red-400 text-xs font-medium">
            Suspicion: {node.suspicion.score}
          </div>
          <div className="text-gray-500 text-xs">
            {node.suspicion.reasons?.join(", ")}
          </div>
        </div>
      )}
      {node.detection_hits && Object.keys(node.detection_hits).length > 0 && (
        <div className="border-t border-gray-800 pt-2">
          <div className="text-yellow-400 text-xs font-medium">Recent detections:</div>
          {Object.keys(node.detection_hits).map((dt) => (
            <div key={dt} className="text-gray-400 text-xs">{dt}</div>
          ))}
        </div>
      )}
      <div className="flex gap-2 text-xs">
        {node.he_capable && <span className="px-1.5 py-0.5 bg-cyan-900 text-cyan-300 rounded">WiFi 6</span>}
        {node.is_hidden && <span className="px-1.5 py-0.5 bg-purple-900 text-purple-300 rounded">Hidden</span>}
        {node.authorized && <span className="px-1.5 py-0.5 bg-green-900 text-green-300 rounded">Authorized</span>}
      </div>
    </div>
  );
}

// ── Timeline Panel ─────────────────────────────────────────────
function TimelinePanel({ data }) {
  if (!data) return <LoadingState />;
  if (!data.events.length) return <EmptyState message="No detection events in window" />;

  // Group events for scatter plot
  const typeIndex = {};
  let idx = 0;
  const points = data.events.map((ev) => {
    if (!(ev.type in typeIndex)) typeIndex[ev.type] = idx++;
    return {
      time: new Date(ev.timestamp * 1000),
      timeStr: new Date(ev.timestamp * 1000).toLocaleTimeString(),
      typeIdx: typeIndex[ev.type],
      type: ev.type,
      severity: ev.severity,
      bssid: ev.bssid,
      details: ev.details,
    };
  });

  // Severity distribution for bar chart
  const sevCounts = {};
  data.events.forEach((ev) => {
    sevCounts[ev.severity] = (sevCounts[ev.severity] || 0) + 1;
  });
  const sevData = Object.entries(sevCounts).map(([sev, count]) => ({ severity: sev, count }));

  // Events per minute for line chart
  const minuteBuckets = {};
  data.events.forEach((ev) => {
    const min = Math.floor(ev.timestamp / 60) * 60;
    minuteBuckets[min] = (minuteBuckets[min] || 0) + 1;
  });
  const rateData = Object.entries(minuteBuckets)
    .sort(([a], [b]) => a - b)
    .map(([ts, count]) => ({
      time: new Date(Number(ts) * 1000).toLocaleTimeString(),
      events: count,
    }));

  return (
    <div className="space-y-4">
      {/* Event rate over time */}
      <div className="bg-gray-900 rounded-lg border border-gray-800 p-4">
        <h3 className="text-sm font-medium text-gray-400 mb-3">Detection Rate (events/min)</h3>
        <ResponsiveContainer width="100%" height={200}>
          <LineChart data={rateData}>
            <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
            <XAxis dataKey="time" tick={{ fill: "#9ca3af", fontSize: 10 }} />
            <YAxis tick={{ fill: "#9ca3af", fontSize: 10 }} />
            <Tooltip
              contentStyle={{ backgroundColor: "#1f2937", border: "1px solid #374151", borderRadius: 8 }}
              labelStyle={{ color: "#d1d5db" }}
            />
            <Line type="monotone" dataKey="events" stroke="#6366f1" strokeWidth={2} dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>

      {/* Severity distribution */}
      <div className="bg-gray-900 rounded-lg border border-gray-800 p-4">
        <h3 className="text-sm font-medium text-gray-400 mb-3">Severity Distribution</h3>
        <ResponsiveContainer width="100%" height={150}>
          <BarChart data={sevData}>
            <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
            <XAxis dataKey="severity" tick={{ fill: "#9ca3af", fontSize: 10 }} />
            <YAxis tick={{ fill: "#9ca3af", fontSize: 10 }} />
            <Tooltip
              contentStyle={{ backgroundColor: "#1f2937", border: "1px solid #374151", borderRadius: 8 }}
            />
            <Bar dataKey="count">
              {sevData.map((entry) => (
                <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity] || "#6b7280"} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* Event list */}
      <div className="bg-gray-900 rounded-lg border border-gray-800 p-4">
        <h3 className="text-sm font-medium text-gray-400 mb-3">
          Recent Events ({data.events.length})
        </h3>
        <div className="max-h-64 overflow-y-auto space-y-1">
          {data.events.slice(-50).reverse().map((ev, i) => (
            <div key={i} className="flex items-center gap-3 text-xs py-1 border-b border-gray-800">
              <span className="text-gray-500 w-20 shrink-0">
                {new Date(ev.timestamp * 1000).toLocaleTimeString()}
              </span>
              <span
                className="px-1.5 py-0.5 rounded text-xs font-medium w-16 text-center shrink-0"
                style={{
                  backgroundColor: SEVERITY_COLORS[ev.severity] + "22",
                  color: SEVERITY_COLORS[ev.severity],
                }}
              >
                {ev.severity}
              </span>
              <span className="text-indigo-400 font-mono w-24 shrink-0 truncate">{ev.type}</span>
              <span className="text-gray-400 font-mono w-36 shrink-0">{ev.bssid}</span>
              <span className="text-gray-500 truncate">{ev.details}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ── Scoring Panel ──────────────────────────────────────────────
function ScoringPanel({ data }) {
  const [expanded, setExpanded] = useState(null);

  if (!data) return <LoadingState />;
  if (!data.devices.length) return <EmptyState message="No scored devices" />;

  return (
    <div className="space-y-3">
      <div className="text-xs text-gray-500 mb-2">
        {data.devices.length} device{data.devices.length !== 1 ? "s" : ""} with non-zero scores
      </div>
      {data.devices.map((dev) => (
        <DeviceScoreCard
          key={dev.mac}
          device={dev}
          expanded={expanded === dev.mac}
          onToggle={() => setExpanded(expanded === dev.mac ? null : dev.mac)}
        />
      ))}
    </div>
  );
}

function DeviceScoreCard({ device, expanded, onToggle }) {
  const pct = Math.min(100, (device.total_score / (device.threshold * 2)) * 100);
  const triggered = device.triggered;

  return (
    <div
      className={`bg-gray-900 rounded-lg border p-4 cursor-pointer transition-colors ${
        triggered ? "border-red-700 hover:border-red-600" : "border-gray-800 hover:border-gray-700"
      }`}
      onClick={onToggle}
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div
            className={`w-3 h-3 rounded-full ${
              triggered ? "bg-red-500 animate-pulse" : "bg-yellow-500"
            }`}
          />
          <span className="font-mono text-sm text-gray-200">{device.mac}</span>
          {device.vendor && (
            <span className="text-xs text-gray-500">{device.vendor}</span>
          )}
          {device.known_mesh && (
            <span className="px-1.5 py-0.5 bg-purple-900 text-purple-300 rounded text-xs">
              Known Mesh
            </span>
          )}
        </div>
        <div className="flex items-center gap-3">
          <span className={`font-bold text-lg ${triggered ? "text-red-400" : "text-yellow-400"}`}>
            {device.total_score}
          </span>
          <span className="text-xs text-gray-500">/ {device.threshold}</span>
        </div>
      </div>

      {/* Score bar */}
      <div className="mt-2 h-2 bg-gray-800 rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all ${
            triggered ? "bg-red-500" : "bg-yellow-500"
          }`}
          style={{ width: `${pct}%` }}
        />
      </div>

      {/* Expanded breakdown */}
      {expanded && (
        <div className="mt-4 space-y-2">
          <div className="text-xs text-gray-500 font-medium">Score Breakdown</div>
          <div className="grid grid-cols-2 gap-2">
            {Object.entries(device.breakdown)
              .sort(([, a], [, b]) => b - a)
              .map(([rule, pts]) => (
                <div key={rule} className="flex items-center justify-between bg-gray-800 rounded px-3 py-1.5">
                  <div className="flex items-center gap-2">
                    <div
                      className="w-2 h-2 rounded-full"
                      style={{ backgroundColor: SCORE_COLORS[rule] || "#6b7280" }}
                    />
                    <span className="text-xs text-gray-300">{rule.replace(/_/g, " ")}</span>
                  </div>
                  <span className="text-xs font-mono text-gray-200">+{pts}</span>
                </div>
              ))}
          </div>

          {/* Stacked bar for visual breakdown */}
          <div className="mt-2">
            <div className="flex h-4 rounded-full overflow-hidden">
              {Object.entries(device.breakdown)
                .sort(([, a], [, b]) => b - a)
                .map(([rule, pts]) => (
                  <div
                    key={rule}
                    className="h-full"
                    style={{
                      width: `${(pts / device.total_score) * 100}%`,
                      backgroundColor: SCORE_COLORS[rule] || "#6b7280",
                    }}
                    title={`${rule}: +${pts}`}
                  />
                ))}
            </div>
          </div>

          {device.suspicion && (
            <div className="mt-2 text-xs text-red-400">
              Suspicion ({device.suspicion.score}): {device.suspicion.reasons?.join(", ")}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ── Shared Components ──────────────────────────────────────────
const LoadingState = React.memo(function LoadingState() {
  return (
    <div className="flex items-center justify-center h-64 text-gray-500">
      <div className="text-center">
        <div className="animate-spin w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full mx-auto mb-2" />
        <div className="text-sm">Loading mesh data...</div>
      </div>
    </div>
  );
});

const EmptyState = React.memo(function EmptyState({ message }) {
  return (
    <div className="flex items-center justify-center h-64 text-gray-500">
      <div className="text-center">
        <div className="text-3xl mb-2">~</div>
        <div className="text-sm">{message}</div>
      </div>
    </div>
  );
});
