import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowDownToLine,
  BrainCircuit,
  Search,
  ShieldAlert,
  Sun,
  Moon,
  Upload,
  LayoutDashboard,
  Network,
  ScanLine,
  Radio,
  ChevronRight,
  LogOut,
  X,
  ScrollText,
  Printer,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
} from "lucide-react";
import * as charts from "echarts/core";
import { LineChart, GraphChart } from "echarts/charts";
import { GridComponent, TooltipComponent } from "echarts/components";
import { SVGRenderer } from "echarts/renderers";
import "@fontsource-variable/inter";
import "@fontsource/jetbrains-mono";
import "./style.css";
charts.use([
  LineChart,
  GraphChart,
  GridComponent,
  TooltipComponent,
  SVGRenderer,
]);
type Flow = {
  id: number;
  time: string;
  src: string;
  dst: string;
  kind: string;
  port: number;
  protocol: string;
  size: number;
  severity: string;
  risk: number;
  state: string;
  origin: string;
  confidence: number;
  model: string;
  prediction: string;
  technique: string;
  evidence: string[];
};
type Metrics = {
  precision: number;
  recall: number;
  fp: number;
  fn: number;
  tp: number;
  tn: number;
};
type Snapshot = {
  events: Flow[];
  role: string;
  report: {
    version: string;
    train: number;
    test: number;
    seconds: number;
    models: Record<string, Metrics>;
    importance: Record<string, number>;
  };
};
const pct = (x: number) => (100 * x).toFixed(1) + "%";
const date = (x: string) =>
  new Date(x).toISOString().slice(0, 19).replace("T", " ");
const pages = ["Overview", "Incidents", "Network", "Models", "Audit"];
const icons = [LayoutDashboard, ShieldAlert, Network, BrainCircuit, ScrollText];
async function api(url: string, method = "GET", body?: File) {
  const r = await fetch("/api/" + url, {
    method,
    body,
    headers: { Authorization: "Bearer " + (sessionStorage.keySF || "") },
  });
  if (!r.ok) throw Error((await r.json()).detail || r.statusText);
  return r.json();
}
function Visual({ rows, graph = false }: { rows: Flow[]; graph?: boolean }) {
  const div = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const chart = charts.init(div.current, undefined, { renderer: "svg" });
    const colors = ["#26cbb0", "#ff8867"];
    const ordered = [...rows].sort(
      (a, b) => Date.parse(a.time) - Date.parse(b.time),
    );
    const start = Date.parse(ordered[0].time),
      end = Date.parse(ordered.at(-1)!.time);
    const bins = Array.from({ length: 32 }, () => [0, 0]);
    ordered.forEach(
      (e) =>
        bins[
          Math.floor(
            (31 * (Date.parse(e.time) - start)) / Math.max(1, end - start),
          )
        ][e.kind === "Normal" ? 0 : 1]++,
    );
    const edges = rows
      .filter((e) => e.kind !== "Normal")
      .sort((a, b) => b.risk - a.risk)
      .slice(0, 50);
    const nodes = Array.from(new Set(edges.flatMap((e) => [e.src, e.dst])));
    const tooltip = {
      trigger: "axis",
      renderMode: "richText",
      backgroundColor: "#131e2e",
      textStyle: { color: "#eef4ff" },
    };
    chart.setOption(
      graph
        ? {
            tooltip: { ...tooltip, trigger: "item" },
            series: [
              {
                type: "graph",
                layout: "circular",
                roam: true,
                edgeSymbol: ["none", "arrow"],
                edgeSymbolSize: 6,
                lineStyle: { color: "#599dff", opacity: 0.58, curveness: 0.2 },
                data: nodes.map((name) => ({
                  name,
                  symbolSize:
                    8 +
                    Math.min(
                      26,
                      edges.filter((e) => [e.src, e.dst].includes(name))
                        .length * 3,
                    ),
                  itemStyle: {
                    color: edges.some((e) => e.src === name)
                      ? colors[1]
                      : colors[0],
                  },
                })),
                links: edges.map((e) => ({ source: e.src, target: e.dst })),
              },
            ],
          }
        : {
            color: colors,
            tooltip,
            grid: { left: 32, right: 12, top: 12, bottom: 28 },
            xAxis: {
              type: "category",
              boundaryGap: false,
              data: bins.map((_, i) =>
                new Date(start + ((end - start) * i) / 31)
                  .toISOString()
                  .slice(11, 23),
              ),
              axisLabel: { color: "#8596ad", hideOverlap: true },
              axisTick: { show: false },
              axisLine: { show: false },
            },
            yAxis: {
              type: "value",
              minInterval: 1,
              axisLabel: { color: "#889ab4" },
              splitLine: { lineStyle: { color: "#839abd26", type: "dashed" } },
            },
            series: ["Normal", "Flagged"].map((name, i) => ({
              name,
              type: "line",
              showSymbol: false,
              smooth: 0.25,
              lineStyle: { width: 2.5 },
              data: bins.map((b) => b[i]),
              areaStyle: {
                color: new charts.graphic.LinearGradient(0, 0, 0, 1, [
                  { offset: 0, color: colors[i] + "55" },
                  { offset: 1, color: colors[i] + "00" },
                ]),
              },
            })),
          },
    );
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(div.current!);
    return () => {
      observer.disconnect();
      chart.dispose();
    };
  }, [rows, graph]);
  return <div ref={div} style={{ height: graph ? 410 : 205 }} />;
}
function App() {
  const [snap, set] = useState<Snapshot>(),
    [error, fail] = useState(""),
    [page, go] = useState(0),
    [light, theme] = useState(localStorage.mode === "light"),
    [connected, link] = useState(false),
    [query, search] = useState(""),
    [filter, select] = useState("All"),
    [pick, open] = useState<number>(),
    [audit, history] = useState<string[][]>([]),
    [limit, more] = useState(25),
    [busy, wait] = useState(false);
  async function refresh() {
    try {
      set(await api("events"));
    } catch (e) {
      fail(String(e));
    }
  }
  useEffect(() => {
    refresh();
  }, []);
  useEffect(() => {
    if (!snap) return;
    let closed = false,
      timer: number,
      ws: WebSocket;
    function connect() {
      ws = new WebSocket(
        (location.protocol === "https:" ? "wss://" : "ws://") +
          location.host +
          "/stream",
      );
      ws.onopen = () => ws.send(sessionStorage.keySF || "");
      ws.onmessage = (e) => {
        link(true);
        if (!JSON.parse(e.data).ping) refresh();
      };
      ws.onclose = () => {
        link(false);
        if (!closed) timer = window.setTimeout(connect, 4000);
      };
    }
    connect();
    return () => {
      closed = true;
      clearTimeout(timer);
      ws.close();
    };
  }, [snap?.role]);
  useEffect(() => {
    if (page === 4)
      api("audit")
        .then(history)
        .catch((e) => fail(String(e)));
  }, [page]);
  useEffect(() => {
    document.documentElement.className = light ? "light" : "";
    localStorage.mode = light ? "light" : "dark";
  }, [light]);
  useEffect(() => {
    const close = (e: KeyboardEvent) => {
      if (e.key === "Escape") open(undefined);
    };
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, []);
  if (!snap)
    return (
      <form
        className="login"
        onSubmit={(e) => {
          e.preventDefault();
          sessionStorage.keySF = new FormData(e.currentTarget).get("key");
          fail("");
          refresh();
        }}
      >
        <img width="52" src="/shield.svg" />
        <h1>SentinelForge</h1>
        <p>{error || "Connecting…"}</p>
        <input
          required
          type="password"
          name="key"
          placeholder="Access key"
          aria-label="Access key"
        />
        <button className="primary">Open console</button>
      </form>
    );
  const { events, role, report } = snap,
    admin = role === "admin",
    demo = role === "demo";
  const flagged = events.filter((e) => e.kind !== "Normal"),
    critical = flagged.filter((e) => e.severity === "Critical");
  const groups = Array.from(new Set(flagged.map((e) => e.kind)))
    .map((k) => [k, flagged.filter((e) => e.kind === k).length] as const)
    .sort((a, b) => b[1] - a[1]);
  const rows = (page === 1 ? flagged : events)
    .filter(
      (e) =>
        (filter === "All" || [e.severity, e.kind, e.state].includes(filter)) &&
        [e.src, e.dst, e.protocol, e.kind, e.state, e.time, String(e.port)]
          .join(" ")
          .toLowerCase()
          .includes(query.toLowerCase()),
    )
    .sort((a, b) => b.risk - a.risk || b.id - a.id);
  const item = events.find((e) => e.id === pick);
  async function action(url: string, file?: File) {
    wait(true);
    fail("");
    try {
      await api(url, "POST", file);
      await refresh();
    } catch (e) {
      fail(String(e));
    } finally {
      wait(false);
    }
  }
  function csv() {
    const columns = [
      "id",
      "time",
      "origin",
      "src",
      "dst",
      "protocol",
      "port",
      "size",
      "kind",
      "risk",
      "severity",
      "state",
      "model",
    ] as const;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob(
        [
          [
            columns.join(","),
            ...rows.map((r) => columns.map((c) => r[c]).join(",")),
          ].join("\r\n"),
        ],
        { type: "text/csv" },
      ),
    );
    a.download = "sentinelforge.csv";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  return (
    <>
      <aside>
        <div className="brand">
          <img width="32" src="/shield.svg" />
          SentinelForge
        </div>
        <small>WORKSPACE</small>
        <nav>
          {pages.map((n, i) => {
            const Icon = icons[i];
            return i === 4 && !admin ? null : (
              <button
                key={n}
                className={page === i ? "active" : ""}
                onClick={() => {
                  go(i);
                  select("All");
                  search("");
                  more(25);
                }}
              >
                <Icon />
                {n}
              </button>
            );
          })}
        </nav>
        <div className="bottom">
          <small>MODEL BUILD</small>
          <code>{report.version}</code>
          <p>Shanmukh Sharma</p>
        </div>
      </aside>
      <main>
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex gap-2 items-center">
            <Radio className={connected ? "mint" : ""} />
            {demo
              ? "Synthetic demo"
              : connected
                ? "Feed connected"
                : "Reconnecting"}{" "}
            · UTC
          </div>
          <div className="flex gap-2">
            <button title="Toggle theme" onClick={() => theme(!light)}>
              {light ? <Moon /> : <Sun />}
            </button>
            <button title="Print or save PDF" onClick={() => window.print()}>
              <Printer />
            </button>
            {!demo && (
              <button
                title="Sign out"
                onClick={() => {
                  sessionStorage.removeItem("keySF");
                  location.reload();
                }}
              >
                <LogOut />
              </button>
            )}
          </div>
        </header>
        <section>
          <div className="flex justify-between items-center flex-wrap gap-3">
            <div>
              <h1>{page ? pages[page] : "Security overview"}</h1>
              <p>
                {demo
                  ? "Held-out sample · synthetic network flows"
                  : "Latest 10,000 flows · " + role + " workspace"}
              </p>
            </div>
            <div className="flex gap-2">
              {admin && (
                <label className="upload">
                  <Upload />
                  Import
                  <input
                    disabled={busy}
                    type="file"
                    hidden
                    accept=".csv,.pcap"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f)
                        action(
                          "ingest?kind=" +
                            (f.name.toLowerCase().endsWith(".pcap")
                              ? "pcap"
                              : "csv"),
                          f,
                        );
                      e.target.value = "";
                    }}
                  />
                </label>
              )}
              {page < 2 && (
                <button className="primary" onClick={csv}>
                  <ArrowDownToLine />
                  Export CSV
                </button>
              )}
            </div>
          </div>
          {busy && <p>Processing…</p>}
          {error && <p role="alert">{error}</p>}
          {page === 0 && (
            <>
              <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
                {[
                  ["Flows analyzed", events.length, Activity],
                  ["Flagged flows", flagged.length, ShieldAlert],
                  ["Critical", critical.length, AlertTriangle],
                  ["Normal flows", events.length - flagged.length, ShieldCheck],
                ].map(([n, v, I]: any, i) => (
                  <article key={n} className={"stat s" + i}>
                    <div className="flex items-center justify-between">
                      {n}
                      <I />
                    </div>
                    <strong>{v.toLocaleString()}</strong>
                  </article>
                ))}
              </div>
              <div className="plots">
                <article>
                  <div className="flex justify-between flex-wrap">
                    <h2>Flow timeline</h2>
                    <p>
                      <span className="mint">●</span> Normal　
                      <span className="warm">●</span> Flagged
                    </p>
                  </div>
                  {events.length ? (
                    <Visual rows={events} />
                  ) : (
                    <p>Import a CSV or PCAP to begin.</p>
                  )}
                </article>
                <article>
                  <h2>Detection mix</h2>
                  {groups.slice(0, 6).map(([k, v]) => (
                    <button
                      className="bar"
                      key={k}
                      onClick={() => {
                        go(1);
                        select(k);
                        search("");
                      }}
                    >
                      {k}
                      <b>{v}</b>
                      <i style={{ width: (100 * v) / flagged.length + "%" }} />
                    </button>
                  ))}
                  {!groups.length && <p>No alerts yet.</p>}
                </article>
              </div>
            </>
          )}
          {page < 2 && (
            <article className="table">
              <div className="flex flex-wrap items-center gap-3">
                <h2 className="mr-auto">
                  {page ? "Incidents" : "Flow explorer"} · {rows.length}
                </h2>
                <label className="find">
                  <Search />
                  <input
                    type="search"
                    placeholder="Search IP, date, protocol…"
                    value={query}
                    onChange={(e) => search(e.target.value)}
                  />
                </label>
                <select
                  aria-label="Filter"
                  value={filter}
                  onChange={(e) => select(e.target.value)}
                >
                  {[
                    "All",
                    "Critical",
                    "High",
                    "Medium",
                    "Info",
                    "Open",
                    "Investigating",
                    "Resolved",
                    "False-positive",
                    ...groups.map((g) => g[0]),
                  ].map((k) => (
                    <option key={k}>{k}</option>
                  ))}
                </select>
              </div>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      {[
                        "Severity",
                        "Detection",
                        "Source",
                        "Destination",
                        "Time · UTC",
                        "Risk",
                        "State",
                        "",
                      ].map((h) => (
                        <th key={h}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.slice(0, limit).map((e) => (
                      <tr key={e.id} onClick={() => open(e.id)}>
                        <td>
                          <span className={"pill " + e.severity}>
                            {e.severity}
                          </span>
                        </td>
                        <td>{e.kind}</td>
                        <td>
                          <code>{e.src}</code>
                        </td>
                        <td>
                          <code>{e.dst}</code>
                        </td>
                        <td>{date(e.time)}</td>
                        <td>{e.risk}</td>
                        <td>{e.state}</td>
                        <td>
                          <button aria-label={"Inspect " + e.id}>
                            <ChevronRight />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {!rows.length && <p>No matching flows.</p>}
              {rows.length > limit && (
                <button onClick={() => more(limit + 50)}>Load more</button>
              )}
            </article>
          )}
          {page === 2 && (
            <article>
              <h2>Observed connections</h2>
              <p>
                Up to 50 highest-risk flagged flows · orange sources, green
                destinations · scroll to zoom
              </p>
              {flagged.length > 0 && <Visual graph rows={events} />}
            </article>
          )}
          {page === 3 && (
            <article>
              <h2>Detection benchmark</h2>
              <p>
                Synthetic split · {report.train} training / {report.test} test ·{" "}
                {report.seconds}s
              </p>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      {[
                        "Detector",
                        "Precision",
                        "Recall",
                        "False positives",
                        "Missed",
                      ].map((k) => (
                        <th key={k}>{k}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(report.models).map(([k, v]) => (
                      <tr key={k}>
                        <td>{k}</td>
                        <td>{pct(v.precision)}</td>
                        <td>{pct(v.recall)}</td>
                        <td>{v.fp}</td>
                        <td>{v.fn}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <h2>Forest feature importance</h2>
              {Object.entries(report.importance).map(([k, v]) => (
                <div key={k} className="bar">
                  {k}
                  <b>{pct(v)}</b>
                  <i style={{ width: pct(v) }} />
                </div>
              ))}
              {admin && (
                <button
                  disabled={busy}
                  onClick={() =>
                    action("retrain?seed=" + Math.floor(Math.random() * 100000))
                  }
                >
                  <RefreshCw />
                  Retrain on new split
                </button>
              )}
            </article>
          )}
          {page === 4 && (
            <article>
              {audit.map((a, i) => (
                <p key={i}>{a.join(" · ")}</p>
              ))}
            </article>
          )}
        </section>
      </main>
      {item && (
        <div className="veil" onClick={() => open(undefined)}>
          <article
            role="dialog"
            aria-label="Flow detail"
            onClick={(e) => e.stopPropagation()}
          >
            <button className="float-right" onClick={() => open(undefined)}>
              <X />
            </button>
            <small>
              FLOW #{item.id} · {item.origin}
            </small>
            <h1>{item.kind}</h1>
            <strong>{item.risk}/100</strong>
            <p>Heuristic risk · {date(item.time)} UTC</p>
            <code>
              {item.src} → {item.dst}:{item.port}
            </code>
            <p>
              {item.protocol} · {item.size} bytes
            </p>
            <h2>Evidence</h2>
            {item.evidence.map((k) => (
              <p key={k}>{k}</p>
            ))}
            <p>
              Forest vote · {item.prediction} {pct(item.confidence)}
            </p>
            <p>Model {item.model}</p>
            {item.technique && (
              <a
                target="_blank"
                rel="noreferrer"
                href={
                  "https://attack.mitre.org/techniques/" +
                  item.technique.replace(".", "/") +
                  "/"
                }
              >
                Possible ATT&amp;CK mapping · {item.technique} ↗
              </a>
            )}
            {admin && (
              <select
                aria-label="Investigation state"
                value={item.state}
                onChange={(e) =>
                  action("events/" + item.id + "/" + e.target.value)
                }
              >
                {["Open", "Investigating", "Resolved", "False-positive"].map(
                  (k) => (
                    <option key={k}>{k}</option>
                  ),
                )}
              </select>
            )}
          </article>
        </div>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
