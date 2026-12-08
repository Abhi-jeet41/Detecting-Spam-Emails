import { useEffect, useState } from "react";
import { Navigate, Route, Routes, useNavigate } from "react-router-dom";
import {
  Activity,
  Bell,
  ChevronRight,
  CircleUserRound,
  LayoutDashboard,
  LogOut,
  MailSearch,
  Menu,
  Moon,
  Search,
  Shield,
  ShieldCheck,
  Sun,
  Upload,
  Users,
  X,
} from "lucide-react";
import {
  CartesianGrid,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  Cell,
} from "recharts";
import { api } from "./services/api";
import type { Analysis, User } from "./types";

const colors = ["#7c63ff", "#ff6b7a", "#55c49a", "#f5a623"];

function AuthPage({ mode }: { mode: "login" | "register" }) {
  const navigate = useNavigate();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");
    const form = new FormData(event.currentTarget);
    const email = String(form.get("email"));
    const password = String(form.get("password"));
    try {
      if (mode === "register") {
        await api.post("/api/auth/register", {
          username: String(form.get("username")),
          email,
          password,
          full_name: String(form.get("full_name") || ""),
        });
      }
      const result = await api.post("/api/auth/login", { email, password });
      localStorage.setItem("access_token", result.data.access_token);
      localStorage.setItem("refresh_token", result.data.refresh_token);
      navigate("/dashboard");
    } catch (cause: unknown) {
      const detail = (cause as { response?: { data?: { detail?: string } } }).response?.data?.detail;
      setError(detail || "Unable to complete authentication.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="auth-page">
      <section className="auth-visual">
        <div className="auth-brand"><ShieldCheck size={22} /> EmailGuard</div>
        <div className="auth-visual-copy">
          <span className="live-pill"><span /> THREAT INTELLIGENCE</span>
          <h1>Know the risk before you respond.</h1>
          <p>Detect spam, phishing, suspicious links, and scam language with a transparent full-stack analysis engine.</p>
        </div>
        <div className="auth-signal">
          <div className="signal-ring"><Shield size={34} /></div>
          <div><small>SAFE PROCESSING</small><strong>Message never opened remotely</strong></div>
        </div>
      </section>
      <section className="auth-form-wrap">
        <form className="auth-form" onSubmit={submit}>
          <div className="mobile-brand"><ShieldCheck size={20} /> EmailGuard</div>
          <span className="form-kicker">{mode === "login" ? "WELCOME BACK" : "CREATE YOUR ACCOUNT"}</span>
          <h2>{mode === "login" ? "Sign in to EmailGuard" : "Start securing your inbox"}</h2>
          {mode === "register" && (
            <>
              <label>Full name<input name="full_name" required placeholder="Your name" /></label>
              <label>Username<input name="username" required minLength={3} placeholder="Choose a username" /></label>
            </>
          )}
          <label>Email address<input name="email" type="email" required placeholder="you@company.com" /></label>
          <label>Password<input name="password" type="password" required minLength={10} placeholder="At least 10 characters" /></label>
          {error && <div className="form-error">{error}</div>}
          <button className="primary-button" disabled={loading}>{loading ? "Please wait…" : mode === "login" ? "Sign in" : "Create account"} <ChevronRight size={17} /></button>
          {mode === "login" ? (
            <p className="auth-switch">New here? <button type="button" onClick={() => navigate("/register")}>Create an account</button></p>
          ) : (
            <p className="auth-switch">Already registered? <button type="button" onClick={() => navigate("/login")}>Sign in</button></p>
          )}
        </form>
      </section>
    </main>
  );
}

function Layout({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate();
  const [menuOpen, setMenuOpen] = useState(false);
  const [themeDark, setThemeDark] = useState(document.documentElement.dataset.theme === "dark");
  const [user, setUser] = useState<User | null>(null);

  useEffect(() => {
    api.get("/api/auth/me").then((response) => setUser(response.data)).catch(() => navigate("/login"));
  }, [navigate]);

  function toggleTheme() {
    const next = !themeDark;
    setThemeDark(next);
    document.documentElement.dataset.theme = next ? "dark" : "light";
  }

  async function logout() {
    const refresh = localStorage.getItem("refresh_token");
    if (refresh) {
      await api.post("/api/auth/logout", { refresh_token: refresh }).catch(() => undefined);
    }
    localStorage.clear();
    navigate("/login");
  }

  const links = [
    { to: "/dashboard", icon: LayoutDashboard, label: "Overview" },
    { to: "/analyze", icon: MailSearch, label: "Email Analyzer" },
    { to: "/bulk", icon: Upload, label: "Bulk Scanner" },
    { to: "/history", icon: Activity, label: "History" },
    { to: "/security", icon: Shield, label: "Security Center" },
  ];

  return (
    <div className="app-shell">
      <aside className={menuOpen ? "sidebar open" : "sidebar"}>
        <button className="sidebar-close" onClick={() => setMenuOpen(false)} aria-label="Close menu"><X /></button>
        <button className="logo-button" onClick={() => navigate("/dashboard")}><span><ShieldCheck size={19} /></span> EmailGuard</button>
        <div className="nav-section">WORKSPACE</div>
        <nav>
          {links.map(({ to, icon: Icon, label }) => (
            <button key={to} className="nav-link" onClick={() => { navigate(to); setMenuOpen(false); }}><Icon size={17} /><span>{label}</span></button>
          ))}
        </nav>
        {user?.role === "admin" && (
          <>
            <div className="nav-section">ADMINISTRATION</div>
            <button className="nav-link" onClick={() => navigate("/admin")}><Users size={17} /><span>Admin Center</span></button>
          </>
        )}
        <div className="sidebar-bottom">
          <button className="nav-link" onClick={() => navigate("/profile")}><CircleUserRound size={17} /><span>Profile & settings</span></button>
          <button className="nav-link" onClick={logout}><LogOut size={17} /><span>Sign out</span></button>
        </div>
      </aside>
      {menuOpen && <button className="sidebar-overlay" onClick={() => setMenuOpen(false)} aria-label="Close navigation" />}
      <main className="app-main">
        <header className="topbar">
          <button className="menu-button" onClick={() => setMenuOpen(true)} aria-label="Open menu"><Menu /></button>
          <div className="top-search"><Search size={16} /><input placeholder="Search workspace…" aria-label="Search workspace" /></div>
          <div className="top-actions">
            <button className="icon-button" onClick={toggleTheme} aria-label="Toggle theme">{themeDark ? <Sun size={17} /> : <Moon size={17} />}</button>
            <button className="icon-button notification-button" onClick={() => navigate("/security")} aria-label="Notifications"><Bell size={17} /><span /></button>
            <button className="avatar" onClick={() => navigate("/profile")}>{user?.username?.[0]?.toUpperCase() || "U"}</button>
          </div>
        </header>
        <div className="page-content">{children}</div>
      </main>
    </div>
  );
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  return localStorage.getItem("access_token") ? <Layout>{children}</Layout> : <Navigate to="/login" replace />;
}

function Dashboard() {
  const [stats, setStats] = useState<Record<string, number>>({});
  const [charts, setCharts] = useState<{ classification: Array<{ name: string; value: number }>; risk: Array<{ name: string; value: number }>; activity: Array<{ date: string; classification: string }> }>({ classification: [], risk: [], activity: [] });
  const [activity, setActivity] = useState<Array<{ id: number; subject: string; classification: string; risk_level: string; created_at: string }>>([]);
  const navigate = useNavigate();

  useEffect(() => {
    Promise.all([
      api.get("/api/dashboard/stats"),
      api.get("/api/dashboard/charts"),
      api.get("/api/dashboard/activity"),
    ]).then(([a, b, c]) => {
      setStats(a.data);
      setCharts(b.data);
      setActivity(c.data);
    });
  }, []);

  const cards = [
    { label: "TOTAL SCANS", value: stats.total || 0, tone: "purple" },
    { label: "SPAM DETECTED", value: stats.spam || 0, tone: "red" },
    { label: "PHISHING FOUND", value: stats.phishing || 0, tone: "amber" },
    { label: "LIKELY SAFE", value: stats.ham || 0, tone: "green" },
  ];

  return (
    <div className="dashboard">
      <div className="page-heading">
        <div><span className="page-kicker">SECURITY OVERVIEW</span><h1>Good morning.</h1><p>Here is the latest state of your email security workspace.</p></div>
        <button className="primary-button" onClick={() => navigate("/analyze")}><ShieldCheck size={17} /> New email scan</button>
      </div>
      <section className="metric-grid">
        {cards.map((card) => (
          <article className="metric-card" key={card.label}>
            <span className={`metric-icon ${card.tone}`}><Shield size={17} /></span>
            <small>{card.label}</small><strong>{card.value}</strong><span>{card.tone === "green" ? "No immediate action" : "Database records"}</span>
          </article>
        ))}
      </section>
      <section className="chart-grid">
        <article className="panel chart-panel">
          <div className="panel-heading"><div><h2>Detection distribution</h2><p>All-time classifications</p></div></div>
          <div className="pie-wrap">
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie data={charts.classification} dataKey="value" nameKey="name" innerRadius={58} outerRadius={82} paddingAngle={3}>
                  {charts.classification.map((_, index) => <Cell key={index} fill={colors[index % colors.length]} />)}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
            <div className="chart-legend">{charts.classification.map((item, index) => <span key={item.name}><i style={{ background: colors[index % colors.length] }} />{item.name}<b>{item.value}</b></span>)}</div>
          </div>
        </article>
        <article className="panel chart-panel">
          <div className="panel-heading"><div><h2>Recent activity</h2><p>Latest scanned messages</p></div><button onClick={() => navigate("/history")}>View all</button></div>
          <div className="activity-list">
            {activity.length ? activity.map((item) => (
              <button key={item.id} className="activity-row" onClick={() => navigate(`/history?id=${item.id}`)}>
                <span className={`activity-mark ${item.classification.toLowerCase()}`}>{item.classification === "HAM" ? "✓" : "!"}</span>
                <span><strong>{item.subject || "Untitled email"}</strong><small>{new Date(item.created_at).toLocaleDateString()}</small></span>
                <b className={`mini-badge ${item.risk_level.toLowerCase()}`}>{item.risk_level}</b>
              </button>
            )) : <div className="empty-state"><ShieldCheck /><h3>No scans yet</h3><p>Analyze your first message.</p></div>}
          </div>
        </article>
      </section>
    </div>
  );
}

function Analyze() {
  const [result, setResult] = useState<Analysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");
    const form = new FormData(event.currentTarget);
    try {
      const response = await api.post("/api/analyze", {
        subject: form.get("subject"),
        sender: form.get("sender"),
        recipient: form.get("recipient"),
        body: form.get("body"),
        headers: form.get("headers"),
      });
      setResult(response.data);
    } catch (cause: unknown) {
      setError((cause as { response?: { data?: { detail?: unknown } } }).response?.data?.detail?.toString() || "The email could not be analyzed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="analyze-page">
      <div className="page-heading"><div><span className="page-kicker">EMAIL INTELLIGENCE</span><h1>Email Analyzer</h1><p>Inspect message content, sender signals, URLs, and rule-based threat indicators.</p></div></div>
      <div className="analyze-grid">
        <form className="panel analyzer-form" onSubmit={submit}>
          <div className="panel-heading"><div><h2>Message details</h2><p>Paste text directly; content is processed without opening links.</p></div><span className="privacy-pill">PRIVATE</span></div>
          <div className="field-row"><label>Subject<input name="subject" placeholder="Email subject" /></label></div>
          <div className="field-row two"><label>Sender email<input name="sender" type="email" placeholder="sender@example.com" /></label><label>Recipient email<input name="recipient" type="email" placeholder="you@company.com" /></label></div>
          <label>Message body<textarea name="body" minLength={20} maxLength={20000} rows={12} required placeholder="Paste the email subject and body here…" /></label>
          <label>Raw headers <span className="optional">optional</span><textarea name="headers" maxLength={10000} rows={4} placeholder="Paste authentication headers when available" /></label>
          {error && <div className="form-error">{error}</div>}
          <div className="form-actions"><button type="reset" className="secondary-button">Clear</button><button className="primary-button" disabled={loading}>{loading ? "Analyzing…" : "Analyze Email"} <ChevronRight size={16} /></button></div>
        </form>
        <aside className="analysis-sidebar">
          <div className="side-card"><ShieldCheck /><h3>Passive analysis</h3><p>Links are inspected as text. EmailGuard does not visit or execute potentially malicious content.</p></div>
          <div className="side-card"><Activity /><h3>Explainable result</h3><p>ML classification is displayed separately from rule findings and suspicious indicators.</p></div>
        </aside>
      </div>
      {result && (
        <section className={`result-panel ${result.risk_level.toLowerCase()}`}>
          <div className="result-top">
            <span className="result-icon">{result.risk_level === "LOW" ? "✓" : "!"}</span>
            <div><span className="page-kicker">ANALYSIS COMPLETE</span><h2>{result.classification}</h2><p>Risk level: <b>{result.risk_level}</b></p></div>
            <div className="result-score"><small>CONFIDENCE</small><strong>{(result.confidence * 100).toFixed(1)}%</strong></div>
          </div>
          <div className="result-metrics">
            <div><small>SPAM PROBABILITY</small><strong>{(result.spam_probability * 100).toFixed(1)}%</strong></div>
            <div><small>PHISHING RISK</small><strong>{(result.phishing_score * 100).toFixed(1)}%</strong></div>
            <div><small>PROCESSING TIME</small><strong>{result.processing_ms} ms</strong></div>
            <div><small>TEXT</small><strong>{result.word_count} words</strong></div>
          </div>
          <div className="result-detail-grid">
            <div><h3>Detected signals</h3>{result.indicators.length ? result.indicators.map((item) => <div className="indicator" key={item.code}><b>{item.label}</b><span>{item.evidence}</span></div>) : <p>No strong rule-based indicators were detected.</p>}</div>
            <div><h3>Why this result</h3>{result.explanation.map((item) => <p className="explanation" key={item}>• {item}</p>)}<p className="model-note">Model: {result.model_version}. Scores are estimates, not proof of malicious activity.</p></div>
          </div>
        </section>
      )}
    </div>
  );
}

function History() {
  const [rows, setRows] = useState<Array<Record<string, unknown>>>([]);
  const [search, setSearch] = useState("");
  const [classification, setClassification] = useState("");
  const [risk, setRisk] = useState("");

  async function load() {
    const response = await api.get("/api/analysis/history", { params: { search, classification, risk_level: risk, page_size: 100 } });
    setRows(response.data.items);
  }
  useEffect(() => { load(); }, []);

  async function remove(id: number) {
    await api.delete(`/api/analysis/${id}`);
    load();
  }
  async function exportRows(format: "csv" | "json" | "pdf") {
    const response = await api.post("/api/analysis/export", { format, ids: rows.map((row) => Number(row.id)) }, { responseType: format === "json" ? "json" : "blob" });
    if (format !== "json") {
      const url = URL.createObjectURL(new Blob([response.data]));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `email-analysis.${format}`;
      anchor.click();
      URL.revokeObjectURL(url);
    } else {
      const blob = new Blob([JSON.stringify(response.data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "email-analysis.json";
      anchor.click();
      URL.revokeObjectURL(url);
    }
  }

  return (
    <div>
      <div className="page-heading"><div><span className="page-kicker">SCAN RECORDS</span><h1>Analysis history</h1><p>Search, filter, inspect, and export your private scan history.</p></div><div className="heading-actions"><button className="secondary-button" onClick={() => exportRows("csv")}>Export CSV</button><button className="secondary-button" onClick={() => exportRows("json")}>JSON</button><button className="primary-button" onClick={() => exportRows("pdf")}>PDF report</button></div></div>
      <section className="panel history-panel">
        <div className="history-filters">
          <label className="search-field"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search subject" /></label>
          <select value={classification} onChange={(event) => setClassification(event.target.value)}><option value="">All classifications</option><option>HAM</option><option>SPAM</option><option>PHISHING</option><option>SUSPICIOUS</option></select>
          <select value={risk} onChange={(event) => setRisk(event.target.value)}><option value="">All risk levels</option><option>LOW</option><option>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select>
          <button className="secondary-button" onClick={load}>Filter</button>
        </div>
        {rows.length ? <div className="table-wrap"><table><thead><tr><th>SUBJECT</th><th>CLASSIFICATION</th><th>RISK</th><th>SPAM</th><th>DATE</th><th /></tr></thead><tbody>{rows.map((row) => (
          <tr key={String(row.id)}><td><strong>{String(row.subject || "Untitled email")}</strong><small>{String(row.sender || "Unknown sender")}</small></td><td><span className={`result-badge ${String(row.classification).toLowerCase()}`}>{String(row.classification)}</span></td><td><b className={`mini-badge ${String(row.risk_level).toLowerCase()}`}>{String(row.risk_level)}</b></td><td>{((Number(row.spam_probability) || 0) * 100).toFixed(1)}%</td><td>{row.created_at ? new Date(String(row.created_at)).toLocaleDateString() : ""}</td><td><button className="table-delete" onClick={() => remove(Number(row.id))}>Delete</button></td></tr>
        ))}</tbody></table></div> : <div className="empty-state"><Activity /><h3>No matching records</h3><p>Your private history will appear here.</p></div>}
      </section>
    </div>
  );
}

function Bulk() {
  const [results, setResults] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");
    const form = event.currentTarget;
    const input = form.elements.namedItem("files") as HTMLInputElement;
    const data = new FormData();
    Array.from(input.files || []).forEach((file) => data.append("files", file));
    try {
      const response = await api.post("/api/analyze/bulk", data);
      setResults(response.data.items);
    } catch (cause: unknown) {
      setError((cause as { response?: { data?: { detail?: string } } }).response?.data?.detail || "Bulk upload failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div>
      <div className="page-heading"><div><span className="page-kicker">BATCH PROCESSING</span><h1>Bulk Scanner</h1><p>Validate multiple TXT, EML, or CSV messages in one private batch.</p></div></div>
      <section className="panel bulk-panel">
        <form onSubmit={onSubmit}>
          <label className="upload-drop"><Upload size={26} /><strong>Choose email files</strong><span>TXT, EML, or CSV · 2 MB per file · up to 25 files</span><input name="files" type="file" multiple accept=".txt,.eml,.csv" /></label>
          {error && <div className="form-error">{error}</div>}
          <button className="primary-button" disabled={loading}>{loading ? "Processing…" : "Analyze batch"}</button>
        </form>
        {results.length > 0 && <div className="bulk-results">{results.map((item, index) => <div key={index}><strong>{String(item.filename)}</strong><span>{item.error ? String(item.error) : `${String(item.classification)} · ${String(item.risk_level)}`}</span></div>)}</div>}
      </section>
    </div>
  );
}

function Security() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [summary, setSummary] = useState<{ analyzed: number; high_risk: number; tips: string[]; indicators: Array<{ code: string; count: number }> }>({ analyzed: 0, high_risk: 0, tips: [], indicators: [] });
  const [error, setError] = useState("");

  useEffect(() => {
    api.get("/api/security/threat-summary").then((response) => setSummary(response.data)).catch(() => undefined);
  }, []);

  async function check(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const response = await api.post("/api/security/url-check", { url });
      setResult(response.data);
    } catch (cause: unknown) {
      setError((cause as { response?: { data?: { detail?: string } } }).response?.data?.detail || "URL check failed.");
    }
  }

  return (
    <div>
      <div className="page-heading"><div><span className="page-kicker">PROTECTION CENTER</span><h1>Security Center</h1><p>Passive URL checks and practical security awareness.</p></div></div>
      <section className="security-grid">
        <article className="panel">
          <div className="panel-heading"><div><h2>Suspicious URL analysis</h2><p>The link is never opened or downloaded.</p></div></div>
          <form className="url-form" onSubmit={check}><input value={url} onChange={(event) => setUrl(event.target.value)} required placeholder="https://example.com/login" /><button className="primary-button">Check URL</button></form>
          {error && <div className="form-error">{error}</div>}
          {result && <div className="url-result"><span className={`result-badge ${String(result.classification).toLowerCase()}`}>{String(result.classification)}</span><strong>{String(result.risk_score)}% heuristic risk</strong><p>{String(result.disclaimer)}</p><ul>{(result.indicators as string[]).map((item) => <li key={item}>{item}</li>)}</ul></div>}
        </article>
        <article className="panel">
          <div className="panel-heading"><div><h2>Threat summary</h2><p>Your private workspace totals</p></div></div>
          <div className="summary-numbers"><div><small>ANALYZED</small><strong>{summary.analyzed}</strong></div><div><small>HIGH RISK</small><strong>{summary.high_risk}</strong></div></div>
          <div className="indicator-list">{summary.indicators.map((item) => <div key={item.code}><span>{item.code}</span><b>{item.count}</b></div>)}</div>
        </article>
      </section>
      <section className="panel tips-panel"><div className="panel-heading"><div><h2>Phishing awareness</h2><p>Safety recommendations</p></div></div><div className="tips-grid">{summary.tips.map((tip) => <article key={tip}><ShieldCheck /><p>{tip}</p></article>)}</div></section>
    </div>
  );
}

function Profile() {
  const [profile, setProfile] = useState<Record<string, unknown>>({});
  const [message, setMessage] = useState("");

  useEffect(() => {
    api.get("/api/profile").then((response) => setProfile(response.data)).catch(() => undefined);
  }, []);

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    await api.put("/api/profile", {
      full_name: form.get("full_name"),
      theme: form.get("theme"),
      notification_preferences: {},
    });
    setMessage("Profile updated.");
  }

  async function changePassword(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    await api.put("/api/profile/password", {
      current_password: form.get("current_password"),
      new_password: form.get("new_password"),
    });
    setMessage("Password changed and refresh sessions revoked.");
  }

  const user = profile.user as User | undefined;
  return (
    <div>
      <div className="page-heading"><div><span className="page-kicker">ACCOUNT</span><h1>Profile & settings</h1><p>Manage profile, password, appearance, and privacy.</p></div></div>
      {message && <div className="success-banner">{message}</div>}
      <div className="profile-grid">
        <form className="panel profile-form" onSubmit={save}><h2>Profile information</h2><label>Full name<input name="full_name" defaultValue={user?.full_name || ""} /></label><label>Username<input value={user?.username || ""} disabled /></label><label>Email<input value={user?.email || ""} disabled /></label><label>Theme<select name="theme" defaultValue={user?.theme || "light"}><option value="light">Light</option><option value="dark">Dark</option></select></label><button className="primary-button">Save profile</button></form>
        <form className="panel profile-form" onSubmit={changePassword}><h2>Change password</h2><label>Current password<input name="current_password" type="password" required /></label><label>New password<input name="new_password" type="password" minLength={10} required /></label><button className="primary-button">Update password</button></form>
      </div>
      <section className="panel privacy-panel"><Shield /><div><h2>Privacy and retention</h2><p>Your full email body is not stored. A 280-character preview and analysis results are retained according to your workspace policy.</p></div><button className="danger-button" onClick={async () => { if (confirm("Delete your account and all private records?")) { await api.delete("/api/profile"); localStorage.clear(); window.location.href = "/login"; } }}>Delete account</button></section>
    </div>
  );
}

function Admin() {
  const [users, setUsers] = useState<Array<Record<string, unknown>>>([]);
  const [analytics, setAnalytics] = useState<Record<string, number>>({});
  const [health, setHealth] = useState<Record<string, string>>({});
  const [metrics, setMetrics] = useState<Record<string, unknown>>({});

  useEffect(() => {
    Promise.all([
      api.get("/api/admin/users"),
      api.get("/api/admin/analytics"),
      api.get("/api/admin/system-health"),
      api.get("/api/admin/model-metrics"),
    ]).then(([a, b, c, d]) => { setUsers(a.data); setAnalytics(b.data); setHealth(c.data); setMetrics(d.data); }).catch(() => undefined);
  }, []);

  async function toggle(id: number) {
    await api.post(`/api/admin/users/${id}/toggle`);
    const response = await api.get("/api/admin/users");
    setUsers(response.data);
  }

  return (
    <div>
      <div className="page-heading"><div><span className="page-kicker">ADMINISTRATION</span><h1>Admin Center</h1><p>Manage users, model status, system health, and real platform analytics.</p></div></div>
      <section className="metric-grid admin-metrics">
        <article className="metric-card"><span className="metric-icon purple"><Users size={17} /></span><small>REGISTERED USERS</small><strong>{analytics.total_users || 0}</strong></article>
        <article className="metric-card"><span className="metric-icon red"><Activity size={17} /></span><small>TOTAL SCANS</small><strong>{analytics.total_scans || 0}</strong></article>
        <article className="metric-card"><span className="metric-icon amber"><Shield size={17} /></span><small>PHISHING SCANS</small><strong>{analytics.phishing_scans || 0}</strong></article>
        <article className="metric-card"><span className="metric-icon green"><ShieldCheck size={17} /></span><small>DATABASE</small><strong>{health.database || "unknown"}</strong></article>
      </section>
      <section className="admin-grid">
        <article className="panel"><div className="panel-heading"><div><h2>Registered users</h2><p>Activate or deactivate accounts</p></div></div><div className="table-wrap"><table><thead><tr><th>USER</th><th>ROLE</th><th>STATUS</th><th>ACTION</th></tr></thead><tbody>{users.map((user) => <tr key={String(user.id)}><td><strong>{String(user.username)}</strong><small>{String(user.email)}</small></td><td>{String(user.role)}</td><td><span className={`status-dot ${user.is_active ? "active" : "inactive"}`}>{user.is_active ? "Active" : "Inactive"}</span></td><td><button className="table-delete" onClick={() => toggle(Number(user.id))}>{user.is_active ? "Deactivate" : "Activate"}</button></td></tr>)}</tbody></table></div></article>
        <article className="panel model-panel"><div className="panel-heading"><div><h2>Model status</h2><p>Local evaluation report</p></div></div><div className="model-status"><ShieldCheck /><div><strong>{String(metrics.model || "Email spam classifier")}</strong><small>{String(metrics.version || "v1")} · {health.model || "active"}</small></div></div>{(metrics.metrics as { test_set?: Record<string, number> } | undefined)?.test_set && <div className="model-metrics">{Object.entries((metrics.metrics as { test_set: Record<string, number> }).test_set).filter(([, value]) => typeof value === "number").map(([key, value]) => <div key={key}><small>{key.replaceAll("_", " ").toUpperCase()}</small><strong>{(value * 100).toFixed(1)}%</strong></div>)}</div>}</article>
      </section>
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/dashboard" replace />} />
      <Route path="/login" element={<AuthPage mode="login" />} />
      <Route path="/register" element={<AuthPage mode="register" />} />
      <Route path="/dashboard" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
      <Route path="/analyze" element={<ProtectedRoute><Analyze /></ProtectedRoute>} />
      <Route path="/bulk" element={<ProtectedRoute><Bulk /></ProtectedRoute>} />
      <Route path="/history" element={<ProtectedRoute><History /></ProtectedRoute>} />
      <Route path="/security" element={<ProtectedRoute><Security /></ProtectedRoute>} />
      <Route path="/profile" element={<ProtectedRoute><Profile /></ProtectedRoute>} />
      <Route path="/admin" element={<ProtectedRoute><Admin /></ProtectedRoute>} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}
