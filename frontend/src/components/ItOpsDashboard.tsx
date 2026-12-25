import { createMemo, createSignal, For, onCleanup, onMount, Show } from 'solid-js';
import { apiFetch } from '../api';

interface Props {
  tab: () => string;
}

export default function ItOpsDashboard(props: Props) {
  const [data, setData] = createSignal<any>(null);
  const [sevFilter, setSevFilter] = createSignal<'ALL' | 'CRITICAL' | 'WARN' | 'OPEN'>('ALL');
  const [msg, setMsg] = createSignal<{ type: 'success' | 'error'; text: string } | null>(null);

  async function loadDashboard() {
    try {
      const res = await apiFetch('/api/itops/dashboard');
      setData(res);
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  onMount(() => {
    loadDashboard();
    const timer = setInterval(loadDashboard, 5000);
    onCleanup(() => clearInterval(timer));
  });

  const stats = createMemo(() => {
    const alerts = data()?.alerts || [];
    return {
      openCritical: alerts.filter((a: any) => !a.resolved && a.severity === 'CRITICAL').length,
      openTotal: alerts.filter((a: any) => !a.resolved).length,
      sessions: data()?.active_sessions?.length || 0,
      blocks: data()?.rate_limit_blocks?.length || 0,
    };
  });

  const filteredAlerts = createMemo(() => {
    const list = data()?.alerts || [];
    const f = sevFilter();
    if (f === 'OPEN') return list.filter((a: any) => !a.resolved);
    if (f === 'CRITICAL' || f === 'WARN') return list.filter((a: any) => a.severity === f);
    return list;
  });

  async function revokeSession(id: number) {
    try {
      await apiFetch(`/api/itops/sessions/${id}/revoke`, { method: 'POST' });
      setMsg({ type: 'success', text: `Session #${id} has been terminated.` });
      await loadDashboard();
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  async function resolveAlert(id: number) {
    try {
      await apiFetch(`/api/itops/alerts/${id}/resolve`, { method: 'POST' });
      await loadDashboard();
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  async function unblockIp(ip: string) {
    try {
      await apiFetch('/api/itops/unblock-ip', {
        method: 'POST',
        body: JSON.stringify({ ip }),
      });
      setMsg({ type: 'success', text: `Removed rate-limit block for ${ip}.` });
      await loadDashboard();
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  return (
    <div>
      <Show when={msg()}>
        {(m) => (
          <div class={`alert-box ${m().type}`}>
            <span>{m().text}</span>
            <button class="btn secondary sm" onClick={() => setMsg(null)}>Dismiss</button>
          </div>
        )}
      </Show>

      <Show when={props.tab() === 'alerts'}>
        <div class="page-header">
          <div>
            <h1>Security Monitor</h1>
            <p>Live incident feed across authentication, access control, and network sensors.</p>
          </div>
          <button class="btn secondary" onClick={loadDashboard}>Refresh Now</button>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Open Critical Alerts</div>
            <div class={`kpi-value num ${stats().openCritical > 0 ? 'red' : 'green'}`}>
              {stats().openCritical}
            </div>
            <div class="kpi-sub">Immediate attention required</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Total Open Alerts</div>
            <div class="kpi-value amber num">{stats().openTotal}</div>
            <div class="kpi-sub">Auto-refreshes every 5s</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Active Sessions</div>
            <div class="kpi-value num">{stats().sessions}</div>
            <div class="kpi-sub">Currently signed-in users</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Active Rate-Limit Blocks</div>
            <div class="kpi-value num">{stats().blocks}</div>
            <div class="kpi-sub">Cooldowns &amp; IP blocks</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Incident Feed</h2>
            <div class="filter-pills">
              {(['ALL', 'OPEN', 'CRITICAL', 'WARN'] as const).map((f) => (
                <button
                  type="button"
                  class={`filter-pill ${sevFilter() === f ? 'active' : ''}`}
                  onClick={() => setSevFilter(f)}
                >
                  {f === 'ALL' ? 'All' : f.charAt(0) + f.slice(1).toLowerCase()}
                </button>
              ))}
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Severity</th>
                  <th>Category</th>
                  <th>Details</th>
                  <th>Source IP</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={filteredAlerts()}
                  fallback={<tr><td colspan="6" class="empty-state">No alerts match this filter.</td></tr>}
                >
                  {(a) => (
                    <tr>
                      <td class="mono">#{a.id}</td>
                      <td>
                        <span
                          class={`badge ${
                            a.severity === 'CRITICAL'
                              ? 'red'
                              : a.severity === 'WARN'
                              ? 'amber'
                              : 'blue'
                          }`}
                        >
                          {a.severity}
                        </span>
                      </td>
                      <td class="mono"><strong>{a.category}</strong></td>
                      <td>{a.message}</td>
                      <td class="mono">{a.source_ip}</td>
                      <td>
                        <Show
                          when={!a.resolved}
                          fallback={<span class="badge green">Resolved</span>}
                        >
                          <button class="btn secondary sm" onClick={() => resolveAlert(a.id)}>
                            Mark Resolved
                          </button>
                        </Show>
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>
      </Show>

      <Show when={props.tab() === 'sessions'}>
        <div class="page-header">
          <div>
            <h1>Active Sessions &amp; Rate Limits</h1>
            <p>Terminate compromised sessions immediately or lift temporary IP cooldowns.</p>
          </div>
          <button class="btn secondary" onClick={loadDashboard}>Refresh</button>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Active User Sessions</h2>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>User</th>
                  <th>Full Name</th>
                  <th>Role</th>
                  <th>Source IP</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={data()?.active_sessions || []}
                  fallback={<tr><td colspan="5" class="empty-state">No active sessions.</td></tr>}
                >
                  {(s) => (
                    <tr>
                      <td><strong>{s.username}</strong></td>
                      <td>{s.full_name}</td>
                      <td><span class="badge gray">{s.role}</span></td>
                      <td class="mono">{s.ip_address}</td>
                      <td>
                        <button class="btn danger sm" onClick={() => revokeSession(s.id)}>
                          Revoke Session
                        </button>
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Temporary Cooldowns &amp; IP Blocks</h2>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Restriction</th>
                  <th>IP / Account</th>
                  <th>Time Remaining</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={data()?.rate_limit_blocks || []}
                  fallback={<tr><td colspan="4" class="empty-state">No active IP blocks or account cooldowns.</td></tr>}
                >
                  {(b) => (
                    <tr>
                      <td><span class="badge amber">{b.type}</span></td>
                      <td class="mono">{b.ip} {b.username ? `(${b.username})` : ''}</td>
                      <td class="mono">{b.remaining_seconds}s</td>
                      <td>
                        <button class="btn secondary sm" onClick={() => unblockIp(b.ip)}>
                          Unblock
                        </button>
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>
      </Show>

      <Show when={props.tab() === 'status'}>
        <div class="page-header">
          <div>
            <h1>System Health</h1>
            <p>Operational status of SecureVault's server and network controls.</p>
          </div>
        </div>

        <div class="alert-box info">
          <span>
            <strong>Role Boundary:</strong> IT Operations manages availability, sessions, and security incidents, and does not have access to customer personal records or loan approval workflows.
          </span>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Service Status</h2>
          </div>
          <div class="card-body">
            <div class="detail-grid">
              <div class="detail-item">
                <div class="k">Transport Layer</div>
                <div class="v"><span class="badge green">Active (HTTPS)</span></div>
              </div>
              <div class="detail-item">
                <div class="k">Host Firewall Policy</div>
                <div class="v">Default-Deny Inbound</div>
              </div>
              <div class="detail-item">
                <div class="k">Audit Ledger</div>
                <div class="v"><span class="badge green">Recording</span></div>
              </div>
              <div class="detail-item">
                <div class="k">Intrusion Monitor</div>
                <div class="v"><span class="badge green">Online</span></div>
              </div>
            </div>
          </div>
        </div>
      </Show>
    </div>
  );
}
