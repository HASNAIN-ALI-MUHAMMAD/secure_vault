import { createMemo, createSignal, For, onMount, Show } from 'solid-js';
import { apiFetch } from '../api';

interface Props {
  tab: () => string;
}

export default function AuditorDashboard(props: Props) {
  const [data, setData] = createSignal<any>(null);
  const [verifyResult, setVerifyResult] = createSignal<any>(null);
  const [verifying, setVerifying] = createSignal(false);
  const [logSearch, setLogSearch] = createSignal('');
  const [bgTarget, setBgTarget] = createSignal<any>(null);
  const [bgReason, setBgReason] = createSignal('');
  const [bgTotp, setBgTotp] = createSignal('');
  const [unmaskedModal, setUnmaskedModal] = createSignal<any>(null);
  const [msg, setMsg] = createSignal<{ type: 'success' | 'error'; text: string } | null>(null);

  async function loadOverview() {
    try {
      const res = await apiFetch('/api/auditor/overview');
      setData(res);
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  onMount(loadOverview);

  const filteredLogs = createMemo(() => {
    const q = logSearch().trim().toLowerCase();
    const list = data()?.audit_logs || [];
    if (!q) return list;
    return list.filter(
      (l: any) =>
        l.action.toLowerCase().includes(q) ||
        l.actor_username.toLowerCase().includes(q) ||
        l.target_id.toLowerCase().includes(q)
    );
  });

  async function runIntegrityCheck() {
    setMsg(null);
    setVerifying(true);
    try {
      const res = await apiFetch('/api/auditor/verify-ledger', { method: 'POST' });
      setVerifyResult(res);
      await loadOverview();
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    } finally {
      setVerifying(false);
    }
  }

  async function submitBreakGlass(e: Event) {
    e.preventDefault();
    const target = bgTarget();
    if (!target) return;
    setMsg(null);
    try {
      const p = await apiFetch(`/api/auditor/break-glass/${target.user_id}`, {
        method: 'POST',
        body: JSON.stringify({ reason: bgReason().trim(), totp_code: bgTotp().trim() }),
      });
      setBgTarget(null);
      setBgReason('');
      setBgTotp('');
      setUnmaskedModal(p);
      setMsg({
        type: 'success',
        text: `Break-Glass access logged for ${p.full_name}.`,
      });
      await loadOverview();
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

      <Show when={props.tab() === 'ledger'}>
        <div class="page-header">
          <div>
            <h1>Audit Trail &amp; Verification</h1>
            <p>Verify record integrity across every loan decision and sensitive data access.</p>
          </div>
          <button class="btn success" disabled={verifying()} onClick={runIntegrityCheck}>
            {verifying() ? 'Verifying...' : 'Verify Audit Trail'}
          </button>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Logged Events</div>
            <div class="kpi-value num">{data()?.audit_logs?.length || 0}</div>
            <div class="kpi-sub">Append-only compliance trail</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Loans Tracked</div>
            <div class="kpi-value num">{data()?.loans?.length || 0}</div>
            <div class="kpi-sub">Read-only regulatory view</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Integrity Status</div>
            <div
              class={`kpi-value ${
                !verifyResult() ? '' : verifyResult().verified ? 'green' : 'red'
              }`}
            >
              {!verifyResult()
                ? 'Not Checked'
                : verifyResult().verified
                ? 'Verified'
                : 'Tampered'}
            </div>
            <div class="kpi-sub">Click "Verify Audit Trail" to run check</div>
          </div>
        </div>

        <Show when={verifyResult()}>
          {(r) => (
            <div class={`alert-box ${r().verified ? 'success' : 'error'}`} style="flex-direction:column;">
              <strong>
                {r().verified
                  ? `Integrity Verified — ${r().checked_audit_entries} audit entries and ${r().checked_loans} loan records passed all checks.`
                  : 'Tampering Detected — One or more records failed integrity verification!'}
              </strong>
              <Show when={!r().verified}>
                <div style="margin-top:6px;">
                  <For each={r().tampered_loans}>
                    {(tl) => (
                      <div class="mono">
                        • Loan LN-{String(tl.loan_id).padStart(4, '0')}: {tl.issue} (Current amount: PKR {Number(tl.current_amount_pkr).toLocaleString()}, status: {tl.current_status})
                      </div>
                    )}
                  </For>
                  <For each={r().tampered_audit_rows}>
                    {(ta) => (
                      <div class="mono">
                        • Audit Entry #{ta.audit_id} ({ta.action}): {ta.issues.join('; ')}
                      </div>
                    )}
                  </For>
                </div>
              </Show>
            </div>
          )}
        </Show>

        <div class="card">
          <div class="card-header">
            <h2>Recent Compliance Events</h2>
            <input
              type="text"
              placeholder="Filter by action or user..."
              value={logSearch()}
              onInput={(e) => setLogSearch(e.currentTarget.value)}
              style="padding:6px 11px; border-radius:7px; border:1px solid var(--border-strong); font-size:12.5px; width:220px;"
            />
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Event #</th>
                  <th>Timestamp (UTC)</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Source IP</th>
                  <th>Record Proof</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={filteredLogs()}
                  fallback={<tr><td colspan="7" class="empty-state">No matching audit events.</td></tr>}
                >
                  {(log) => (
                    <tr>
                      <td class="mono">#{log.id}</td>
                      <td class="mono">{log.timestamp}</td>
                      <td>
                        <strong>{log.actor_username}</strong>{' '}
                        <span class="badge gray">{log.actor_role}</span>
                      </td>
                      <td><span class="badge blue">{log.action}</span></td>
                      <td class="mono">{log.target_type}:{log.target_id}</td>
                      <td class="mono">{log.ip_address}</td>
                      <td class="mono" style="color: var(--ink-muted);">{log.entry_hash.slice(0, 12)}…</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>
      </Show>

      <Show when={props.tab() === 'loans'}>
        <div class="page-header">
          <div>
            <h1>Loan Decisions Register</h1>
            <p>Read-only regulatory register of all submitted and decided loans.</p>
          </div>
        </div>

        <div class="card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Reference</th>
                  <th>Customer</th>
                  <th>Amount</th>
                  <th>Purpose</th>
                  <th>Status</th>
                  <th>Decided By</th>
                  <th>Decided At</th>
                </tr>
              </thead>
              <tbody>
                <For each={data()?.loans || []}>
                  {(loan) => (
                    <tr>
                      <td class="mono">LN-{String(loan.id).padStart(4, '0')}</td>
                      <td>{loan.customer_name}</td>
                      <td class="num"><strong>PKR {Number(loan.amount_pkr).toLocaleString()}</strong></td>
                      <td>{loan.purpose}</td>
                      <td>
                        <span
                          class={`badge ${
                            loan.status === 'APPROVED'
                              ? 'green'
                              : loan.status === 'REJECTED'
                              ? 'red'
                              : 'amber'
                          }`}
                        >
                          {loan.status}
                        </span>
                      </td>
                      <td>{loan.decided_by_username || '—'}</td>
                      <td class="mono">{loan.decided_at || '—'}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>
      </Show>

      <Show when={props.tab() === 'customers'}>
        <div class="page-header">
          <div>
            <h1>Customer Records (Masked)</h1>
            <p>Sensitive fields remain masked by default. Use Break-Glass access only for justified regulatory reviews.</p>
          </div>
        </div>

        <div class="card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Customer</th>
                  <th>CNIC</th>
                  <th>Bank IBAN</th>
                  <th>Income Band</th>
                  <th>Phone</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <For each={data()?.masked_customers || []}>
                  {(c) => (
                    <tr>
                      <td><strong>{c.full_name}</strong></td>
                      <td class="mono">{c.cnic}</td>
                      <td class="mono">{c.iban}</td>
                      <td>{c.monthly_income_pkr}</td>
                      <td class="mono">{c.phone}</td>
                      <td>
                        <button
                          class="btn secondary sm"
                          onClick={() => {
                            setBgTarget(c);
                            setBgReason('');
                            setBgTotp('');
                          }}
                        >
                          Break-Glass Unmask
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

      {/* Break-Glass Request Modal */}
      <Show when={bgTarget()}>
        {(t) => (
          <div class="modal-backdrop" onClick={() => setBgTarget(null)}>
            <div class="modal-panel" onClick={(e) => e.stopPropagation()}>
              <div class="modal-header">
                <h3>Break-Glass Access — {t().full_name}</h3>
                <button class="btn secondary sm" onClick={() => setBgTarget(null)}>Close</button>
              </div>
              <form onSubmit={submitBreakGlass}>
                <div class="modal-body">
                  <div class="alert-box warn">
                    <span>
                      Unmasking this record is permanently logged in the compliance trail with your case justification.
                    </span>
                  </div>
                  <div class="field">
                    <label>Regulatory Case Justification</label>
                    <input
                      type="text"
                      placeholder="e.g. Regulatory Case #2026-041 identity verification"
                      value={bgReason()}
                      onInput={(e) => setBgReason(e.currentTarget.value)}
                      required
                    />
                  </div>
                  <div class="field" style="margin-bottom:0;">
                    <label>6-Digit Authenticator Code</label>
                    <input
                      type="text"
                      maxLength={6}
                      placeholder="000000"
                      value={bgTotp()}
                      onInput={(e) => setBgTotp(e.currentTarget.value)}
                      required
                    />
                  </div>
                </div>
                <div class="modal-footer">
                  <button type="button" class="btn secondary" onClick={() => setBgTarget(null)}>Cancel</button>
                  <button type="submit" class="btn danger">Confirm Unmask</button>
                </div>
              </form>
            </div>
          </div>
        )}
      </Show>

      {/* Unmasked Record Modal */}
      <Show when={unmaskedModal()}>
        {(p) => (
          <div class="modal-backdrop" onClick={() => setUnmaskedModal(null)}>
            <div class="modal-panel" onClick={(e) => e.stopPropagation()}>
              <div class="modal-header">
                <h3>Unmasked Customer Record — {p().full_name}</h3>
                <button class="btn secondary sm" onClick={() => setUnmaskedModal(null)}>Close</button>
              </div>
              <div class="modal-body">
                <div class="detail-grid">
                  <div class="detail-item"><div class="k">CNIC</div><div class="v mono">{p().cnic}</div></div>
                  <div class="detail-item"><div class="k">Bank IBAN</div><div class="v mono">{p().iban}</div></div>
                  <div class="detail-item"><div class="k">Monthly Income</div><div class="v num">PKR {Number(p().monthly_income_pkr).toLocaleString()}</div></div>
                  <div class="detail-item"><div class="k">Phone</div><div class="v mono">{p().phone}</div></div>
                  <div class="detail-item"><div class="k">Address</div><div class="v">{p().address}</div></div>
                </div>
              </div>
            </div>
          </div>
        )}
      </Show>
    </div>
  );
}
