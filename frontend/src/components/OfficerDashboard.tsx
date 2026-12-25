import { createMemo, createSignal, For, onMount, Show } from 'solid-js';
import { apiFetch } from '../api';

interface Props {
  tab: () => string;
}

export default function OfficerDashboard(props: Props) {
  const [loans, setLoans] = createSignal<any[]>([]);
  const [statusFilter, setStatusFilter] = createSignal<'ALL' | 'PENDING' | 'APPROVED' | 'REJECTED'>('ALL');
  const [profileModal, setProfileModal] = createSignal<any>(null);
  const [decisionModal, setDecisionModal] = createSignal<any>(null);
  const [cnicQuery, setCnicQuery] = createSignal('');
  const [lookupResult, setLookupResult] = createSignal<any>(null);
  const [notes, setNotes] = createSignal('');
  const [stepUpTotp, setStepUpTotp] = createSignal('');
  const [msg, setMsg] = createSignal<{ type: 'success' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = createSignal(false);

  async function loadLoans() {
    try {
      const data = await apiFetch('/api/officer/loans');
      setLoans(data);
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  onMount(loadLoans);

  const stats = createMemo(() => {
    const list = loans();
    return {
      pending: list.filter((l) => l.status === 'PENDING').length,
      approved: list.filter((l) => l.status === 'APPROVED').length,
      rejected: list.filter((l) => l.status === 'REJECTED').length,
      highValue: list.filter((l) => l.status === 'PENDING' && l.requires_step_up_mfa).length,
    };
  });

  const filteredLoans = createMemo(() => {
    const f = statusFilter();
    if (f === 'ALL') return loans();
    return loans().filter((l) => l.status === f);
  });

  async function openCustomerProfile(customerId: number) {
    setMsg(null);
    try {
      const p = await apiFetch(`/api/officer/customers/${customerId}`);
      setProfileModal(p);
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  async function searchByCnic(e: Event) {
    e.preventDefault();
    setMsg(null);
    setLookupResult(null);
    try {
      const p = await apiFetch(
        `/api/officer/search-cnic?cnic=${encodeURIComponent(cnicQuery().trim())}`
      );
      setLookupResult(p);
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  async function submitDecision(decision: 'APPROVED' | 'REJECTED') {
    const loan = decisionModal();
    if (!loan) return;
    setMsg(null);
    setBusy(true);
    try {
      const res = await apiFetch(`/api/officer/loans/${loan.id}/decide`, {
        method: 'POST',
        body: JSON.stringify({
          decision,
          notes: notes().trim() || `Application ${decision.toLowerCase()} following underwriting review.`,
          step_up_totp: stepUpTotp().trim() || null,
        }),
      });
      setMsg({
        type: 'success',
        text: `Loan LN-${String(res.loan_id).padStart(4, '0')} marked ${res.status}.`,
      });
      setDecisionModal(null);
      setNotes('');
      setStepUpTotp('');
      await loadLoans();
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    } finally {
      setBusy(false);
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

      <Show when={props.tab() === 'queue'}>
        <div class="page-header">
          <div>
            <h1>Underwriting Queue</h1>
            <p>Review customer applications, verify financial standing, and issue loan decisions.</p>
          </div>
          <button class="btn secondary" onClick={loadLoans}>Refresh Queue</button>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Pending Review</div>
            <div class="kpi-value amber num">{stats().pending}</div>
            <div class="kpi-sub">{stats().highValue} high-value (&gt; PKR 200k)</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Approved</div>
            <div class="kpi-value green num">{stats().approved}</div>
            <div class="kpi-sub">Cleared for disbursement</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Rejected</div>
            <div class="kpi-value num">{stats().rejected}</div>
            <div class="kpi-sub">Declined applications</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Loan Applications</h2>
            <div class="filter-pills">
              {(['ALL', 'PENDING', 'APPROVED', 'REJECTED'] as const).map((st) => (
                <button
                  type="button"
                  class={`filter-pill ${statusFilter() === st ? 'active' : ''}`}
                  onClick={() => setStatusFilter(st)}
                >
                  {st === 'ALL' ? 'All' : st.charAt(0) + st.slice(1).toLowerCase()}
                </button>
              ))}
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Reference</th>
                  <th>Applicant</th>
                  <th>Amount</th>
                  <th>Term</th>
                  <th>Purpose</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={filteredLoans()}
                  fallback={
                    <tr>
                      <td colspan="7" class="empty-state">No loan applications match this filter.</td>
                    </tr>
                  }
                >
                  {(loan) => (
                    <tr>
                      <td class="mono">LN-{String(loan.id).padStart(4, '0')}</td>
                      <td><strong>{loan.customer_name}</strong></td>
                      <td class="num">
                        <strong>PKR {Number(loan.amount_pkr).toLocaleString()}</strong>
                        <Show when={loan.requires_step_up_mfa && loan.status === 'PENDING'}>
                          <div style="margin-top:2px;"><span class="badge amber">High Value</span></div>
                        </Show>
                      </td>
                      <td class="num">{loan.term_months} mo</td>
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
                      <td class="row-actions">
                        <button
                          class="btn secondary sm"
                          onClick={() => openCustomerProfile(loan.customer_id)}
                        >
                          Customer Profile
                        </button>
                        <Show when={loan.status === 'PENDING'}>
                          <button
                            class="btn sm"
                            onClick={() => {
                              setDecisionModal(loan);
                              setNotes('');
                              setStepUpTotp('');
                            }}
                          >
                            Review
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

      <Show when={props.tab() === 'lookup'}>
        <div class="page-header">
          <div>
            <h1>Customer Lookup</h1>
            <p>Find a customer profile directly by National ID (CNIC).</p>
          </div>
        </div>

        <div class="card" style="max-width: 680px;">
          <div class="card-header">
            <h2>Search by CNIC</h2>
          </div>
          <div class="card-body">
            <form onSubmit={searchByCnic} style="display:flex; gap:10px; flex-wrap:wrap;">
              <input
                type="text"
                placeholder="Enter exact CNIC (e.g. 35202-4819203-7)"
                value={cnicQuery()}
                onInput={(e) => setCnicQuery(e.currentTarget.value)}
                style="flex:1; min-width:240px; padding:9px 12px; border-radius:7px; border:1px solid var(--border-strong); font-size:13.5px;"
                required
              />
              <button class="btn" type="submit">Search</button>
            </form>

            <Show when={lookupResult()}>
              {(p) => (
                <div style="margin-top: 20px;">
                  <div class="detail-grid">
                    <div class="detail-item"><div class="k">Full Name</div><div class="v">{p().full_name}</div></div>
                    <div class="detail-item"><div class="k">CNIC</div><div class="v mono">{p().cnic}</div></div>
                    <div class="detail-item"><div class="k">Bank IBAN</div><div class="v mono">{p().iban}</div></div>
                    <div class="detail-item"><div class="k">Monthly Income</div><div class="v num">PKR {Number(p().monthly_income_pkr).toLocaleString()}</div></div>
                    <div class="detail-item"><div class="k">Phone</div><div class="v mono">{p().phone}</div></div>
                    <div class="detail-item"><div class="k">Address</div><div class="v">{p().address}</div></div>
                    <div class="detail-item"><div class="k">Repayment History</div><div class="v">{p().repayment_history}</div></div>
                  </div>
                </div>
              )}
            </Show>
          </div>
        </div>
      </Show>

      {/* Customer Profile Modal */}
      <Show when={profileModal()}>
        {(p) => (
          <div class="modal-backdrop" onClick={() => setProfileModal(null)}>
            <div class="modal-panel" onClick={(e) => e.stopPropagation()}>
              <div class="modal-header">
                <h3>Customer Profile — {p().full_name}</h3>
                <button class="btn secondary sm" onClick={() => setProfileModal(null)}>Close</button>
              </div>
              <div class="modal-body">
                <div class="detail-grid">
                  <div class="detail-item"><div class="k">National ID (CNIC)</div><div class="v mono">{p().cnic}</div></div>
                  <div class="detail-item"><div class="k">Bank IBAN</div><div class="v mono">{p().iban}</div></div>
                  <div class="detail-item"><div class="k">Monthly Income</div><div class="v num">PKR {Number(p().monthly_income_pkr).toLocaleString()}</div></div>
                  <div class="detail-item"><div class="k">Phone</div><div class="v mono">{p().phone}</div></div>
                  <div class="detail-item"><div class="k">Address</div><div class="v">{p().address}</div></div>
                  <div class="detail-item"><div class="k">Repayment Standing</div><div class="v">{p().repayment_history}</div></div>
                </div>
                <p style="font-size:12px; color:var(--ink-muted); margin-top:14px;">
                  This customer record access has been recorded in the compliance audit trail.
                </p>
              </div>
            </div>
          </div>
        )}
      </Show>

      {/* Loan Decision Modal */}
      <Show when={decisionModal()}>
        {(loan) => (
          <div class="modal-backdrop" onClick={() => setDecisionModal(null)}>
            <div class="modal-panel" onClick={(e) => e.stopPropagation()}>
              <div class="modal-header">
                <h3>Review LN-{String(loan().id).padStart(4, '0')}</h3>
                <button class="btn secondary sm" onClick={() => setDecisionModal(null)}>Close</button>
              </div>
              <div class="modal-body">
                <div class="detail-grid" style="margin-bottom: 16px;">
                  <div class="detail-item"><div class="k">Applicant</div><div class="v">{loan().customer_name}</div></div>
                  <div class="detail-item"><div class="k">Amount</div><div class="v num">PKR {Number(loan().amount_pkr).toLocaleString()}</div></div>
                  <div class="detail-item"><div class="k">Term</div><div class="v">{loan().term_months} months</div></div>
                  <div class="detail-item"><div class="k">Purpose</div><div class="v">{loan().purpose}</div></div>
                </div>

                <Show when={loan().document_display_name}>
                  <div style="margin-bottom: 16px;">
                    <a
                      class="btn secondary sm"
                      href={`/api/officer/loans/${loan().id}/document`}
                      download
                    >
                      Download Attachment ({loan().document_display_name})
                    </a>
                  </div>
                </Show>

                <Show when={loan().requires_step_up_mfa}>
                  <div class="alert-box warn">
                    <span>
                      Approvals above <strong>PKR 200,000</strong> require a fresh 6-digit authenticator verification code.
                    </span>
                  </div>
                </Show>

                <div class="field">
                  <label>Underwriting Notes</label>
                  <textarea
                    rows="3"
                    placeholder="Record income and repayment verification remarks..."
                    value={notes()}
                    onInput={(e) => setNotes(e.currentTarget.value)}
                  />
                </div>

                <Show when={loan().requires_step_up_mfa}>
                  <div class="field" style="margin-bottom:0;">
                    <label>6-Digit Authenticator Code (Required for Approval)</label>
                    <input
                      type="text"
                      maxLength={6}
                      placeholder="000000"
                      value={stepUpTotp()}
                      onInput={(e) => setStepUpTotp(e.currentTarget.value)}
                    />
                  </div>
                </Show>
              </div>
              <div class="modal-footer">
                <button class="btn danger" disabled={busy()} onClick={() => submitDecision('REJECTED')}>
                  Reject Loan
                </button>
                <button class="btn success" disabled={busy()} onClick={() => submitDecision('APPROVED')}>
                  Approve Loan
                </button>
              </div>
            </div>
          </div>
        )}
      </Show>
    </div>
  );
}
