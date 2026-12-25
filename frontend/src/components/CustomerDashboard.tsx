import { createMemo, createSignal, For, onMount, Show } from 'solid-js';
import { apiFetch } from '../api';

const ALLOWED_EXTENSIONS = ['.pdf', '.png', '.jpg', '.jpeg'];
const ALLOWED_MIME_TYPES = ['application/pdf', 'image/png', 'image/jpeg'];
const FORBIDDEN_PATTERNS = ['.php', '.phtml', '.phar', '.exe', '.sh', '.ps1', '.bat', '.js', '.html', '.htm'];
const MAX_BYTES = 5 * 1024 * 1024;

interface Props {
  tab: () => string;
  onNavigate: (tab: string) => void;
}

export default function CustomerDashboard(props: Props) {
  const [profile, setProfile] = createSignal<any>(null);
  const [loans, setLoans] = createSignal<any[]>([]);
  const [amount, setAmount] = createSignal('150000');
  const [term, setTerm] = createSignal('12');
  const [purpose, setPurpose] = createSignal('');
  const [file, setFile] = createSignal<File | null>(null);
  const [fileError, setFileError] = createSignal('');
  const [msg, setMsg] = createSignal<{ type: 'success' | 'error'; text: string } | null>(null);
  const [submitting, setSubmitting] = createSignal(false);

  let fileInputRef: HTMLInputElement | undefined;

  async function loadData() {
    try {
      const [p, l] = await Promise.all([
        apiFetch('/api/customer/profile'),
        apiFetch('/api/customer/loans'),
      ]);
      setProfile(p);
      setLoans(l);
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    }
  }

  onMount(loadData);

  const stats = createMemo(() => {
    const list = loans();
    const approvedTotal = list
      .filter((l) => l.status === 'APPROVED')
      .reduce((acc, l) => acc + Number(l.amount_pkr), 0);
    const pendingCount = list.filter((l) => l.status === 'PENDING').length;
    const approvedCount = list.filter((l) => l.status === 'APPROVED').length;
    return { total: list.length, approvedTotal, pendingCount, approvedCount };
  });

  function validateSelectedFile(chosen: File | null): string | null {
    if (!chosen) return null;
    const lower = chosen.name.toLowerCase();
    for (const bad of FORBIDDEN_PATTERNS) {
      if (lower.includes(bad)) {
        return `File "${chosen.name}" is not allowed. Please upload a PDF, PNG, or JPG document.`;
      }
    }
    if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
      return `Unsupported format "${chosen.name}". Only PDF, PNG, and JPG files are accepted.`;
    }
    if (chosen.type && !ALLOWED_MIME_TYPES.includes(chosen.type)) {
      return `Unsupported file type "${chosen.type}". Only PDF, PNG, and JPG files are accepted.`;
    }
    if (chosen.size === 0) return 'Selected file is empty.';
    if (chosen.size > MAX_BYTES) return 'File exceeds the 5 MB size limit.';
    return null;
  }

  function handleFileChange(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const chosen = input.files?.[0] || null;
    setFileError('');
    if (!chosen) {
      setFile(null);
      return;
    }
    const err = validateSelectedFile(chosen);
    if (err) {
      setFileError(err);
      setFile(null);
      input.value = '';
      return;
    }
    setFile(chosen);
  }

  async function submitLoan(e: Event) {
    e.preventDefault();
    setMsg(null);
    setFileError('');

    const chosen = file() || fileInputRef?.files?.[0] || null;
    const err = validateSelectedFile(chosen);
    if (err) {
      setFileError(err);
      if (fileInputRef) fileInputRef.value = '';
      setFile(null);
      return;
    }

    setSubmitting(true);
    try {
      const fd = new FormData();
      fd.append('amount_pkr', amount());
      fd.append('term_months', term());
      fd.append('purpose', purpose());
      if (chosen) fd.append('document', chosen);

      const res = await apiFetch('/api/customer/loans', { method: 'POST', body: fd });
      setMsg({
        type: 'success',
        text: `Application #${res.id} for PKR ${Number(res.amount_pkr).toLocaleString()} has been submitted for review.`,
      });
      setPurpose('');
      setFile(null);
      if (fileInputRef) fileInputRef.value = '';
      await loadData();
      props.onNavigate('overview');
    } catch (e: any) {
      setMsg({ type: 'error', text: e.message });
    } finally {
      setSubmitting(false);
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

      <Show when={props.tab() === 'overview'}>
        <div class="page-header">
          <div>
            <h1>My Loans</h1>
            <p>Track your active micro-finance applications and approval status.</p>
          </div>
          <button class="btn" onClick={() => props.onNavigate('apply')}>
            + New Loan Application
          </button>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Approved Funding</div>
            <div class="kpi-value green num">PKR {stats().approvedTotal.toLocaleString()}</div>
            <div class="kpi-sub">{stats().approvedCount} approved loan(s)</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Pending Review</div>
            <div class="kpi-value amber num">{stats().pendingCount}</div>
            <div class="kpi-sub">Awaiting loan officer decision</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Total Applications</div>
            <div class="kpi-value num">{stats().total}</div>
            <div class="kpi-sub">All-time history</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Application History</h2>
            <button class="btn secondary sm" onClick={loadData}>Refresh</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Reference</th>
                  <th>Amount</th>
                  <th>Term</th>
                  <th>Purpose</th>
                  <th>Attachment</th>
                  <th>Status</th>
                  <th>Decision Notes</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={loans()}
                  fallback={
                    <tr>
                      <td colspan="7" class="empty-state">
                        No loan applications yet. Click "New Loan Application" to get started.
                      </td>
                    </tr>
                  }
                >
                  {(loan) => (
                    <tr>
                      <td class="mono">LN-{String(loan.id).padStart(4, '0')}</td>
                      <td class="num"><strong>PKR {Number(loan.amount_pkr).toLocaleString()}</strong></td>
                      <td class="num">{loan.term_months} months</td>
                      <td>{loan.purpose}</td>
                      <td class="mono">{loan.document_display_name || '—'}</td>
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
                      <td style="color: var(--ink-secondary);">{loan.decision_notes || 'In underwriting queue'}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </div>
      </Show>

      <Show when={props.tab() === 'apply'}>
        <div class="page-header">
          <div>
            <h1>Apply for a Micro-Loan</h1>
            <p>Submit your funding request and optional income proof for fast underwriting.</p>
          </div>
        </div>

        <div class="card" style="max-width: 640px;">
          <div class="card-header">
            <h2>Application Details</h2>
          </div>
          <div class="card-body">
            <form onSubmit={submitLoan}>
              <div class="form-grid">
                <div class="field">
                  <label>Requested Amount (PKR)</label>
                  <input
                    type="number"
                    min="5000"
                    max="1000000"
                    step="1000"
                    value={amount()}
                    onInput={(e) => setAmount(e.currentTarget.value)}
                    required
                  />
                </div>
                <div class="field">
                  <label>Repayment Term</label>
                  <select value={term()} onChange={(e) => setTerm(e.currentTarget.value)}>
                    <option value="6">6 Months</option>
                    <option value="12">12 Months</option>
                    <option value="18">18 Months</option>
                    <option value="24">24 Months</option>
                  </select>
                </div>
              </div>

              <div class="field">
                <label>Purpose of Loan</label>
                <input
                  type="text"
                  placeholder="e.g. Small business inventory restock"
                  value={purpose()}
                  onInput={(e) => setPurpose(e.currentTarget.value)}
                  required
                />
              </div>

              <div class="field">
                <label>Supporting Income Proof (Optional — PDF, PNG, or JPG up to 5 MB)</label>
                <div class="file-drop">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg"
                    onChange={handleFileChange}
                  />
                  <Show when={file()}>
                    {(f) => (
                      <div style="font-size:12.5px; color: var(--green); font-weight:600; margin-top:8px;">
                        Ready to attach: {f().name} ({(f().size / 1024).toFixed(1)} KB)
                      </div>
                    )}
                  </Show>
                </div>
                <Show when={fileError()}>
                  <div class="alert-box error" style="margin-top:10px; margin-bottom:0;">
                    {fileError()}
                  </div>
                </Show>
              </div>

              <div class="row-actions" style="margin-top: 18px;">
                <button class="btn" type="submit" disabled={submitting()}>
                  {submitting() ? 'Submitting...' : 'Submit Application'}
                </button>
                <button
                  type="button"
                  class="btn secondary"
                  onClick={() => props.onNavigate('overview')}
                >
                  Cancel
                </button>
              </div>
            </form>
          </div>
        </div>
      </Show>

      <Show when={props.tab() === 'profile'}>
        <div class="page-header">
          <div>
            <h1>My Profile</h1>
            <p>Your personal and financial details on file with SecureVault.</p>
          </div>
        </div>

        <div class="alert-box info">
          <span>
            <strong>Security Reminder:</strong> SecureVault will never ask for your password or verification code via SMS, WhatsApp, or email.
          </span>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Personal & Banking Information</h2>
          </div>
          <div class="card-body">
            <Show when={profile()} fallback={<p>Loading profile...</p>}>
              {(p) => (
                <div class="detail-grid">
                  <div class="detail-item"><div class="k">Full Name</div><div class="v">{p().full_name}</div></div>
                  <div class="detail-item"><div class="k">National ID (CNIC)</div><div class="v mono">{p().cnic}</div></div>
                  <div class="detail-item"><div class="k">Bank IBAN</div><div class="v mono">{p().iban}</div></div>
                  <div class="detail-item"><div class="k">Monthly Income</div><div class="v num">PKR {Number(p().monthly_income_pkr).toLocaleString()}</div></div>
                  <div class="detail-item"><div class="k">Phone Number</div><div class="v mono">{p().phone}</div></div>
                  <div class="detail-item"><div class="k">Address</div><div class="v">{p().address}</div></div>
                  <div class="detail-item"><div class="k">Repayment Standing</div><div class="v">{p().repayment_history}</div></div>
                </div>
              )}
            </Show>
          </div>
        </div>
      </Show>
    </div>
  );
}
