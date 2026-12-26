import { createSignal, For, Match, onMount, Show, Switch } from 'solid-js';
import { apiFetch, setCsrfToken } from './api';
import CustomerDashboard from './components/CustomerDashboard';
import OfficerDashboard from './components/OfficerDashboard';
import AuditorDashboard from './components/AuditorDashboard';
import ItOpsDashboard from './components/ItOpsDashboard';

const DEMO_ACCOUNTS = [
  { username: 'ali_customer', pass: 'Customer#2026!', role: 'Customer', mfa: true },
  { username: 'sara_officer', pass: 'Officer#2026!', role: 'Loan Officer', mfa: true },
  { username: 'bilal_auditor', pass: 'Auditor#2026!', role: 'Compliance Auditor', mfa: true },
  { username: 'admin_itops', pass: 'ItAdmin#2026!', role: 'IT Operations', mfa: true },
];

const ROLE_NAV: Record<string, { id: string; label: string }[]> = {
  customer: [
    { id: 'overview', label: 'My Loans' },
    { id: 'apply', label: 'Apply for Loan' },
    { id: 'profile', label: 'My Profile' },
  ],
  loan_officer: [
    { id: 'queue', label: 'Underwriting Queue' },
    { id: 'lookup', label: 'Customer Lookup' },
  ],
  auditor: [
    { id: 'ledger', label: 'Audit Trail & Verify' },
    { id: 'loans', label: 'Loan Register' },
    { id: 'customers', label: 'Customer Records' },
  ],
  it_admin: [
    { id: 'alerts', label: 'Security Monitor' },
    { id: 'sessions', label: 'Sessions & Blocks' },
    { id: 'status', label: 'System Health' },
  ],
};

const ROLE_LABELS: Record<string, string> = {
  customer: 'Customer Portal',
  loan_officer: 'Loan Officer',
  auditor: 'Compliance Auditor',
  it_admin: 'IT Operations',
};

export default function App() {
  const [user, setUser] = createSignal<any>(null);
  const [loading, setLoading] = createSignal(true);
  const [activeTab, setActiveTab] = createSignal('overview');
  const [authTab, setAuthTab] = createSignal<'login' | 'register'>('login');
  const [showDemo, setShowDemo] = createSignal(false);

  // Login state
  const [username, setUsername] = createSignal('');
  const [password, setPassword] = createSignal('');
  const [totpCode, setTotpCode] = createSignal('');
  const [mfaStep, setMfaStep] = createSignal(false);
  const [error, setError] = createSignal('');
  const [enrollQr, setEnrollQr] = createSignal('');
  const [totpHelper, setTotpHelper] = createSignal<any>(null);

  // Registration state
  const [regUsername, setRegUsername] = createSignal('');
  const [regFullName, setRegFullName] = createSignal('');
  const [regPassword, setRegPassword] = createSignal('');
  const [regCnic, setRegCnic] = createSignal('');
  const [regIban, setRegIban] = createSignal('');
  const [regIncome, setRegIncome] = createSignal('100000');
  const [regPhone, setRegPhone] = createSignal('');
  const [regAddress, setRegAddress] = createSignal('');
  const [regSubmitting, setRegSubmitting] = createSignal(false);

  function setDefaultTabForRole(role: string) {
    const items = ROLE_NAV[role];
    if (items && items.length > 0) setActiveTab(items[0].id);
  }

  onMount(async () => {
    try {
      const me = await apiFetch('/api/auth/me');
      setCsrfToken(me.csrf_token);
      setUser(me.user);
      setDefaultTabForRole(me.user.role);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  });

  async function handleLogin(e?: Event) {
    e?.preventDefault();
    setError('');
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: username().trim(),
          password: password(),
          totp_code: totpCode().trim() || null,
        }),
      });
      if (res.mfa_required) {
        setMfaStep(true);
        setEnrollQr(res.qr_data_uri || '');
        await fetchTotpPreview(username().trim());
        return;
      }
      setCsrfToken(res.csrf_token);
      setUser(res.user);
      setDefaultTabForRole(res.user.role);
      setMfaStep(false);
      setTotpCode('');
      setTotpHelper(null);
      setEnrollQr('');
    } catch (e: any) {
      setError(e.message);
    }
  }

  async function handleRegister(e: Event) {
    e.preventDefault();
    setError('');
    setRegSubmitting(true);
    try {
      const res = await apiFetch('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          username: regUsername().trim(),
          full_name: regFullName().trim(),
          password: regPassword(),
          cnic: regCnic().trim(),
          iban: regIban().trim(),
          monthly_income_pkr: Number(regIncome()),
          phone: regPhone().trim(),
          address: regAddress().trim(),
        }),
      });
      // Go straight to the sign-in code step for the new account
      setUsername(res.username);
      setPassword(regPassword());
      setTotpCode('');
      setTotpHelper(null);
      setAuthTab('login');
      setRegPassword('');
      await handleLogin();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setRegSubmitting(false);
    }
  }

  async function fetchTotpPreview(uname: string) {
    try {
      const res = await apiFetch(`/api/demo/totp-preview/${encodeURIComponent(uname)}`);
      setTotpHelper(res);
    } catch {
      setTotpHelper(null);
    }
  }

  async function handleLogout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    setCsrfToken('');
    setUser(null);
    setPassword('');
    setTotpCode('');
    setMfaStep(false);
    setEnrollQr('');
  }

  function resetMfa() {
    setMfaStep(false);
    setEnrollQr('');
    setTotpCode('');
    setTotpHelper(null);
  }

  function fillDemo(acc: (typeof DEMO_ACCOUNTS)[0]) {
    setAuthTab('login');
    setUsername(acc.username);
    setPassword(acc.pass);
    setTotpCode('');
    setMfaStep(false);
    setEnrollQr('');
    setTotpHelper(null);
    setError('');
    if (acc.mfa) {
      fetchTotpPreview(acc.username);
    } else {
      setTotpHelper(null);
    }
  }

  return (
    <Show when={!loading()} fallback={<div style="padding:40px; text-align:center;">Loading SecureVault...</div>}>
      <Show
        when={user()}
        fallback={
          <div class="auth-page">
            <div class="auth-hero">
              <div>
                <div style="display:flex; align-items:center; gap:10px;">
                  <div class="brand-mark">SV</div>
                  <div>
                    <div class="brand-title">SecureVault</div>
                    <div class="brand-sub">Micro-Finance Portal</div>
                  </div>
                </div>
                <h1>Simple, responsible micro-financing built for trust.</h1>
                <p>
                  Apply for small business loans, track repayments, and manage underwriting workflows from one unified portal.
                </p>
                <ul class="auth-hero-list">
                  <li><span class="hero-dot" /> Fast online loan applications &amp; document uploads</li>
                  <li><span class="hero-dot" /> Role-separated portals for customers, officers &amp; auditors</li>
                  <li><span class="hero-dot" /> Full compliance trail &amp; real-time account protection</li>
                </ul>
              </div>
              <div style="font-size:12px; color:#64748b;">
                SecureVault Micro-Finance · Internal Office Portal
              </div>
            </div>

            <div class="auth-main">
              <div class="auth-card">
                <div class="segmented">
                  <button
                    type="button"
                    class={authTab() === 'login' ? 'active' : ''}
                    onClick={() => { setAuthTab('login'); setError(''); }}
                  >
                    Sign In
                  </button>
                  <button
                    type="button"
                    class={authTab() === 'register' ? 'active' : ''}
                    onClick={() => { setAuthTab('register'); setError(''); }}
                  >
                    Create Account
                  </button>
                </div>

                <Show when={error()}>
                  <div class="alert-box error">{error()}</div>
                </Show>

                <Show
                  when={authTab() === 'login'}
                  fallback={
                    <form onSubmit={handleRegister}>
                      <div class="form-grid">
                        <div class="field">
                          <label>Username</label>
                          <input
                            type="text"
                            placeholder="e.g. zoya_khan"
                            value={regUsername()}
                            onInput={(e) => setRegUsername(e.currentTarget.value)}
                            required
                          />
                        </div>
                        <div class="field">
                          <label>Full Name</label>
                          <input
                            type="text"
                            placeholder="Zoya Khan"
                            value={regFullName()}
                            onInput={(e) => setRegFullName(e.currentTarget.value)}
                            required
                          />
                        </div>
                      </div>
                      <div class="field">
                        <label>Password (min 8 chars, upper, lower &amp; number)</label>
                        <input
                          type="password"
                          value={regPassword()}
                          onInput={(e) => setRegPassword(e.currentTarget.value)}
                          required
                        />
                      </div>
                      <div class="form-grid">
                        <div class="field">
                          <label>National ID (CNIC)</label>
                          <input
                            type="text"
                            placeholder="61101-1234567-9"
                            value={regCnic()}
                            onInput={(e) => setRegCnic(e.currentTarget.value)}
                            required
                          />
                        </div>
                        <div class="field">
                          <label>Monthly Income (PKR)</label>
                          <input
                            type="number"
                            min="10000"
                            value={regIncome()}
                            onInput={(e) => setRegIncome(e.currentTarget.value)}
                            required
                          />
                        </div>
                      </div>
                      <div class="field">
                        <label>Bank IBAN</label>
                        <input
                          type="text"
                          placeholder="PK36SCBL0000009988776655"
                          value={regIban()}
                          onInput={(e) => setRegIban(e.currentTarget.value)}
                          required
                        />
                      </div>
                      <div class="form-grid">
                        <div class="field">
                          <label>Phone Number</label>
                          <input
                            type="text"
                            placeholder="+92-300-1234567"
                            value={regPhone()}
                            onInput={(e) => setRegPhone(e.currentTarget.value)}
                            required
                          />
                        </div>
                        <div class="field">
                          <label>Home Address</label>
                          <input
                            type="text"
                            placeholder="Sector, City"
                            value={regAddress()}
                            onInput={(e) => setRegAddress(e.currentTarget.value)}
                            required
                          />
                        </div>
                      </div>
                      <button class="btn" type="submit" style="width:100%;" disabled={regSubmitting()}>
                        {regSubmitting() ? 'Creating Account...' : 'Create Customer Account'}
                      </button>
                    </form>
                  }
                >
                  <form onSubmit={handleLogin}>
                    <div class="field">
                      <label>Username</label>
                      <input
                        type="text"
                        placeholder="Enter your username"
                        value={username()}
                        onInput={(e) => { setUsername(e.currentTarget.value); resetMfa(); }}
                        required
                      />
                    </div>
                    <div class="field">
                      <label>Password</label>
                      <input
                        type="password"
                        placeholder="Enter your password"
                        value={password()}
                        onInput={(e) => setPassword(e.currentTarget.value)}
                        required
                      />
                    </div>
                    <Show when={enrollQr() && !totpHelper()}>
                      <div class="alert-box info" style="align-items:center; gap:12px;">
                        <img
                          src={enrollQr()}
                          alt="Authenticator setup QR"
                          style="width:140px; height:140px; border-radius:6px; background:#fff; padding:4px;"
                        />
                        <div style="font-size:12px;">
                          Scan with Google Authenticator or a similar app, then enter the 6-digit code below.
                        </div>
                      </div>
                    </Show>
                    <Show when={mfaStep() || totpHelper()}>
                      <div class="field">
                        <label>6-Digit Authenticator Code</label>
                        <input
                          type="text"
                          maxLength={6}
                          placeholder="000000"
                          value={totpCode()}
                          onInput={(e) => setTotpCode(e.currentTarget.value)}
                        />
                      </div>
                    </Show>
                    <button class="btn" type="submit" style="width:100%; margin-top:4px;">
                      {mfaStep() ? 'Verify & Sign In' : 'Sign In'}
                    </button>
                  </form>
                </Show>
              </div>

              <div class="demo-drawer">
                <button
                  type="button"
                  class="demo-toggle"
                  onClick={() => setShowDemo(!showDemo())}
                >
                  <span>Lab Demo Accounts &amp; Authenticator Helper</span>
                  <span>{showDemo() ? 'Hide' : 'Show'}</span>
                </button>
                <Show when={showDemo() || totpHelper()}>
                  <div class="demo-body">
                    <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:12px;">
                      {DEMO_ACCOUNTS.map((acc) => (
                        <button
                          type="button"
                          class="btn secondary sm"
                          style="justify-content:space-between;"
                          onClick={() => fillDemo(acc)}
                        >
                          <span>{acc.role}</span>
                        </button>
                      ))}
                    </div>
                    <Show when={totpHelper()}>
                      {(h) => (
                        <div class="alert-box info" style="margin-bottom:0; align-items:center;">
                          <div style="display:flex; align-items:center; gap:12px;">
                            <img
                              src={h().qr_data_uri}
                              alt="Authenticator QR"
                              style="width:70px; height:70px; border-radius:6px; background:#fff; padding:3px; border:1px solid var(--border);"
                            />
                            <div>
                              <div style="font-size:12px;">Code for <strong>{h().username}</strong></div>
                              <div class="mono" style="font-size:18px; font-weight:700; letter-spacing:2px; margin:2px 0;">
                                {h().current_code}
                              </div>
                              <button
                                type="button"
                                class="btn sm"
                                onClick={() => setTotpCode(h().current_code)}
                              >
                                Fill Code ({h().expires_in_seconds}s)
                              </button>
                            </div>
                          </div>
                        </div>
                      )}
                    </Show>
                  </div>
                </Show>
              </div>
            </div>
          </div>
        }
      >
        {(u) => (
          <div class="workspace">
            <aside class="sidebar">
              <div class="sidebar-brand">
                <div class="brand-mark">SV</div>
                <div>
                  <div class="brand-title">SecureVault</div>
                  <div class="brand-sub">{ROLE_LABELS[u().role] || u().role}</div>
                </div>
              </div>

              <nav class="sidebar-nav">
                <div class="nav-section-label">Workspace</div>
                <For each={ROLE_NAV[u().role] || []}>
                  {(item) => (
                    <button
                      type="button"
                      class={`nav-item ${activeTab() === item.id ? 'active' : ''}`}
                      onClick={() => setActiveTab(item.id)}
                    >
                      <span>{item.label}</span>
                    </button>
                  )}
                </For>
              </nav>

              <div class="sidebar-footer">
                <div class="user-chip">
                  <div class="user-chip-name">{u().full_name}</div>
                  <div class="user-chip-role">{ROLE_LABELS[u().role] || u().role}</div>
                </div>
                <button type="button" class="btn ghost-dark sm" onClick={handleLogout}>
                  Sign Out
                </button>
              </div>
            </aside>

            <main class="main-area">
              <Switch>
                <Match when={u().role === 'customer'}>
                  <CustomerDashboard tab={activeTab} onNavigate={setActiveTab} />
                </Match>
                <Match when={u().role === 'loan_officer'}>
                  <OfficerDashboard tab={activeTab} />
                </Match>
                <Match when={u().role === 'auditor'}>
                  <AuditorDashboard tab={activeTab} />
                </Match>
                <Match when={u().role === 'it_admin'}>
                  <ItOpsDashboard tab={activeTab} />
                </Match>
              </Switch>
            </main>
          </div>
        )}
      </Show>
    </Show>
  );
}
