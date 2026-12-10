import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from './api';
import { QRCodeSVG } from 'qrcode.react';

const TOKEN_KEY = 'aksumora_university_access_token';
const DEPARTMENTS = ['Software Engineering','Computer Science','Electrical Engineering','Civil Engineering','Mechanical Engineering','Architecture','Information Technology','Chemical Engineering'];

function Brand() {
  return <div className="brand"><img className="brand-mark-img" src="/aksumora-university-crest.png" alt="Aksumora University crest"/><div><strong>Aksumora University</strong><span>Learn · Lead · Make an Impact</span></div></div>;
}

function Notice({ notice, onClose }) {
  if (!notice) return null;
  return <div className={`notice ${notice.type || 'info'}`} role="status"><span>{notice.message}</span><button className="notice-close" onClick={onClose} aria-label="Dismiss">×</button></div>;
}

function AuthScreen({ onAuthenticated, setNotice }) {
  const [mode, setMode] = useState('login');
  const [busy, setBusy] = useState(false);
  const [mfaPending, setMfaPending] = useState(false);
  const [mfaEnrollmentRequired, setMfaEnrollmentRequired] = useState(false);
  const [mfaEnrollment, setMfaEnrollment] = useState(null);
  const [form, setForm] = useState({ username: '', password: '', full_name: '', email: '', age: '', phone_number: '', grandfather_name: '', address: '', department: 'Software Engineering', otp: '' });
  const update = (event) => setForm((old) => ({ ...old, [event.target.name]: event.target.value }));

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      if (mode === 'register') {
        const result = await api('/auth/register', { method: 'POST', body: {
          username: form.username.trim(), password: form.password,
          full_name: form.full_name.trim(), email: form.email.trim(),
          department: form.department, age: form.age, phone_number: form.phone_number,
          grandfather_name: form.grandfather_name, address: form.address
        }});
        setNotice({ type: 'success', message: `Registration successful. Your starting level is Year 1, Semester 1. First-semester tuition: ${Number(result.tuition_due_etb || 0).toLocaleString()} ETB. You can now sign in.` });
        setMode('login');
        setForm((old) => ({ ...old, password: '', full_name: '', email: '', age: '', phone_number: '', grandfather_name: '', address: '', department: 'Software Engineering' }));
        return;
      }
      const result = await api('/auth/login', { method: 'POST', body: {
        username: form.username.trim(), password: form.password,
        ...(mfaPending && form.otp ? { otp: form.otp.trim() } : {})
      }});
      if (result.mfa_required) {
        setMfaPending(true);
        setNotice({ type: 'info', message: 'Enter the current six-digit code from your authenticator app.' });
        return;
      }
      sessionStorage.setItem(TOKEN_KEY, result.access_token);
      onAuthenticated(result.access_token);
    } catch (error) {
      if (error.data?.mfa_enrollment_required) {
        setMfaEnrollmentRequired(true);
        setNotice({ type: 'info', message: 'Aksumora requires administrators and lecturers to enroll in TOTP MFA before accessing the portal.' });
      } else if (error.data?.mfa_required) {
        setMfaPending(true);
        setNotice({ type: 'info', message: 'Multi-factor authentication is enabled. Enter your six-digit code.' });
      } else {
        setNotice({ type: 'error', message: error.message });
      }
    } finally {
      setBusy(false);
    }
  }

  async function startRequiredMfa() {
    setBusy(true);
    try {
      const setup = await api('/auth/mfa/enroll/setup', { method: 'POST', body: { username: form.username.trim(), password: form.password } });
      setMfaEnrollment(setup);
      setNotice({ type: 'success', message: 'Scan this QR code with Google Authenticator, Microsoft Authenticator, or another TOTP app.' });
    } catch (error) { setNotice({ type: 'error', message: error.message }); }
    finally { setBusy(false); }
  }

  async function verifyRequiredMfa() {
    setBusy(true);
    try {
      await api('/auth/mfa/enroll/verify', { method: 'POST', body: { username: form.username.trim(), password: form.password, otp: form.otp.trim() } });
      setMfaEnrollment(null); setMfaEnrollmentRequired(false); setMfaPending(true);
      setForm((old) => ({ ...old, otp: '' }));
      setNotice({ type: 'success', message: 'MFA is now enabled. Wait for the next six-digit code, then sign in again.' });
    } catch (error) { setNotice({ type: 'error', message: error.message }); }
    finally { setBusy(false); }
  }

  return <main className="auth-layout">
    <section className="welcome-panel">
      <div className="welcome-top"><Brand/><span className="welcome-tag">STUDENT PORTAL</span></div>
      <div className="welcome-copy">
        <div className="script-kicker">Your next chapter starts here</div>
        <div className="eyebrow">AKSUMORA UNIVERSITY · DIGITAL CAMPUS</div>
        <h1>Ready to shape <em>your future?</em></h1>
        <p>One connected place for your courses, grades, semester schedule and tuition account. Your university journey, made simpler.</p>
        <div className="feature-list"><span>✓ Academic records</span><span>✓ Course registration</span><span>✓ Tuition overview</span></div>
      </div>
      <div className="welcome-foot"><span>EST. 2026</span><span>Knowledge · Integrity · Excellence</span></div>
    </section>
    <section className="auth-panel">
      <div className="auth-card">
        <div className="mobile-brand"><Brand /></div>
        <div className="eyebrow">AKSUMORA UNIVERSITY · CAMPUS ACCESS</div>
        <h2>{mode === 'login' ? 'Welcome back' : 'Join Aksumora University'}</h2>
        <p className="muted">{mode === 'login' ? 'Sign in to continue to your academic dashboard.' : 'Create your student portal account.'}</p>
        <form onSubmit={submit} className="form-stack">
          {mode === 'register' && <>
            <label>Full name<input name="full_name" value={form.full_name} onChange={update} required maxLength="100" autoComplete="name" placeholder="Your full name" /></label>
            <label>Email address<input name="email" type="email" value={form.email} onChange={update} required maxLength="120" autoComplete="email" placeholder="student@aksumora.edu" /></label>
            <div className="form-grid-two"><label>Age<input name="age" type="number" min="16" max="100" step="1" value={form.age} onChange={update} required placeholder="Age (16-100)" /></label><label>Phone number<input name="phone_number" type="tel" inputMode="tel" pattern="[+0-9 ()-]{9,18}" maxLength="18" value={form.phone_number} onChange={update} required placeholder="+2519XXXXXXXX" /></label></div>
            <label>Grandfather name<input name="grandfather_name" value={form.grandfather_name} onChange={update} required minLength="2" maxLength="40" pattern="[A-Za-z][A-Za-z .'-]{1,39}" placeholder="Grandfather name" /></label>
            <label>Address<input name="address" value={form.address} onChange={update} required minLength="4" maxLength="160" placeholder="City / sub-city / area" /></label>
            <label>Department<select name="department" value={form.department} onChange={update} required>{DEPARTMENTS.map(d=><option key={d} value={d}>{d}</option>)}</select></label>
            <div className="academic-start-note"><strong>Starting academic level</strong><span>Year 1 · Semester 1 (assigned automatically)</span></div>
          </>}
          <label>Username<input name="username" value={form.username} onChange={update} required minLength="3" maxLength="32" autoComplete="username" placeholder="Enter username" /></label>
          <label>Password<input name="password" type="password" value={form.password} onChange={update} required autoComplete={mode === 'login' ? 'current-password' : 'new-password'} placeholder="Enter password" /></label>
          {mfaPending && mode === 'login' && <label>Authenticator code<input name="otp" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" value={form.otp} onChange={update} placeholder="6-digit code" required /></label>}
          {!mfaEnrollment && <button className="primary-btn" disabled={busy || mfaEnrollmentRequired}>{busy ? 'Please wait…' : mode === 'login' ? (mfaPending ? 'Verify and sign in' : 'Sign in') : 'Create account'}</button>}
        </form>
        {mfaEnrollmentRequired && !mfaEnrollment && <button className="primary-btn" disabled={busy || !form.username || !form.password} onClick={startRequiredMfa}>Set up required TOTP MFA</button>}
        {mfaEnrollment && <div className="content-card mfa-enrollment-card"><h3>Secure your staff account</h3><p>Scan this QR code using your authenticator app. The code changes every 30 seconds.</p><div className="qr-code-wrap"><QRCodeSVG value={mfaEnrollment.otpauth_uri} size={210} includeMargin /></div><label>Six-digit authenticator code<input name="otp" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" value={form.otp} onChange={update} placeholder="000000" required /></label><button className="primary-btn" disabled={busy || form.otp.length !== 6} onClick={verifyRequiredMfa}>Verify and enable MFA</button></div>}
        {mfaPending && <button className="text-btn" onClick={() => { setMfaPending(false); setMfaEnrollmentRequired(false); setForm((old) => ({ ...old, otp: '' })); }}>Back to password sign-in</button>}
        <div className="auth-switch">{mode === 'login' ? "Don't have a student account?" : 'Already registered?'} <button className="text-btn" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setMfaPending(false); setMfaEnrollmentRequired(false); setMfaEnrollment(null); setNotice(null); }}>{mode === 'login' ? 'Create account' : 'Sign in'}</button></div>
        <p className="security-note"><span>●</span> Protected by role-based access controls and TOTP MFA</p>
      </div>
    </section>
  </main>;
}

function Stat({ label, value, hint }) {
  return <div className="stat-card"><span>{label}</span><strong>{value}</strong><small>{hint}</small></div>;
}

function StudentPanel({ token, notify, active, profile, onProfileUpdate }) {
  const [grades, setGrades] = useState([]);
  const [courses, setCourses] = useState([]);
  const [registrations, setRegistrations] = useState([]);
  const [payments, setPayments] = useState([]);
  const [busyCourse, setBusyCourse] = useState('');
  const [error, setError] = useState('');
  const [mfaSetup, setMfaSetup] = useState(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaEnabled, setMfaEnabled] = useState(Boolean(profile.mfa_enabled));
  const [yearFilter, setYearFilter] = useState(String(profile.study_year || 'all'));
  const [semesterFilter, setSemesterFilter] = useState(String(profile.semester || 'all'));
  const refresh = useCallback(async () => {
    try {
      const [g, c, r, p] = await Promise.all([
        api('/grades/me', { token }), api('/courses', { token }),
        api('/registrations/me', { token }), api('/tuition', { token })
      ]);
      setGrades(g); setCourses(c); setRegistrations(r); setPayments(p); setError('');
    } catch (e) { setError(e.message); }
  }, [token]);
  useEffect(() => { refresh(); }, [refresh]);
  const registered = useMemo(() => new Set(registrations.map((r) => r.course_code)), [registrations]);
  const studentCourses = courses.filter(c => !profile.department || c.department === profile.department);
  const filteredCourses = studentCourses.filter(c =>
    (yearFilter === 'all' || String(c.study_year) === yearFilter) &&
    (semesterFilter === 'all' || String(c.semester) === semesterFilter));
  const filteredGrades = grades.filter(g =>
    (yearFilter === 'all' || String(g.study_year) === yearFilter) &&
    (semesterFilter === 'all' || String(g.semester) === semesterFilter));
  const filteredPayments = payments.filter(p =>
    (yearFilter === 'all' || String(p.study_year) === yearFilter) &&
    (semesterFilter === 'all' || String(p.semester) === semesterFilter));
  async function startMfaSetup() {
    setMfaBusy(true);
    try { const result = await api('/auth/mfa/setup', { method: 'POST', token }); setMfaSetup(result); setMfaCode(''); notify('Scan the QR code with your authenticator app, then enter its six-digit code.', 'info'); }
    catch (e) { notify(e.message, 'error'); } finally { setMfaBusy(false); }
  }
  async function confirmMfa() {
    setMfaBusy(true);
    try { await api('/auth/mfa/verify', { method: 'POST', token, body: { otp: mfaCode.trim() } }); setMfaEnabled(true); setMfaSetup(null); setMfaCode(''); notify('TOTP MFA is now enabled for your account.', 'success'); }
    catch (e) { notify(e.message, 'error'); } finally { setMfaBusy(false); }
  }
  async function register(code) {
    setBusyCourse(code);
    try { await api('/courses/register', { method: 'POST', token, body: { course_code: code } }); notify('Course registration completed.', 'success'); await refresh(); }
    catch (e) { notify(e.message, 'error'); }
    finally { setBusyCourse(''); }
  }
  const showOverview = active === 'overview';
  const money = n => `ETB ${Number(n || 0).toLocaleString(undefined,{maximumFractionDigits:2})}`;
  const totalDue = filteredPayments.reduce((sum,p)=>sum+Number(p.total_due_etb||0),0);
  const totalPaid = filteredPayments.reduce((sum,p)=>sum+Number(p.paid_etb||0),0);
  const totalBalance = filteredPayments.reduce((sum,p)=>sum+Number(p.balance_etb||0),0);
  return <>
    {error && <div className="inline-error">{error}</div>}
    <section className="content-card mfa-card">
      <div className="section-heading"><div><span className="eyebrow">ACCOUNT SECURITY</span><h3>Authenticator app (TOTP MFA)</h3><p>Add a six-digit verification code to protect your sign-in.</p></div><span className="count-pill">{mfaEnabled ? 'Enabled' : 'Not enabled'}</span></div>
      {mfaEnabled ? <p className="mfa-success">Your account is protected with authenticator-based multi-factor authentication.</p> : !mfaSetup ? <button className="primary-btn" disabled={mfaBusy} onClick={startMfaSetup}>{mfaBusy ? 'Preparing setup…' : 'Enable TOTP MFA'}</button> : <div className="mfa-setup">
        <div className="mfa-qr"><QRCodeSVG value={mfaSetup.otpauth_uri} size={190} level="M" includeMargin /></div>
        <div className="mfa-instructions"><strong>1. Scan this QR code</strong><p>Open Google Authenticator, Microsoft Authenticator, or another TOTP app and add an account by scanning the QR code.</p><strong>2. Enter the six-digit code</strong><p>If you cannot scan, add the account manually with this setup key:</p><code className="mfa-secret">{mfaSetup.secret}</code>
          <label className="mfa-code-label">Authenticator code<input value={mfaCode} onChange={e=>setMfaCode(e.target.value.replace(/\D/g,'').slice(0,6))} inputMode="numeric" autoComplete="one-time-code" placeholder="000000" maxLength={6}/></label>
          <button className="primary-btn" disabled={mfaBusy || mfaCode.length !== 6} onClick={confirmMfa}>{mfaBusy ? 'Verifying…' : 'Verify and activate MFA'}</button>
          <button className="text-btn" onClick={()=>{setMfaSetup(null);setMfaCode('');}}>Cancel setup</button>
        </div>
      </div>}
    </section>
    <div className="academic-filter content-card">
      <div><span className="eyebrow">ACADEMIC PERIOD</span><h3>Explore your study year</h3><p>Filter courses, grades and tuition statements by year and semester.</p></div>
      <div className="filter-controls">
        <label>Study year<select value={yearFilter} onChange={e=>setYearFilter(e.target.value)}><option value="all">All years</option>{[1,2,3,4,5,6].map(y=><option key={y} value={y}>Year {y}</option>)}</select></label>
        <label>Semester<select value={semesterFilter} onChange={e=>setSemesterFilter(e.target.value)}><option value="all">All semesters</option><option value="1">Semester 1</option><option value="2">Semester 2</option></select></label>
      </div>
    </div>
    {showOverview && <div className="stats-grid">
      <Stat label="Department courses" value={studentCourses.length} hint={profile.department || 'Course catalogue'}/>
      <Stat label="Published grades" value={grades.length} hint="Your course results"/>
      <Stat label="Tuition due" value={money(totalDue)} hint="Selected academic period"/>
      <Stat label="Outstanding balance" value={money(totalBalance)} hint={`${money(totalPaid)} paid to date`}/>
    </div>}
    {(showOverview || active === 'records') && <section className="content-card"><div className="section-heading"><div><h3>Academic results</h3><p>Course grades are grouped by department, year and semester.</p></div><button className="light-btn" onClick={refresh}>Refresh</button></div>
      {filteredGrades.length ? <div className="table-wrap"><table><thead><tr><th>Course</th><th>Study year</th><th>Semester</th><th>Credits</th><th>Grade</th></tr></thead><tbody>{filteredGrades.map(g=><tr key={g.id}><td><strong>{g.course_code}</strong><small className="table-subtitle">{g.title}</small></td><td>Year {g.study_year}</td><td>Semester {g.semester}</td><td>{g.credit_hours}</td><td><span className="grade-pill">{g.grade}</span></td></tr>)}</tbody></table></div> : <Empty text="No grades are published for this academic period yet."/>}
    </section>}
    {(showOverview || active === 'courses') && <section className="content-card"><div className="section-heading"><div><h3>Department course catalogue</h3><p>{profile.department || 'All departments'} · credits, tutor hours and course tuition</p></div><span className="count-pill">{filteredCourses.length} courses</span></div>
      {filteredCourses.length ? <div className="course-grid">{filteredCourses.map(c=>{const currentTerm=Number(c.study_year)===Number(profile.study_year)&&Number(c.semester)===Number(profile.semester);return <article className="course-card" key={c.code}><div className="course-code">{c.code} · YEAR {c.study_year} / SEM {c.semester}</div><h4>{c.title}</h4><p>{c.credit_hours} credit hours · {c.tutor_hours} tutor hours/week</p><div className="course-fee">{money(c.tuition_fee_etb)} <small>course tuition</small></div><button className={registered.has(c.code)?'registered-btn':'primary-btn'} disabled={!currentTerm||registered.has(c.code)||busyCourse===c.code||c.seats<1} onClick={()=>register(c.code)}>{registered.has(c.code)?'Registered':busyCourse===c.code?'Registering…':!currentTerm?'Not current term':c.seats<1?'Full':'Register for course'}</button></article>})}</div> : <Empty text="No courses match the selected year and semester."/>}
    </section>}
    {active === 'profile' && <ProfilePanel token={token} profile={profile} notify={notify} onProfileUpdate={onProfileUpdate}/>}
    {(showOverview || active === 'payments') && <section className="content-card"><div className="section-heading"><div><h3>Tuition account</h3><p>Semester totals are calculated from the course tuition fees in your academic plan.</p></div></div>
      <div className="tuition-summary"><div><span>Total tuition for selected period</span><strong>{money(totalDue)}</strong></div><div><span>Paid amount</span><strong>{money(totalPaid)}</strong></div><div><span>Remaining balance</span><strong>{money(totalBalance)}</strong></div></div>
      {filteredPayments.length ? <div className="table-wrap"><table><thead><tr><th>Academic year</th><th>Study year</th><th>Semester</th><th>Total tuition</th><th>Paid</th><th>Balance</th><th>Status</th><th>Receipt</th></tr></thead><tbody>{filteredPayments.map((p,i)=><tr key={i}><td>{p.academic_year}</td><td>Year {p.study_year}</td><td>Semester {p.semester}</td><td>{money(p.total_due_etb)}</td><td>{money(p.paid_etb)}</td><td>{money(p.balance_etb)}</td><td><span className={p.status==='PAID'?'status-pill':'status-pill partial'}>{p.status}</span></td><td>{p.receipt_no}</td></tr>)}</tbody></table></div> : <Empty text="No tuition statements are available for this period."/>}
    </section>}
  </>;
}

function ProfilePanel({ token, profile, notify, onProfileUpdate }) {
  const [form, setForm] = useState({ full_name: profile.full_name || '', email: profile.email || '', age: String(profile.age || ''), phone_number: profile.phone_number || '', grandfather_name: profile.grandfather_name || '', address: profile.address || '', current_password: '', new_password: '' });
  const [busy, setBusy] = useState(false);
  const update = (event) => setForm(old => ({ ...old, [event.target.name]: event.target.value }));
  async function save(event) {
    event.preventDefault(); setBusy(true);
    try {
      const updated = await api('/profile', { method: 'PUT', token, body: form });
      onProfileUpdate(updated); setForm(old => ({ ...old, current_password: '', new_password: '' }));
      notify('Your personal profile was updated. Academic placement, grades and tuition remain protected.', 'success');
    } catch (error) { notify(error.message, 'error'); }
    finally { setBusy(false); }
  }
  return <section className="content-card"><div className="section-heading"><div><h3>Personal information</h3><p>Update your contact details and password. Academic records are read-only.</p></div></div>
    <div className="profile-academic-lock"><strong>Academic placement · Read only</strong><span>{profile.department} · Year {profile.study_year} · Semester {profile.semester}</span><small>Only authorised university administrators can change academic placement.</small></div>
    <form className="form-stack profile-form" onSubmit={save}>
      <label>Full name<input name="full_name" value={form.full_name} onChange={update} required minLength="3" maxLength="100" pattern="[A-Za-z][A-Za-z .'-]{2,99}" /></label>
      <div className="form-grid-two"><label>Email address<input name="email" type="email" value={form.email} onChange={update} required maxLength="120" /></label><label>Age<input name="age" type="number" min="16" max="100" value={form.age} onChange={update} required /></label></div>
      <div className="form-grid-two"><label>Phone number<input name="phone_number" type="tel" value={form.phone_number} onChange={update} required maxLength="18" /></label><label>Grandfather name<input name="grandfather_name" value={form.grandfather_name} onChange={update} required minLength="2" maxLength="40" pattern="[A-Za-z][A-Za-z .'-]{1,39}" /></label></div>
      <label>Address<input name="address" value={form.address} onChange={update} required minLength="4" maxLength="160" /></label>
      <div className="profile-password-heading"><h4>Change password (optional)</h4><p>Enter your current password only when you want to set a new one.</p></div>
      <label>Current password<input name="current_password" type="password" autoComplete="current-password" value={form.current_password} onChange={update} /></label>
      <label>New password<input name="new_password" type="password" autoComplete="new-password" minLength="12" value={form.new_password} onChange={update} placeholder="At least 12 characters, upper/lowercase and a number" /></label>
      <button className="primary-btn" disabled={busy}>{busy ? 'Saving…' : 'Save profile changes'}</button>
    </form>
  </section>;
}

function LecturerPanel({ token, notify }) {
  const [courses, setCourses] = useState([]);
  const [selected, setSelected] = useState('');
  const [records, setRecords] = useState([]);
  const [grades, setGrades] = useState({});
  const [loading, setLoading] = useState(false);
  useEffect(() => { api('/courses', { token }).then(setCourses).catch((e) => notify(e.message, 'error')); }, [token, notify]);
  async function load(code) {
    setSelected(code); setLoading(true);
    try { const rows = await api(`/lecturer/courses/${encodeURIComponent(code)}/grades`, { token }); setRecords(rows); }
    catch (e) { setRecords([]); notify(e.message, 'error'); }
    finally { setLoading(false); }
  }
  async function save(recordId) {
    try { await api('/grades/submit', { method: 'POST', token, body: { record_id: recordId, grade: grades[recordId] } }); notify(`Grade for record #${recordId} updated.`, 'success'); await load(selected); }
    catch (e) { notify(e.message, 'error'); }
  }
  return <section className="content-card"><div className="section-heading"><div><h3>Assigned course grades</h3><p>Select a course to view and update its grade records.</p></div></div>
    <label className="select-label">Course<select value={selected} onChange={(e) => load(e.target.value)}><option value="">Select a course</option>{courses.map((c) => <option value={c.code} key={c.code}>{c.code} — {c.title}</option>)}</select></label>
    {loading ? <Empty text="Loading grade records…"/> : records.length ? <div className="table-wrap"><table><thead><tr><th>Record</th><th>Student ID</th><th>Current grade</th><th>New grade</th><th>Action</th></tr></thead><tbody>{records.map((r) => <tr key={r.id}><td>#{r.id}</td><td>{r.student_id}</td><td>{r.grade}</td><td><select value={grades[r.id] || r.grade} onChange={(e) => setGrades((old) => ({ ...old, [r.id]: e.target.value }))}>{['A+','A','A-','B+','B','B-','C+','C','C-','D','F','NG'].map((g) => <option key={g}>{g}</option>)}</select></td><td><button className="small-btn" onClick={() => save(r.id)}>Save</button></td></tr>)}</tbody></table></div> : <Empty text={selected ? 'No grade records for this course.' : 'Choose one of your assigned courses.'}/>}
  </section>;
}

function AdminPanel({ token, active }) {
  const [students, setStudents] = useState([]);
  const [lecturers, setLecturers] = useState([]);
  const [logs, setLogs] = useState([]);
  const [error, setError] = useState('');
  useEffect(() => {
    Promise.all([api('/admin/students', { token }), api('/admin/lecturers', { token }), api('/admin/audit-logs', { token })])
      .then(([s, t, l]) => { setStudents(s.students || []); setLecturers(t.lecturers || []); setLogs(l); })
      .catch((e) => setError(e.message));
  }, [token]);
  return <>
    {error && <div className="inline-error">{error}</div>}
    {(active === 'overview' || active === 'students') && <section className="content-card"><div className="section-heading"><div><h3>Student accounts</h3><p>Administrative view of registered student accounts.</p></div><span className="count-pill">{students.length} students</span></div>
      {students.length ? Object.entries(students.reduce((groups, student) => {
        const key = `${student.department || 'Unassigned'}|${student.study_year}|${student.semester}`;
        (groups[key] ||= []).push(student); return groups;
      }, {})).sort(([a],[b]) => a.localeCompare(b)).map(([key, group]) => {
        const [department, year, semester] = key.split('|');
        return <div className="student-group" key={key}><div className="student-group-heading"><h4>{department}</h4><span>Year {year} · Semester {semester}</span><span className="count-pill">{group.length} students</span></div><div className="table-wrap"><table><thead><tr><th>Account ID</th><th>Username</th><th>Full name</th><th>Age</th><th>Phone</th><th>Grandfather name</th><th>Address</th><th>Email</th></tr></thead><tbody>{group.map((student) => <tr key={student.id}><td>{student.id}</td><td>{student.username}</td><td>{student.full_name}</td><td>{student.age}</td><td>{student.phone_number}</td><td>{student.grandfather_name}</td><td>{student.address}</td><td>{student.email || '—'}</td></tr>)}</tbody></table></div></div>;
      }) : <Empty text="No student accounts found."/>}
    </section>}
    {(active === 'overview' || active === 'lecturers') && <section className="content-card"><div className="section-heading"><div><h3>Lecturer accounts and course assignments</h3><p>Teaching staff grouped by department, with assigned courses and mandatory MFA status.</p></div><span className="count-pill">{lecturers.length} lecturers</span></div>
      {lecturers.length ? Object.entries(lecturers.reduce((groups, lecturer) => { const key=lecturer.department || 'Unassigned'; (groups[key] ||= []).push(lecturer); return groups; }, {})).sort(([a],[b])=>a.localeCompare(b)).map(([department, group]) => <div className="student-group" key={department}><div className="student-group-heading"><h4>{department}</h4><span className="count-pill">{group.length} lecturers</span></div><div className="table-wrap"><table><thead><tr><th>Lecturer</th><th>Username</th><th>Assigned courses</th><th>MFA</th></tr></thead><tbody>{group.map((lecturer) => <tr key={lecturer.id}><td>{lecturer.full_name}</td><td>{lecturer.username}</td><td>{lecturer.courses.length ? lecturer.courses.map(c=>`${c.code} ${c.title} (Y${c.study_year}/S${c.semester})`).join(' · ') : 'No course assigned'}</td><td><span className="grade-pill">{lecturer.mfa_enabled ? 'Enabled' : 'Enrollment required'}</span></td></tr>)}</tbody></table></div></div>) : <Empty text="No lecturer accounts found."/>}
    </section>}
    {(active === 'overview' || active === 'audit') && <section className="content-card"><div className="section-heading"><div><h3>Recent audit events</h3><p>Security and user activity history.</p></div></div>
      {logs.length ? <div className="table-wrap"><table><thead><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Outcome</th><th>IP</th></tr></thead><tbody>{logs.map((l) => <tr key={l.id}><td>{l.ts}</td><td>{l.username || 'Unknown'}</td><td>{l.action}</td><td>{l.outcome}</td><td>{l.ip || '—'}</td></tr>)}</tbody></table></div> : <Empty text="No audit events available."/>}
    </section>}
  </>;
}

function Empty({ text }) { return <div className="empty-state">{text}</div>; }

function Dashboard({ token, onLogout, setNotice }) {
  const [profile, setProfile] = useState(null);
  const [active, setActive] = useState('overview');
  const notify = useCallback((message, type = 'info') => setNotice({ message, type }), [setNotice]);
  useEffect(() => {
    api('/profile', { token }).then(setProfile).catch(() => onLogout(true));
  }, [token, onLogout]);
  useEffect(() => {
    let idleTimer;
    let lastPing = 0;
    let pingBusy = false;
    const ping = async () => {
      if (pingBusy || Date.now() - lastPing < 8000) return;
      pingBusy = true;
      try { await api('/auth/activity', { method: 'POST', token }); lastPing = Date.now(); }
      catch { onLogout(true); }
      finally { pingBusy = false; }
    };
    const resetIdle = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => onLogout(true), 30000);
      ping();
    };
    const events = ['pointerdown','pointermove','keydown','scroll','touchstart','click'];
    events.forEach((event) => window.addEventListener(event, resetIdle, { passive: true }));
    resetIdle();
    return () => { clearTimeout(idleTimer); events.forEach((event) => window.removeEventListener(event, resetIdle)); };
  }, [token, onLogout]);
  if (!profile) return <div className="loading-screen">Loading your secure portal…</div>;
  const roleLabel = profile.role === 'Admin' ? 'Administrator' : profile.role;
  const nav = profile.role === 'Student'
    ? [['overview','Overview'],['records','Academic records'],['courses','Course registration'],['payments','Tuition records'],['profile','My profile']]
    : profile.role === 'Lecturer'
      ? [['overview','Overview'],['teaching','Course grades']]
      : [['overview','Overview'],['students','Student accounts'],['lecturers','Lecturers & courses'],['audit','Audit logs']];
  return <div className="dashboard-shell">
    <aside className="sidebar"><Brand/><div className="side-caption">WORKSPACE</div><nav>{nav.map(([id, label]) => <button key={id} className={active === id ? 'nav-item active' : 'nav-item'} onClick={() => setActive(id)}><span className="nav-dot"/>{label}</button>)}</nav><div className="sidebar-bottom"><div className="avatar">{profile.full_name?.slice(0,1).toUpperCase()}</div><div className="user-mini"><strong>{profile.full_name}</strong><span>{roleLabel}</span></div><button className="logout-btn" onClick={() => onLogout(false)} title="Sign out">↗</button></div></aside>
    <main className="main-area"><header className="topbar"><div><span className="eyebrow">AKSUMORA UNIVERSITY · STUDENT PORTAL</span><h1>{nav.find((n) => n[0] === active)?.[1] || 'Dashboard'}</h1></div><div className="topbar-user"><span className="online-dot"/> Secure session · 30s idle timeout <span className="role-chip">{roleLabel}</span></div></header>
      <div className="page-content"><div className="greeting"><div><h2>Hello, {profile.full_name?.split(' ')[0]} 👋</h2><p>{profile.department ? `${profile.department} · Year ${profile.study_year} · Semester ${profile.semester}` : 'Your secure university workspace and account activity.'}</p></div><div className="date-chip">Aksumora account · #{profile.id}</div></div>
        {profile.role === 'Student' && <StudentPanel token={token} notify={notify} active={active} profile={profile} onProfileUpdate={setProfile}/> }
        {profile.role === 'Lecturer' && (active === 'overview' || active === 'teaching') && <LecturerPanel token={token} notify={notify}/> }
        {profile.role === 'Admin' && <AdminPanel token={token} active={active}/> }
        <footer className="page-footer">Aksumora University · Knowledge · Integrity · Excellence</footer>
      </div>
    </main>
  </div>;
}

export default function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem(TOKEN_KEY));
  const [notice, setNotice] = useState(null);
  const logout = useCallback(async (expired = false) => {
    const current = sessionStorage.getItem(TOKEN_KEY);
    if (current && !expired) { try { await api('/auth/logout', { method: 'POST', token: current }); } catch { /* clear local session even if API is unavailable */ } }
    sessionStorage.removeItem(TOKEN_KEY);
    setToken(null);
    if (expired) setNotice({ type: 'error', message: 'Your session expired or is no longer valid. Please sign in again.' });
    else setNotice({ type: 'success', message: 'You have signed out securely.' });
  }, []);
  function authenticated(value) { setToken(value); setNotice({ type: 'success', message: 'Signed in successfully.' }); }
  return <>
    <Notice notice={notice} onClose={() => setNotice(null)}/>
    {token ? <Dashboard token={token} onLogout={logout} setNotice={setNotice}/> : <AuthScreen onAuthenticated={authenticated} setNotice={setNotice}/>}
  </>;
}
