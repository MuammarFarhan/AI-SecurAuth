import os
import pymysql
from functools import wraps
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
from werkzeug.security import check_password_hash, generate_password_hash
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev_secret_key')

# ─── Inject current_user ke semua template ────────────────────────────────────
class _User:
    """Objek sederhana yang merepresentasikan user dari session."""
    def __init__(self, data):
        self.id              = data.get('user_id')
        self.username        = data.get('username', '')
        self.nama            = data.get('nama', '')
        self.role            = data.get('role', '')
        self.is_authenticated = bool(self.id)

@app.context_processor
def inject_current_user():
    return dict(current_user=_User(session))

# ─── Database Helper ──────────────────────────────────────────────────────────
def get_db():
    return pymysql.connect(
        host=os.getenv('DB_HOST', 'localhost'),
        user=os.getenv('DB_USER', 'root'),
        password=os.getenv('DB_PASSWORD', ''),
        database=os.getenv('DB_NAME', 'ai_securauth'),
        port=int(os.getenv('DB_PORT', 3306)),
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True
    )

def query(sql, params=None, fetchone=False, fetchall=False):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            # Jika tidak ada params, jangan lewatkan tuple kosong
            # karena PyMySQL akan mencoba substitusi % pada SQL
            if params:
                cur.execute(sql, params)
            else:
                cur.execute(sql)
            if fetchone:  return cur.fetchone()
            if fetchall:  return cur.fetchall()
            return cur.lastrowid
    finally:
        conn.close()

# ─── Auth Decorator ───────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            flash('Silakan login terlebih dahulu.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if session.get('role') not in roles:
                flash('Akses ditolak. Hak akses tidak mencukupi.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return wrapper
    return decorator

# ─── Helper ───────────────────────────────────────────────────────────────────
def log_audit(action, target_type=None, target_id=None, detail=None):
    try:
        query('''INSERT INTO audit_logs (user_id, action, target_type, target_id, detail, ip_address)
                 VALUES (%s, %s, %s, %s, %s, %s)''',
              (session.get('user_id'), action, target_type, target_id, detail, request.remote_addr))
    except Exception:
        pass

# ═══════════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = query('SELECT * FROM users WHERE username=%s AND is_active=1', (username,), fetchone=True)
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['nama'] = user['nama']
            session['role'] = user['role']
            query('UPDATE users SET last_login=%s WHERE id=%s', (datetime.now(), user['id']))
            log_audit('login', 'users', str(user['id']), f"Login berhasil: {username}")
            flash(f"Selamat datang, {user['nama']}!", 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Username atau password salah!', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    log_audit('logout', 'users', str(session.get('user_id')))
    session.clear()
    flash('Anda telah berhasil keluar.', 'info')
    return redirect(url_for('login'))

# ═══════════════════════════════════════════════════════════════════════════════
# [1] DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/')
@login_required
def dashboard():
    total_logins  = query('SELECT COUNT(*) AS c FROM login_logs', fetchone=True)['c']
    total_ato     = query('SELECT COUNT(*) AS c FROM login_logs WHERE is_account_takeover=1', fetchone=True)['c']
    total_blocked = query('SELECT COUNT(*) AS c FROM login_logs WHERE ai_decision="block"', fetchone=True)['c']
    total_mfa     = query('SELECT COUNT(*) AS c FROM login_logs WHERE ai_decision="challenge_mfa"', fetchone=True)['c']
    total_allow   = query('SELECT COUNT(*) AS c FROM login_logs WHERE ai_decision="allow"', fetchone=True)['c']
    total_attack_ip = query('SELECT COUNT(*) AS c FROM login_logs WHERE is_attack_ip=1', fetchone=True)['c']
    open_incidents  = query('SELECT COUNT(*) AS c FROM incidents WHERE status IN ("open","investigating")', fetchone=True)['c']

    # Distribusi keputusan AI
    decision_data = [total_allow, total_mfa, total_blocked]

    # Login per jam (12 jam terakhir)
    hourly = query('''
        SELECT DATE_FORMAT(timestamp, '%H:00') AS jam, COUNT(*) AS total
        FROM login_logs
        WHERE timestamp >= NOW() - INTERVAL 12 HOUR
        GROUP BY jam ORDER BY jam
    ''', fetchall=True)

    # Top 5 negara serangan
    top_threats = query('''
        SELECT country, COUNT(*) AS cnt FROM login_logs
        WHERE (is_account_takeover=1 OR ai_decision='block')
          AND country IS NOT NULL AND country != ''
        GROUP BY country ORDER BY cnt DESC LIMIT 5
    ''', fetchall=True)

    # Top ancaman / insiden terbaru
    recent_incidents = query('''
        SELECT i.id, i.title, i.severity, i.status, i.created_at,
               l.user_id_target AS username, l.ip_address, l.country,
               l.risk_score, l.ai_decision, l.timestamp
        FROM incidents i
        JOIN login_logs l ON l.id = i.log_id
        ORDER BY i.created_at DESC
        LIMIT 8
    ''', fetchall=True)

    # Data peta (geo)
    geo_data = query('''
        SELECT latitude, longitude, country, ai_decision, risk_score
        FROM login_logs WHERE latitude IS NOT NULL LIMIT 200
    ''', fetchall=True)

    return render_template('dashboard.html',
        total_logins=total_logins, total_ato=total_ato, total_blocked=total_blocked,
        total_mfa=total_mfa, total_allow=total_allow, total_attack_ip=total_attack_ip,
        open_incidents=open_incidents, decision_data=decision_data,
        hourly=hourly, top_threats=top_threats, recent_incidents=recent_incidents,
        geo_data=geo_data
    )

@app.route('/api/dashboard/stats')
@login_required
def api_dashboard_stats():
    total_logins   = query('SELECT COUNT(*) AS c FROM login_logs', fetchone=True)['c']
    total_ato      = query('SELECT COUNT(*) AS c FROM login_logs WHERE is_account_takeover=1', fetchone=True)['c']
    total_blocked  = query('SELECT COUNT(*) AS c FROM login_logs WHERE ai_decision="block"', fetchone=True)['c']
    total_mfa      = query('SELECT COUNT(*) AS c FROM login_logs WHERE ai_decision="challenge_mfa"', fetchone=True)['c']
    total_allow    = query('SELECT COUNT(*) AS c FROM login_logs WHERE ai_decision="allow"', fetchone=True)['c']
    open_incidents = query('SELECT COUNT(*) AS c FROM incidents WHERE status IN ("open","investigating")', fetchone=True)['c']
    return jsonify({
        'total_logins': total_logins,
        'total_ato': total_ato,
        'total_blocked': total_blocked,
        'total_mfa': total_mfa,
        'total_allow': total_allow,
        'open_incidents': open_incidents,
        'decision_data': [total_allow, total_mfa, total_blocked]
    })

# ═══════════════════════════════════════════════════════════════════════════════
# [2] LIVE LOGIN MONITOR
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/monitor')
@login_required
def monitor():
    page      = request.args.get('page', 1, type=int)
    per_page  = request.args.get('per_page', 25, type=int)
    risk      = request.args.get('risk', 'all')
    decision  = request.args.get('decision', 'all')
    search    = request.args.get('search', '').strip()

    conditions = []
    params = []
    if risk in ('low','medium','high'):
        conditions.append('risk_level = %s'); params.append(risk)
    if decision in ('allow','challenge_mfa','block'):
        conditions.append('ai_decision = %s'); params.append(decision)
    if search:
        conditions.append('(ip_address LIKE %s OR user_id_target LIKE %s OR country LIKE %s)')
        params.extend([f'%{search}%', f'%{search}%', f'%{search}%'])
    where = ('WHERE ' + ' AND '.join(conditions)) if conditions else ''

    total = query(f'SELECT COUNT(*) AS c FROM login_logs {where}', params, fetchone=True)['c']
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    offset = (page - 1) * per_page

    logs = query(f'''SELECT * FROM login_logs {where} ORDER BY timestamp DESC LIMIT %s OFFSET %s''',
                 params + [per_page, offset], fetchall=True)

    return render_template('monitor.html',
        logs=logs, page=page, per_page=per_page, total=total, total_pages=total_pages,
        risk=risk, decision=decision, search=search
    )

@app.route('/api/monitor/latest')
@login_required
def api_latest_logs():
    logs = query('''SELECT id, timestamp, user_id_target, ip_address, country, device_type,
                           rtt_ms, risk_score, risk_level, ai_decision, is_attack_ip, is_account_takeover
                    FROM login_logs ORDER BY timestamp DESC LIMIT 10''', fetchall=True)
    for log in logs:
        if log['timestamp']:
            log['timestamp'] = log['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
    return jsonify(logs)

@app.route('/api/monitor/export')
@login_required
def export_logs():
    import csv, io
    logs = query('SELECT * FROM login_logs ORDER BY timestamp DESC', fetchall=True)
    output = io.StringIO()
    if logs:
        writer = csv.DictWriter(output, fieldnames=logs[0].keys())
        writer.writeheader()
        for row in logs:
            writer.writerow({k: (v.strftime('%Y-%m-%d %H:%M:%S') if isinstance(v, datetime) else v) for k, v in row.items()})
    from flask import Response
    return Response(output.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': 'attachment; filename=login_logs_export.csv'})

# ═══════════════════════════════════════════════════════════════════════════════
# [3] AI RISK ASSESSMENT & SIMULATOR
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/simulator')
@login_required
def simulator():
    policy = query('SELECT * FROM policy_thresholds ORDER BY id DESC LIMIT 1', fetchone=True)
    return render_template('simulator.html', policy=policy)

@app.route('/api/simulate', methods=['POST'])
@login_required
def api_simulate():
    try:
        data = request.get_json()
        ip_address   = data.get('ip_address', '0.0.0.0')
        asn          = data.get('asn', '')
        country      = data.get('country', 'Unknown')
        device_type  = data.get('device_type', 'desktop')
        os_name      = data.get('os', 'Unknown')
        browser      = data.get('browser', 'Unknown')
        rtt_ms       = int(data.get('rtt_ms', 100))
        is_attack_ip = int(data.get('is_attack_ip', 0))
        model_choice = data.get('model', 'xgboost')

        # Simulasi Rule-Based + Feature Scoring
        score = 0.0
        feature_contributions = []

        # Rule: Attack IP langsung blokir
        if is_attack_ip:
            score += 50.0
            feature_contributions.append({"feature": "is_attack_ip", "contribution": 50.0,
                                           "note": "IP terdaftar sebagai penyerang (+50%)"})
        # Rule: RTT
        if rtt_ms > 3000:
            delta = 30.0
            score += delta
            feature_contributions.append({"feature": "rtt_ms", "contribution": delta,
                                           "note": f"RTT sangat tinggi: {rtt_ms}ms > 3000ms threshold (+{delta}%)"})
        elif rtt_ms > 1500:
            delta = 20.0
            score += delta
            feature_contributions.append({"feature": "rtt_ms", "contribution": delta,
                                           "note": f"RTT tinggi: {rtt_ms}ms > 1500ms (+{delta}%)"})
        elif rtt_ms > 150:
            delta = 10.0
            score += delta
            feature_contributions.append({"feature": "rtt_ms", "contribution": delta,
                                           "note": f"Latensi jaringan internasional: {rtt_ms}ms (+{delta}%)"})

        # Rule: Negara berisiko tinggi / Anomali Lintas Negara
        HIGH_RISK_COUNTRIES = ['Russia','Ukraine','North Korea','Iran','Belarus']
        if country in HIGH_RISK_COUNTRIES:
            delta = 25.0
            score += delta
            feature_contributions.append({"feature": "country_high_risk", "contribution": delta,
                                           "note": f"{country} masuk daftar negara berisiko tinggi siber (+{delta}%)"})
        elif country not in ['Indonesia', 'Unknown']:
            delta = 15.0
            score += delta
            feature_contributions.append({"feature": "cross_border_login", "contribution": delta,
                                           "note": f"Login anomali lintas negara ({country}) (+{delta}%)"})
        # Rule: Browser lawas
        if 'IE 11' in browser or 'IE11' in browser:
            delta = 10.0
            score += delta
            feature_contributions.append({"feature": "browser", "contribution": delta,
                                           "note": "Browser sangat lawas (IE11) — jarang digunakan user sah (+10%)"})
        # Rule: Reputasi IP / ASN (Blacklist & Whitelist)
        rep_hits = query('''
            SELECT type, entry_value, entry_type FROM ip_reputation
            WHERE entry_value=%s OR (%s != '' AND entry_value=%s)
        ''', (ip_address, asn, asn), fetchall=True)
        for rep in rep_hits:
            if rep['type'] == 'blacklist':
                delta = 40.0
                score += delta
                feature_contributions.append({"feature": "ip_reputation", "contribution": delta,
                                               "note": f"{rep['entry_value']} ada di Blacklist (+40%)"})
            elif rep['type'] == 'whitelist':
                delta = -25.0
                score += delta
                feature_contributions.append({"feature": "ip_reputation", "contribution": delta,
                                               "note": f"{rep['entry_value']} ada di Whitelist terpercaya (-25%)"})

        # Base score konsisten berdasarkan kombinasi telemetri
        import hashlib
        combo_hash = int(hashlib.md5(f"{ip_address}{asn}{country}".encode()).hexdigest()[:4], 16)
        base = (combo_hash % 25)  # 0-24
        score += base
        if base > 0:
            feature_contributions.append({"feature": "telemetry_baseline", "contribution": float(base),
                                           "note": f"Skor baseline dari kombinasi telemetri IP/ASN/Lokasi (+{base}%)"})

        score = max(0.0, min(score, 100.0))

        # Tentukan keputusan
        policy = query('SELECT * FROM policy_thresholds ORDER BY id DESC LIMIT 1', fetchone=True)
        mfa_t  = float(policy['mfa_threshold'])  if policy else 30.0
        blk_t  = float(policy['block_threshold']) if policy else 70.0

        if score >= blk_t:
            decision = 'block'
            risk_level = 'high'
        elif score >= mfa_t:
            decision = 'challenge_mfa'
            risk_level = 'medium'
        else:
            decision = 'allow'
            risk_level = 'low'

        # Simpan hasil simulasi ke login_logs agar tercatat di sistem
        target_user = session.get('username', 'user_simulasi')
        log_id = query('''
            INSERT INTO login_logs (
                timestamp, user_id_target, ip_address, asn, country, region, city,
                device_type, os, browser, rtt_ms, is_attack_ip, login_success,
                risk_score, risk_level, ai_decision, model_used, is_account_takeover
            ) VALUES (
                NOW(), %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s
            )
        ''', (
            target_user, ip_address, asn, country, country, country,
            device_type, os_name, browser, rtt_ms, is_attack_ip,
            1 if decision == 'allow' else 0,
            score, risk_level, decision, model_choice,
            1 if decision == 'block' else 0
        ))

        # Jika berisiko (Block / Challenge MFA), otomatis buat tiket di tabel incidents
        incident_id = None
        if decision == 'block':
            severity = 'critical' if score >= 85 else 'high'
            incident_id = query('''
                INSERT INTO incidents (
                    log_id, title, severity, status, description, behavioral_note
                ) VALUES (
                    %s, %s, %s, 'open', %s, %s
                )
            ''', (
                log_id,
                f"Deteksi ATO ({country}) - IP {ip_address}",
                severity,
                f"Upaya login berbahaya dideteksi oleh model {model_choice} dengan skor risiko {score:.1f}%. Keputusan AI: BLOKIR.",
                f"Telemetri: RTT={rtt_ms}ms, ASN={asn}, Device={device_type}, OS={os_name}, Browser={browser}, Attack IP={'Ya' if is_attack_ip else 'Tidak'}."
            ))
            if incident_id:
                query('''
                    INSERT INTO incident_actions (incident_id, action_type, note, executed_by)
                    VALUES (%s, 'add_note', %s, %s)
                ''', (
                    incident_id,
                    f"AI otomatis memblokir akses login dan menerbitkan tiket insiden #{incident_id}.",
                    session.get('user_id')
                ))
        elif decision == 'challenge_mfa':
            severity = 'medium'
            incident_id = query('''
                INSERT INTO incidents (
                    log_id, title, severity, status, description, behavioral_note
                ) VALUES (
                    %s, %s, %s, 'open', %s, %s
                )
            ''', (
                log_id,
                f"Anomali Login MFA ({country}) - IP {ip_address}",
                severity,
                f"Login mencurigakan dideteksi oleh model {model_choice} dengan skor risiko {score:.1f}%. Keputusan AI: CHALLENGE MFA.",
                f"Telemetri: RTT={rtt_ms}ms, ASN={asn}, Device={device_type}, OS={os_name}, Browser={browser}."
            ))
            if incident_id:
                query('''
                    INSERT INTO incident_actions (incident_id, action_type, note, executed_by)
                    VALUES (%s, 'add_note', %s, %s)
                ''', (
                    incident_id,
                    f"AI mewajibkan verifikasi MFA bertingkat pada insiden #{incident_id}.",
                    session.get('user_id')
                ))

        log_audit('simulate', 'simulator', str(incident_id) if incident_id else str(log_id),
                  f"Simulasi: IP={ip_address}, Skor={score:.1f}%, Keputusan={decision}" + (f", Insiden #{incident_id}" if incident_id else ""))

        return jsonify({
            'success': True,
            'score': round(score, 2),
            'risk_level': risk_level,
            'decision': decision,
            'model_used': model_choice,
            'incident_id': incident_id,
            'log_id': log_id,
            'contributions': feature_contributions
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

# ═══════════════════════════════════════════════════════════════════════════════
# [4] THREAT & INCIDENT INVESTIGATION
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/incidents')
@login_required
def incidents():
    status_filter = request.args.get('status', 'all')
    conditions = []
    params = []
    if status_filter != 'all':
        conditions.append('i.status = %s'); params.append(status_filter)
    where = ('WHERE ' + ' AND '.join(conditions)) if conditions else ''

    inc_list = query(f'''
        SELECT i.*, l.ip_address, l.country, l.risk_score, l.timestamp AS login_time,
               u.nama AS assignee_name
        FROM incidents i
        JOIN login_logs l ON l.id = i.log_id
        LEFT JOIN users u ON u.id = i.assigned_to
        {where} ORDER BY i.created_at DESC
    ''', params, fetchall=True)

    return render_template('incidents.html', incidents=inc_list, status_filter=status_filter)

@app.route('/incidents/<int:inc_id>')
@login_required
def incident_detail(inc_id):
    inc = query('''
        SELECT l.*, i.id AS id, i.log_id, i.title, i.severity, i.status AS status,
               i.assigned_to, i.description, i.behavioral_note,
               i.created_at AS created_at, i.updated_at, i.resolved_at,
               l.timestamp AS login_time, u.nama AS assignee_name
        FROM incidents i JOIN login_logs l ON l.id=i.log_id
        LEFT JOIN users u ON u.id=i.assigned_to
        WHERE i.id=%s
    ''', (inc_id,), fetchone=True)
    if not inc:
        flash('Insiden tidak ditemukan.', 'danger')
        return redirect(url_for('incidents'))

    actions = query('SELECT ia.*, u.nama FROM incident_actions ia LEFT JOIN users u ON u.id=ia.executed_by WHERE ia.incident_id=%s ORDER BY ia.executed_at DESC', (inc_id,), fetchall=True)
    analysts = query("SELECT id, nama FROM users WHERE role != 'auditor' AND is_active=1", fetchall=True)
    return render_template('incident_detail.html', inc=inc, actions=actions, analysts=analysts)

@app.route('/incidents/<int:inc_id>/action', methods=['POST'])
@login_required
def incident_action(inc_id):
    payload     = request.get_json(silent=True) or request.form
    action_type = payload.get('action_type')
    note        = payload.get('note', '')
    allowed     = ['revoke_session','force_reset_password','lock_account','unlock_account','add_note']
    if action_type not in allowed:
        return jsonify({'success': False, 'error': 'Invalid action'}), 400
    query('INSERT INTO incident_actions (incident_id, action_type, note, executed_by) VALUES (%s,%s,%s,%s)',
          (inc_id, action_type, note, session['user_id']))
    log_audit('incident_action', 'incidents', str(inc_id), f"Aksi: {action_type}")
    return jsonify({'success': True, 'message': f'Aksi "{action_type}" berhasil dijalankan.'})

@app.route('/incidents/<int:inc_id>/status', methods=['POST'])
@login_required
def update_incident_status(inc_id):
    payload    = request.get_json(silent=True) or request.form
    new_status = payload.get('status')
    if new_status == 'in_progress':
        new_status = 'investigating'
    if new_status not in ('open','investigating','resolved','false_positive'):
        return jsonify({'success': False, 'error': 'Status tidak valid'}), 400
    resolved_at = 'NOW()' if new_status == 'resolved' else 'NULL'
    query(f'UPDATE incidents SET status=%s, resolved_at={resolved_at} WHERE id=%s', (new_status, inc_id))
    query('INSERT INTO incident_actions (incident_id, action_type, note, executed_by) VALUES (%s,"status_change",%s,%s)',
          (inc_id, f'Status diubah ke: {new_status}', session['user_id']))
    log_audit('update_incident_status', 'incidents', str(inc_id), f"Status → {new_status}")
    return jsonify({'success': True, 'message': f'Status insiden diperbarui ke "{new_status}".'})

# ═══════════════════════════════════════════════════════════════════════════════
# [5] MODEL MANAGEMENT
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/models')
@login_required
def models():
    metrics = query('SELECT * FROM model_metrics ORDER BY is_active DESC, trained_at DESC', fetchall=True)
    return render_template('models.html', metrics=metrics)

@app.route('/api/models/switch', methods=['POST'])
@login_required
@role_required('security_engineer')
def switch_model():
    payload = request.get_json(silent=True) or request.form
    model_id = payload.get('model_id')
    model_name = (payload.get('model_name') or '').lower().replace(' ', '_')
    if model_id and not model_name:
        row = query('SELECT id, model_name FROM model_metrics WHERE id=%s', (model_id,), fetchone=True)
        if row:
            model_name = row['model_name'].lower().replace(' ', '_')
    if model_name not in ('xgboost', 'random_forest'):
        return jsonify({'success': False, 'error': 'Model tidak valid'}), 400
    db_model_label = 'XGBoost' if model_name == 'xgboost' else 'Random Forest'
    query('UPDATE policy_thresholds SET active_model=%s WHERE id=1', (model_name,))
    query('UPDATE model_metrics SET is_active=0')
    query('UPDATE model_metrics SET is_active=1 WHERE LOWER(REPLACE(model_name, " ", "_"))=%s', (model_name,))
    log_audit('switch_model', 'policy_thresholds', '1', f'Model aktif diubah ke: {db_model_label}')
    return jsonify({'success': True, 'message': f'Model aktif berhasil diubah ke {db_model_label}.'})

# ═══════════════════════════════════════════════════════════════════════════════
# [6] ADAPTIVE POLICY & RULE ENGINE
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/policy')
@login_required
def policy():
    thresholds = query('SELECT * FROM policy_thresholds ORDER BY id DESC LIMIT 1', fetchone=True)
    rules      = query('SELECT pr.*, u.nama FROM policy_rules pr LEFT JOIN users u ON u.id=pr.created_by ORDER BY pr.id DESC', fetchall=True)
    return render_template('policy.html', thresholds=thresholds, rules=rules)

@app.route('/api/policy/thresholds', methods=['POST'])
@login_required
@role_required('security_engineer')
def update_thresholds():
    payload = request.get_json(silent=True) or request.form
    mfa_t = float(payload.get('mfa_threshold', 30))
    blk_t = float(payload.get('block_threshold', 70))
    mode  = payload.get('operation_mode', 'active')
    if mfa_t >= blk_t:
        return jsonify({'success': False, 'error': 'MFA Threshold harus lebih kecil dari Block Threshold.'}), 400
    if mode not in ('passive', 'active'):
        return jsonify({'success': False, 'error': 'Mode operasi tidak valid.'}), 400
    query('UPDATE policy_thresholds SET mfa_threshold=%s, block_threshold=%s, operation_mode=%s, updated_by=%s WHERE id=1',
          (mfa_t, blk_t, mode, session['user_id']))
    log_audit('change_threshold', 'policy_thresholds', '1', f'MFA:{mfa_t}% Block:{blk_t}% Mode:{mode}')
    return jsonify({'success': True, 'message': 'Konfigurasi ambang batas berhasil disimpan.'})

@app.route('/api/policy/rules', methods=['POST'])
@login_required
@role_required('security_engineer')
def add_rule():
    r = request.get_json(silent=True) or request.form
    rule_name = (r.get('rule_name') or '').strip()
    if not rule_name or not r.get('condition_field') or not r.get('condition_op') or not r.get('condition_value') or not r.get('action'):
        return jsonify({'success': False, 'error': 'Semua field aturan wajib diisi.'}), 400
    query('''INSERT INTO policy_rules (rule_name, condition_field, condition_op, condition_value, action, score_delta, created_by)
             VALUES (%s,%s,%s,%s,%s,%s,%s)''',
          (rule_name, r.get('condition_field'), r.get('condition_op'),
           r.get('condition_value'), r.get('action'), r.get('score_delta') or None, session['user_id']))
    log_audit('add_rule', 'policy_rules', None, f"Aturan baru: {rule_name}")
    return jsonify({'success': True, 'message': 'Aturan keamanan berhasil ditambahkan.'})

@app.route('/api/policy/rules/<int:rule_id>/toggle', methods=['POST'])
@login_required
@role_required('security_engineer')
def toggle_rule(rule_id):
    rule = query('SELECT is_active FROM policy_rules WHERE id=%s', (rule_id,), fetchone=True)
    if not rule:
        return jsonify({'success': False, 'error': 'Aturan tidak ditemukan'})
    new_state = 0 if rule['is_active'] else 1
    query('UPDATE policy_rules SET is_active=%s WHERE id=%s', (new_state, rule_id))
    log_audit('toggle_rule', 'policy_rules', str(rule_id), f'Status → {"Aktif" if new_state else "Nonaktif"}')
    return jsonify({'success': True, 'is_active': new_state})

@app.route('/api/policy/rules/<int:rule_id>', methods=['DELETE'])
@login_required
@role_required('security_engineer')
def delete_rule(rule_id):
    query('DELETE FROM policy_rules WHERE id=%s', (rule_id,))
    log_audit('delete_rule', 'policy_rules', str(rule_id))
    return jsonify({'success': True, 'message': 'Aturan dihapus.'})

# ═══════════════════════════════════════════════════════════════════════════════
# [7] USER & DEVICE REPUTATION
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/reputation')
@login_required
def reputation():
    whitelist = query("SELECT * FROM ip_reputation WHERE type='whitelist' ORDER BY created_at DESC", fetchall=True)
    blacklist = query("SELECT * FROM ip_reputation WHERE type='blacklist' ORDER BY created_at DESC", fetchall=True)
    return render_template('reputation.html', whitelist=whitelist, blacklist=blacklist)

@app.route('/api/reputation', methods=['POST'])
@login_required
@role_required('security_engineer','soc_analyst')
def add_reputation():
    payload     = request.get_json(silent=True) or request.form
    rep_type    = payload.get('type') or payload.get('list_type')
    entry_value = (payload.get('entry_value') or '').strip()
    entry_type  = payload.get('entry_type', 'ip')
    reason      = (payload.get('reason') or '').strip()
    if not entry_value or rep_type not in ('whitelist', 'blacklist'):
        return jsonify({'success': False, 'error': 'Data tidak lengkap'}), 400
    try:
        query('INSERT INTO ip_reputation (type, entry_value, entry_type, reason, added_by) VALUES (%s,%s,%s,%s,%s)',
              (rep_type, entry_value, entry_type, reason, session['user_id']))
        log_audit(f'add_{rep_type}', 'ip_reputation', None, f'{rep_type}: {entry_value}')
        return jsonify({'success': True, 'message': f'Entri {rep_type} berhasil ditambahkan.'})
    except Exception:
        return jsonify({'success': False, 'error': 'Entri sudah ada atau terjadi kesalahan.'}), 400

@app.route('/api/reputation/<int:rep_id>', methods=['DELETE'])
@login_required
@role_required('security_engineer')
def delete_reputation(rep_id):
    query('DELETE FROM ip_reputation WHERE id=%s', (rep_id,))
    log_audit('delete_reputation', 'ip_reputation', str(rep_id))
    return jsonify({'success': True, 'message': 'Entri berhasil dihapus.'})

# ═══════════════════════════════════════════════════════════════════════════════
# [8] SETTINGS & AUDIT TRAIL
# ═══════════════════════════════════════════════════════════════════════════════
@app.route('/settings')
@login_required
@role_required('security_engineer')
def settings():
    users_list = query('SELECT * FROM users ORDER BY created_at DESC', fetchall=True)
    return render_template('settings.html', users_list=users_list)

@app.route('/api/settings/users', methods=['POST'])
@login_required
@role_required('security_engineer')
def add_user():
    payload   = request.get_json(silent=True) or request.form
    username  = (payload.get('username') or '').strip()
    nama      = (payload.get('nama') or '').strip()
    email     = (payload.get('email') or '').strip()
    role      = payload.get('role', 'auditor')
    password  = payload.get('password', '')
    if not all([username, nama, password]):
        return jsonify({'success': False, 'error': 'Username, nama, dan password wajib diisi.'}), 400
    if role not in ('security_engineer', 'soc_analyst', 'auditor'):
        return jsonify({'success': False, 'error': 'Role tidak valid.'}), 400
    hashed = generate_password_hash(password)
    try:
        query('INSERT INTO users (username, password, nama, role, email) VALUES (%s,%s,%s,%s,%s)',
              (username, hashed, nama, role, email or None))
        log_audit('add_user', 'users', None, f'User baru: {username} ({role})')
        return jsonify({'success': True, 'message': f'User "{username}" berhasil ditambahkan.'})
    except Exception:
        return jsonify({'success': False, 'error': 'Username atau email sudah digunakan.'}), 400

@app.route('/api/settings/users/<int:user_id>', methods=['POST'])
@login_required
@role_required('security_engineer')
def edit_user(user_id):
    payload   = request.get_json(silent=True) or request.form
    username  = (payload.get('username') or '').strip()
    nama      = (payload.get('nama') or '').strip()
    email     = (payload.get('email') or '').strip()
    role      = payload.get('role', 'auditor')
    password  = payload.get('password', '')
    if not all([username, nama]):
        return jsonify({'success': False, 'error': 'Username dan nama wajib diisi.'}), 400
    if role not in ('security_engineer', 'soc_analyst', 'auditor'):
        return jsonify({'success': False, 'error': 'Role tidak valid.'}), 400
    try:
        if password:
            hashed = generate_password_hash(password)
            query('UPDATE users SET username=%s, nama=%s, email=%s, role=%s, password=%s WHERE id=%s',
                  (username, nama, email or None, role, hashed, user_id))
        else:
            query('UPDATE users SET username=%s, nama=%s, email=%s, role=%s WHERE id=%s',
                  (username, nama, email or None, role, user_id))
        log_audit('edit_user', 'users', str(user_id), f'Update user: {username} ({role})')
        return jsonify({'success': True, 'message': f'Data user "{username}" berhasil diperbarui.'})
    except Exception:
        return jsonify({'success': False, 'error': 'Gagal memperbarui user (username mungkin sudah dipakai).'}), 400

@app.route('/api/settings/users/<int:user_id>/toggle', methods=['POST'])
@login_required
@role_required('security_engineer')
def toggle_user(user_id):
    if user_id == session.get('user_id'):
        return jsonify({'success': False, 'error': 'Tidak bisa menonaktifkan akun sendiri.'}), 400
    user = query('SELECT is_active FROM users WHERE id=%s', (user_id,), fetchone=True)
    if not user:
        return jsonify({'success': False, 'error': 'User tidak ditemukan.'}), 404
    new_state = 0 if user['is_active'] else 1
    query('UPDATE users SET is_active=%s WHERE id=%s', (new_state, user_id))
    log_audit('toggle_user', 'users', str(user_id), f'Status → {"Aktif" if new_state else "Nonaktif"}')
    return jsonify({'success': True, 'is_active': new_state, 'message': f'User berhasil {"diaktifkan" if new_state else "dinonaktifkan"}.'})

@app.route('/audit')
@login_required
def audit():
    logs = query('''SELECT al.*, u.username, u.nama FROM audit_logs al
                    LEFT JOIN users u ON u.id=al.user_id
                    ORDER BY al.created_at DESC LIMIT 200''', fetchall=True)
    return render_template('audit.html', logs=logs)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001)

