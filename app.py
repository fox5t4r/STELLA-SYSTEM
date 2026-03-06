#!/usr/bin/env python3
import os
import re
import sqlite3
import hashlib
import secrets
import threading
import time
import random
import queue
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, jsonify

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DATABASE = 'feedback.db'
FLAG = os.environ.get('FLAG', '')
ADMIN_PASSWORD = secrets.token_hex(16)

# Queue for reported feedbacks (bot will process these)
report_queue = queue.Queue()

# Database Functions

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    """Initialize database with schema"""
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS feedbacks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')

    # Create admin account if not exists
    admin_hash = hashlib.sha256(ADMIN_PASSWORD.encode()).hexdigest()
    try:
        cursor.execute(
            'INSERT INTO users (username, password, is_admin) VALUES (?, ?, 1)',
            ('admin', admin_hash)
        )
        print(f"[*] Admin account created (password: {ADMIN_PASSWORD})")
    except sqlite3.IntegrityError:
        pass  # Admin already exists

    conn.commit()
    conn.close()

def cleanup_old_feedbacks():
    """Delete feedbacks older than 1 hour"""
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('''
        DELETE FROM feedbacks
        WHERE created_at < datetime('now', '-1 hour')
    ''')
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    if deleted > 0:
        print(f"[*] Cleaned up {deleted} old feedbacks")

# XSS Sanitization (Intentionally Vulnerable)

def sanitize_content(text):
    """
    Intentionally incomplete XSS filter
    - Blocks: script, iframe, frame, object, embed, svg, base, link, meta
    - Blocks: javascript:, data:, vbscript:
    - Blocks: most event handlers
    - ALLOWS: img tag + onerror event (intentional vulnerability)
    """

    # Remove dangerous tags with content
    dangerous_tags = r'<\s*(script|iframe|frame|object|embed|svg|base|link|meta)[^>]*>.*?</\s*\1\s*>'
    text = re.sub(dangerous_tags, '', text, flags=re.IGNORECASE | re.DOTALL)

    # Remove self-closing dangerous tags
    dangerous_self_closing = r'<\s*(script|iframe|frame|object|embed|svg|base|link|meta)[^>]*/?\s*>'
    text = re.sub(dangerous_self_closing, '', text, flags=re.IGNORECASE)

    # Remove dangerous protocols
    text = re.sub(r'(javascript|data|vbscript)\s*:', '', text, flags=re.IGNORECASE)

    # Block most event handlers (onerror is NOT in this list!)
    blocked_events = [
        'onload', 'onclick', 'ondblclick', 'onmouseover', 'onmouseout',
        'onmousedown', 'onmouseup', 'onmousemove', 'onfocus', 'onblur',
        'onsubmit', 'onreset', 'onkeydown', 'onkeyup', 'onkeypress',
        'onchange', 'oninput', 'onselect', 'oncopy', 'onpaste', 'oncut',
        'ondrag', 'ondrop', 'onscroll', 'onresize', 'onanimationend',
        'ontransitionend', 'onwheel', 'oncontextmenu'
    ]

    for event in blocked_events:
        text = re.sub(rf'\b{event}\s*=', f'{event[0]}_{event[1:]}=', text, flags=re.IGNORECASE)

    return text

# Authentication Decorators

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        if not session.get('is_admin'):
            flash('Admin access required.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# Routes

@app.route('/')
def index():
    # Random cleanup (10% chance)
    if random.random() < 0.1:
        cleanup_old_feedbacks()
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Username and password are required.', 'danger')
            return render_template('register.html')

        if len(username) < 3 or len(username) > 20:
            flash('Username must be 3-20 characters.', 'danger')
            return render_template('register.html')

        if len(password) < 4:
            flash('Password must be at least 4 characters.', 'danger')
            return render_template('register.html')

        password_hash = hashlib.sha256(password.encode()).hexdigest()

        db = get_db()
        try:
            db.execute(
                'INSERT INTO users (username, password) VALUES (?, ?)',
                (username, password_hash)
            )
            db.commit()
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username already exists.', 'danger')

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        password_hash = hashlib.sha256(password.encode()).hexdigest()

        db = get_db()
        user = db.execute(
            'SELECT * FROM users WHERE username = ? AND password = ?',
            (username, password_hash)
        ).fetchone()

        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = bool(user['is_admin'])
            flash(f'Welcome, {username}!', 'success')
            return redirect(url_for('index'))
        else:
            flash('Invalid credentials.', 'danger')

    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('index'))

@app.route('/feedback', methods=['GET', 'POST'])
@login_required
def feedback():
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        content = request.form.get('content', '').strip()

        if not title or not content:
            flash('Title and content are required.', 'danger')
            return render_template('feedback_form.html')

        if len(title) > 100:
            flash('Title must be under 100 characters.', 'danger')
            return render_template('feedback_form.html')

        if len(content) > 5000:
            flash('Content must be under 5000 characters.', 'danger')
            return render_template('feedback_form.html')

        # Apply sanitization to content (intentionally vulnerable)
        print(f"[PAYLOAD] user={session['username']} ip={request.remote_addr} title={title!r} content={content!r}")
        sanitized_content = sanitize_content(content)

        db = get_db()
        cursor = db.execute(
            'INSERT INTO feedbacks (user_id, title, content) VALUES (?, ?, ?)',
            (session['user_id'], title, sanitized_content)
        )
        db.commit()

        flash('Feedback submitted successfully! Use "Report to Admin" to have it reviewed.', 'success')
        return redirect(url_for('my_feedbacks'))

    return render_template('feedback_form.html')

@app.route('/my-feedbacks')
@login_required
def my_feedbacks():
    db = get_db()
    feedbacks = db.execute('''
        SELECT * FROM feedbacks
        WHERE user_id = ?
        ORDER BY created_at DESC
    ''', (session['user_id'],)).fetchall()

    return render_template('my_feedbacks.html', feedbacks=feedbacks)

@app.route('/feedback/<int:feedback_id>/report', methods=['POST'])
@login_required
def report_feedback(feedback_id):
    """Report a feedback to admin for review"""
    db = get_db()

    # Verify the feedback belongs to the current user
    fb = db.execute(
        'SELECT * FROM feedbacks WHERE id = ? AND user_id = ?',
        (feedback_id, session['user_id'])
    ).fetchone()

    if not fb:
        flash('Feedback not found or access denied.', 'danger')
        return redirect(url_for('my_feedbacks'))

    # Add to report queue for bot to process
    report_queue.put(feedback_id)

    flash('Feedback reported! An admin will review it shortly.', 'success')
    return redirect(url_for('my_feedbacks'))

@app.route('/admin/feedbacks')
@admin_required
def admin_feedbacks():
    """Admin panel page"""
    return render_template('admin_feedbacks.html')

@app.route('/admin/feedback/<int:feedback_id>')
@admin_required
def admin_view_feedback(feedback_id):
    """Admin view for individual feedback (XSS vulnerable)"""
    db = get_db()
    fb = db.execute('''
        SELECT f.*, u.username
        FROM feedbacks f
        JOIN users u ON f.user_id = u.id
        WHERE f.id = ?
    ''', (feedback_id,)).fetchone()

    if not fb:
        flash('Feedback not found.', 'danger')
        return redirect(url_for('index'))

    return render_template('admin_feedback_detail.html', feedback=fb)

@app.route('/admin/flag')
@admin_required
def admin_flag():
    return FLAG

# Admin Bot

def admin_bot():
    """Bot that processes reported feedbacks by logging in as admin"""
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By

    print("[*] Admin bot started - waiting for reports...")

    while True:
        try:
            # Wait for a report (timeout every 5 seconds to stay responsive)
            try:
                feedback_id = report_queue.get(timeout=5)
            except queue.Empty:
                continue

            print(f"[*] Processing report for feedback #{feedback_id}")

            driver = None
            try:
                chrome_options = Options()
                chrome_options.binary_location = '/usr/bin/chromium'
                chrome_options.add_argument('--headless')
                chrome_options.add_argument('--no-sandbox')
                chrome_options.add_argument('--disable-dev-shm-usage')
                chrome_options.add_argument('--disable-gpu')

                service = Service(executable_path='/usr/bin/chromedriver')
                driver = webdriver.Chrome(service=service, options=chrome_options)
                driver.set_page_load_timeout(10)

                # Login as admin
                driver.get("http://127.0.0.1:5500/login")
                driver.find_element(By.NAME, "username").send_keys("admin")
                driver.find_element(By.NAME, "password").send_keys(ADMIN_PASSWORD)
                driver.find_element(By.CSS_SELECTOR, "button[type='submit']").click()

                time.sleep(1)  # Wait for login to complete

                # Visit specific feedback page (XSS will execute here)
                driver.get(f"http://127.0.0.1:5500/admin/feedback/{feedback_id}")
                print(f"[*] Admin bot visited /admin/feedback/{feedback_id}")

                # Wait for any XSS to execute
                time.sleep(3)

            except Exception as e:
                print(f"[!] Bot error processing feedback #{feedback_id}: {e}")
            finally:
                if driver:
                    try:
                        driver.quit()
                    except:
                        pass

        except Exception as e:
            print(f"[!] Bot thread error: {e}")
            time.sleep(1)

# Main

if __name__ == '__main__':
    # Initialize database
    init_db()

    # Start admin bot in background thread
    bot_thread = threading.Thread(target=admin_bot, daemon=True)
    bot_thread.start()

    # Run Flask app
    app.run(host='0.0.0.0', port=5500, debug=False, threaded=True)
