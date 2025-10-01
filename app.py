from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_from_directory
from flask_wtf.csrf import CSRFProtect
from wtforms import Form, StringField, PasswordField, validators
import os
from datetime import datetime
from enum import Enum

app = Flask(__name__, static_folder='static', template_folder='templates')

app.config['SECRET_KEY'] = os.urandom(24)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_BINDS'] = {
    'attacklog': 'sqlite:///attack_logs.db'
}
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_SECRET_KEY'] = os.urandom(24)
app.config['HONEYPOT_PORT'] = 5000  # Must match C++ config

db = SQLAlchemy(app)
csrf = CSRFProtect(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(80), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class AttackType(Enum):
    PORT_SCAN = 0
    SQL_INJECTION = 1
    DDOS = 2  # Added to match C++
    UNKNOWN = 3

class AttackLog(db.Model):
    __bind_key__ = 'attacklog'
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), nullable=False)
    type = db.Column(db.Integer, nullable=False)  # Changed to Integer to match C++ enum
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text)

with app.app_context():
    db.create_all()

class RegistrationForm(Form):
    username = StringField('Username', [
        validators.Length(min=4, max=25),
        validators.DataRequired()
    ])
    password = PasswordField('Password', [
        validators.DataRequired(),
        validators.EqualTo('confirm', message='Passwords must match')
    ])
    confirm = PasswordField('Repeat Password')
@app.route('/static/<path:filename>')
def static_files(filename):
    return send_from_directory(app.static_folder, filename)
@app.route('/')
def home():
    form = RegistrationForm()
    error = session.pop('error', None)
    return render_template('Index.html', form=form, error=error)

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username'].strip()
    password = request.form['password'].strip()

    user = User.query.filter_by(username=username).first()

    if user and user.password == password:
        session['user_id'] = user.id
        session['username'] = user.username
        return redirect(url_for('dashboard'))
    
    session['error'] = 'Invalid username or password.'
    return redirect(url_for('home'))

@app.route('/register', methods=['POST'])
@csrf.exempt 
def register():
    username = request.form['username'].strip()
    password = request.form['password'].strip()
    confirm = request.form['confirm'].strip()

    if password != confirm:
        session['error'] = 'Passwords do not match.'
        return redirect(url_for('home'))

    existing_user = User.query.filter_by(username=username).first()
    if existing_user:
        session['error'] = 'Username already exists.'
        return redirect(url_for('home'))

    new_user = User(username=username, password=password)
    db.session.add(new_user)
    db.session.commit()

    return redirect(url_for('home'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('home'))
    
    logs = AttackLog.query.order_by(AttackLog.timestamp.desc()).limit(50).all()
    return render_template('dashboard.html', 
                         username=session['username'],
                         logs=logs)

# ... [previous imports remain the same]

@app.route('/api/logs', methods=['POST'])
@csrf.exempt
def api_logs():
    if not request.is_json:
        app.logger.error('API/logs: Request must be JSON')
        return jsonify({'error': 'Request must be JSON'}), 400
    
    data = request.get_json()
    app.logger.debug(f'Received log data: {data}')
    
    # Add input validation
    required_fields = ['ip', 'type', 'details', 'timestamp']
    if not all(field in data for field in required_fields):
        app.logger.error('API/logs: Missing required fields')
        return jsonify({'error': 'Missing required fields'}), 400
    
    try:
        # Ensure type is valid
        attack_type = int(data['type'])
        if attack_type not in [t.value for t in AttackType]:
            app.logger.error(f'API/logs: Invalid attack type: {attack_type}')
            return jsonify({'error': 'Invalid attack type'}), 400
            
        log = AttackLog(
            ip=data['ip'],
            type=attack_type,
            details=data['details'][:500],  # Limit length
            timestamp=datetime.fromtimestamp(data['timestamp'])
        )
        
        db.session.add(log)
        db.session.commit()
        app.logger.info(f'Logged attack from {data["ip"]}, type {attack_type}')
        return jsonify({'status': 'success'}), 201
        
    except Exception as e:
        app.logger.error(f"Error logging attack: {str(e)}", exc_info=True)
        db.session.rollback()
        return jsonify({'error': 'Internal server error'}), 500

# Add a new endpoint to verify logs are being stored
@app.route('/api/logs/count')
def api_logs_count():
    count = AttackLog.query.count()
    return jsonify({'count': count})

# ... [rest of the code remains the same]
@app.route('/api/logs/count-by-type')
def api_logs_count_by_type():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    counts = {
        'port_scan': AttackLog.query.filter_by(type=0).count(),
        'sql_injection': AttackLog.query.filter_by(type=1).count(),
        'ddos': AttackLog.query.filter_by(type=2).count(),
        'unknown': AttackLog.query.filter_by(type=3).count()
    }
    return jsonify(counts)
@app.route('/api/logs/recent-ips')
def recent_ips():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # Get unique IPs with their latest timestamp
    ips = db.session.query(
        AttackLog.ip,
        db.func.max(AttackLog.timestamp).label('timestamp')
    ).group_by(AttackLog.ip).order_by(db.desc('timestamp')).limit(20).all()
    
    return jsonify({
        'ips': [{
            'ip': ip,
            'timestamp': int(timestamp.timestamp())
        } for ip, timestamp in ips]
    })
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(port=5001, debug=True)  # Different port than honeypot