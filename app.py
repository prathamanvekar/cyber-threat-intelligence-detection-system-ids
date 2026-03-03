"""
Cyber Threat Intelligence Detection System
Main Flask Application
"""

import os
import json
import threading
import uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, jsonify, Response,
    send_file, redirect, url_for, flash, session
)
from flask_socketio import SocketIO, emit
from werkzeug.utils import secure_filename

# Import configuration
from config import get_config

# Import database
from database.db import (
    init_db, get_attacks, get_attack_stats, get_blocked_ips,
    get_whitelist, add_to_whitelist, remove_from_whitelist,
    get_dashboard_stats, get_file_scans, get_reports,
    mark_false_positive, log_attack
)

# Import modules
from modules.classifier import get_classifier
from modules.packet_capture import PacketCapture
from modules.feature_extractor import FeatureExtractor
from modules.ip_blocker import get_blocker
from modules.email_alerts import get_alerter
from modules.chatbot import get_chatbot
from modules.file_scanner import get_scanner
from modules.report_generator import get_report_generator
from modules.ip_reputation import get_ip_checker

# Initialize Flask app
app = Flask(__name__)
config = get_config()
app.config.from_object(config)

# Initialize SocketIO for real-time updates
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Initialize database
init_db()

# Global variables
packet_capture = None
classifier = None
feature_extractor = None
is_monitoring = False

# Alert queue for real-time updates
alerts_queue = []
MAX_ALERTS = 100


# ============================================================
# INITIALIZATION
# ============================================================

def initialize_components():
    """Initialize ML models and components"""
    global classifier, feature_extractor

    print("\n" + "=" * 60)
    print("INITIALIZING CYBER THREAT IDS")
    print("=" * 60)

    try:
        # Load ML classifier
        print("\nLoading ML models...")
        classifier = get_classifier()
        print("✓ Classifier loaded successfully")

        # Initialize feature extractor
        feature_extractor = FeatureExtractor()
        print("✓ Feature extractor initialized")

        # Initialize other components
        get_blocker()
        print("✓ IP Blocker initialized")

        get_scanner()
        print("✓ File Scanner initialized")

        get_report_generator()
        print("✓ Report Generator initialized")

        print("\n" + "=" * 60)
        print("SYSTEM READY")
        print("=" * 60 + "\n")

        return True

    except Exception as e:
        print(f"\n✗ Error initializing components: {e}")
        return False


# ============================================================
# PACKET PROCESSING CALLBACK
# ============================================================

def process_packet_callback(features, packet_info):
    """Callback function when a packet is captured"""
    global alerts_queue

    try:
        # Classify the traffic
        result = classifier.predict(features)

        # Get packet details
        source_ip = packet_info.get('src_ip', 'Unknown')
        dest_ip = packet_info.get('dst_ip', 'Unknown')

        # Check if IP is already blocked
        blocker = get_blocker()
        if blocker.is_blocked(source_ip):
            return  # Skip blocked IPs

        # If it's an attack
        if result['is_attack']:
            attack_category = result['predicted_class']
            confidence = result['confidence']

            # Create alert
            alert = {
                'id': str(uuid.uuid4())[:8],
                'timestamp': datetime.now().isoformat(),
                'source_ip': source_ip,
                'destination_ip': dest_ip,
                'attack_category': attack_category,
                'confidence': confidence,
                'top_features': result['top_features'],
                'is_anomaly': result['is_anomaly'],
                'protocol': packet_info.get('protocol', 'unknown'),
                'service': packet_info.get('service', 'unknown'),
                'is_blocked': False
            }

            # Log to database
            attack_id = log_attack(
                source_ip=source_ip,
                attack_category=attack_category,
                confidence=confidence,
                features=features,
                top_features=result['top_features'],
                destination_ip=dest_ip,
                source_port=packet_info.get('src_port'),
                destination_port=packet_info.get('dst_port'),
                protocol=packet_info.get('protocol'),
                attack_type=attack_category
            )

            # Check for auto-blocking
            if blocker.should_auto_block(attack_category, confidence):
                success, message = blocker.block(
                    ip_address=source_ip,
                    reason=f"{attack_category} attack detected",
                    attack_type=attack_category,
                    confidence=confidence,
                    blocked_by='auto'
                )

                if success:
                    alert['is_blocked'] = True
                    alert['block_message'] = message

                    # Send email alert
                    alerter = get_alerter()
                    alerter.send_alert({
                        'source_ip': source_ip,
                        'destination_ip': dest_ip,
                        'attack_category': attack_category,
                        'confidence': confidence,
                        'top_features': result['top_features'],
                        'timestamp': alert['timestamp'],
                        'action': f"IP Blocked - {message}"
                    })

            # Add to alerts queue
            alerts_queue.insert(0, alert)
            if len(alerts_queue) > MAX_ALERTS:
                alerts_queue = alerts_queue[:MAX_ALERTS]

            # Emit real-time alert via SocketIO
            socketio.emit('new_alert', alert)

    except Exception as e:
        print(f"Error processing packet: {e}")


# ============================================================
# ROUTES - DASHBOARD PAGES
# ============================================================

@app.route('/')
def index():
    """Main dashboard - Network IDS"""
    return render_template('dashboard_ids.html')


@app.route('/dashboard/ids')
def dashboard_ids():
    """Network Intrusion Detection Dashboard"""
    return render_template('dashboard_ids.html')


@app.route('/dashboard/scanner')
def dashboard_scanner():
    """File Scanner Dashboard"""
    return render_template('dashboard_scanner.html')


@app.route('/dashboard/chatbot')
def dashboard_chatbot():
    """Security Chatbot Dashboard"""
    # Generate session ID if not exists
    if 'chat_session' not in session:
        session['chat_session'] = str(uuid.uuid4())
    return render_template('dashboard_chatbot.html')


@app.route('/dashboard/reports')
def dashboard_reports():
    """Report Generator Dashboard"""
    reports = get_reports(limit=20)
    return render_template('dashboard_reports.html', reports=reports)


@app.route('/dashboard/ip-reputation')
def dashboard_ip_reputation():
    """IP Reputation Dashboard"""
    return render_template('dashboard_ip_reputation.html')


# ============================================================
# API ROUTES - PACKET CAPTURE
# ============================================================

@app.route('/api/capture/start', methods=['POST'])
def start_capture():
    """Start packet capture"""
    global packet_capture, is_monitoring

    if is_monitoring:
        return jsonify({'success': False, 'message': 'Capture already running'})

    try:
        # Initialize packet capture with callback
        packet_capture = PacketCapture(callback=process_packet_callback)

        # Get interface from request or use default
        data = request.get_json(silent=True) or {}
        interface = data.get('interface', config.NETWORK_INTERFACE)

        success, message = packet_capture.start(interface=interface)

        if success:
            is_monitoring = True
            return jsonify({'success': True, 'message': message})
        else:
            return jsonify({'success': False, 'message': message})

    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})


@app.route('/api/capture/stop', methods=['POST'])
def stop_capture():
    """Stop packet capture"""
    global packet_capture, is_monitoring

    if not is_monitoring:
        return jsonify({'success': False, 'message': 'Capture not running'})

    try:
        if packet_capture:
            packet_capture.stop()

        is_monitoring = False
        return jsonify({'success': True, 'message': 'Capture stopped'})

    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})


@app.route('/api/capture/status')
def capture_status():
    """Get capture status"""
    global packet_capture, is_monitoring

    stats = {}
    if packet_capture and is_monitoring:
        stats = packet_capture.get_stats()

    return jsonify({
        'is_monitoring': is_monitoring,
        'stats': stats
    })


# ============================================================
# API ROUTES - ALERTS & STATISTICS
# ============================================================

@app.route('/api/alerts')
def get_alerts():
    """Get recent alerts"""
    limit = request.args.get('limit', 50, type=int)
    return jsonify({
        'alerts': alerts_queue[:limit],
        'total': len(alerts_queue)
    })


@app.route('/api/alerts/clear', methods=['POST'])
def clear_alerts():
    """Clear alerts queue"""
    global alerts_queue
    alerts_queue = []
    return jsonify({'success': True, 'message': 'Alerts cleared'})


@app.route('/api/stats')
def get_stats():
    """Get dashboard statistics"""
    hours = request.args.get('hours', 24, type=int)
    stats = get_attack_stats(hours=hours)
    dashboard_stats = get_dashboard_stats()

    return jsonify({
        'attack_stats': stats,
        'dashboard_stats': dashboard_stats,
        'is_monitoring': is_monitoring
    })


@app.route('/api/attacks')
def get_attacks_api():
    """Get attack logs"""
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)
    category = request.args.get('category')
    source_ip = request.args.get('source_ip')

    attacks = get_attacks(
        limit=limit,
        offset=offset,
        attack_category=category,
        source_ip=source_ip
    )

    return jsonify({'attacks': attacks})


@app.route('/api/attacks/<int:attack_id>/false-positive', methods=['POST'])
def mark_attack_false_positive(attack_id):
    """Mark attack as false positive"""
    try:
        mark_false_positive(attack_id)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================================
# API ROUTES - IP BLOCKING
# ============================================================

@app.route('/api/block-ip', methods=['POST'])
def block_ip():
    """Block an IP address"""
    data = request.get_json(silent=True)

    if not data or not data.get('ip_address'):
        return jsonify({'success': False, 'message': 'IP address required'})

    blocker = get_blocker()

    success, message = blocker.block(
        ip_address=data['ip_address'],
        reason=data.get('reason', 'Manual block'),
        attack_type=data.get('attack_type'),
        confidence=data.get('confidence'),
        blocked_by='admin',
        duration_minutes=data.get('duration_minutes', 60),
        permanent=data.get('permanent', False)
    )

    return jsonify({'success': success, 'message': message})


@app.route('/api/unblock-ip', methods=['POST'])
def unblock_ip():
    """Unblock an IP address"""
    data = request.get_json(silent=True)

    if not data or not data.get('ip_address'):
        return jsonify({'success': False, 'message': 'IP address required'})

    blocker = get_blocker()
    success, message = blocker.unblock(data['ip_address'])

    return jsonify({'success': success, 'message': message})


@app.route('/api/blocked-ips')
def get_blocked_ips_api():
    """Get list of blocked IPs"""
    blocked = get_blocked_ips(status='active')
    return jsonify({'blocked_ips': blocked})


@app.route('/api/whitelist')
def get_whitelist_api():
    """Get whitelist"""
    whitelist = get_whitelist()
    return jsonify({'whitelist': whitelist})


@app.route('/api/whitelist/add', methods=['POST'])
def add_whitelist():
    """Add IP to whitelist"""
    data = request.get_json(silent=True)

    if not data or not data.get('ip_address'):
        return jsonify({'success': False, 'message': 'IP address required'})

    success, error = add_to_whitelist(
        ip_address=data['ip_address'],
        reason=data.get('reason', 'Admin added'),
        added_by='admin'
    )

    if success:
        return jsonify({'success': True, 'message': 'IP added to whitelist'})
    else:
        return jsonify({'success': False, 'message': error})


@app.route('/api/whitelist/remove', methods=['POST'])
def remove_whitelist():
    """Remove IP from whitelist"""
    data = request.get_json(silent=True)

    if not data or not data.get('ip_address'):
        return jsonify({'success': False, 'message': 'IP address required'})

    remove_from_whitelist(data['ip_address'])
    return jsonify({'success': True, 'message': 'IP removed from whitelist'})


# ============================================================
# API ROUTES - FILE SCANNER
# ============================================================

@app.route('/api/scan/file', methods=['POST'])
def scan_file():
    """Scan uploaded file"""
    if 'file' not in request.files:
        return jsonify({'success': False, 'error': 'No file provided'})

    file = request.files['file']

    if file.filename == '':
        return jsonify({'success': False, 'error': 'No file selected'})

    try:
        # Save file temporarily
        filename = secure_filename(file.filename)
        upload_dir = config.UPLOAD_FOLDER

        if not os.path.exists(upload_dir):
            os.makedirs(upload_dir)

        filepath = os.path.join(upload_dir, filename)
        file.save(filepath)

        # Scan file
        scanner = get_scanner()
        result = scanner.scan_file(filepath)

        # Clean up
        try:
            os.remove(filepath)
        except:
            pass

        return jsonify(result)

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/scan/path', methods=['POST'])
def scan_path():
    """Scan file by path"""
    data = request.get_json(silent=True)

    if not data or not data.get('filepath'):
        return jsonify({'success': False, 'error': 'File path required'})

    filepath = data['filepath']

    if not os.path.exists(filepath):
        return jsonify({'success': False, 'error': 'File not found'})

    scanner = get_scanner()
    result = scanner.scan_file(filepath)

    return jsonify(result)


@app.route('/api/scan/history')
def scan_history():
    """Get file scan history"""
    scans = get_file_scans(limit=50)
    return jsonify({'scans': scans})


# ============================================================
# API ROUTES - CHATBOT
# ============================================================

@app.route('/api/chat', methods=['POST'])
def chat():
    """Send message to chatbot"""
    data = request.get_json(silent=True)

    if not data or not data.get('message'):
        return jsonify({'success': False, 'error': 'Message required'})

    chatbot = get_chatbot()
    session_id = session.get('chat_session', str(uuid.uuid4()))

    result = chatbot.chat(
        user_message=data['message'],
        session_id=session_id
    )

    return jsonify(result)


@app.route('/api/chat/attack-info/<attack_type>')
def get_attack_info(attack_type):
    """Get information about an attack type"""
    chatbot = get_chatbot()
    info = chatbot.get_attack_info(attack_type)
    return jsonify(info)


@app.route('/api/chat/tips')
def get_security_tips():
    """Get security tips"""
    chatbot = get_chatbot()
    tips = chatbot.get_security_tips()
    return jsonify({'tips': tips})


# ============================================================
# API ROUTES - REPORTS
# ============================================================

@app.route('/api/reports/generate', methods=['POST'])
def generate_report():
    """Generate a new report"""
    data = request.get_json(silent=True) or {}

    try:
        generator = get_report_generator()

        # Parse dates
        start_date = None
        end_date = None

        if data.get('start_date'):
            start_date = datetime.fromisoformat(data['start_date'])
        if data.get('end_date'):
            end_date = datetime.fromisoformat(data['end_date'])

        result = generator.generate_report(
            report_type=data.get('report_type', 'summary'),
            start_date=start_date,
            end_date=end_date,
            include_sections=data.get('sections')
        )

        return jsonify(result)

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/reports/download/<filename>')
def download_report(filename):
    """Download a generated report"""
    filepath = os.path.join(config.REPORTS_DIR, secure_filename(filename))

    if os.path.exists(filepath):
        return send_file(filepath, as_attachment=True)
    else:
        return jsonify({'success': False, 'error': 'Report not found'}), 404


@app.route('/api/reports/list')
def list_reports():
    """List all generated reports"""
    reports = get_reports(limit=50)
    return jsonify({'reports': reports})


# ============================================================
# API ROUTES - IP REPUTATION
# ============================================================

@app.route('/api/ip-reputation/check', methods=['POST'])
def check_ip_reputation():
    """Check IP reputation"""
    data = request.get_json(silent=True)

    if not data or not data.get('ip_address'):
        return jsonify({'success': False, 'error': 'IP address required'})

    checker = get_ip_checker()
    result = checker.check_ip(data['ip_address'])

    return jsonify(result)


@app.route('/api/ip-reputation/info/<ip_address>')
def get_ip_info(ip_address):
    """Get basic IP information"""
    checker = get_ip_checker()
    info = checker.get_ip_info(ip_address)
    return jsonify(info)


# ============================================================
# API ROUTES - FEATURE IMPORTANCE
# ============================================================

@app.route('/api/feature-importance')
def get_feature_importance():
    """Get model feature importance"""
    if classifier:
        importance = classifier.get_feature_importance_summary()
        return jsonify({'features': importance})
    return jsonify({'features': []})


# ============================================================
# API ROUTES - TEST CLASSIFICATION
# ============================================================

@app.route('/api/test/classify', methods=['POST'])
def test_classify():
    """Test classification with sample data"""
    data = request.get_json(silent=True)

    if not data:
        return jsonify({'success': False, 'error': 'Features required'})

    try:
        # Use provided features or generate test features
        if data.get('attack_type'):
            features = feature_extractor.create_test_features(data['attack_type'])
        else:
            features = data.get('features', {})

        # Classify
        result = classifier.predict(features)
        result['input_features'] = features

        return jsonify(result)

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================================
# SOCKETIO EVENTS
# ============================================================

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print(f"Client connected: {request.sid}")
    emit('connected', {'status': 'Connected to IDS server'})


@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print(f"Client disconnected: {request.sid}")


@socketio.on('request_stats')
def handle_stats_request():
    """Handle stats request"""
    stats = get_attack_stats(hours=24)
    emit('stats_update', stats)


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Not found'}), 404
    return render_template('error.html', error='Page not found'), 404


@app.errorhandler(500)
def server_error(error):
    """Handle 500 errors"""
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Internal server error'}), 500
    return render_template('error.html', error='Internal server error'), 500


# ============================================================
# MAIN
# ============================================================

if __name__ == '__main__':
    # Initialize components
    if initialize_components():
        print("\nStarting Flask server...")
        print("Access the dashboard at: http://127.0.0.1:5001")
        print("\nPress Ctrl+C to stop the server\n")

        # Run with SocketIO
        socketio.run(
            app,
            host='0.0.0.0',
            port=5001,
            debug=config.DEBUG,
            allow_unsafe_werkzeug=True
        )
    else:
        print("\nFailed to initialize components. Please check the errors above.")
