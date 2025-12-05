from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS
import re
import os
from datetime import datetime
from collections import deque
import threading
import time

app = Flask(__name__, static_folder='frontend/build')
CORS(app)

# Store alerts in memory (last 100 alerts)
alerts_queue = deque(maxlen=100)
alerts_lock = threading.Lock()

# Snort alert log file path (adjust this to your Snort installation)
SNORT_ALERT_FILE = '/var/log/snort/alert'
# For testing, you can use a custom path
# SNORT_ALERT_FILE = './snort_alerts.log'

class SnortAlertParser:
    """Parse Snort alert log files"""
    
    def __init__(self, log_file):
        self.log_file = log_file
        self.last_position = 0
        
    def parse_alert_block(self, block):
        """Parse a single alert block from Snort log"""
        alert = {}
        
        try:
            lines = block.strip().split('\n')
            if not lines:
                return None
            
            # First line contains timestamp and alert message
            first_line = lines[0]
            
            # Extract timestamp [**] [priority:X] message
            timestamp_match = re.search(r'\[(\*\*)\]\s+\[(.*?)\]\s+(.*?)\s+\[\*\*\]', first_line)
            if timestamp_match:
                alert['message'] = timestamp_match.group(3).strip()
            
            # Extract priority
            priority_match = re.search(r'Priority:\s*(\d+)', block)
            if priority_match:
                priority_num = int(priority_match.group(1))
                if priority_num == 1:
                    alert['priority'] = 'High'
                elif priority_num == 2:
                    alert['priority'] = 'Medium'
                else:
                    alert['priority'] = 'Low'
            else:
                alert['priority'] = 'Low'
            
            # Extract timestamp
            date_match = re.search(r'(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)', block)
            if date_match:
                alert['timestamp'] = datetime.now().isoformat()
            else:
                alert['timestamp'] = datetime.now().isoformat()
            
            # Extract IP addresses and ports
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+):?(\d*)\s+->\s+(\d+\.\d+\.\d+\.\d+):?(\d*)', block)
            if ip_match:
                alert['sourceIp'] = ip_match.group(1)
                alert['sourcePort'] = int(ip_match.group(2)) if ip_match.group(2) else 0
                alert['destIp'] = ip_match.group(3)
                alert['destPort'] = int(ip_match.group(4)) if ip_match.group(4) else 0
            
            # Extract protocol
            protocol_match = re.search(r'\b(TCP|UDP|ICMP|IP)\b', block, re.IGNORECASE)
            if protocol_match:
                alert['protocol'] = protocol_match.group(1).upper()
            else:
                alert['protocol'] = 'UNKNOWN'
            
            # Extract classification
            class_match = re.search(r'Classification:\s+(.*?)\]', block)
            if class_match:
                alert['attackType'] = class_match.group(1).strip()
            elif 'message' in alert:
                alert['attackType'] = alert['message']
            else:
                alert['attackType'] = 'Unknown Attack'
            
            # Add unique ID
            alert['id'] = hash(f"{alert.get('timestamp', '')}{alert.get('sourceIp', '')}{alert.get('destIp', '')}")
            
            return alert
            
        except Exception as e:
            print(f"Error parsing alert block: {e}")
            return None
    
    def read_new_alerts(self):
        """Read new alerts from the log file"""
        new_alerts = []
        
        try:
            if not os.path.exists(self.log_file):
                return new_alerts
            
            with open(self.log_file, 'r', errors='ignore') as f:
                # Seek to last read position
                f.seek(self.last_position)
                
                # Read new content
                content = f.read()
                
                # Update position
                self.last_position = f.tell()
                
                # Split into alert blocks (Snort separates alerts with [**])
                alert_blocks = re.split(r'\[\*\*\](?=\s*\[\*\*\])', content)
                
                for block in alert_blocks:
                    if block.strip():
                        alert = self.parse_alert_block(block)
                        if alert:
                            new_alerts.append(alert)
        
        except Exception as e:
            print(f"Error reading alerts: {e}")
        
        return new_alerts


# Initialize parser
parser = SnortAlertParser(SNORT_ALERT_FILE)


def monitor_snort_alerts():
    """Background thread to continuously monitor Snort alerts"""
    print("Starting Snort alert monitor...")
    
    while True:
        try:
            new_alerts = parser.read_new_alerts()
            
            if new_alerts:
                with alerts_lock:
                    for alert in new_alerts:
                        alerts_queue.append(alert)
                print(f"Detected {len(new_alerts)} new alerts")
            
            time.sleep(2)  # Check every 2 seconds
            
        except Exception as e:
            print(f"Error in monitor thread: {e}")
            time.sleep(5)


# Start monitoring thread
monitor_thread = threading.Thread(target=monitor_snort_alerts, daemon=True)
monitor_thread.start()


@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get all alerts"""
    with alerts_lock:
        return jsonify(list(alerts_queue))


@app.route('/api/alerts/stats', methods=['GET'])
def get_stats():
    """Get alert statistics"""
    with alerts_lock:
        total = len(alerts_queue)
        high = sum(1 for a in alerts_queue if a.get('priority') == 'High')
        medium = sum(1 for a in alerts_queue if a.get('priority') == 'Medium')
        low = sum(1 for a in alerts_queue if a.get('priority') == 'Low')
        
        return jsonify({
            'total': total,
            'high': high,
            'medium': medium,
            'low': low
        })


@app.route('/api/test-alert', methods=['POST'])
def create_test_alert():
    """Create a test alert for testing purposes"""
    test_alert = {
        'id': hash(str(datetime.now())),
        'timestamp': datetime.now().isoformat(),
        'attackType': 'Test Alert - Manual Trigger',
        'priority': 'High',
        'sourceIp': '192.168.1.50',
        'sourcePort': 54321,
        'destIp': '192.168.1.100',
        'destPort': 80,
        'protocol': 'TCP',
        'message': 'This is a test alert created manually'
    }
    
    with alerts_lock:
        alerts_queue.append(test_alert)
    
    return jsonify({'status': 'success', 'alert': test_alert})


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'running',
        'snort_log_file': SNORT_ALERT_FILE,
        'log_file_exists': os.path.exists(SNORT_ALERT_FILE),
        'alerts_count': len(alerts_queue)
    })


# Serve React frontend (if built)
@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    if path != "" and os.path.exists(app.static_folder + '/' + path):
        return send_from_directory(app.static_folder, path)
    else:
        return send_from_directory(app.static_folder, 'index.html')


if __name__ == '__main__':
    print("=" * 60)
    print("Snort IDS Dashboard - Backend Server")
    print("=" * 60)
    print(f"Monitoring Snort log file: {SNORT_ALERT_FILE}")
    print(f"Log file exists: {os.path.exists(SNORT_ALERT_FILE)}")
    print(f"Server starting on http://localhost:5000")
    print("=" * 60)
    
    app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)