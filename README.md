# Snort IDS Dashboard - Complete Setup Guide

A real-time web dashboard for monitoring Snort Intrusion Detection System alerts.

## 📋 Prerequisites

- Python 3.7 or higher
- Snort IDS installed and configured
- Web browser (Chrome, Firefox, Safari, etc.)
- Root/sudo access (for Snort installation and log access)

## 🚀 Quick Start

### Step 1: Install Snort IDS (if not already installed)

#### On Ubuntu/Debian:
```bash
sudo apt-get update
sudo apt-get install snort -y
```

#### On CentOS/RHEL:
```bash
sudo yum install snort -y
```

#### On macOS:
```bash
brew install snort
```

### Step 2: Configure Snort

Edit Snort configuration file:
```bash
sudo nano /etc/snort/snort.conf
```

Make sure the following settings are configured:
- `var HOME_NET 192.168.1.0/24` (adjust to your network)
- Output plugin enabled for alert file

Start Snort in IDS mode:
```bash
# Monitor specific interface (e.g., eth0)
sudo snort -A console -q -c /etc/snort/snort.conf -i eth0

# Or monitor all interfaces
sudo snort -A console -q -c /etc/snort/snort.conf -i any
```

### Step 3: Set Up the Dashboard Backend

1. **Create project directory:**
```bash
mkdir snort-dashboard
cd snort-dashboard
```

2. **Save the Flask backend code** as `app.py` (from the artifact)

3. **Create requirements.txt:**
```bash
# requirements.txt already provided in artifacts
```

4. **Install Python dependencies:**
```bash
pip install -r requirements.txt
# or use pip3 if Python 3 is not default
pip3 install -r requirements.txt
```

5. **Configure Snort log file path** (edit `app.py`):
```python
# Default path (line 17 in app.py)
SNORT_ALERT_FILE = '/var/log/snort/alert'

# For custom installation, change to your path:
SNORT_ALERT_FILE = '/your/custom/path/to/alert'
```

6. **Give read permissions to log file:**
```bash
# Option 1: Run Flask as root (not recommended for production)
sudo python3 app.py

# Option 2: Grant read access to your user
sudo chmod 644 /var/log/snort/alert
sudo chown snort:youruser /var/log/snort/alert
```

### Step 4: Set Up the Frontend

1. **Save the HTML frontend** as `index.html` (from the artifact)

2. **Place it in the same directory as `app.py`**

### Step 5: Run the Application

1. **Start the Flask backend:**
```bash
python3 app.py
```

You should see:
```
============================================================
Snort IDS Dashboard - Backend Server
============================================================
Monitoring Snort log file: /var/log/snort/alert
Log file exists: True
Server starting on http://localhost:5000
============================================================
Starting Snort alert monitor...
```

2. **Open the dashboard:**
   - Open your web browser
   - Go to: `http://localhost:5000`
   - Or directly open `index.html` in your browser

## 📁 Project Structure

```
snort-dashboard/
├── app.py              # Flask backend server
├── requirements.txt    # Python dependencies
└── index.html         # Frontend dashboard
```

## 🧪 Testing the Dashboard

### Method 1: Use the Test Alert Button
1. Open the dashboard in your browser
2. Click "Create Test Alert" button
3. A test alert will appear in the dashboard

### Method 2: Generate Real Snort Alerts

**Port Scan Detection:**
```bash
# From another machine or terminal
nmap -sS localhost
# or
nmap -sT 192.168.1.100
```

**HTTP Attack Simulation:**
```bash
curl "http://localhost/test.php?id=1' OR '1'='1"
```

**Ping Flood (requires root):**
```bash
sudo hping3 -1 --flood localhost
```

**ICMP Ping:**
```bash
ping -c 100 localhost
```

## 🔧 Troubleshooting

### Issue: "Cannot connect to backend server"
**Solution:**
- Ensure Flask server is running on port 5000
- Check if port 5000 is not blocked by firewall
- Try accessing: `http://localhost:5000/api/health`

### Issue: "Log file does not exist"
**Solution:**
- Verify Snort is running: `ps aux | grep snort`
- Check log directory: `ls -la /var/log/snort/`
- Ensure Snort is configured to write to alert file
- Start Snort with proper configuration

### Issue: "Permission denied reading log file"
**Solution:**
```bash
# Give read permissions
sudo chmod 644 /var/log/snort/alert

# Or run Flask as root (not recommended)
sudo python3 app.py
```

### Issue: "No alerts showing up"
**Solution:**
- Verify Snort is actively monitoring traffic
- Check Snort configuration: `sudo snort -T -c /etc/snort/snort.conf`
- Generate test traffic (see Testing section)
- Click "Create Test Alert" button to verify dashboard is working

## 🎯 API Endpoints

The backend provides these API endpoints:

- `GET /api/alerts` - Get all alerts
- `GET /api/alerts/stats` - Get alert statistics
- `POST /api/test-alert` - Create a test alert
- `GET /api/health` - Health check

## 🔒 Security Considerations

### For Production Use:

1. **Don't run as root** - Create a dedicated user with log read access
2. **Use HTTPS** - Add SSL/TLS certificates
3. **Add authentication** - Implement user login system
4. **Restrict access** - Use firewall rules to limit access
5. **Rate limiting** - Add rate limiting to API endpoints
6. **Input validation** - Validate all inputs (already implemented in parser)

## 📊 Features

✅ Real-time alert monitoring  
✅ Priority-based filtering (High/Medium/Low)  
✅ Alert statistics dashboard  
✅ Source and destination IP tracking  
✅ Protocol identification  
✅ Timestamp tracking  
✅ Attack type classification  
✅ Test alert generation  
✅ Auto-refresh every 2 seconds  
✅ Beautiful, responsive UI  

## 🎨 Customization

### Change Refresh Rate
Edit `index.html`, line ~120:
```javascript
}, 2000);  // Change 2000 to desired milliseconds
```

### Change Alert History Limit
Edit `app.py`, line 15:
```python
alerts_queue = deque(maxlen=100)  # Change 100 to desired limit
```

### Customize Snort Rules
Edit Snort rules in `/etc/snort/rules/` to detect specific attacks

## 📝 Sample Snort Configuration

Create or edit `/etc/snort/snort.conf`:
```
# Network variables
var HOME_NET 192.168.1.0/24
var EXTERNAL_NET any

# Output plugins
output alert_fast: alert

# Include rules
include $RULE_PATH/local.rules
```

Create `/etc/snort/rules/local.rules`:
```
alert icmp any any -> $HOME_NET any (msg:"ICMP Ping Detected"; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET 22 (msg:"SSH Connection Attempt"; sid:1000002; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"HTTP Traffic Detected"; sid:1000003; rev:1;)
```

## 🐛 Debug Mode

Enable detailed logging in `app.py`:
```python
app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)
```

## 📦 Requirements

- Flask 3.0.0
- Flask-CORS 4.0.0
- python-dateutil 2.8.2

## 🤝 Support

If you encounter issues:
1. Check the console output for errors
2. Verify Snort is running and logging
3. Test the API endpoints directly
4. Review the troubleshooting section

## 📄 License

Free to use for educational and personal projects.

## 🎓 Learning Resources

- [Snort Documentation](https://www.snort.org/documents)
- [Writing Snort Rules](https://www.snort.org/documents/snort-users-manual)
- [Flask Documentation](https://flask.palletsprojects.com/)

---

**Happy Monitoring! 🛡️**
