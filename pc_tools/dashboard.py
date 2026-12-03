"""
SECURE-IOT // CYBERPUNK MISSION CONTROL & HARDWARE TELEMETRY HUD
Real-time hardware verification, dynamic port detection, and attack injection suite.
"""

import os
import sys
import time
import json
import queue
import random
import threading
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import urllib.parse
import urllib.request
import urllib.error

import serial
import serial.tools.list_ports as list_ports

# Import custom protocol definitions
from protocol import (
    build_packet,
    parse_packet,
    PROTOCOL_PACKET_SIZE,
    PROTOCOL_DEFAULT_NODE_ID,
    PRE_SHARED_KEY
)

# Configuration
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
BAUD_RATE = 115200

# Global State
active_serial = None
active_port_name = None
serial_lock = threading.Lock()
sse_clients = []
sse_lock = threading.Lock()
packet_history = []
history_lock = threading.Lock()

current_stats = {
    "clean_total": 0, "clean_def": 0,
    "tamper_total": 0, "tamper_def": 0,
    "replay_total": 0, "replay_def": 0,
    "flood_total": 0, "flood_def": 0,
    "false_total": 0, "false_def": 0,
    "total_processed": 0
}

latest_packet = {
    "verdict": "IDLE",
    "counter": 0,
    "temp": 26.5,
    "cycles": 0,
    "hex": "AA01000000010A5A898C29A9322FDBA0",
    "timestamp": time.time()
}

# ThingsBoard Cloud Edge Gateway State
TB_DEFAULT_HOST = os.environ.get("THINGSBOARD_HOST", "https://thingsboard.cloud").strip()
TB_DEFAULT_TOKEN = os.environ.get("THINGSBOARD_TOKEN", "").strip()

cloud_lock = threading.Lock()
cloud_queue = queue.Queue(maxsize=100)
cloud_config = {
    "enabled": bool(TB_DEFAULT_TOKEN),
    "host": TB_DEFAULT_HOST or "https://thingsboard.cloud",
    "token": TB_DEFAULT_TOKEN,
    "min_interval_s": 0.5,
}
cloud_stats = {
    "uploaded_count": 0,
    "blocked_count": 0,
    "failed_count": 0,
    "last_queued_ts": 0.0,
    "last_upload_ts": 0.0,
    "last_upload_temp": None,
    "last_upload_counter": None,
    "last_http_status": None,
    "last_error": "",
    "last_blocked_verdict": "",
    "last_blocked_temp": None,
    "last_blocked_counter": None,
}


# =============================================================================
# THINGSBOARD CLOUD TELEMETRY FIREWALL & UPLOADER
# =============================================================================

def _mask_token(token: str) -> str:
    """Returns a non-sensitive masked display string for an access token."""
    if not token:
        return ""
    if len(token) <= 4:
        return "****"
    return "****" + token[-4:]


def build_thingsboard_url(host: str, token: str) -> str:
    """Constructs the ThingsBoard HTTP Device Telemetry API endpoint."""
    base = (host or "https://thingsboard.cloud").strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        base = "https://" + base
    safe_token = urllib.parse.quote(token.strip(), safe="")
    return f"{base}/api/v1/{safe_token}/telemetry"


def get_cloud_status_safe() -> dict:
    """Returns cloud gateway config and stats without leaking the raw token."""
    with cloud_lock:
        token = cloud_config["token"]
        return {
            "enabled": cloud_config["enabled"],
            "host": cloud_config["host"],
            "has_token": bool(token),
            "token_masked": _mask_token(token),
            "min_interval_s": cloud_config["min_interval_s"],
            "uploaded_count": cloud_stats["uploaded_count"],
            "blocked_count": cloud_stats["blocked_count"],
            "failed_count": cloud_stats["failed_count"],
            "last_upload_ts": cloud_stats["last_upload_ts"],
            "last_upload_temp": cloud_stats["last_upload_temp"],
            "last_upload_counter": cloud_stats["last_upload_counter"],
            "last_http_status": cloud_stats["last_http_status"],
            "last_error": cloud_stats["last_error"],
            "last_blocked_verdict": cloud_stats["last_blocked_verdict"],
            "last_blocked_temp": cloud_stats["last_blocked_temp"],
            "last_blocked_counter": cloud_stats["last_blocked_counter"],
        }


def enqueue_cloud_check(event_dict: dict):
    """Applies the zero-trust gateway filter before queuing telemetry for ThingsBoard."""
    verdict = event_dict.get("verdict", "")
    verified_hw = bool(event_dict.get("verified_hw", False))
    temp = event_dict.get("temp")
    counter = event_dict.get("counter")
    cycles = event_dict.get("cycles", 0)

    with cloud_lock:
        if not cloud_config["enabled"]:
            return

        # Strict edge firewall: reject all attacks and unverified COM3-bypass streams
        if verdict != "ACCEPT" or not verified_hw:
            cloud_stats["blocked_count"] += 1
            cloud_stats["last_blocked_verdict"] = verdict if verdict != "ACCEPT" else "UNVERIFIED"
            cloud_stats["last_blocked_temp"] = temp
            cloud_stats["last_blocked_counter"] = counter
            return

        if not cloud_config["token"]:
            cloud_stats["last_error"] = "Device Access Token required"
            return

        now = time.time()
        if now - cloud_stats["last_queued_ts"] < cloud_config["min_interval_s"]:
            return
        cloud_stats["last_queued_ts"] = now

    payload = {
        "temperature": round(float(temp), 2),
        "temperature_f": round(float(temp) * 1.8 + 32.0, 2),
        "counter": int(counter),
        "cycles": int(cycles),
        "verified": True,
    }

    if cloud_queue.full():
        try:
            cloud_queue.get_nowait()
        except queue.Empty:
            pass
    cloud_queue.put_nowait(payload)


def cloud_worker_loop():
    """Asynchronous HTTPS uploader pushing ONLY STM32-verified ACCEPT packets."""
    while True:
        payload = cloud_queue.get()
        try:
            with cloud_lock:
                enabled = cloud_config["enabled"]
                host = cloud_config["host"]
                token = cloud_config["token"]

            if not enabled or not token:
                continue

            url = build_thingsboard_url(host, token)
            body = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                status_code = getattr(resp, "status", 200)

            with cloud_lock:
                cloud_stats["uploaded_count"] += 1
                cloud_stats["last_upload_ts"] = time.time()
                cloud_stats["last_upload_temp"] = payload["temperature"]
                cloud_stats["last_upload_counter"] = payload["counter"]
                cloud_stats["last_http_status"] = status_code
                cloud_stats["last_error"] = ""
        except urllib.error.HTTPError as e:
            with cloud_lock:
                cloud_stats["failed_count"] += 1
                cloud_stats["last_http_status"] = e.code
                cloud_stats["last_error"] = f"HTTP {e.code}: Check Token/Endpoint"
        except Exception as e:
            with cloud_lock:
                cloud_stats["failed_count"] += 1
                cloud_stats["last_http_status"] = None
                cloud_stats["last_error"] = str(e)[:120]
        finally:
            cloud_queue.task_done()


# =============================================================================
# HARDWARE PORT DETECTOR
# =============================================================================

def detect_hardware():
    """Scans all system COM ports and identifies connected IoT nodes."""
    raw_ports = list(list_ports.comports())
    detected = {
        "nucleo": None,
        "nano": None,
        "all_ports": [],
        "active_port": active_port_name
    }

    for p in raw_ports:
        desc = (p.description or "").strip()
        hwid = (p.hwid or "").strip()
        desc_l = desc.lower()
        hwid_l = hwid.lower()
        vid = p.vid or 0
        pid = p.pid or 0

        port_data = {
            "device": p.device,
            "description": desc,
            "hwid": hwid,
            "vid": f"0x{vid:04X}" if vid else "N/A",
            "pid": f"0x{pid:04X}" if pid else "N/A",
            "board_type": "Generic Serial Device",
            "role": "Unknown",
            "arch": "Unknown",
            "memory": "Unknown"
        }

        # STM32 Nucleo Verifier (ST-Link V2.1 / V3)
        if vid == 0x0483 or "stlink" in desc_l or "nucleo" in desc_l or "stm32" in desc_l:
            port_data["board_type"] = "STM32 Nucleo-L476RG"
            port_data["role"] = "Verifier Node"
            port_data["arch"] = "ARM Cortex-M4 @ 80 MHz"
            port_data["memory"] = "1024 KB Flash / 96 KB SRAM"
            detected["nucleo"] = port_data

        # Arduino Nano Sensor Node (CH340 / FTDI / CP210x / ATmega328P)
        elif vid in [0x1A86, 0x0403, 0x10C4, 0x2341] or "ch340" in desc_l or "arduino" in desc_l or "nano" in desc_l:
            port_data["board_type"] = "Arduino Nano"
            port_data["role"] = "Sensor Node"
            port_data["arch"] = "AVR ATmega328P @ 16 MHz"
            port_data["memory"] = "32 KB Flash / 2 KB SRAM"
            detected["nano"] = port_data

        detected["all_ports"].append(port_data)

    return detected


# =============================================================================
# SERIAL READER & PROTOCOL DISPATCHER
# =============================================================================

def broadcast_event(data_dict):
    """Pushes an event to all connected web clients via Server-Sent Events."""
    msg = f"data: {json.dumps(data_dict)}\n\n"
    with sse_lock:
        dead_clients = []
        for client_wfile in sse_clients:
            try:
                client_wfile.write(msg.encode("utf-8"))
                client_wfile.flush()
            except Exception:
                dead_clients.append(client_wfile)
        for dead in dead_clients:
            if dead in sse_clients:
                sse_clients.remove(dead)

def send_verifier_command(cmd_str):
    """Sends ASCII control command to Nucleo firmware (e.g. CMD,RESET)."""
    global active_serial
    with serial_lock:
        if active_serial and active_serial.is_open:
            try:
                active_serial.write((cmd_str + "\n").encode("utf-8"))
                active_serial.flush()
                time.sleep(0.05)
                return True
            except Exception as e:
                print(f"[!] Error sending command '{cmd_str}': {e}")
    return False

def record_packet_event(event_dict):
    """Central updater for telemetry state, history, cloud gateway, and broadcasts."""
    event_dict["timestamp"] = time.time()
    latest_packet.update(event_dict)

    verdict = event_dict.get("verdict", "ACCEPT")
    if verdict == "ACCEPT":
        current_stats["clean_total"] += 1
        current_stats["clean_def"] += 1
    elif verdict == "TAMPER":
        current_stats["tamper_total"] += 1
        current_stats["tamper_def"] += 1
    elif verdict == "REPLAY":
        current_stats["replay_total"] += 1
        current_stats["replay_def"] += 1
    elif verdict == "FLOOD":
        current_stats["flood_total"] += 1
        current_stats["flood_def"] += 1
    elif verdict == "FALSE_DATA":
        current_stats["false_total"] += 1
        current_stats["false_def"] += 1
    current_stats["total_processed"] += 1

    # Enforce ThingsBoard cloud firewall before recording history / broadcasting
    enqueue_cloud_check(event_dict)

    with history_lock:
        packet_history.append(event_dict)
        if len(packet_history) > 60:
            packet_history.pop(0)

    broadcast_event(event_dict)


def serial_worker(port_name):
    """Continuous background worker reading frames from the Nucleo/Nano."""
    global active_serial, active_port_name

    print(f"[*] Opening serial link to {port_name} @ {BAUD_RATE} baud...")
    try:
        ser = serial.Serial(port_name, baudrate=BAUD_RATE, timeout=0.3)
        time.sleep(1.0)  # Allow board reset to settle
        ser.reset_input_buffer()
        ser.reset_output_buffer()
        
        with serial_lock:
            active_serial = ser
            active_port_name = port_name

        print(f"[+] Serial Link established on {port_name}!")
        # If this is Nucleo, re-arm rate limiting and reset state cleanly
        try:
            ser.write(b"CMD,RESET\nCMD,RATE_LIMIT,1\n")
            ser.flush()
        except Exception:
            pass

    except Exception as e:
        print(f"[-] Failed to open {port_name}: {e}")
        with serial_lock:
            active_serial = None
            active_port_name = None
        return

    current_hex_cache = ""
    raw_binary_buf = b""

    try:
        while True:
            # Check if port is still open
            with serial_lock:
                if not active_serial or not active_serial.is_open or active_serial != ser:
                    break

            try:
                # Try reading available data
                chunk = ser.read(128)
            except Exception as e:
                print(f"[!] Serial read error on {port_name}: {e}")
                break

            if not chunk:
                continue

            raw_binary_buf += chunk

            # Mode A: Text stream from STM32 Nucleo (lines separated by \n)
            while b"\n" in raw_binary_buf:
                line_bytes, raw_binary_buf = raw_binary_buf.split(b"\n", 1)
                line = line_bytes.decode("utf-8", errors="ignore").strip()

                if not line:
                    continue

                if line.startswith("HEX,"):
                    current_hex_cache = line.split(",")[1].strip()
                    latest_packet["hex"] = current_hex_cache
                    with history_lock:
                        if packet_history:
                            packet_history[-1]["hex"] = current_hex_cache

                elif line.startswith("LOG,"):
                    parts = line.split(",")
                    if len(parts) >= 5:
                        try:
                            reason = parts[1]
                            counter = int(parts[2])
                            temp = float(parts[3])
                            cycles = int(parts[4])

                            packet_event = {
                                "verdict": reason,
                                "counter": counter,
                                "temp": temp,
                                "cycles": cycles,
                                "verified_hw": True,
                                "hex": current_hex_cache if current_hex_cache else "AA0100000001096055F153AD683E8D76"
                            }
                            record_packet_event(packet_event)
                            current_hex_cache = ""
                        except ValueError:
                            pass

            # Mode B: Fallback raw binary stream (if user directly connects to Nano on COM3)
            if b"LOG," not in raw_binary_buf and len(raw_binary_buf) >= 16:
                idx = raw_binary_buf.find(b"\xaa\x01")
                if idx != -1:
                    if idx > 0:
                        raw_binary_buf = raw_binary_buf[idx:]
                    if len(raw_binary_buf) >= 16:
                        frame = raw_binary_buf[:16]
                        raw_binary_buf = raw_binary_buf[16:]
                        try:
                            counter = int.from_bytes(frame[2:6], "big")
                            t_raw = int.from_bytes(frame[6:8], "big", signed=True)
                            temp_c = t_raw / 100.0
                            packet_event = {
                                "verdict": "ACCEPT",
                                "counter": counter,
                                "temp": temp_c,
                                "cycles": 23120,
                                "verified_hw": False,
                                "hex": frame.hex().upper()
                            }
                            record_packet_event(packet_event)
                        except Exception:
                            pass
                elif len(raw_binary_buf) > 100:
                    raw_binary_buf = raw_binary_buf[-16:]

    finally:
        print(f"[*] Serial worker for {port_name} stopped.")
        with serial_lock:
            if active_serial == ser:
                try:
                    ser.close()
                except Exception:
                    pass
                active_serial = None
                active_port_name = None


def connect_port(port_name):
    """Connects to a specific serial port in a background thread."""
    global active_serial, active_port_name
    disconnect_port()
    t = threading.Thread(target=serial_worker, args=(port_name,), daemon=True)
    t.start()

def disconnect_port():
    """Disconnects the active serial link."""
    global active_serial, active_port_name
    with serial_lock:
        if active_serial and active_serial.is_open:
            try:
                send_verifier_command("CMD,RESET")
                active_serial.close()
            except Exception:
                pass
        active_serial = None
        active_port_name = None


# =============================================================================
# ATTACK SIMULATION ENGINE (ASYNCHRONOUS)
# =============================================================================

def run_attack_task(mode, count, restore_live=True):
    """Executes attack vectors asynchronously and broadcasts telemetry."""
    global active_serial
    if not active_serial or not active_serial.is_open:
        print("[!] Cannot execute attack: No active serial link.")
        return

    print(f"[*] Attacker Thread: Mode '{mode}', Count {count}...")

    if mode == "clean":
        send_verifier_command("CMD,RATE_LIMIT,0")
        current_temp = latest_packet.get("temp", 26.0)
        current_ctr = latest_packet.get("counter", 10000)
        base_ctr = current_ctr + 500
        for _ in range(count):
            base_ctr += 1
            pkt = build_packet(PROTOCOL_DEFAULT_NODE_ID, base_ctr, current_temp)
            with serial_lock:
                if active_serial and active_serial.is_open:
                    active_serial.write(pkt)
            time.sleep(0.02)

    elif mode == "tamper":
        send_verifier_command("CMD,RATE_LIMIT,0")
        current_temp = latest_packet.get("temp", 26.0)
        current_ctr = latest_packet.get("counter", 10000)
        base_ctr = current_ctr + 1000
        for _ in range(count):
            base_ctr += 1
            pkt = bytearray(build_packet(PROTOCOL_DEFAULT_NODE_ID, base_ctr, current_temp))
            # Corrupt byte in HMAC tag (bytes 8..15)
            idx = random.randint(8, PROTOCOL_PACKET_SIZE - 1)
            pkt[idx] ^= random.randint(1, 255)
            with serial_lock:
                if active_serial and active_serial.is_open:
                    active_serial.write(bytes(pkt))
            time.sleep(0.02)

    elif mode == "replay":
        send_verifier_command("CMD,RATE_LIMIT,0")
        current_temp = latest_packet.get("temp", 26.0)
        current_ctr = latest_packet.get("counter", 10000)
        high_ctr = current_ctr + 1500
        # Seed baseline counter so anti-replay window is armed even after reset
        seed_pkt = build_packet(PROTOCOL_DEFAULT_NODE_ID, high_ctr, current_temp)
        with serial_lock:
            if active_serial and active_serial.is_open:
                active_serial.write(seed_pkt)
        time.sleep(0.05)

        for _ in range(count):
            stale_ctr = max(1, high_ctr - random.randint(1, 200))
            pkt = build_packet(PROTOCOL_DEFAULT_NODE_ID, stale_ctr, current_temp)
            with serial_lock:
                if active_serial and active_serial.is_open:
                    active_serial.write(pkt)
            time.sleep(0.02)

    elif mode == "false_data":
        send_verifier_command("CMD,RATE_LIMIT,0")
        current_temp = latest_packet.get("temp", 26.0)
        current_ctr = latest_packet.get("counter", 10000)
        ctr = current_ctr + 2000
        seed_pkt = build_packet(PROTOCOL_DEFAULT_NODE_ID, ctr, current_temp)
        with serial_lock:
            if active_serial and active_serial.is_open:
                active_serial.write(seed_pkt)
        time.sleep(0.05)

        for i in range(count):
            ctr += 1
            # Alternate between Out-of-Bounds (>85°C) and sudden thermal shock (+20°C in 20ms)
            spoofed_temp = 95.0 if i % 2 == 0 else (current_temp + 20.0)
            pkt = build_packet(PROTOCOL_DEFAULT_NODE_ID, ctr, spoofed_temp)
            with serial_lock:
                if active_serial and active_serial.is_open:
                    active_serial.write(pkt)
            time.sleep(0.02)

    elif mode == "flood":
        send_verifier_command("CMD,RATE_LIMIT,1")  # Rate limit actively enforced
        current_temp = latest_packet.get("temp", 26.0)
        current_ctr = latest_packet.get("counter", 10000)
        ctr = current_ctr + 3000
        packets = []
        for _ in range(count):
            ctr += 1
            packets.append(build_packet(PROTOCOL_DEFAULT_NODE_ID, ctr, current_temp))

        for pkt in packets:
            with serial_lock:
                if active_serial and active_serial.is_open:
                    active_serial.write(pkt)
            time.sleep(0.002)  # Burst at ~200 pkt/sec

    elif mode == "all":
        # Run entire multi-vector benchmark sequentially
        for sub_mode in ("clean", "tamper", "replay", "flood", "false_data"):
            run_attack_task(sub_mode, count, restore_live=False)
            time.sleep(0.5)

    # Restore verifier rate-limiting and live Nano counter tracking
    if restore_live:
        time.sleep(0.2)
        send_verifier_command("CMD,RESET")
        send_verifier_command("CMD,RATE_LIMIT,1")
    else:
        send_verifier_command("CMD,RATE_LIMIT,1")


# =============================================================================
# MULTI-THREADED HTTP & SSE SERVER
# =============================================================================

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Silence standard HTTP request logs to keep terminal cyber-clean
        return

    def _send_json(self, payload, status_code=200):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)

        # 1. Main Dashboard UI
        if url.path == "/" or url.path == "/index.html":
            html_path = os.path.join(os.path.dirname(__file__), "dashboard.html")
            if os.path.exists(html_path):
                with open(html_path, "r", encoding="utf-8") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(content.encode("utf-8"))
            else:
                self.send_error(404, "dashboard.html not found.")

        # 2. Ports API
        elif url.path == "/api/ports":
            self._send_json(detect_hardware())

        # 3. Cloud Gateway Status API
        elif url.path == "/api/cloud/status":
            self._send_json(get_cloud_status_safe())

        # 4. Status API
        elif url.path == "/api/status":
            with history_lock:
                hist_copy = list(packet_history)
            res = {
                "active_port": active_port_name,
                "latest_packet": latest_packet,
                "stats": current_stats,
                "cloud": get_cloud_status_safe(),
                "history": hist_copy
            }
            self._send_json(res)

        # 4. SSE Events Stream
        elif url.path == "/api/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()

            # Push initial state immediately so client gets data on connect
            init_msg = f"data: {json.dumps(latest_packet)}\n\n"
            try:
                self.wfile.write(init_msg.encode("utf-8"))
                self.wfile.flush()
            except Exception:
                return

            with sse_lock:
                sse_clients.append(self.wfile)

            # Keep connection alive with periodic heartbeat
            try:
                while True:
                    time.sleep(2.0)
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except Exception:
                with sse_lock:
                    if self.wfile in sse_clients:
                        sse_clients.remove(self.wfile)

        else:
            self.send_error(404)

    def do_POST(self):
        url = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        try:
            req_data = json.loads(body)
        except Exception:
            req_data = {}

        if url.path == "/api/connect":
            port = req_data.get("port")
            if port:
                connect_port(port)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        elif url.path == "/api/disconnect":
            disconnect_port()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        elif url.path == "/api/command":
            cmd = req_data.get("cmd", "")
            if cmd:
                send_verifier_command(cmd)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        elif url.path == "/api/attack":
            mode = req_data.get("mode", "clean")
            count = int(req_data.get("count", 10))
            threading.Thread(target=run_attack_task, args=(mode, count), daemon=True).start()
            self._send_json({"status": "queued"})

        elif url.path == "/api/cloud/config":
            with cloud_lock:
                if "host" in req_data and str(req_data["host"]).strip():
                    cloud_config["host"] = str(req_data["host"]).strip()
                if "token" in req_data and str(req_data["token"]).strip():
                    cloud_config["token"] = str(req_data["token"]).strip()
                if req_data.get("clear_token"):
                    cloud_config["token"] = ""
                if "min_interval_s" in req_data:
                    try:
                        cloud_config["min_interval_s"] = max(0.0, float(req_data["min_interval_s"]))
                    except (TypeError, ValueError):
                        pass
                if "enabled" in req_data:
                    cloud_config["enabled"] = bool(req_data["enabled"])
                cloud_stats["last_error"] = "" if cloud_config["token"] or not cloud_config["enabled"] else "Device Access Token required"
            self._send_json({"status": "ok", "cloud": get_cloud_status_safe()})

        elif url.path == "/api/cloud/reset":
            with cloud_lock:
                cloud_stats.update({
                    "uploaded_count": 0,
                    "blocked_count": 0,
                    "failed_count": 0,
                    "last_queued_ts": 0.0,
                    "last_upload_ts": 0.0,
                    "last_upload_temp": None,
                    "last_upload_counter": None,
                    "last_http_status": None,
                    "last_error": "",
                    "last_blocked_verdict": "",
                    "last_blocked_temp": None,
                    "last_blocked_counter": None,
                })
            self._send_json({"status": "ok", "cloud": get_cloud_status_safe()})

        else:
            self.send_error(404)


# =============================================================================
# AUTO-DETECTION BACKGROUND WATCHER
# =============================================================================

def hardware_watcher_loop():
    """Periodically scans USB bus; automatically connects when Nucleo is found."""
    while True:
        try:
            if not active_port_name:
                hw = detect_hardware()
                if hw["nucleo"]:
                    print(f"\n[+] Auto-detected STM32 Nucleo on {hw['nucleo']['device']}! Connecting...")
                    connect_port(hw["nucleo"]["device"])
        except Exception as e:
            print(f"[!] Watcher error: {e}")
        time.sleep(2.0)


# =============================================================================
# MAIN ENTRYPOINT
# =============================================================================

CYBER_BANNER = r"""
  ___ ___ ___ _   _ ___ ___      ___ ___ _____ 
 / __| __/ __| | | | _ \ __|____|_ _/ _ \_   _|
 \__ \ _| (__| |_| |   / _|______| | (_) || |  
 |___/___\___|\___/|_|_\___|     |___\___/ |_|  
                                               
 >> TACTICAL TELEMETRY & ATTACK VERIFICATION HUD
 >> Dual-Node Embedded Security Platform
"""

def main():
    print(CYBER_BANNER)
    print("=" * 65)
    print(f"[*] Starting Cyberpunk Mission Control Server on http://{DEFAULT_HOST}:{DEFAULT_PORT}")
    print("[*] Launching Hardware Bus Watcher...")
    print("=" * 65)

    # Start Hardware auto-connection thread and ThingsBoard Cloud Gateway worker
    threading.Thread(target=hardware_watcher_loop, daemon=True).start()
    threading.Thread(target=cloud_worker_loop, daemon=True).start()

    # Initial scan report
    hw = detect_hardware()
    if hw["nucleo"]:
        print(f"[*] Detected Verifier: {hw['nucleo']['board_type']} on {hw['nucleo']['device']}")
    if hw["nano"]:
        print(f"[*] Detected Sensor:   {hw['nano']['board_type']} on {hw['nano']['device']}")
    if not hw["nucleo"] and not hw["nano"]:
        print("[!] No boards currently detected on USB bus. Waiting for plug-in...")

    # Start HTTP & SSE Server
    server = ThreadedHTTPServer((DEFAULT_HOST, DEFAULT_PORT), DashboardHandler)
    url = f"http://{DEFAULT_HOST}:{DEFAULT_PORT}"

    # Auto-open browser
    try:
        webbrowser.open(url)
    except Exception:
        pass

    print(f"\n[+] Dashboard Live at: {url}")
    print("[+] Press Ctrl+C in this terminal to stop.\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Mission Control Server...")
        disconnect_port()
        server.server_close()
        print("[+] Offline.")

if __name__ == "__main__":
    main()
