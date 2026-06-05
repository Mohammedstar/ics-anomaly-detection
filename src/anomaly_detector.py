import time
import random
import math

class ModbusPacket:
    def __init__(self, timestamp, src_ip, dest_ip, function_code, ref_address, value=None):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dest_ip = dest_ip
        self.function_code = function_code # e.g., 3 = Read Holding Regs, 6 = Write Single Reg, 16 = Write Multi Reg
        self.ref_address = ref_address # register address
        self.value = value

class OTNetworkAnomalyDetector:
    def __init__(self, authorized_masters=None, telemetry_range=(1000, 1050)):
        self.authorized_masters = authorized_masters or ["192.168.1.50"]
        self.telemetry_min, self.telemetry_max = telemetry_range
        
        # History for statistical learning
        self.packet_intervals = []
        self.last_packet_time = {}
        
        # Performance baseline metrics
        self.mean_interval = 0.5 # Default baseline of 500ms polling
        self.std_interval = 0.05
        
        # Counters
        self.total_processed = 0
        self.alarms_raised = 0
        
    def train_baseline(self, packets):
        """Build statistical baseline from normal traffic packets"""
        intervals = []
        for i in range(1, len(packets)):
            dt = packets[i].timestamp - packets[i-1].timestamp
            intervals.append(dt)
            
        if intervals:
            self.mean_interval = sum(intervals) / len(intervals)
            # Standard deviation calculation
            variance = sum((x - self.mean_interval) ** 2 for x in intervals) / len(intervals)
            self.std_interval = math.sqrt(variance)
            if self.std_interval == 0:
                self.std_interval = 0.001
            print(f"[DETECTOR INITIALIZED] Baseline trained on {len(packets)} packets.")
            print(f"                       Mean Polling Interval: {self.mean_interval*1000:.1f}ms, Std Dev: {self.std_interval*1000:.1f}ms")

    def process_packet(self, packet):
        self.total_processed += 1
        alerts = []
        
        # Rule 1: Deep Packet Inspection (DPI) - Unauthorized Master IP
        if packet.src_ip not in self.authorized_masters:
            alerts.append(f"CRITICAL: Unauthorized IP {packet.src_ip} interacting with PLC {packet.dest_ip}")
            
        # Rule 2: DPI - Write Command (Potential Industrial Sabotage)
        # Function code 5 (Write Single Coil), 6 (Write Single Register), 15, 16 are write functions
        if packet.function_code in [5, 6, 15, 16]:
            # Writes should be heavily restricted or generate warning events
            if packet.src_ip not in self.authorized_masters:
                alerts.append(f"CRITICAL: Rogue write command FC={packet.function_code} to Reg {packet.ref_address} with Val={packet.value} from {packet.src_ip}")
            else:
                alerts.append(f"WARNING: Authorized write command FC={packet.function_code} to Reg {packet.ref_address} Val={packet.value}")

        # Rule 3: DPI - Out of Bounds Register Access (Scanning / Reconnaissance)
        if packet.ref_address < self.telemetry_min or packet.ref_address > self.telemetry_max:
            # Normal SCADA only reads telemetry registers 1000-1050
            alerts.append(f"WARNING: Out-of-bounds register access to Address {packet.ref_address} (Reconnaissance Scan)")

        # Rule 4: Statistical Anomaly - Timing/Frequency (DoS or Replay attack)
        key = (packet.src_ip, packet.dest_ip)
        if key in self.last_packet_time:
            interval = packet.timestamp - self.last_packet_time[key]
            # Calculate Z-score for polling interval
            z_score = abs(interval - self.mean_interval) / self.std_interval
            
            # If Z-score is very high (timing anomaly), flag it
            if z_score > 4.5 and interval < self.mean_interval:
                alerts.append(f"ANOMALY: High-frequency polling rate deviation (Interval: {interval*1000:.1f}ms, Z-Score: {z_score:.2f})")
                
        self.last_packet_time[key] = packet.timestamp
        
        if alerts:
            self.alarms_raised += len(alerts)
            return False, alerts
        return True, []


def simulate_network():
    # 1. Generate normal baseline SCADA polling traffic (192.168.1.50 -> PLC 192.168.1.100)
    # Reading registers 1000-1010 every 500ms
    normal_traffic = []
    current_time = 0.0
    for i in range(100):
        # Normal polling with slight jitter
        current_time += 0.5 + random.uniform(-0.02, 0.02)
        # Random register in normal range
        reg = random.randint(1000, 1010)
        normal_traffic.append(ModbusPacket(current_time, "192.168.1.50", "192.168.1.100", 3, reg))
        
    detector = OTNetworkAnomalyDetector(authorized_masters=["192.168.1.50"])
    detector.train_baseline(normal_traffic)
    
    # 2. Simulate active live traffic with injection of cyber attacks
    print("\nProcessing Live OT Network Stream...")
    print("Time(s)\tSource IP\tFC\tReg\tStatus\tAlerts / Details")
    print("-" * 100)
    
    live_traffic = []
    
    # Standard Polling
    for i in range(20):
        current_time += 0.5 + random.uniform(-0.02, 0.02)
        live_traffic.append(ModbusPacket(current_time, "192.168.1.50", "192.168.1.100", 3, random.randint(1000, 1010)))
        
    # Attack 1: Scanning Attack (Reconnaissance) from rogue laptop (192.168.1.75)
    # Scans sequential registers outside normal range at high speed
    scan_start_time = current_time + 1.0
    for reg in range(1000, 1080, 5):
        scan_start_time += 0.05 # Rapid scanning (50ms interval)
        live_traffic.append(ModbusPacket(scan_start_time, "192.168.1.75", "192.168.1.100", 3, reg))
        
    # Standard Polling resumes
    current_time = scan_start_time + 1.0
    for i in range(15):
        current_time += 0.5 + random.uniform(-0.02, 0.02)
        live_traffic.append(ModbusPacket(current_time, "192.168.1.50", "192.168.1.100", 3, random.randint(1000, 1010)))
        
    # Attack 2: Write command to oil dump valve (unauthorized command injection)
    current_time += 0.5
    live_traffic.append(ModbusPacket(current_time, "192.168.1.75", "192.168.1.100", 6, 2005, value=100)) # Write 100 to dump valve
    
    # Attack 3: Denial of Service (DoS) flood from 192.168.1.75
    flood_time = current_time + 0.5
    for i in range(10):
        flood_time += 0.01 # 10ms intervals
        live_traffic.append(ModbusPacket(flood_time, "192.168.1.75", "192.168.1.100", 3, 1001))
        
    # Process the live traffic stream through the detector
    for packet in live_traffic:
        is_normal, alerts = detector.process_packet(packet)
        
        status = "OK"
        if not is_normal:
            status = "ALARM"
            
        if status == "ALARM":
            for alert in alerts:
                # Highlight critical alerts
                print(f"{packet.timestamp:.2f}s\t{packet.src_ip}\t{packet.function_code}\t{packet.ref_address}\t[{status}]\t{alert}")
        else:
            # Print a sample of normal packets
            if random.random() < 0.15:
                print(f"{packet.timestamp:.2f}s\t{packet.src_ip}\t{packet.function_code}\t{packet.ref_address}\t[{status}]\tNormal Telemetry Polling")
                
    print("\n==========================================================")
    print("DETECTOR SUMMARY REPORT")
    print(f"Total Network Transactions Analyzed: {detector.total_processed}")
    print(f"Total Cyber Threat Alerts Generated: {detector.alarms_raised}")
    print("Security Posture: Critical Alarms Raised. Threat Contained.")
    print("==========================================================")

if __name__ == "__main__":
    simulate_network()
