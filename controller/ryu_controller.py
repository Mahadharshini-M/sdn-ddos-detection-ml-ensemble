"""
Ryu SDN Controller Application for Flow Statistics Collection & Monitoring
OpenFlow 1.3 implementation with periodic FlowStats polling.

Functions:
1. Performs standard L2 learning switch forwarding with flow installation.
2. Periodically sends OFPFlowStatsRequest to the switch every N seconds.
3. Parses flow statistics (packet_count, byte_count, duration_sec, duration_nsec, match fields).
4. Computes derived rates (packet_rate, byte_rate, average packet size).
5. Exports structured flow features to CSV / JSON for ML dataset creation and live inference.
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, in_proto
from ryu.lib import hub
import os
import csv
import time
import json
import urllib.request
import urllib.error

class DDoSDetectionController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(DDoSDetectionController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.backend_url = os.environ.get("BACKEND_URL", "http://127.0.0.1:3000")
        self.monitor_thread = hub.spawn(self._monitor_flow_stats)
        
        # CSV Logging for Dataset Collection
        self.csv_filepath = os.path.join(os.path.dirname(__file__), "..", "data", "raw", "sdn_flow_stats.csv")
        self._init_csv()
        self.logger.info("DDoSDetectionController initialized. Waiting for OpenFlow switches...")

    def _init_csv(self):
        """Initializes raw flow dataset CSV file with header fields."""
        os.makedirs(os.path.dirname(self.csv_filepath), exist_ok=True)
        if not os.path.exists(self.csv_filepath):
            with open(self.csv_filepath, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'timestamp',
                    'datapath_id',
                    'ip_src',
                    'ip_dst',
                    'ip_proto',
                    'src_port',
                    'dst_port',
                    'packet_count',
                    'byte_count',
                    'duration_sec',
                    'duration_nsec',
                    'packet_rate',
                    'byte_rate',
                    'avg_packet_size',
                    'label'  # 'NORMAL' or 'DDoS' set during controlled test runs
                ])

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Handle initial handshake and install table-miss flow entry (send to controller)."""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        self.datapaths[datapath.id] = datapath
        self.logger.info(f"Switch connected: Datapath ID {datapath.id}")

        # Install table-miss flow entry with priority 0
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, idle_timeout=20, hard_timeout=100):
        """Install flow rule to switch flow table with idle and hard timeouts."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(
                datapath=datapath, buffer_id=buffer_id, priority=priority,
                match=match, instructions=inst, idle_timeout=idle_timeout, hard_timeout=hard_timeout
            )
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath, priority=priority,
                match=match, instructions=inst, idle_timeout=idle_timeout, hard_timeout=hard_timeout
            )
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        """Handle incoming Packet-In messages for standard L2 learning switch operation."""
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # Learn MAC address to avoid flooding next time
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # If destination known, install flow rule with IP matches if present
        if out_port != ofproto.OFPP_FLOOD:
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if ip_pkt:
                match = parser.OFPMatch(
                    in_port=in_port,
                    eth_type=0x0800,
                    ipv4_src=ip_pkt.src,
                    ipv4_dst=ip_pkt.dst,
                    ip_proto=ip_pkt.proto
                )
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                    return

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id,
            in_port=in_port, actions=actions, data=data
        )
        datapath.send_msg(out)

    def _monitor_flow_stats(self):
        """Periodic loop requesting Flow Stats from all registered switches."""
        while True:
            for dp in self.datapaths.values():
                self._send_flow_stats_request(dp)
            hub.sleep(2)  # Request statistics every 2 seconds

    def _send_flow_stats_request(self, datapath):
        """Send OFPFlowStatsRequest to collect flow entries from switch table."""
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        """Process Flow Stats Reply from switch, extract features, and record metrics."""
        body = ev.msg.body
        dpid = ev.msg.datapath.id
        current_time = time.time()

        for stat in [f for f in body if f.priority == 1]:  # Filter out table-miss entry (priority 0)
            duration = stat.duration_sec + (stat.duration_nsec / 1e9)
            packet_rate = stat.packet_count / duration if duration > 0 else 0.0
            byte_rate = stat.byte_count / duration if duration > 0 else 0.0
            avg_pkt_size = stat.byte_count / stat.packet_count if stat.packet_count > 0 else 0.0

            ip_src = stat.match.get('ipv4_src', '0.0.0.0')
            ip_dst = stat.match.get('ipv4_dst', '0.0.0.0')
            ip_proto = stat.match.get('ip_proto', 0)
            src_port = stat.match.get('tcp_src', stat.match.get('udp_src', 0))
            dst_port = stat.match.get('tcp_dst', stat.match.get('udp_dst', 0))

            # Logging extracted feature vector
            self.logger.info(
                f"[FLOW STAT] Switch {dpid} | {ip_src} -> {ip_dst} (Proto: {ip_proto}) | "
                f"Pkts: {stat.packet_count} | Rate: {packet_rate:.1f} pkts/s | Duration: {duration:.2f}s"
            )

            # Transmit telemetry feature vector to unified Backend API for ML Ensemble Inference
            self._send_to_backend_api(ev.msg.datapath, {
                "source": "ryu",
                "datapath_id": dpid,
                "ip_src": ip_src,
                "ip_dst": ip_dst,
                "ip_proto": ip_proto,
                "src_port": src_port,
                "dst_port": dst_port,
                "packet_count": stat.packet_count,
                "byte_count": stat.byte_count,
                "duration_sec": round(duration, 2),
                "packet_rate": round(packet_rate, 2),
                "byte_rate": round(byte_rate, 2),
                "avg_packet_size": round(avg_pkt_size, 2)
            })

    def _send_to_backend_api(self, datapath, flow_features):
        """Asynchronously send extracted flow statistics to the Backend API for ML Ensemble prediction."""
        candidate_urls = [self.backend_url]
        if "3000" not in self.backend_url:
            candidate_urls.append("http://127.0.0.1:3000")
        if "8000" not in self.backend_url:
            candidate_urls.append("http://127.0.0.1:8000")

        for target_url in candidate_urls:
            try:
                url = f"{target_url}/api/predict"
                data_bytes = json.dumps(flow_features).encode('utf-8')
                req = urllib.request.Request(
                    url,
                    data=data_bytes,
                    headers={'Content-Type': 'application/json', 'X-Source': 'ryu-controller'},
                    method='POST'
                )
                with urllib.request.urlopen(req, timeout=1.5) as response:
                    if response.status == 200:
                        resp_body = json.loads(response.read().decode('utf-8'))
                        if resp_body.get("is_ddos"):
                            self.logger.warning(
                                f"[ALERT DETECTED BY ENSEMBLE] {resp_body.get('prediction')} | "
                                f"Confidence: {resp_body.get('confidence_pct')}% | Vector: {flow_features['ip_src']} -> {flow_features['ip_dst']}"
                            )
                            # Trigger automated OpenFlow 1.3 mitigation rule if flagged
                            self._install_drop_flow(datapath, flow_features)
                        return
            except Exception:
                continue

    def _install_drop_flow(self, datapath, flow_features):
        """Installs high-priority OpenFlow 1.3 DROP flow mod to isolate malicious traffic."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        match = parser.OFPMatch(
            eth_type=0x0800,
            ipv4_src=flow_features["ip_src"],
            ipv4_dst=flow_features["ip_dst"],
            ip_proto=flow_features["ip_proto"]
        )
        
        # Empty instructions/actions list drops matching packets on switch hardware
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=65535,
            match=match,
            instructions=inst,
            idle_timeout=60,
            hard_timeout=120
        )
        datapath.send_msg(mod)
        self.logger.info(
            f"[OPENFLOW MITIGATION INSTALLED] Switch {datapath.id}: OFPFlowMod DROP applied "
            f"for {flow_features['ip_src']} -> {flow_features['ip_dst']} (Proto {flow_features['ip_proto']})"
        )
