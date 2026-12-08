"""
SDN Network Topology Definition for DDoS Detection Experiment
Using Mininet with OpenFlow 1.3 switch and Ryu remote controller.

Topology:
  h1 (10.0.0.1) ---\
  h2 (10.0.0.2) ---- s1 (OpenFlow Switch) ----- Ryu Controller (c0 @ 127.0.0.1:6653)
  h3 (10.0.0.3) ---/
"""

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

class DDoSDetectionTopo(Topo):
    """
    Simple custom topology for DDoS traffic collection & detection.
    h1: Normal Client (Legitimate traffic generator)
    h2: Attacker Host (Simulated DDoS/Flooding traffic generator)
    h3: Target Server (Web/App server receiver)
    s1: OpenFlow 1.3 Enabled Switch
    """
    def build(self):
        # Add OpenFlow switch with OF1.3 protocol support
        s1 = self.addSwitch('s1', protocols='OpenFlow13')

        # Add 3 hosts with standard static IPs and MAC addresses
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')

        # Add bidirectional links with standard bandwidth parameters
        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)

def run_sdn_network():
    """Start Mininet network connected to remote Ryu controller."""
    topo = DDoSDetectionTopo()
    
    # Ryu Controller runs on 127.0.0.1:6653 (default OpenFlow port)
    controller = RemoteController('c0', ip='127.0.0.1', port=6653)
    
    net = Mininet(
        topo=topo,
        switch=OVSSwitch,
        controller=controller,
        autoSetMacs=True,
        autoStaticArp=True
    )
    
    info('*** Starting SDN Network...\n')
    net.start()
    
    info('*** Network is live. Verifying basic connectivity (pingAll)...\n')
    net.pingAll()
    
    info('*** Ready for traffic generation experiments. Entering CLI...\n')
    CLI(net)
    
    info('*** Stopping SDN Network...\n')
    net.stop()

topos = {'ddos_topo': (lambda: DDoSDetectionTopo())}

if __name__ == '__main__':
    setLogLevel('info')
    run_sdn_network()
