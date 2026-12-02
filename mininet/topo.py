#!/usr/bin/env python3
"""
topo.py -- Topologi ZTNA-ODL, 2 VM terpisah.

    VM1 (ODL)     : 192.168.56.102  -- RESTCONF :8181, OpenFlow :6653
    VM2 (Mininet) : 192.168.56.101  -- VM ini sendiri

Jalankan di VM2:
    sudo python3 topo.py --uplink enp0s8

Data plane : h1-h4 (10.0.0.0/24) via s1-s4, dikendalikan ODL.
Mgmt plane : h1-h4 (172.16.0.0/24) via mgmt0 -> NAT -> VM1, SELALU terbuka.

Kenapa mgmt-plane dipisah: kalau login/refresh-session lewat data-plane, device
yang belum login akan terkena enforcement sebelum sempat login (chicken-and-egg).
Mgmt-plane memberi jalur kontrol yang tidak pernah diblokir, meniru out-of-band
management di jaringan nyata.
"""
import argparse

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSBridge, OVSSwitch, RemoteController
from mininet.nodelib import NAT
from mininet.topo import Topo

MGMT_SUBNET = "172.16.0.0/24"
NAT_IP = "172.16.0.1"
RESTCONF_PORT = 8181
ODL_IP_DEFAULT = "192.168.56.104"

HOSTS = [
    ("h1", "10.0.0.1", "00:00:00:00:00:01", "172.16.0.11"),  # Research
    ("h2", "10.0.0.2", "00:00:00:00:00:02", "172.16.0.12"),  # Guest
    ("h3", "10.0.0.3", "00:00:00:00:00:03", "172.16.0.13"),  # IoT
    ("h4", "10.0.0.4", "00:00:00:00:00:04", "172.16.0.14"),  # Server (resource)
]


class ZtnaTopo(Topo):
    def build(self):
        data_switches = [
            self.addSwitch(f"s{i}", dpid=str(i), protocols="OpenFlow13")
            for i in range(1, 5)
        ]
        mgmt_switch = self.addSwitch("mgmt0", cls=OVSBridge)

        for idx, (name, ip, mac, _mgmt) in enumerate(HOSTS):
            host = self.addHost(name, ip=f"{ip}/24", mac=mac)
            self.addLink(host, data_switches[idx], cls=TCLink, bw=100)  # eth0: data
            self.addLink(host, mgmt_switch, cls=TCLink, bw=100)         # eth1: mgmt

        for i in range(len(data_switches) - 1):
            self.addLink(data_switches[i], data_switches[i + 1], cls=TCLink, bw=100)


def run(controller_ip, controller_port, uplink_iface, control_plane_ip):
    net = Mininet(topo=ZtnaTopo(), switch=OVSSwitch, controller=None,
                  link=TCLink, autoSetMacs=False)
    net.addController("c0", controller=RemoteController,
                      ip=controller_ip, port=controller_port)

    nat0 = net.addHost("nat0", cls=NAT, ip=f"{NAT_IP}/24", subnet=MGMT_SUBNET,
                       inNamespace=False, localIntf=uplink_iface)
    net.addLink(nat0, net.get("mgmt0"))
    nat0.configDefault()

    # Balasan RESTCONF harus lolos; koneksi baru dari luar tetap diblokir.
    nat0.cmd(f"iptables -I FORWARD 1 -i {uplink_iface} -d {MGMT_SUBNET} "
             f"-m state --state ESTABLISHED,RELATED -j ACCEPT")
    # Allowlist ketat: HANYA RESTCONF ke VM1 yang boleh keluar dari mgmt-plane.
    nat0.cmd(f"iptables -A FORWARD -s {MGMT_SUBNET} -p tcp "
             f"-d {control_plane_ip} --dport {RESTCONF_PORT} -j ACCEPT")
    nat0.cmd(f"iptables -A FORWARD -s {MGMT_SUBNET} -j DROP")

    net.start()

    for name, _ip, _mac, mgmt_ip in HOSTS:
        host = net.get(name)
        host.cmd(f"ip addr add {mgmt_ip}/24 dev {name}-eth1")
        host.cmd(f"ip link set {name}-eth1 up")
        host.cmd(f"ip route add 192.168.56.0/24 via {NAT_IP} dev {name}-eth1")

    info(f"\n*** Topologi siap. ODL (VM1): {control_plane_ip}:{RESTCONF_PORT}\n")
    info("*** h1=Research  h2=Guest  h3=IoT  h4=Server(dilindungi)\n")
    info("*** Tunggu ~15-20 detik sampai switch terhubung, lalu: mininet> pingall\n\n")
    info("*** Cek koneksi ke ODL dari host:\n")
    info(f"***   mininet> h1 curl -s -u admin:admin "
         f"http://{control_plane_ip}:{RESTCONF_PORT}/rests/data/ztna-trust:trust-config\n\n")
    info("*** Ukur packet-rate h1 (untuk faktor N):\n")
    info("***   mininet> h1 python3 /path/measure_rate.py h1-eth0\n\n")

    CLI(net)
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    parser = argparse.ArgumentParser(description="Topologi ZTNA-ODL (2 VM)")
    parser.add_argument("--controller", default=ODL_IP_DEFAULT)
    parser.add_argument("--port", type=int, default=6653)
    parser.add_argument("--uplink", required=True,
                        help="Interface ASLI VM2 yang menghadap 192.168.56.0/24 (cek `ip addr`)")
    parser.add_argument("--control-plane-ip", default=ODL_IP_DEFAULT)
    args = parser.parse_args()
    run(args.controller, args.port, args.uplink, args.control_plane_ip)
