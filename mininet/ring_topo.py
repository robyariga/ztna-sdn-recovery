from mininet.topo import Topo

class RingTopo(Topo):
    def build(self):
        switches = []
        for i in range(1, 5):
            s = self.addSwitch('s%d' % i, protocols='OpenFlow13')
            h = self.addHost('h%d' % i, ip='10.0.0.%d/24' % i,
                             mac='00:00:00:00:00:0%d' % i)
            self.addLink(h, s, port1=0, port2=1)      # host selalu di port 1
            switches.append(s)

        # ring: s1->s2->s3->s4->s1
        for i in range(4):
            a = switches[i]
            b = switches[(i + 1) % 4]
            self.addLink(a, b, port1=2, port2=3)      # port2 = next, port3 = prev

topos = {'ring': (lambda: RingTopo())}
