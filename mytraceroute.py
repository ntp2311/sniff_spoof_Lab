#!/usr/bin/env python3
from scapy.all import *

target = "8.8.8.8"
max_hops = 30

print (f"Traceroute to {target}")

for ttl in range(1, max_hops + 1):
	pkt = IP(dst = target, ttl = ttl) / ICMP()
	reply = sr1(pkt, timeout = 2, verbose = 0)
	
	if reply is None:
		print(f"{ttl}\t* * *")
		continue

	if reply.haslayer(ICMP) and reply[ICMP].type == 0:
		print("Reached destination")
		break

