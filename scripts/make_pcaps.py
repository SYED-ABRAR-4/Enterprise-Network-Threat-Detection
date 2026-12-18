from pathlib import Path

from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, Raw, wrpcap


OUT = Path("data/scenarios")
OUT.mkdir(parents=True, exist_ok=True)

BASE = 1700000000
INTERNAL = "192.0.2.10"
SERVER = "192.0.2.20"
EXTERNAL = "198.51.100.20"


def packet(src, dst, layer, offset):
    frame = Ether(
        src="02:00:00:00:00:01",
        dst="02:00:00:00:00:02"
    )

    p = frame / IP(src=src, dst=dst) / layer
    p.time = BASE + offset

    return p


def save(name, rows):
    wrpcap(
        str(OUT / f"{name}.pcap"),
        sorted(rows, key=lambda p: p.time)
    )


def syn(src, dst, sport, dport, offset):
    return packet(
        src,
        dst,
        TCP(sport=sport, dport=dport, flags="S"),
        offset
    )


def dns_pair(i, domain, rcode, offset):
    sport = 41000 + i

    query = DNS(
        id=i, rd=1,
        qd=DNSQR(qname=domain)
    )

    reply = DNS(
        id=i, qr=1, rd=1, ra=1,
        rcode=rcode,
        qd=DNSQR(qname=domain)
    )

    return [
        packet(
            INTERNAL, SERVER,
            UDP(sport=sport, dport=53) / query,
            offset
        ),
        packet(
            SERVER, INTERNAL,
            UDP(sport=53, dport=sport) / reply,
            offset + 0.05
        )
    ]


def main():

    # Scenario 1: Vertical port scanning
    save("01_vertical", [
        syn(INTERNAL, SERVER, 40000+i, 1000+i, i)
        for i in range(25)
    ])

    # Scenario 2: Horizontal port scanning
    save("02_horizontal", [
        syn(INTERNAL, f"192.0.2.{40+i}", 40100+i, 443, i)
        for i in range(12)
    ])

    # Scenario 3: Suspicious DNS activity
    rows = []

    for i in range(55):
        domain = (
            f"synthetic-observation-{i:02d}-abcdefghijk.invalid."
        )

        rows.extend(dns_pair(i, domain, 3, i))

    save("03_dns", rows)

    # Scenario 4: Abnormal outbound traffic
    rows = []

    for host in range(21):
        for i in range(60):
            data = (
                UDP(sport=42000+host, dport=5000)
                / Raw(b"A"*1000)
            )

            rows.append(packet(
                INTERNAL,
                f"198.51.100.{40+host}",
                data,
                i*0.5+host*0.01
            ))

    save("04_outbound", rows)

    # Scenario 5: Periodic and unexpected inbound connections
    rows = [
        packet(
            INTERNAL,
            EXTERNAL,
            UDP(sport=43000+i, dport=5001) / Raw(b"lab-check"),
            i*20
        )
        for i in range(8)
    ]

    rows.extend([
        syn("198.51.100.30", SERVER, 44000+i, 4444, 40+i)
        for i in range(3)
    ])

    save("05_beacon_inbound", rows)

    # Benign baseline for false-positive testing
    rows = dns_pair(90, "example.org.", 0, 0)

    rows.append(packet(
        INTERNAL,
        EXTERNAL,
        UDP(sport=45000, dport=443) / Raw(b"test"),
        5
    ))

    save("00_benign", rows)


if __name__ == "__main__":
    main()
