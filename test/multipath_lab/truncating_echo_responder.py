"""Answer ICMP echo requests with replies whose payload is cut to N bytes.

Used by multipath_lab.sh to emulate middleboxes/hosts that return truncated
echo replies. Run with the kernel's own echo replies disabled.
"""
import socket
import struct
import sys


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def main() -> None:
    keep = int(sys.argv[1])
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    while True:
        pkt, (src, _) = sock.recvfrom(4096)
        icmp = pkt[(pkt[0] & 0x0F) * 4:]
        if icmp[0] != 8:  # echo request only
            continue
        reply = bytearray(b"\0\0\0\0" + icmp[4:8] + icmp[8:8 + keep])
        reply[2:4] = struct.pack("!H", checksum(bytes(reply)))
        sock.sendto(bytes(reply), (src, 0))


if __name__ == "__main__":
    main()
