#!/usr/bin/env python3

import argparse
import datetime
import select
import signal
import socket
import sys
import struct
import re
import ipaddress
from typing import Optional


class FilterParser:
    def __init__(self, expr: str):
        self.tokens = tokenize(expr)
        self.pos = 0

    def parse(self):
        if not self.tokens:
            return lambda pkt: True
        tree = self.parse_or()
        if self.pos < len(self.tokens):
            raise ValueError(f"Неожиданный токен '{self.tokens[self.pos].val}'")
        return tree

    def parse_or(self):
        left = self.parse_and()
        while self.peek() and self.peek().kind == 'OR':
            self.get()
            right = self.parse_and()
            l_fn, r_fn = left, right
            left = lambda pkt, l=l_fn, r=r_fn: l(pkt) or r(pkt)
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.peek() and self.peek().kind not in ('OR', 'RPAREN'):
            if self.peek().kind == 'AND':
                self.get()
            right = self.parse_not()
            l_fn, r_fn = left, right
            left = lambda pkt, l=l_fn, r=r_fn: l(pkt) and r(pkt)
        return left

    def parse_not(self):
        if self.peek() and self.peek().kind == 'NOT':
            self.get()
            child = self.parse_not()
            return lambda pkt, c=child: not c(pkt)
        return self.parse_primary()

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def get(self):
        tok = self.peek()
        if not tok:
            raise ValueError("Неожиданный конец выражения фильтра")
        self.pos += 1
        return tok

    def parse_primary(self):
        tok = self.peek()
        if not tok:
            raise ValueError("Ожидалось условие фильтрации")

        if tok.kind == 'LPAREN':
            self.get()
            node = self.parse_or()
            closing = self.peek()
            if not closing or closing.kind != 'RPAREN':
                raise ValueError("Пропущена закрывающая скобка ')'")
            self.get()
            return node

        return self.parse_primitive()

    def parse_primitive(self):
        tok = self.get()
        if tok.kind == 'PROTO':
            p = tok.val
            if p == 'tcp':  return lambda pkt: pkt.proto == 'TCP'
            if p == 'udp':  return lambda pkt: pkt.proto == 'UDP'
            if p == 'ip':   return lambda pkt: pkt.ip_version == 4
            if p == 'ip6':  return lambda pkt: pkt.ip_version == 6

        direction = 'both'
        if tok.kind == 'DIR':
            direction = tok.val
            tok = self.get()

        if tok.kind == 'TYPE':
            ptype = tok.val
            val_tok = self.get()
            if ptype == 'host':
                return make_host_predicate(direction, val_tok.val)
            elif ptype == 'net':
                return make_net_predicate(direction, val_tok.val)
            elif ptype == 'port':
                return make_port_predicate(direction, val_tok.val)

        raise ValueError(f"Синтаксическая ошибка около '{tok.val}'")


class Token:
    def __init__(self, kind: str, val: str):
        self.kind = kind
        self.val = val


class Packet: #хр исх данные и разобр поля сет ур
    def __init__(self, raw: bytes, ts: float, iface: str):
        self.raw = raw
        self.ts = ts
        self.iface = iface
        self.length = len(raw)

        #Ethernet
        self.src_mac: Optional[str] = None
        self.dst_mac: Optional[str] = None
        self.eth_type: Optional[int] = None

        #Network (L3)
        self.ip_version: Optional[int] = None  # 4 или 6
        self.src_ip: Optional[str] = None
        self.dst_ip: Optional[str] = None

        #IPv4
        self.ipv4_ttl: Optional[int] = None
        self.ipv4_proto: Optional[int] = None
        self.ipv4_len: Optional[int] = None
        self.ipv4_id: Optional[int] = None
        self.ipv4_flags: Optional[str] = None
        self.ipv4_frag: Optional[int] = None
        self.ipv4_cksum: Optional[int] = None

        #IPv6
        self.ipv6_hop_limit: Optional[int] = None
        self.ipv6_nh: Optional[int] = None
        self.ipv6_payload_len: Optional[int] = None
        self.ipv6_flow: Optional[int] = None

        #Transport (L4)
        self.proto: Optional[str] = None  # 'TCP' или 'UDP'
        self.src_port: Optional[int] = None
        self.dst_port: Optional[int] = None

        #TCP
        self.tcp_seq: Optional[int] = None
        self.tcp_ack: Optional[int] = None
        self.tcp_flags_val: Optional[int] = None
        self.tcp_flags_str: Optional[str] = None
        self.tcp_win: Optional[int] = None
        self.tcp_cksum: Optional[int] = None

        #UDP
        self.udp_len: Optional[int] = None
        self.udp_cksum: Optional[int] = None


class PcapWriter: #пишет пакеты в формате pcap
    def __init__(self, filename: str):
        self.file = open(filename, "wb")
        hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        self.file.write(hdr)
        self.file.flush()

    def write_packet(self, raw: bytes, ts: float):
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        length = len(raw)
        pkt_hdr = struct.pack("<IIII", sec, usec, length, length)
        self.file.write(pkt_hdr + raw)
        self.file.flush()

    def close(self):
        if self.file and not self.file.closed:
            self.file.flush()
            self.file.close()


def tokenize(expr):
    tokens = []
    raw_tokens = re.findall(r'\(|\)|&&|\|\||!|[^\s()]+', expr)
    for t in raw_tokens:
        low = t.lower()
        if low in ('and', '&&'):
            tokens.append(Token('AND', 'and'))
        elif low in ('or', '||'):
            tokens.append(Token('OR', 'or'))
        elif low in ('not', '!'):
            tokens.append(Token('NOT', 'not'))
        elif low == '(':
            tokens.append(Token('LPAREN', '('))
        elif low == ')':
            tokens.append(Token('RPAREN', ')'))
        elif low in ('tcp', 'udp', 'ip', 'ip6'):
            tokens.append(Token('PROTO', low))
        elif low in ('src', 'dst'):
            tokens.append(Token('DIR', low))
        elif low in ('host', 'net', 'port'):
            tokens.append(Token('TYPE', low))
        else:
            tokens.append(Token('LITERAL', t))
    return tokens


def make_host_predicate(direction, host_str):
    try:
        target_ip = ipaddress.ip_address(host_str)
    except ValueError:
        target_ip = None

    def check(ip_str: Optional[str]) -> bool:
        if not ip_str:
            return False
        if target_ip is not None:
            try:
                return ipaddress.ip_address(ip_str) == target_ip
            except ValueError:
                return False
        return ip_str == host_str

    if direction == 'src':
        return lambda pkt: check(pkt.src_ip)
    elif direction == 'dst':
        return lambda pkt: check(pkt.dst_ip)
    return lambda pkt: check(pkt.src_ip) or check(pkt.dst_ip)


def make_net_predicate(direction, net_str):
    try:
        target_net = ipaddress.ip_network(net_str, strict=False)
    except ValueError as e:
        raise ValueError(f"Некорректная подсеть CIDR '{net_str}': {e}")

    def check(ip_str: Optional[str]) -> bool:
        if not ip_str:
            return False
        try:
            return ipaddress.ip_address(ip_str) in target_net
        except ValueError:
            return False

    if direction == 'src':
        return lambda pkt: check(pkt.src_ip)
    elif direction == 'dst':
        return lambda pkt: check(pkt.dst_ip)
    return lambda pkt: check(pkt.src_ip) or check(pkt.dst_ip)


def make_port_predicate(direction, port_str):
    try:
        port = int(port_str)
    except ValueError:
        raise ValueError(f"Некорректный номер порта: '{port_str}'")

    def check(pkt: Packet) -> bool:
        if pkt.proto not in ('TCP', 'UDP'):
            return False
        if direction == 'src':
            return pkt.src_port == port
        elif direction == 'dst':
            return pkt.dst_port == port
        return pkt.src_port == port or pkt.dst_port == port

    return check


def parse_packet(raw, ts, iface):
    pkt = Packet(raw, ts, iface)
    if len(raw) < 14:
        return pkt

    try:
        dst_mac_b, src_mac_b, eth_type = struct.unpack("!6s6sH", raw[:14])
        pkt.dst_mac = ":".join(f"{b:02x}" for b in dst_mac_b)
        pkt.src_mac = ":".join(f"{b:02x}" for b in src_mac_b)
        pkt.eth_type = eth_type
        offset = 14

        if eth_type == 0x8100 and len(raw) >= offset + 4:
            _, inner_type = struct.unpack("!HH", raw[offset:offset + 4])
            pkt.eth_type = inner_type
            eth_type = inner_type
            offset += 4

        l4_proto = None
        l4_offset = None

        if eth_type == 0x0800:
            if len(raw) < offset + 20:
                return pkt
            (v_ihl, _, total_len, ident, flags_frag, ttl,
             proto, cksum, src_b, dst_b) = struct.unpack("!BBHHHBBH4s4s", raw[offset:offset + 20])

            version = (v_ihl >> 4) & 0xF
            if version != 4:
                return pkt

            ihl = (v_ihl & 0xF) * 4
            if ihl < 20 or len(raw) < offset + ihl:
                return pkt

            pkt.ip_version = 4
            pkt.src_ip = socket.inet_ntoa(src_b)
            pkt.dst_ip = socket.inet_ntoa(dst_b)
            pkt.ipv4_ttl = ttl
            pkt.ipv4_proto = proto
            pkt.ipv4_len = total_len
            pkt.ipv4_id = ident
            pkt.ipv4_cksum = cksum

            flags_bits = (flags_frag >> 13) & 0x7
            pkt.ipv4_frag = (flags_frag & 0x1FFF) * 8
            f_list = []
            if flags_bits & 0x2:
                f_list.append("DF")
            if flags_bits & 0x1:
                f_list.append("MF")
            pkt.ipv4_flags = ",".join(f_list) if f_list else "0"

            l4_proto = proto
            l4_offset = offset + ihl

        elif eth_type == 0x86DD:
            if len(raw) < offset + 40:
                return pkt
            v_tc_flow, payload_len, next_header, hop_limit, src_b, dst_b = struct.unpack(
                "!IHBB16s16s", raw[offset:offset + 40]
            )
            version = (v_tc_flow >> 28) & 0xF
            if version != 6:
                return pkt

            pkt.ip_version = 6
            pkt.src_ip = socket.inet_ntop(socket.AF_INET6, src_b)
            pkt.dst_ip = socket.inet_ntop(socket.AF_INET6, dst_b)
            pkt.ipv6_hop_limit = hop_limit
            pkt.ipv6_nh = next_header
            pkt.ipv6_payload_len = payload_len
            pkt.ipv6_flow = v_tc_flow & 0xFFFFF

            l4_proto = next_header
            l4_offset = offset + 40

        if l4_offset is not None and l4_proto is not None:
            if l4_proto == 6 and len(raw) >= l4_offset + 20:
                sport, dport, seq, ack, offset_res, flags, win, cksum, _ = struct.unpack(
                    "!HHIIBBHHH", raw[l4_offset:l4_offset + 20]
                )
                data_offset = ((offset_res >> 4) & 0xF) * 4
                if data_offset >= 20 and len(raw) >= l4_offset + data_offset:
                    pkt.proto = 'TCP'
                    pkt.src_port = sport
                    pkt.dst_port = dport
                    pkt.tcp_seq = seq
                    pkt.tcp_ack = ack
                    pkt.tcp_flags_val = flags
                    pkt.tcp_flags_str = format_tcp_flags(flags)
                    pkt.tcp_win = win
                    pkt.tcp_cksum = cksum

            elif l4_proto == 17 and len(raw) >= l4_offset + 8:
                sport, dport, ulen, cksum = struct.unpack("!HHHH", raw[l4_offset:l4_offset + 8])
                pkt.proto = 'UDP'
                pkt.src_port = sport
                pkt.dst_port = dport
                pkt.udp_len = ulen
                pkt.udp_cksum = cksum

    except Exception:
        pass

    return pkt


def format_tcp_flags(flags):
    #Форматирует флаги TCP в стиле tcpdump: [S], [S.], [P.], [F.]...
    flag_chars = []
    if flags & 0x01: flag_chars.append('F') #FIN
    if flags & 0x02: flag_chars.append('S') #SYN
    if flags & 0x04: flag_chars.append('R') #RST
    if flags & 0x08: flag_chars.append('P') #PUSH
    if flags & 0x10: flag_chars.append('.') #ACK
    if flags & 0x20: flag_chars.append('U') #URG
    if flags & 0x40: flag_chars.append('E') #ECE
    if flags & 0x80: flag_chars.append('W') #CWR

    if not flag_chars:
        return "[none]"
    return f"[{''.join(flag_chars)}]"


def format_hex_dump(data):
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_bytes = " ".join(f"{b:02x}" for b in chunk)
        ascii_repr = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{i:04x}  {hex_bytes:<47}  {ascii_repr}")
    return "\n".join(lines)


def matches_simple_filter(pkt, proto, host, port):
    if proto:
        if pkt.proto != proto.upper():
            return False
    if host:
        try:
            target_ip = ipaddress.ip_address(host)
            src_m = (ipaddress.ip_address(pkt.src_ip) == target_ip) if pkt.src_ip else False
            dst_m = (ipaddress.ip_address(pkt.dst_ip) == target_ip) if pkt.dst_ip else False
            if not (src_m or dst_m):
                return False
        except ValueError:
            if host != pkt.src_ip and host != pkt.dst_ip:
                return False
    if port is not None:
        if pkt.proto not in ('TCP', 'UDP'):
            return False
        if pkt.src_port != port and pkt.dst_port != port:
            return False
    return True


def format_summary_line(pkt):
    dt = datetime.datetime.fromtimestamp(pkt.ts)
    time_str = dt.strftime("%H:%M:%S.%f")

    if pkt.proto in ('TCP', 'UDP'):
        proto_str = pkt.proto
    elif pkt.ip_version == 4:
        proto_str = f"IPv4(proto={pkt.ipv4_proto})"
    elif pkt.ip_version == 6:
        proto_str = f"IPv6(nh={pkt.ipv6_nh})"
    elif pkt.eth_type is not None:
        proto_str = f"ETH(type=0x{pkt.eth_type:04x})"
    else:
        proto_str = "UNKNOWN"

    if pkt.proto in ('TCP', 'UDP'):
        if pkt.ip_version == 6:
            src_str = f"[{pkt.src_ip}]:{pkt.src_port}"
            dst_str = f"[{pkt.dst_ip}]:{pkt.dst_port}"
        else:
            src_str = f"{pkt.src_ip}:{pkt.src_port}"
            dst_str = f"{pkt.dst_ip}:{pkt.dst_port}"
    elif pkt.src_ip and pkt.dst_ip:
        src_str = pkt.src_ip
        dst_str = pkt.dst_ip
    elif pkt.src_mac and pkt.dst_mac:
        src_str = pkt.src_mac
        dst_str = pkt.dst_mac
    else:
        src_str = "?"
        dst_str = "?"

    line = f"{time_str} {pkt.iface} {proto_str} {src_str} > {dst_str} {pkt.length}"
    if pkt.proto == 'TCP' and pkt.tcp_flags_str:
        line += f" {pkt.tcp_flags_str}"
    return line


def format_verbose_lines(pkt):
    lines = []
    if pkt.src_mac and pkt.dst_mac:
        lines.append(f"    Ethernet: src={pkt.src_mac} dst={pkt.dst_mac} type=0x{pkt.eth_type:04x}")

    if pkt.ip_version == 4:
        lines.append(
            f"    IPv4: src={pkt.src_ip} dst={pkt.dst_ip} ttl={pkt.ipv4_ttl} proto={pkt.ipv4_proto} "
            f"len={pkt.ipv4_len} id=0x{pkt.ipv4_id:04x} flags={pkt.ipv4_flags} "
            f"frag={pkt.ipv4_frag} cksum=0x{pkt.ipv4_cksum:04x}"
        )
    elif pkt.ip_version == 6:
        lines.append(
            f"    IPv6: src={pkt.src_ip} dst={pkt.dst_ip} hop_limit={pkt.ipv6_hop_limit} "
            f"nh={pkt.ipv6_nh} len={pkt.ipv6_payload_len} flow=0x{pkt.ipv6_flow:05x}"
        )

    if pkt.proto == 'TCP':
        lines.append(
            f"    TCP: sport={pkt.src_port} dport={pkt.dst_port} seq={pkt.tcp_seq} ack={pkt.tcp_ack} "
            f"flags={pkt.tcp_flags_str} win={pkt.tcp_win} cksum=0x{pkt.tcp_cksum:04x}"
        )
    elif pkt.proto == 'UDP':
        lines.append(
            f"    UDP: sport={pkt.src_port} dport={pkt.dst_port} len={pkt.udp_len} cksum=0x{pkt.udp_cksum:04x}"
        )
    return lines


def main():
    parser = argparse.ArgumentParser(
        prog="sniffer",
        description="Консольный сетевой сниффер пакетов",
        usage="sniffer [OPTIONS] -i IFACE [EXPRESSION]"
    )
    parser.add_argument("-i", "--interface", dest="interfaces", action="append", required=True,
                        help="Сетевой интерфейс для прослушивания (можно указывать несколько)")
    parser.add_argument("-w", dest="write_file", metavar="FILE", help="Записывать трафик в pcap-файл")
    parser.add_argument("-c", dest="count", type=int, metavar="N", help="Завершить после N пакетов")
    parser.add_argument("-v", dest="verbose", action="store_true", help="Подробный режим")
    parser.add_argument("-x", dest="hexdump", action="store_true", help="Вывод hex-дампа каждого пакета")

    parser.add_argument("--proto", choices=["tcp", "udp"], help="Фильтр по протоколу")
    parser.add_argument("--host", help="Фильтр по IP-адресу (отправитель или получатель)")
    parser.add_argument("--port", type=int, help="Фильтр по порту (любой из портов)")

    parser.add_argument("expression", nargs="*", help="Выражение фильтрации в стиле tcpdump")

    args = parser.parse_args()

    expr_str = " ".join(args.expression).strip()
    try:
        expr_predicate = FilterParser(expr_str).parse() if expr_str else lambda pkt: True
    except Exception as e:
        print(f"Ошибка в EXPRESSION: {e}", file=sys.stderr)
        sys.exit(1)

    pcap_writer = None
    if args.write_file:
        try:
            pcap_writer = PcapWriter(args.write_file)
        except OSError as e:
            print(f"Не удалось открыть файл для записи: {e}", file=sys.stderr)
            sys.exit(1)

    sockets = []
    sock_to_iface = {}
    ETH_P_ALL = 0x0003  #протоколы канального ур

    for iface in args.interfaces:
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            sock.bind((iface, 0))
            sockets.append(sock)
            sock_to_iface[sock] = iface
        except PermissionError:
            print("Ошибка: Для захвата пакетов требуются права root или CAP_NET_RAW.", file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            print(f"Ошибка открытия интерфейса '{iface}': {e}", file=sys.stderr)
            sys.exit(1)

    is_running = True

    def handle_signal(sig, frame):
        nonlocal is_running
        is_running = False

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    packet_counter = 0

    try:
        while is_running:
            readable, _, _ = select.select(sockets, [], [], 0.2)
            for sock in readable:
                if not is_running:
                    break

                ts = datetime.datetime.now().timestamp()
                iface = sock_to_iface[sock]

                raw_data, _ = sock.recvfrom(65535)

                pkt = parse_packet(raw_data, ts, iface)

                if not matches_simple_filter(pkt, args.proto, args.host, args.port):
                    continue
                if not expr_predicate(pkt):
                    continue

                packet_counter += 1

                if pcap_writer:
                    pcap_writer.write_packet(raw_data, ts)

                print(format_summary_line(pkt))

                if args.verbose:
                    for v_line in format_verbose_lines(pkt):
                        print(v_line)

                if args.hexdump:
                    print(format_hex_dump(raw_data))

                if args.count and packet_counter >= args.count:
                    is_running = False
                    break

    finally:
        if pcap_writer:
            pcap_writer.close()
        for s in sockets:
            s.close()


if __name__ == "__main__":
    main()