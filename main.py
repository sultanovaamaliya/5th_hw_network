#!/usr/bin/env python3

import argparse
import datetime
import select
import signal
import socket
import sys
import struct
import re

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


class Token:
    def __init__(self, kind: str, val: str):
        self.kind = kind
        self.val = val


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

class PcapWriter:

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

def matches_simple_filter(pkt, proto, host, port):

def format_summary_line(pkt):

def format_verbose_lines(pkt):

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