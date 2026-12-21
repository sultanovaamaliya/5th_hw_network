#!/usr/bin/env python3

import argparse
import datetime
import select
import signal
import socket
import sys

class FilterParser:
    def __init__(self):
    def parse(self):

class PcapWriter:

def parse_packet(raw_data, ts, iface):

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