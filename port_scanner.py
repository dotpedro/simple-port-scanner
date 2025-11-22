#!/usr/bin/env python3
"""
Simple Port Scanner

Features:
- Choose scan range
- Detect service banners (best-effort)
- Save results to file (JSON or text)
"""

import argparse
import socket
import concurrent.futures
import json
from datetime import datetime
from typing import List, Dict, Any, Optional


COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-alt",
}


def scan_port(host: str, port: int, timeout: float, grab_banner: bool) -> Optional[Dict[str, Any]]:
    """
    Try to connect to a single TCP port.
    If open, optionally grab a banner.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))

            if result != 0:
                # Non-zero means connection failed/closed
                return None

            banner = None
            if grab_banner:
                try:
                    # Send a simple probe – many services respond with a banner.
                    sock.sendall(b"\r\n")
                    data = sock.recv(1024)
                    if data:
                        banner = data.decode(errors="ignore").strip()
                except Exception:
                    # Banner grabbing is best-effort; ignore errors
                    banner = None

            service = COMMON_SERVICES.get(port, "unknown")

            return {
                "port": port,
                "status": "open",
                "service_guess": service,
                "banner": banner,
            }

    except Exception:
        # Any unexpected exception during connect / banner grab -> treat as closed
        return None


def scan_range(host: str, start_port: int, end_port: int, timeout: float, grab_banner: bool, workers: int) -> List[Dict[str, Any]]:
    """
    Scan a range of ports concurrently.
    """
    open_ports: List[Dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(scan_port, host, port, timeout, grab_banner): port
            for port in range(start_port, end_port + 1)
        }

        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    # Sort results by port number
    open_ports.sort(key=lambda x: x["port"])
    return open_ports


def save_results(results: List[Dict[str, Any]], host: str, output_path: str) -> None:
    """
    Save scan results to a file.
    - .json  -> machine-readable JSON
    - other  -> simple human-readable text
    """
    metadata = {
        "target": host,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "open_port_count": len(results),
    }

    if output_path.lower().endswith(".json"):
        payload = {
            "metadata": metadata,
            "results": results,
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
    else:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(f"Scan results for {host}\n")
            f.write(f"Timestamp (UTC): {metadata['timestamp']}\n")
            f.write(f"Open ports: {metadata['open_port_count']}\n")
            f.write("=" * 40 + "\n\n")
            for entry in results:
                port = entry["port"]
                service = entry["service_guess"]
                banner = entry["banner"]
                f.write(f"Port {port} ({service}) is OPEN\n")
                if banner:
                    f.write(f"  Banner: {banner}\n")
                f.write("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Simple TCP port scanner for security beginners."
    )
    parser.add_argument(
        "target",
        help="Target hostname or IP address (e.g. 192.168.1.10 or example.com)",
    )
    parser.add_argument(
        "-s", "--start-port",
        type=int,
        default=1,
        help="Start of port range (default: 1)",
    )
    parser.add_argument(
        "-e", "--end-port",
        type=int,
        default=1024,
        help="End of port range (default: 1024)",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=100,
        help="Number of concurrent worker threads (default: 100)",
    )
    parser.add_argument(
        "--no-banners",
        action="store_true",
        help="Disable banner grabbing (faster).",
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        help="File to save results (supports .json or .txt and others).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.start_port < 1 or args.end_port > 65535 or args.start_port > args.end_port:
        raise SystemExit("Invalid port range. Must be between 1 and 65535 and start <= end.")

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        raise SystemExit(f"Could not resolve target: {args.target}")

    print(f"[+] Target: {args.target} ({target_ip})")
    print(f"[+] Port range: {args.start_port}-{args.end_port}")
    print(f"[+] Timeout: {args.timeout}s | Workers: {args.workers}")
    print(f"[+] Banner grabbing: {'enabled' if not args.no_banners else 'disabled'}")
    print("-" * 50)

    results = scan_range(
        host=target_ip,
        start_port=args.start_port,
        end_port=args.end_port,
        timeout=args.timeout,
        grab_banner=not args.no_banners,
        workers=args.workers,
    )

    if results:
        print(f"\n[+] Open ports found: {len(results)}\n")
        for entry in results:
            port = entry["port"]
            service = entry["service_guess"]
            banner = entry["banner"]
            print(f"Port {port}/tcp OPEN ({service})")
            if banner:
                print(f"  Banner: {banner}")
    else:
        print("\n[-] No open ports found in the specified range.")

    if args.output:
        save_results(results, args.target, args.output)
        print(f"\n[+] Results saved to: {args.output}")


if __name__ == "__main__":
    main()
