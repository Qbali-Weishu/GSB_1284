#!/usr/bin/env python3
"""
底层网络端口扫描工具
功能：
1. 对指定IP段进行并发端口扫描
2. 记录每个开放端口的TCP三次握手RTT
3. 表格输出，按耗时排序
"""

import argparse
import ipaddress
import socket
import struct
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class PortResult:
    """端口扫描结果"""
    ip: str
    port: int
    is_open: bool
    rtt_ms: float
    error: Optional[str] = None


class TCPScanner:
    """TCP端口扫描器 - 底层实现，测量三次握手RTT"""
    
    def __init__(self, timeout: float = 2.0):
        """
        初始化扫描器
        :param timeout: 连接超时时间（秒）
        """
        self.timeout = timeout
    
    def scan_port(self, ip: str, port: int) -> PortResult:
        """
        扫描单个端口，测量TCP三次握手RTT
        
        注意：在应用层使用connect()测量的是从SYN到SYN+ACK的时间，
        近似于三次握手的RTT。
        """
        sock = None
        start_time = 0.0
        error_msg = None
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            start_time = time.perf_counter()
            sock.connect((ip, port))
            end_time = time.perf_counter()
            
            rtt_ms = (end_time - start_time) * 1000
            return PortResult(
                ip=ip,
                port=port,
                is_open=True,
                rtt_ms=rtt_ms
            )
            
        except socket.timeout:
            end_time = time.perf_counter()
            rtt_ms = (end_time - start_time) * 1000 if start_time > 0 else self.timeout * 1000
            return PortResult(
                ip=ip,
                port=port,
                is_open=False,
                rtt_ms=rtt_ms,
                error="Timeout"
            )
            
        except ConnectionRefusedError:
            end_time = time.perf_counter()
            rtt_ms = (end_time - start_time) * 1000 if start_time > 0 else 0
            return PortResult(
                ip=ip,
                port=port,
                is_open=False,
                rtt_ms=rtt_ms,
                error="Connection Refused"
            )
            
        except Exception as e:
            end_time = time.perf_counter()
            rtt_ms = (end_time - start_time) * 1000 if start_time > 0 else 0
            return PortResult(
                ip=ip,
                port=port,
                is_open=False,
                rtt_ms=rtt_ms,
                error=str(e)
            )
            
        finally:
            if sock:
                try:
                    sock.close()
                except:
                    pass


def parse_ip_range(ip_input: str) -> List[str]:
    """
    解析IP段输入，支持以下格式：
    - 单个IP: 192.168.1.1
    - CIDR: 192.168.1.0/24
    - 范围: 192.168.1.1-192.168.1.10
    - 主机名: localhost, example.com
    """
    ips = []
    
    if '-' in ip_input:
        start_ip_str, end_ip_str = ip_input.split('-', 1)
        try:
            start_ip = ipaddress.IPv4Address(start_ip_str.strip())
            end_ip = ipaddress.IPv4Address(end_ip_str.strip())
            if start_ip > end_ip:
                start_ip, end_ip = end_ip, start_ip
            current = start_ip
            while current <= end_ip:
                ips.append(str(current))
                current += 1
        except ipaddress.AddressValueError:
            pass
    elif '/' in ip_input:
        try:
            network = ipaddress.IPv4Network(ip_input, strict=False)
            for ip in network.hosts():
                ips.append(str(ip))
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            pass
    else:
        try:
            ip = ipaddress.ip_address(ip_input)
            ips.append(str(ip))
        except ValueError:
            try:
                resolved_ips = socket.gethostbyname_ex(ip_input)[2]
                for resolved_ip in resolved_ips:
                    ips.append(resolved_ip)
            except (socket.gaierror, socket.herror):
                pass
    
    if not ips:
        raise ValueError(f"无法解析IP地址: {ip_input}")
    
    return ips


def parse_port_range(port_input: str) -> List[int]:
    """
    解析端口范围输入，支持以下格式：
    - 单个端口: 80
    - 范围: 1-1000
    - 逗号分隔: 80,443,8080
    """
    ports = []
    
    if ',' in port_input:
        port_parts = port_input.split(',')
        for part in port_parts:
            ports.extend(parse_port_range(part.strip()))
    elif '-' in port_input:
        start_port_str, end_port_str = port_input.split('-', 1)
        try:
            start_port = int(start_port_str.strip())
            end_port = int(end_port_str.strip())
            if start_port > end_port:
                start_port, end_port = end_port, start_port
            for port in range(start_port, end_port + 1):
                if 1 <= port <= 65535:
                    ports.append(port)
        except ValueError:
            pass
    else:
        try:
            port = int(port_input.strip())
            if 1 <= port <= 65535:
                ports.append(port)
        except ValueError:
            pass
    
    if not ports:
        raise ValueError(f"无法解析端口范围: {port_input}")
    
    return ports


def print_results_table(results: List[PortResult], show_closed: bool = False):
    """
    以表格形式打印扫描结果，按耗时排序
    """
    if not results:
        print("\n未找到任何扫描结果。")
        return
    
    filtered_results = results
    if not show_closed:
        filtered_results = [r for r in results if r.is_open]
    
    if not filtered_results:
        print("\n未发现开放端口。")
        return
    
    sorted_results = sorted(filtered_results, key=lambda x: x.rtt_ms)
    
    print("\n" + "=" * 60)
    print("扫描结果 (按连接耗时排序)")
    print("=" * 60)
    
    print(f"{'IP地址':<15} {'端口号':<8} {'状态':<10} {'连接耗时(ms)':<15} {'说明'}")
    print("-" * 60)
    
    for result in sorted_results:
        status = "开放" if result.is_open else "关闭"
        ip_display = result.ip if len(results) > 1 and len(set(r.ip for r in results)) > 1 else ""
        note = "" if result.is_open else (result.error or "")
        
        if ip_display:
            print(f"{ip_display:<15} {result.port:<8} {status:<10} {result.rtt_ms:<15.3f} {note}")
        else:
            print(f"{'':<15} {result.port:<8} {status:<10} {result.rtt_ms:<15.3f} {note}")
    
    print("=" * 60)
    
    open_count = sum(1 for r in results if r.is_open)
    closed_count = len(results) - open_count
    print(f"\n总计: 扫描 {len(results)} 个端口")
    print(f"      开放: {open_count} 个")
    print(f"      关闭/超时: {closed_count} 个")


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description="底层网络端口扫描工具 - 支持并发扫描和RTT测量",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python port_scanner.py --ip localhost --ports 5000-6000
  python port_scanner.py --ip 192.168.1.0/24 --ports 80,443,8080 --threads 50
  python port_scanner.py --ip 192.168.1.1-192.168.1.10 --ports 1-1000
        """
    )
    
    parser.add_argument("--ip", required=True, help="目标IP地址/段 (支持: 单个IP, CIDR, IP范围, 主机名)")
    parser.add_argument("--ports", required=True, help="目标端口 (支持: 单个端口, 端口范围, 逗号分隔)")
    parser.add_argument("--threads", type=int, default=100, help="并发线程数 (默认: 100)")
    parser.add_argument("--timeout", type=float, default=2.0, help="连接超时时间(秒) (默认: 2.0)")
    parser.add_argument("--show-closed", action="store_true", help="显示关闭的端口")
    
    args = parser.parse_args()
    
    try:
        ips = parse_ip_range(args.ip)
        ports = parse_port_range(args.ports)
    except ValueError as e:
        print(f"错误: {e}")
        return
    
    total_targets = len(ips) * len(ports)
    print(f"\n开始扫描...")
    print(f"目标IP: {args.ip} (共 {len(ips)} 个IP地址)")
    print(f"目标端口: {args.ports} (共 {len(ports)} 个端口)")
    print(f"并发线程: {args.threads}")
    print(f"超时时间: {args.timeout} 秒")
    print(f"总计目标: {total_targets}")
    print("-" * 60)
    
    scanner = TCPScanner(timeout=args.timeout)
    results: List[PortResult] = []
    results_lock = threading.Lock()
    
    start_time = time.time()
    
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {}
        scan_count = 0
        
        for ip in ips:
            for port in ports:
                future = executor.submit(scanner.scan_port, ip, port)
                futures[future] = (ip, port)
                scan_count += 1
        
        completed = 0
        for future in as_completed(futures):
            try:
                result = future.result()
                with results_lock:
                    results.append(result)
                completed += 1
                if completed % 100 == 0:
                    print(f"\r进度: {completed}/{total_targets}", end="", flush=True)
            except Exception as e:
                ip, port = futures[future]
                print(f"\n扫描 {ip}:{port} 时出错: {e}")
    
    end_time = time.time()
    scan_duration = end_time - start_time
    
    print(f"\r进度: {total_targets}/{total_targets}", end="", flush=True)
    print(f"\n扫描完成! 耗时: {scan_duration:.2f} 秒")
    
    print_results_table(results, show_closed=args.show_closed)


if __name__ == "__main__":
    main()
