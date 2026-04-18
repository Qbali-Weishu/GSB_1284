#!/usr/bin/env python3
"""
高效端口扫描工具 - 全连接扫描优化版
功能：
1. 全连接TCP端口扫描（无需root权限，真正可用）
2. 精确测量连接建立RTT
3. 区分端口状态：开放、关闭(RST)、过滤(无响应)
4. 优化的Banner抓取（先recv再HTTP探测）
5. 协议指纹识别（SSH-2.0、HTTP/1.1等）
6. 自适应并发控制（超时率高自动降速）
7. 动态列宽表格输出（检测终端宽度）
8. 支持CSV/JSON导出
"""

import argparse
import csv
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Dict, Callable, Tuple


class PortStatus(Enum):
    """端口状态枚举"""
    OPEN = "开放"
    CLOSED_RST = "关闭(RST)"
    FILTERED = "过滤(无响应)"
    UNKNOWN = "未知"


@dataclass
class PortResult:
    """端口扫描结果"""
    ip: str
    port: int
    status: PortStatus
    rtt_ms: float
    banner: Optional[str] = None
    protocol: Optional[str] = None
    error: Optional[str] = None
    
    def to_dict(self):
        return {
            "ip": self.ip,
            "port": self.port,
            "status": self.status.value,
            "rtt_ms": round(self.rtt_ms, 3),
            "banner": self.banner or "",
            "protocol": self.protocol or "",
            "error": self.error or ""
        }


class ScanStats:
    """扫描统计 - 用于自适应并发控制"""
    
    def __init__(self):
        self._lock = threading.Lock()
        self.total_scanned = 0
        self.timeout_count = 0
        self.error_count = 0
        self.open_count = 0
        self.closed_count = 0
    
    def record(self, status: PortStatus, is_timeout: bool = False):
        with self._lock:
            self.total_scanned += 1
            if is_timeout:
                self.timeout_count += 1
            if status == PortStatus.OPEN:
                self.open_count += 1
            elif status == PortStatus.CLOSED_RST:
                self.closed_count += 1
            elif status == PortStatus.UNKNOWN:
                self.error_count += 1
    
    @property
    def timeout_rate(self) -> float:
        with self._lock:
            if self.total_scanned == 0:
                return 0.0
            return self.timeout_count / self.total_scanned
    
    @property
    def error_rate(self) -> float:
        with self._lock:
            if self.total_scanned == 0:
                return 0.0
            return self.error_count / self.total_scanned


class AdaptiveConcurrency:
    """自适应并发控制器"""
    
    def __init__(self, initial_workers: int = 100, min_workers: int = 10, max_workers: int = 200):
        self._lock = threading.Lock()
        self.current_workers = initial_workers
        self.min_workers = min_workers
        self.max_workers = max_workers
        self._last_adjust_time = time.time()
        self._adjust_interval = 2.0
    
    def adjust(self, timeout_rate: float, error_rate: float):
        with self._lock:
            now = time.time()
            if now - self._last_adjust_time < self._adjust_interval:
                return
            
            self._last_adjust_time = now
            
            if timeout_rate > 0.3:
                new_workers = max(self.min_workers, int(self.current_workers * 0.7))
                if new_workers != self.current_workers:
                    self.current_workers = new_workers
                    print(f"\n[自适应] 超时率{timeout_rate:.1%}过高，降低并发至 {new_workers}", flush=True)
            
            elif timeout_rate < 0.05 and error_rate < 0.05:
                new_workers = min(self.max_workers, int(self.current_workers * 1.2))
                if new_workers != self.current_workers:
                    self.current_workers = new_workers
                    print(f"\n[自适应] 网络稳定，提升并发至 {new_workers}", flush=True)


def identify_protocol_from_fingerprint(data: str) -> Optional[str]:
    """
    根据协议指纹识别服务类型
    识别常见的协议标识如：SSH-2.0、HTTP/1.1、220 FTP等
    """
    if not data:
        return None
    
    data_upper = data.upper()
    data_stripped = data.strip()
    
    if data.startswith('SSH-'):
        parts = data.split('\n')[0].split('-')
        if len(parts) >= 2:
            return f"SSH ({parts[1]})"
        return "SSH"
    
    if data.startswith('HTTP/'):
        lines = data.split('\r\n')
        if lines:
            status_line = lines[0]
            if '200' in status_line:
                server_line = [l for l in lines if l.lower().startswith('server:')]
                if server_line:
                    server = server_line[0][7:].strip()
                    return f"HTTP ({server})"
                return "HTTP"
            elif '301' in status_line or '302' in status_line:
                return "HTTP (Redirect)"
            elif '403' in status_line:
                return "HTTP (Forbidden)"
            elif '404' in status_line:
                return "HTTP (Not Found)"
        return "HTTP"
    
    if '220' in data_stripped[:10]:
        if 'FTP' in data_upper or 'ftp' in data.lower():
            return "FTP"
        if 'ESMTP' in data_upper or 'SMTP' in data_upper or 'mail' in data.lower():
            return "SMTP"
        return "Unknown (220 Response)"
    
    if data_stripped.startswith('+OK') or 'POP3' in data_upper:
        return "POP3"
    
    if data_stripped.startswith('* OK') or 'IMAP' in data_upper:
        return "IMAP"
    
    if 'MySQL' in data_upper or 'mysql_native_password' in data:
        return "MySQL"
    
    if 'RFB' in data_stripped[:10]:
        return "VNC"
    
    if 'SIP/' in data_upper or 'SIP/2.0' in data:
        return "SIP"
    
    if 'DNS' in data_upper:
        return "DNS"
    
    if 'RPC' in data_upper or 'rpcbind' in data.lower():
        return "RPC"
    
    if 'NetBIOS' in data_upper or 'SMB' in data_upper:
        return "SMB/NetBIOS"
    
    if len(data_stripped) > 0:
        return f"Unknown ({data_stripped[:30]}{'...' if len(data_stripped) > 30 else ''})"
    
    return None


def grab_banner_optimized(ip: str, port: int, timeout: float = 2.0) -> Tuple[Optional[str], Optional[str]]:
    """
    优化的Banner抓取：
    1. 先尝试recv（很多服务会主动发送Banner）
    2. 如果没有响应，再发送HTTP探测
    3. 识别协议指纹
    """
    sock = None
    banner = None
    protocol = None
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        
        try:
            sock.settimeout(min(timeout, 1.0))
            data = sock.recv(4096)
            if data:
                try:
                    banner = data.decode('utf-8', errors='ignore')
                    protocol = identify_protocol_from_fingerprint(banner)
                    if banner and protocol:
                        sock.close()
                        return banner, protocol
                except:
                    pass
                
                try:
                    banner = data.decode('latin-1', errors='ignore')
                    protocol = identify_protocol_from_fingerprint(banner)
                    if banner and protocol:
                        sock.close()
                        return banner, protocol
                except:
                    pass
        except socket.timeout:
            pass
        except:
            pass
        
        try:
            http_probe = (
                f"GET / HTTP/1.1\r\n"
                f"Host: {ip}\r\n"
                f"User-Agent: Mozilla/5.0 (PortScanner)\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            )
            sock.send(http_probe.encode())
            sock.settimeout(min(timeout, 1.0))
            
            response = b""
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                    if len(response) > 8192:
                        break
                except socket.timeout:
                    break
            
            if response:
                try:
                    banner = response.decode('utf-8', errors='ignore')
                    protocol = identify_protocol_from_fingerprint(banner)
                except:
                    try:
                        banner = response.decode('latin-1', errors='ignore')
                        protocol = identify_protocol_from_fingerprint(banner)
                    except:
                        pass
        except:
            pass
        
        sock.close()
        
        if not protocol:
            common_ports = {
                21: "FTP",
                22: "SSH",
                23: "Telnet",
                25: "SMTP",
                53: "DNS",
                80: "HTTP",
                110: "POP3",
                111: "RPC",
                113: "Ident",
                135: "RPC",
                139: "NetBIOS",
                143: "IMAP",
                179: "BGP",
                443: "HTTPS",
                445: "SMB",
                465: "SMTPS",
                514: "Syslog",
                515: "LPD",
                993: "IMAPS",
                995: "POP3S",
                1080: "SOCKS",
                1433: "MSSQL",
                1434: "MSSQL",
                1521: "Oracle",
                1723: "PPTP",
                3306: "MySQL",
                3389: "RDP",
                5060: "SIP",
                5432: "PostgreSQL",
                5900: "VNC",
                8080: "HTTP-Proxy",
                8443: "HTTPS-Alt",
                8888: "HTTP-Alt",
            }
            protocol = common_ports.get(port, None)
        
        return banner, protocol
        
    except Exception as e:
        if sock:
            try:
                sock.close()
            except:
                pass
        return None, None


class PortScanner:
    """
    全连接端口扫描器 - 优化版
    无需root权限，在大多数环境都能正常工作
    """
    
    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout
    
    def scan_port(self, target_ip: str, target_port: int) -> Tuple[PortResult, bool]:
        """
        扫描单个端口
        返回: (PortResult, is_timeout)
        """
        sock = None
        start_time = 0.0
        is_timeout = False
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            start_time = time.perf_counter()
            sock.connect((target_ip, target_port))
            end_time = time.perf_counter()
            
            sock.close()
            
            rtt_ms = (end_time - start_time) * 1000
            
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.OPEN,
                rtt_ms=rtt_ms
            ), False
            
        except socket.timeout:
            end_time = time.perf_counter()
            rtt = (end_time - start_time) * 1000 if start_time > 0 else self.timeout * 1000
            is_timeout = True
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.FILTERED,
                rtt_ms=rtt,
                error="Timeout"
            ), True
            
        except ConnectionRefusedError:
            end_time = time.perf_counter()
            rtt = (end_time - start_time) * 1000 if start_time > 0 else 0
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.CLOSED_RST,
                rtt_ms=rtt,
                error="Connection Refused"
            ), False
            
        except Exception as e:
            end_time = time.perf_counter()
            rtt = (end_time - start_time) * 1000 if start_time > 0 else 0
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=rtt,
                error=str(e)
            ), False
            
        finally:
            if sock:
                try:
                    sock.close()
                except:
                    pass


def get_terminal_width() -> int:
    """
    获取终端宽度
    """
    try:
        width = os.get_terminal_size().columns
        return max(80, min(width, 200))
    except:
        return 100


def print_results_table(results: List[PortResult], show_all: bool = False):
    """
    动态列宽表格输出 - 检测终端宽度
    """
    if not results:
        print("\n未找到任何扫描结果。")
        return
    
    term_width = get_terminal_width()
    
    filtered_results = results
    if not show_all:
        filtered_results = [r for r in results if r.status == PortStatus.OPEN]
    
    if not filtered_results:
        print("\n未发现开放端口。")
        all_closed = [r for r in results if r.status == PortStatus.CLOSED_RST]
        all_filtered = [r for r in results if r.status == PortStatus.FILTERED]
        print(f"关闭端口(RST): {len(all_closed)} 个")
        print(f"过滤端口(无响应): {len(all_filtered)} 个")
        return
    
    sorted_results = sorted(filtered_results, key=lambda x: x.rtt_ms)
    
    col_ip = 15
    col_port = 6
    col_status = 12
    col_rtt = 12
    col_protocol = 15
    
    remaining = term_width - col_ip - col_port - col_status - col_rtt - col_protocol - 6
    col_banner = max(20, min(remaining, 50))
    
    total_width = col_ip + col_port + col_status + col_rtt + col_protocol + col_banner + 6
    
    print("\n" + "=" * total_width)
    print(f"{'扫描结果 (按连接耗时排序)':^{total_width}}")
    print("=" * total_width)
    
    header = (
        f"{'IP地址':<{col_ip}} | "
        f"{'端口':<{col_port}} | "
        f"{'状态':<{col_status}} | "
        f"{'RTT(ms)':<{col_rtt}} | "
        f"{'协议':<{col_protocol}} | "
        f"{'Banner':<{col_banner}}"
    )
    print(header)
    print("-" * total_width)
    
    for result in sorted_results:
        protocol = result.protocol or "未知"
        banner = result.banner or ""
        
        if len(protocol) > col_protocol:
            protocol = protocol[:col_protocol-3] + "..."
        
        if len(banner) > col_banner:
            banner = banner[:col_banner-3] + "..."
        
        banner_clean = banner.replace('\n', ' ').replace('\r', ' ')
        
        line = (
            f"{result.ip:<{col_ip}} | "
            f"{result.port:<{col_port}} | "
            f"{result.status.value:<{col_status}} | "
            f"{result.rtt_ms:<{col_rtt}.3f} | "
            f"{protocol:<{col_protocol}} | "
            f"{banner_clean:<{col_banner}}"
        )
        print(line)
    
    if show_all:
        closed_results = sorted(
            [r for r in results if r.status == PortStatus.CLOSED_RST],
            key=lambda x: x.port
        )
        if closed_results:
            print("\n" + "-" * total_width)
            print(f"{'关闭端口 (返回RST拒绝)':^{total_width}}")
            print("-" * total_width)
            for result in closed_results[:30]:
                line = (
                    f"{result.ip:<{col_ip}} | "
                    f"{result.port:<{col_port}} | "
                    f"{result.status.value:<{col_status}} | "
                    f"{result.rtt_ms:<{col_rtt}.3f} | "
                    f"{'':<{col_protocol}} | "
                    f"{'':<{col_banner}}"
                )
                print(line)
            if len(closed_results) > 30:
                print(f"... 还有 {len(closed_results) - 30} 个关闭端口")
        
        filtered_results_status = sorted(
            [r for r in results if r.status == PortStatus.FILTERED],
            key=lambda x: x.port
        )
        if filtered_results_status:
            print("\n" + "-" * total_width)
            print(f"{'过滤端口 (无响应，可能被防火墙拦截)':^{total_width}}")
            print("-" * total_width)
            for result in filtered_results_status[:15]:
                line = (
                    f"{result.ip:<{col_ip}} | "
                    f"{result.port:<{col_port}} | "
                    f"{result.status.value:<{col_status}} | "
                    f"{result.rtt_ms:<{col_rtt}.3f} | "
                    f"{'':<{col_protocol}} | "
                    f"{'':<{col_banner}}"
                )
                print(line)
            if len(filtered_results_status) > 15:
                print(f"... 还有 {len(filtered_results_status) - 15} 个过滤端口")
    
    print("=" * total_width)
    
    open_count = sum(1 for r in results if r.status == PortStatus.OPEN)
    closed_count = sum(1 for r in results if r.status == PortStatus.CLOSED_RST)
    filtered_count = sum(1 for r in results if r.status == PortStatus.FILTERED)
    unknown_count = len(results) - open_count - closed_count - filtered_count
    
    print(f"\n统计信息:")
    print(f"  总计扫描: {len(results)} 个端口")
    print(f"  开放端口: {open_count} 个")
    print(f"  关闭端口(RST拒绝): {closed_count} 个")
    print(f"  过滤端口(无响应): {filtered_count} 个")
    if unknown_count > 0:
        print(f"  未知状态: {unknown_count} 个")


def parse_ip_range(ip_input: str) -> List[str]:
    """
    解析IP段输入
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
    解析端口范围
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


def export_to_csv(results: List[PortResult], filepath: str):
    """
    导出结果到CSV文件
    """
    if not results:
        print("没有数据可导出。")
        return
    
    try:
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(
                f, 
                fieldnames=['ip', 'port', 'status', 'rtt_ms', 'protocol', 'banner', 'error']
            )
            writer.writeheader()
            for result in results:
                writer.writerow(result.to_dict())
        
        print(f"结果已导出到: {filepath}")
    except Exception as e:
        print(f"导出CSV失败: {str(e)}")


def export_to_json(results: List[PortResult], filepath: str):
    """
    导出结果到JSON文件
    """
    if not results:
        print("没有数据可导出。")
        return
    
    try:
        data = [result.to_dict() for result in results]
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        
        print(f"结果已导出到: {filepath}")
    except Exception as e:
        print(f"导出JSON失败: {str(e)}")


def run_scan(
    ips: List[str],
    ports: List[int],
    scanner: PortScanner,
    initial_concurrent: int,
    grab_banner_flag: bool,
    stats: ScanStats,
    adaptive: AdaptiveConcurrency
) -> List[PortResult]:
    """
    使用线程池执行扫描，支持自适应并发
    """
    all_targets = [(ip, port) for ip in ips for port in ports]
    total = len(all_targets)
    completed = 0
    results = []
    results_lock = threading.Lock()
    
    current_workers = adaptive.current_workers
    
    with ThreadPoolExecutor(max_workers=current_workers) as executor:
        futures = {}
        target_iter = iter(all_targets)
        
        for _ in range(min(current_workers * 2, total)):
            try:
                ip, port = next(target_iter)
                future = executor.submit(scanner.scan_port, ip, port)
                futures[future] = (ip, port)
            except StopIteration:
                break
        
        while futures:
            for future in as_completed(futures):
                ip, port = futures.pop(future)
                
                try:
                    result, is_timeout = future.result()
                    stats.record(result.status, is_timeout)
                    
                    if grab_banner_flag and result.status == PortStatus.OPEN:
                        banner, protocol = grab_banner_optimized(
                            result.ip, result.port, scanner.timeout
                        )
                        result.banner = banner
                        result.protocol = protocol
                    
                    with results_lock:
                        results.append(result)
                    
                    completed += 1
                    if completed % 50 == 0 or completed == total:
                        print(f"\r进度: {completed}/{total} (超时率:{stats.timeout_rate:.1%} 并发:{adaptive.current_workers})", 
                              end="", flush=True)
                    
                    adaptive.adjust(stats.timeout_rate, stats.error_rate)
                    
                    if adaptive.current_workers != current_workers:
                        current_workers = adaptive.current_workers
                        executor._max_workers = min(current_workers, 200)
                    
                except Exception as e:
                    with results_lock:
                        results.append(PortResult(
                            ip=ip,
                            port=port,
                            status=PortStatus.UNKNOWN,
                            rtt_ms=0,
                            error=str(e)
                        ))
                    stats.record(PortStatus.UNKNOWN, False)
                    completed += 1
                
                try:
                    ip, port = next(target_iter)
                    future = executor.submit(scanner.scan_port, ip, port)
                    futures[future] = (ip, port)
                except StopIteration:
                    pass
                
                break
    
    print()
    return results


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description="高效端口扫描工具 - 全连接优化版（无需root权限）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python port_scanner.py --ip localhost --ports 5000-6000
  python port_scanner.py --ip 192.168.1.0/24 --ports 80,443,8080 --concurrent 50
  python port_scanner.py --ip 192.168.1.1-192.168.1.10 --ports 1-1000 --show-all
  python port_scanner.py --ip scanme.nmap.org --ports 1-1000 --export-csv results.csv
  python port_scanner.py --ip scanme.nmap.org --ports 80,443,22 --export-json results.json
        """
    )
    
    parser.add_argument("--ip", required=True, help="目标IP地址/段 (单个IP, CIDR, IP范围, 主机名)")
    parser.add_argument("--ports", required=True, help="目标端口 (单个端口, 范围, 逗号分隔)")
    parser.add_argument("--concurrent", type=int, default=100, help="初始并发数 (默认: 100, 自动调整)")
    parser.add_argument("--timeout", type=float, default=2.0, help="超时时间(秒) (默认: 2.0)")
    parser.add_argument("--show-all", action="store_true", help="显示所有端口 (包括关闭和过滤的)")
    parser.add_argument("--no-banner", action="store_true", help="不抓取Banner和协议识别")
    parser.add_argument("--export-csv", type=str, help="导出结果到CSV文件")
    parser.add_argument("--export-json", type=str, help="导出结果到JSON文件")
    parser.add_argument("--no-adaptive", action="store_true", help="禁用自适应并发控制")
    
    args = parser.parse_args()
    
    try:
        ips = parse_ip_range(args.ip)
        ports = parse_port_range(args.ports)
    except ValueError as e:
        print(f"错误: {e}")
        return
    
    total_targets = len(ips) * len(ports)
    
    print(f"\n{'='*60}")
    print(f"{'高效端口扫描工具':^60}")
    print(f"{'='*60}")
    print(f"\n扫描配置:")
    print(f"  目标IP: {args.ip} ({len(ips)} 个IP)")
    print(f"  目标端口: {args.ports} ({len(ports)} 个端口)")
    print(f"  初始并发: {args.concurrent}")
    print(f"  超时时间: {args.timeout} 秒")
    print(f"  抓取Banner: {'否' if args.no_banner else '是'}")
    print(f"  自适应并发: {'禁用' if args.no_adaptive else '启用'}")
    print(f"  总计目标: {total_targets}")
    print(f"\n  注意: 此工具使用全连接扫描，无需root权限")
    print(f"  端口状态说明:")
    print(f"    - 开放: 连接成功建立")
    print(f"    - 关闭(RST): 目标明确返回RST拒绝连接")
    print(f"    - 过滤(无响应): 超时无响应，可能被防火墙拦截")
    
    scanner = PortScanner(timeout=args.timeout)
    stats = ScanStats()
    
    if args.no_adaptive:
        adaptive = AdaptiveConcurrency(
            initial_workers=args.concurrent,
            min_workers=args.concurrent,
            max_workers=args.concurrent
        )
    else:
        adaptive = AdaptiveConcurrency(
            initial_workers=args.concurrent,
            min_workers=10,
            max_workers=200
        )
    
    print(f"\n{'='*60}")
    print("开始扫描...\n")
    
    start_time = time.time()
    
    try:
        results = run_scan(
            ips=ips,
            ports=ports,
            scanner=scanner,
            initial_concurrent=args.concurrent,
            grab_banner_flag=not args.no_banner,
            stats=stats,
            adaptive=adaptive
        )
    except KeyboardInterrupt:
        print("\n\n用户中断扫描。")
        return
    except Exception as e:
        print(f"\n扫描过程中出错: {str(e)}")
        import traceback
        traceback.print_exc()
        return
    
    scan_duration = time.time() - start_time
    
    print(f"\n扫描完成! 总耗时: {scan_duration:.2f} 秒")
    print(f"平均速度: {total_targets/scan_duration:.1f} 端口/秒")
    
    print_results_table(results, show_all=args.show_all)
    
    if args.export_csv:
        export_to_csv(results, args.export_csv)
    
    if args.export_json:
        export_to_json(results, args.export_json)


if __name__ == "__main__":
    main()
