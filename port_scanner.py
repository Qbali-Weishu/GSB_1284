#!/usr/bin/env python3
"""
高效端口扫描工具 - 全连接扫描优化版
功能：
1. 全连接TCP端口扫描（无需root权限，真正可用）
2. 精确测量连接建立RTT
3. 区分端口状态：开放、关闭(RST)、过滤(无响应)
4. 优化的Banner抓取（先recv再HTTP探测）
5. 协议指纹识别（SSH-2.0、HTTP/1.1等）
6. 超时重试机制（1次重试确认）
7. 固定并发数（简单可靠）
8. 动态列宽表格输出（检测终端宽度）
9. 支持CSV/JSON导出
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
class ServiceInfo:
    """服务信息"""
    protocol: Optional[str] = None
    status_code: Optional[str] = None
    server: Optional[str] = None
    raw_banner: Optional[str] = None


@dataclass
class PortResult:
    """端口扫描结果"""
    ip: str
    port: int
    status: PortStatus
    rtt_ms: float
    service: Optional[ServiceInfo] = None
    error: Optional[str] = None
    retry_count: int = 0
    
    def to_dict(self):
        return {
            "ip": self.ip,
            "port": self.port,
            "status": self.status.value,
            "rtt_ms": round(self.rtt_ms, 3),
            "protocol": self.service.protocol if self.service else "",
            "status_code": self.service.status_code if self.service else "",
            "server": self.service.server if self.service else "",
            "banner": self.service.raw_banner if self.service else "",
            "retry_count": self.retry_count,
            "error": self.error or ""
        }


def identify_service_from_fingerprint(data: str) -> Optional[ServiceInfo]:
    """
    根据协议指纹识别服务类型
    识别常见的协议标识如：SSH-2.0、HTTP/1.1、220 FTP等
    返回详细的服务信息：协议、状态码、服务器信息、原始Banner
    """
    if not data:
        return None
    
    info = ServiceInfo(raw_banner=data)
    data_stripped = data.strip()
    first_line = data_stripped.split('\n')[0] if '\n' in data_stripped else data_stripped
    first_line = first_line.split('\r\n')[0] if '\r\n' in first_line else first_line
    
    if data.startswith('SSH-'):
        info.protocol = "SSH"
        parts = first_line.split('-')
        if len(parts) >= 2:
            info.status_code = parts[1]
        if len(parts) >= 3:
            info.server = '-'.join(parts[2:])
        return info
    
    if data.startswith('HTTP/'):
        info.protocol = "HTTP"
        lines = data.split('\r\n')
        
        if lines:
            status_line = lines[0]
            status_parts = status_line.split(' ')
            if len(status_parts) >= 2:
                info.status_code = status_parts[1]
                if len(status_parts) >= 3:
                    info.status_code += " " + " ".join(status_parts[2:])
        
        server_line = [l for l in lines if l.lower().startswith('server:')]
        if server_line:
            info.server = server_line[0][7:].strip()
        
        return info
    
    if first_line.startswith('220'):
        if 'FTP' in data.upper() or 'ftp' in data.lower():
            info.protocol = "FTP"
        elif 'ESMTP' in data.upper() or 'SMTP' in data.upper() or 'mail' in data.lower():
            info.protocol = "SMTP"
        else:
            info.protocol = "Unknown"
        info.status_code = "220"
        if len(first_line) > 4:
            info.server = first_line[4:].strip()
        return info
    
    if first_line.startswith('+OK'):
        info.protocol = "POP3"
        info.status_code = "+OK"
        if len(first_line) > 3:
            info.server = first_line[3:].strip()
        return info
    
    if first_line.startswith('* OK'):
        info.protocol = "IMAP"
        info.status_code = "* OK"
        if len(first_line) > 4:
            info.server = first_line[4:].strip()
        return info
    
    if 'MySQL' in data.upper() or 'mysql_native_password' in data:
        info.protocol = "MySQL"
        return info
    
    if first_line.startswith('RFB'):
        info.protocol = "VNC"
        info.status_code = first_line[:10]
        return info
    
    if 'SIP/' in data.upper() or 'SIP/2.0' in data:
        info.protocol = "SIP"
        return info
    
    if 'DNS' in data.upper():
        info.protocol = "DNS"
        return info
    
    if 'RPC' in data.upper() or 'rpcbind' in data.lower():
        info.protocol = "RPC"
        return info
    
    if 'NetBIOS' in data.upper() or 'SMB' in data.upper():
        info.protocol = "SMB/NetBIOS"
        return info
    
    common_ports_banner = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        8080: "HTTP-Proxy",
    }
    
    if len(data_stripped) > 0:
        if not info.protocol:
            info.protocol = "Unknown"
        if not info.server and len(data_stripped) > 0:
            info.server = data_stripped[:100]
    
    return info


def grab_banner_optimized(ip: str, port: int, timeout: float = 2.0) -> Optional[ServiceInfo]:
    """
    优化的Banner抓取：
    1. 先尝试recv（很多服务会主动发送Banner，如SSH、FTP等）
    2. 如果没有响应，再发送HTTP探测
    3. 识别协议指纹，返回详细服务信息
    """
    sock = None
    info = None
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        
        try:
            sock.settimeout(min(timeout, 1.0))
            data = sock.recv(4096)
            if data:
                decoded = None
                try:
                    decoded = data.decode('utf-8', errors='ignore')
                except:
                    pass
                
                if not decoded:
                    try:
                        decoded = data.decode('latin-1', errors='ignore')
                    except:
                        pass
                
                if decoded:
                    info = identify_service_from_fingerprint(decoded)
                    if info and info.protocol and info.protocol != "Unknown":
                        sock.close()
                        return info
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
            sock.settimeout(min(timeout, 2.0))
            
            response = b""
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                    if len(response) > 16384:
                        break
                except socket.timeout:
                    break
            
            if response:
                decoded = None
                try:
                    decoded = response.decode('utf-8', errors='ignore')
                except:
                    pass
                
                if not decoded:
                    try:
                        decoded = response.decode('latin-1', errors='ignore')
                    except:
                        pass
                
                if decoded:
                    http_info = identify_service_from_fingerprint(decoded)
                    if http_info:
                        if info:
                            if http_info.protocol and http_info.protocol != "Unknown":
                                info.protocol = http_info.protocol
                            if http_info.status_code:
                                info.status_code = http_info.status_code
                            if http_info.server:
                                info.server = http_info.server
                            info.raw_banner = decoded
                        else:
                            info = http_info
        except:
            pass
        
        sock.close()
        
        if not info:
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
            if port in common_ports:
                info = ServiceInfo(protocol=common_ports[port])
        
        return info
        
    except Exception as e:
        if sock:
            try:
                sock.close()
            except:
                pass
        return None


class PortScanner:
    """
    全连接端口扫描器 - 优化版
    无需root权限，在大多数环境都能正常工作
    支持超时重试
    """
    
    def __init__(self, timeout: float = 2.0, max_retries: int = 1):
        self.timeout = timeout
        self.max_retries = max_retries
    
    def scan_port_once(self, target_ip: str, target_port: int) -> Tuple[PortResult, bool]:
        """
        扫描单个端口一次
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
    
    def scan_port_with_retry(self, target_ip: str, target_port: int) -> PortResult:
        """
        扫描单个端口，支持重试
        超时端口会重试max_retries次
        """
        result, is_timeout = self.scan_port_once(target_ip, target_port)
        retry_count = 0
        
        while is_timeout and retry_count < self.max_retries:
            retry_count += 1
            result, is_timeout = self.scan_port_once(target_ip, target_port)
            result.retry_count = retry_count
        
        result.retry_count = retry_count
        
        return result


def get_terminal_width() -> int:
    """
    获取终端宽度
    """
    try:
        width = os.get_terminal_size().columns
        return max(80, min(width, 250))
    except:
        return 120


def format_service_display(service: Optional[ServiceInfo]) -> Tuple[str, str, str]:
    """
    格式化服务显示信息
    返回: (协议, 状态码, 服务器信息)
    """
    if not service:
        return ("未知", "", "")
    
    protocol = service.protocol or "未知"
    status_code = service.status_code or ""
    server = service.server or ""
    
    return (protocol, status_code, server)


def print_results_table(results: List[PortResult], show_all: bool = False):
    """
    动态列宽表格输出 - 检测终端宽度
    完整显示协议、状态码、服务器信息，不截断重要内容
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
    col_port = 7
    col_status = 12
    col_rtt = 12
    col_protocol = 12
    col_status_code = 18
    col_retry = 6
    
    fixed_cols = col_ip + col_port + col_status + col_rtt + col_protocol + col_status_code + col_retry
    separators = 8
    
    remaining = term_width - fixed_cols - separators
    col_server = max(20, min(remaining, 80))
    
    total_width = col_ip + col_port + col_status + col_rtt + col_protocol + col_status_code + col_retry + col_server + separators
    
    print("\n" + "=" * total_width)
    print(f"{'扫描结果 (按连接耗时排序)':^{total_width}}")
    print("=" * total_width)
    
    header = (
        f"{'IP地址':<{col_ip}} | "
        f"{'端口':<{col_port}} | "
        f"{'状态':<{col_status}} | "
        f"{'RTT(ms)':<{col_rtt}} | "
        f"{'协议':<{col_protocol}} | "
        f"{'状态码':<{col_status_code}} | "
        f"{'重试':<{col_retry}} | "
        f"{'服务器信息':<{col_server}}"
    )
    print(header)
    print("-" * total_width)
    
    for result in sorted_results:
        protocol, status_code, server = format_service_display(result.service)
        
        if len(server) > col_server:
            server = server[:col_server-3] + "..."
        
        retry_display = str(result.retry_count) if result.retry_count > 0 else ""
        
        line = (
            f"{result.ip:<{col_ip}} | "
            f"{result.port:<{col_port}} | "
            f"{result.status.value:<{col_status}} | "
            f"{result.rtt_ms:<{col_rtt}.3f} | "
            f"{protocol:<{col_protocol}} | "
            f"{status_code:<{col_status_code}} | "
            f"{retry_display:<{col_retry}} | "
            f"{server:<{col_server}}"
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
                    f"{'':<{col_status_code}} | "
                    f"{'':<{col_retry}} | "
                    f"{'':<{col_server}}"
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
                retry_display = str(result.retry_count) if result.retry_count > 0 else ""
                line = (
                    f"{result.ip:<{col_ip}} | "
                    f"{result.port:<{col_port}} | "
                    f"{result.status.value:<{col_status}} | "
                    f"{result.rtt_ms:<{col_rtt}.3f} | "
                    f"{'':<{col_protocol}} | "
                    f"{'':<{col_status_code}} | "
                    f"{retry_display:<{col_retry}} | "
                    f"{'':<{col_server}}"
                )
                print(line)
            if len(filtered_results_status) > 15:
                print(f"... 还有 {len(filtered_results_status) - 15} 个过滤端口")
    
    print("=" * total_width)
    
    open_count = sum(1 for r in results if r.status == PortStatus.OPEN)
    closed_count = sum(1 for r in results if r.status == PortStatus.CLOSED_RST)
    filtered_count = sum(1 for r in results if r.status == PortStatus.FILTERED)
    unknown_count = len(results) - open_count - closed_count - filtered_count
    retried_count = sum(1 for r in results if r.retry_count > 0)
    
    print(f"\n统计信息:")
    print(f"  总计扫描: {len(results)} 个端口")
    print(f"  开放端口: {open_count} 个")
    print(f"  关闭端口(RST拒绝): {closed_count} 个")
    print(f"  过滤端口(无响应): {filtered_count} 个")
    if retried_count > 0:
        print(f"  重试端口: {retried_count} 个")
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
                fieldnames=['ip', 'port', 'status', 'rtt_ms', 'protocol', 'status_code', 'server', 'banner', 'retry_count', 'error']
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


def scan_single_target(
    ip: str,
    port: int,
    scanner: PortScanner,
    grab_banner_flag: bool
) -> PortResult:
    """
    扫描单个目标端口
    """
    result = scanner.scan_port_with_retry(ip, port)
    
    if grab_banner_flag and result.status == PortStatus.OPEN:
        service_info = grab_banner_optimized(result.ip, result.port, scanner.timeout)
        result.service = service_info
    
    return result


def run_scan(
    ips: List[str],
    ports: List[int],
    scanner: PortScanner,
    concurrent: int,
    grab_banner_flag: bool
) -> List[PortResult]:
    """
    使用固定并发的线程池执行扫描
    """
    all_targets = [(ip, port) for ip in ips for port in ports]
    total = len(all_targets)
    completed = 0
    results = []
    results_lock = threading.Lock()
    
    with ThreadPoolExecutor(max_workers=concurrent) as executor:
        futures = {}
        target_iter = iter(all_targets)
        
        for _ in range(min(concurrent * 2, total)):
            try:
                ip, port = next(target_iter)
                future = executor.submit(
                    scan_single_target, 
                    ip, port, scanner, grab_banner_flag
                )
                futures[future] = (ip, port)
            except StopIteration:
                break
        
        while futures:
            for future in as_completed(futures):
                ip, port = futures.pop(future)
                
                try:
                    result = future.result()
                    
                    with results_lock:
                        results.append(result)
                    
                    completed += 1
                    if completed % 50 == 0 or completed == total:
                        print(f"\r进度: {completed}/{total}", end="", flush=True)
                    
                except Exception as e:
                    with results_lock:
                        results.append(PortResult(
                            ip=ip,
                            port=port,
                            status=PortStatus.UNKNOWN,
                            rtt_ms=0,
                            error=str(e)
                        ))
                    completed += 1
                
                try:
                    ip, port = next(target_iter)
                    future = executor.submit(
                        scan_single_target, 
                        ip, port, scanner, grab_banner_flag
                    )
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
    parser.add_argument("--concurrent", type=int, default=100, help="并发数 (默认: 100)")
    parser.add_argument("--timeout", type=float, default=2.0, help="超时时间(秒) (默认: 2.0)")
    parser.add_argument("--retries", type=int, default=1, help="超时重试次数 (默认: 1)")
    parser.add_argument("--show-all", action="store_true", help="显示所有端口 (包括关闭和过滤的)")
    parser.add_argument("--no-banner", action="store_true", help="不抓取Banner和协议识别")
    parser.add_argument("--export-csv", type=str, help="导出结果到CSV文件")
    parser.add_argument("--export-json", type=str, help="导出结果到JSON文件")
    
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
    print(f"  并发数: {args.concurrent}")
    print(f"  超时时间: {args.timeout} 秒")
    print(f"  超时重试: {args.retries} 次")
    print(f"  抓取Banner: {'否' if args.no_banner else '是'}")
    print(f"  总计目标: {total_targets}")
    print(f"\n  注意: 此工具使用全连接扫描，无需root权限")
    print(f"  端口状态说明:")
    print(f"    - 开放: 连接成功建立")
    print(f"    - 关闭(RST): 目标明确返回RST拒绝连接")
    print(f"    - 过滤(无响应): 超时无响应，可能被防火墙拦截")
    
    scanner = PortScanner(timeout=args.timeout, max_retries=args.retries)
    
    print(f"\n{'='*60}")
    print("开始扫描...\n")
    
    start_time = time.time()
    
    try:
        results = run_scan(
            ips=ips,
            ports=ports,
            scanner=scanner,
            concurrent=args.concurrent,
            grab_banner_flag=not args.no_banner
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
