#!/usr/bin/env python3
"""
底层网络端口扫描工具 - 真正的SYN半开扫描实现
功能：
1. 使用原始套接字/SCAPY进行SYN半开扫描（不完成三次握手）
2. 精确测量SYN到SYN-ACK的RTT
3. 区分端口状态：开放、关闭(RST)、过滤(无响应)
4. 抓取Banner识别服务类型
5. 异步IO优化并发
6. 固定列宽表格输出
7. 支持CSV/JSON导出
"""

import argparse
import asyncio
import csv
import ipaddress
import json
import os
import random
import socket
import struct
import time
from dataclasses import dataclass, asdict
from enum import Enum
from typing import List, Optional, Dict, Set, Tuple
from concurrent.futures import ThreadPoolExecutor

try:
    from scapy.all import IP, TCP, sr1, send, sniff, Ether, conf, RandShort
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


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
    error: Optional[str] = None
    
    def to_dict(self):
        return {
            "ip": self.ip,
            "port": self.port,
            "status": self.status.value,
            "rtt_ms": round(self.rtt_ms, 3),
            "banner": self.banner or "",
            "error": self.error or ""
        }


class RawSocketScanner:
    """
    使用原始套接字实现SYN半开扫描
    如果SCAPY不可用，则使用此实现
    """
    
    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout
        self.source_ip = self._get_source_ip()
        self._ip_id_counter = random.randint(10000, 65535)
        self._tcp_seq_counter = random.randint(1000000, 4000000000)
    
    def _get_source_ip(self) -> str:
        """获取本机源IP地址"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            source_ip = s.getsockname()[0]
            s.close()
            return source_ip
        except:
            return "127.0.0.1"
    
    def _calculate_checksum(self, data: bytes) -> int:
        """计算TCP/UDP校验和"""
        if len(data) % 2 == 1:
            data += b'\x00'
        
        words = struct.unpack('!%sH' % (len(data) // 2), data)
        checksum = sum(words)
        
        while checksum >> 16:
            checksum = (checksum & 0xFFFF) + (checksum >> 16)
        
        return ~checksum & 0xFFFF
    
    def _build_tcp_syn_packet(
        self, 
        dest_ip: str, 
        dest_port: int, 
        source_port: int
    ) -> Tuple[bytes, int]:
        """
        构建SYN包（IP头 + TCP头）
        返回：(原始字节, TCP序列号)
        """
        tcp_seq = self._tcp_seq_counter
        self._tcp_seq_counter = (self._tcp_seq_counter + 1) % 4294967296
        
        source_ip_packed = socket.inet_aton(self.source_ip)
        dest_ip_packed = socket.inet_aton(dest_ip)
        
        tcp_flags = 0x02
        
        tcp_window = socket.htons(65535)
        tcp_urg_ptr = 0
        
        tcp_header_no_checksum = struct.pack('!HHLLBBHHH',
            source_port,
            dest_port,
            tcp_seq,
            0,
            5 << 4,
            tcp_flags,
            tcp_window,
            0,
            tcp_urg_ptr
        )
        
        pseudo_header = struct.pack('!4s4sBBH',
            source_ip_packed,
            dest_ip_packed,
            0,
            socket.IPPROTO_TCP,
            len(tcp_header_no_checksum)
        )
        
        tcp_checksum = self._calculate_checksum(pseudo_header + tcp_header_no_checksum)
        
        tcp_header = struct.pack('!HHLLBBHHH',
            source_port,
            dest_port,
            tcp_seq,
            0,
            5 << 4,
            tcp_flags,
            tcp_window,
            tcp_checksum,
            tcp_urg_ptr
        )
        
        ip_ver_ihl = (4 << 4) + 5
        ip_tos = 0
        ip_total_len = 20 + len(tcp_header)
        ip_id = self._ip_id_counter
        self._ip_id_counter = (self._ip_id_counter + 1) % 65536
        ip_frag_off = 0
        ip_ttl = 64
        ip_proto = socket.IPPROTO_TCP
        ip_checksum = 0
        
        ip_header_no_checksum = struct.pack('!BBHHHBBH4s4s',
            ip_ver_ihl,
            ip_tos,
            ip_total_len,
            ip_id,
            ip_frag_off,
            ip_ttl,
            ip_proto,
            ip_checksum,
            source_ip_packed,
            dest_ip_packed
        )
        
        ip_checksum = self._calculate_checksum(ip_header_no_checksum)
        
        ip_header = struct.pack('!BBHHHBBH4s4s',
            ip_ver_ihl,
            ip_tos,
            ip_total_len,
            ip_id,
            ip_frag_off,
            ip_ttl,
            ip_proto,
            ip_checksum,
            source_ip_packed,
            dest_ip_packed
        )
        
        return ip_header + tcp_header, tcp_seq
    
    def _build_tcp_rst_packet(
        self,
        dest_ip: str,
        dest_port: int,
        source_port: int,
        seq_num: int,
        ack_num: int = 0
    ) -> bytes:
        """构建RST包用于断开连接"""
        source_ip_packed = socket.inet_aton(self.source_ip)
        dest_ip_packed = socket.inet_aton(dest_ip)
        
        tcp_flags = 0x04
        if ack_num > 0:
            tcp_flags |= 0x10
        
        tcp_window = socket.htons(65535)
        tcp_urg_ptr = 0
        
        data_offset = 5 << 4
        
        tcp_header_no_checksum = struct.pack('!HHLLBBHHH',
            source_port,
            dest_port,
            seq_num,
            ack_num,
            data_offset,
            tcp_flags,
            tcp_window,
            0,
            tcp_urg_ptr
        )
        
        pseudo_header = struct.pack('!4s4sBBH',
            source_ip_packed,
            dest_ip_packed,
            0,
            socket.IPPROTO_TCP,
            len(tcp_header_no_checksum)
        )
        
        tcp_checksum = self._calculate_checksum(pseudo_header + tcp_header_no_checksum)
        
        tcp_header = struct.pack('!HHLLBBHHH',
            source_port,
            dest_port,
            seq_num,
            ack_num,
            data_offset,
            tcp_flags,
            tcp_window,
            tcp_checksum,
            tcp_urg_ptr
        )
        
        ip_ver_ihl = (4 << 4) + 5
        ip_tos = 0
        ip_total_len = 20 + len(tcp_header)
        ip_id = self._ip_id_counter
        self._ip_id_counter = (self._ip_id_counter + 1) % 65536
        ip_frag_off = 0
        ip_ttl = 64
        ip_proto = socket.IPPROTO_TCP
        ip_checksum = 0
        
        ip_header_no_checksum = struct.pack('!BBHHHBBH4s4s',
            ip_ver_ihl,
            ip_tos,
            ip_total_len,
            ip_id,
            ip_frag_off,
            ip_ttl,
            ip_proto,
            ip_checksum,
            source_ip_packed,
            dest_ip_packed
        )
        
        ip_checksum = self._calculate_checksum(ip_header_no_checksum)
        
        ip_header = struct.pack('!BBHHHBBH4s4s',
            ip_ver_ihl,
            ip_tos,
            ip_total_len,
            ip_id,
            ip_frag_off,
            ip_ttl,
            ip_proto,
            ip_checksum,
            source_ip_packed,
            dest_ip_packed
        )
        
        return ip_header + tcp_header
    
    def _parse_ip_header(self, data: bytes) -> Dict:
        """解析IP头"""
        if len(data) < 20:
            return None
        
        ip_header = data[:20]
        unpacked = struct.unpack('!BBHHHBBH4s4s', ip_header)
        
        version_ihl = unpacked[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0x0F
        
        return {
            'version': version,
            'ihl': ihl,
            'tos': unpacked[1],
            'total_len': unpacked[2],
            'id': unpacked[3],
            'frag_off': unpacked[4],
            'ttl': unpacked[5],
            'proto': unpacked[6],
            'checksum': unpacked[7],
            'src_ip': socket.inet_ntoa(unpacked[8]),
            'dst_ip': socket.inet_ntoa(unpacked[9]),
            'header_len': ihl * 4
        }
    
    def _parse_tcp_header(self, data: bytes, ip_header_len: int) -> Dict:
        """解析TCP头"""
        tcp_offset = ip_header_len
        if len(data) < tcp_offset + 20:
            return None
        
        tcp_header = data[tcp_offset:tcp_offset + 20]
        unpacked = struct.unpack('!HHLLBBHHH', tcp_header)
        
        data_offset_reserved = unpacked[4]
        data_offset = (data_offset_reserved >> 4) * 4
        flags = unpacked[5]
        
        return {
            'src_port': unpacked[0],
            'dst_port': unpacked[1],
            'seq_num': unpacked[2],
            'ack_num': unpacked[3],
            'data_offset': data_offset,
            'flags': {
                'FIN': bool(flags & 0x01),
                'SYN': bool(flags & 0x02),
                'RST': bool(flags & 0x04),
                'PSH': bool(flags & 0x08),
                'ACK': bool(flags & 0x10),
                'URG': bool(flags & 0x20),
                'ECE': bool(flags & 0x40),
                'CWR': bool(flags & 0x80),
            },
            'window': unpacked[6],
            'checksum': unpacked[7],
            'urg_ptr': unpacked[8]
        }
    
    def scan_port(self, target_ip: str, target_port: int) -> PortResult:
        """
        使用原始套接字执行SYN半开扫描
        1. 发送SYN包
        2. 等待响应
        3. 根据响应判断端口状态
        4. 发送RST包断开连接（如果收到SYN-ACK）
        """
        try:
            send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            
            recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            recv_sock.settimeout(self.timeout)
            
        except PermissionError:
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=0,
                error="需要root权限执行原始套接字扫描"
            )
        except Exception as e:
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=0,
                error=f"套接字创建失败: {str(e)}"
            )
        
        source_port = random.randint(32768, 61000)
        
        syn_packet, tcp_seq = self._build_tcp_syn_packet(
            target_ip, target_port, source_port
        )
        
        start_time = time.perf_counter()
        
        try:
            send_sock.sendto(syn_packet, (target_ip, 0))
        except Exception as e:
            send_sock.close()
            recv_sock.close()
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=0,
                error=f"发送SYN失败: {str(e)}"
            )
        
        end_time = start_time
        status = PortStatus.FILTERED
        response_seq = 0
        response_ack = 0
        
        try:
            while True:
                remaining_time = self.timeout - (time.perf_counter() - start_time)
                if remaining_time <= 0:
                    break
                
                recv_sock.settimeout(remaining_time)
                
                try:
                    data, addr = recv_sock.recvfrom(65535)
                except socket.timeout:
                    break
                
                if addr[0] != target_ip:
                    continue
                
                ip_info = self._parse_ip_header(data)
                if not ip_info or ip_info['proto'] != socket.IPPROTO_TCP:
                    continue
                
                tcp_info = self._parse_tcp_header(data, ip_info['header_len'])
                if not tcp_info:
                    continue
                
                if tcp_info['src_port'] != target_port or tcp_info['dst_port'] != source_port:
                    continue
                
                end_time = time.perf_counter()
                response_seq = tcp_info['seq_num']
                response_ack = tcp_info['ack_num']
                
                flags = tcp_info['flags']
                
                if flags['SYN'] and flags['ACK']:
                    status = PortStatus.OPEN
                    break
                
                elif flags['RST']:
                    status = PortStatus.CLOSED_RST
                    break
                
        except Exception as e:
            pass
        
        rtt_ms = (end_time - start_time) * 1000
        
        if status == PortStatus.OPEN:
            try:
                rst_packet = self._build_tcp_rst_packet(
                    target_ip,
                    target_port,
                    source_port,
                    response_ack,
                    response_seq + 1
                )
                send_sock.sendto(rst_packet, (target_ip, 0))
            except:
                pass
        
        send_sock.close()
        recv_sock.close()
        
        return PortResult(
            ip=target_ip,
            port=target_port,
            status=status,
            rtt_ms=rtt_ms
        )


class ScapyScanner:
    """使用SCAPY实现SYN半开扫描"""
    
    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout
        conf.verb = 0
    
    def scan_port(self, target_ip: str, target_port: int) -> PortResult:
        """
        使用SCAPY执行SYN半开扫描
        """
        try:
            source_port = RandShort()
            
            syn_packet = IP(dst=target_ip) / TCP(
                sport=source_port,
                dport=target_port,
                flags='S',
                seq=random.randint(1000000, 4000000000)
            )
            
            start_time = time.perf_counter()
            
            response = sr1(syn_packet, timeout=self.timeout, verbose=0)
            
            end_time = time.perf_counter()
            rtt_ms = (end_time - start_time) * 1000
            
            if response is None:
                return PortResult(
                    ip=target_ip,
                    port=target_port,
                    status=PortStatus.FILTERED,
                    rtt_ms=rtt_ms
                )
            
            if response.haslayer(TCP):
                tcp_layer = response.getlayer(TCP)
                
                if tcp_layer.flags == 0x12:
                    rst_packet = IP(dst=target_ip) / TCP(
                        sport=source_port,
                        dport=target_port,
                        flags='R',
                        seq=tcp_layer.ack,
                        ack=tcp_layer.seq + 1
                    )
                    send(rst_packet, verbose=0)
                    
                    return PortResult(
                        ip=target_ip,
                        port=target_port,
                        status=PortStatus.OPEN,
                        rtt_ms=rtt_ms
                    )
                
                elif tcp_layer.flags == 0x14:
                    return PortResult(
                        ip=target_ip,
                        port=target_port,
                        status=PortStatus.CLOSED_RST,
                        rtt_ms=rtt_ms
                    )
            
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=rtt_ms,
                error=f"未知响应标志: {hex(tcp_layer.flags) if response.haslayer(TCP) else 'N/A'}"
            )
            
        except PermissionError:
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=0,
                error="需要root权限执行SCAPY扫描"
            )
        except Exception as e:
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=0,
                error=f"SCAPY扫描异常: {str(e)}"
            )


class FallbackScanner:
    """
    后备扫描器 - 使用普通socket进行全连接扫描
    当原始套接字不可用时使用
    """
    
    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout
    
    def scan_port(self, target_ip: str, target_port: int) -> PortResult:
        sock = None
        start_time = 0.0
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            start_time = time.perf_counter()
            sock.connect((target_ip, target_port))
            end_time = time.perf_counter()
            
            sock.close()
            
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.OPEN,
                rtt_ms=(end_time - start_time) * 1000
            )
            
        except socket.timeout:
            end_time = time.perf_counter()
            rtt = (end_time - start_time) * 1000 if start_time > 0 else self.timeout * 1000
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.FILTERED,
                rtt_ms=rtt
            )
            
        except ConnectionRefusedError:
            end_time = time.perf_counter()
            rtt = (end_time - start_time) * 1000 if start_time > 0 else 0
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.CLOSED_RST,
                rtt_ms=rtt
            )
            
        except Exception as e:
            return PortResult(
                ip=target_ip,
                port=target_port,
                status=PortStatus.UNKNOWN,
                rtt_ms=0,
                error=str(e)
            )
        finally:
            if sock:
                try:
                    sock.close()
                except:
                    pass


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> Optional[str]:
    """
    抓取端口Banner以识别服务类型
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        
        try:
            http_probe = f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: PortScanner/1.0\r\nConnection: close\r\n\r\n"
            sock.send(http_probe.encode())
            response = sock.recv(4096).decode('utf-8', errors='ignore')
            
            if response.startswith('HTTP/'):
                lines = response.split('\r\n')
                if lines:
                    server_line = [l for l in lines if l.lower().startswith('server:')]
                    if server_line:
                        return f"HTTP ({server_line[0][7:].strip()})"
                    return "HTTP"
        except:
            pass
        
        sock.close()
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        
        try:
            response = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            if response:
                if 'SSH' in response:
                    return f"SSH ({response[:50]})"
                elif 'FTP' in response or '220' in response[:10]:
                    return f"FTP ({response[:50]})"
                elif 'SMTP' in response or '220' in response[:10] and 'mail' in response.lower():
                    return f"SMTP ({response[:50]})"
                elif '+OK' in response[:10] or 'POP' in response:
                    return f"POP3 ({response[:50]})"
                elif '* OK' in response[:10] or 'IMAP' in response:
                    return f"IMAP ({response[:50]})"
                else:
                    return response[:100] if len(response) > 0 else None
        except:
            pass
        
        sock.close()
        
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
        
        return common_ports.get(port, None)
        
    except:
        common_ports = {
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
            8080: "HTTP-Proxy",
        }
        return common_ports.get(port, None)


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


def print_results_table(results: List[PortResult], show_all: bool = False):
    """
    以固定列宽表格形式打印扫描结果
    """
    if not results:
        print("\n未找到任何扫描结果。")
        return
    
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
    
    print("\n" + "=" * 95)
    print(f"{'扫描结果 (按连接耗时排序)':^95}")
    print("=" * 95)
    
    print(f"{'IP地址':<15} | {'端口号':<6} | {'状态':<12} | {'连接耗时(ms)':<12} | {'服务Banner':<40}")
    print("-" * 95)
    
    for result in sorted_results:
        banner = result.banner or "未知"
        if len(banner) > 38:
            banner = banner[:35] + "..."
        
        print(
            f"{result.ip:<15} | "
            f"{result.port:<6} | "
            f"{result.status.value:<12} | "
            f"{result.rtt_ms:<12.3f} | "
            f"{banner:<40}"
        )
    
    if show_all:
        closed_results = sorted(
            [r for r in results if r.status == PortStatus.CLOSED_RST],
            key=lambda x: x.port
        )
        if closed_results:
            print("\n" + "-" * 95)
            print(f"{'关闭端口 (返回RST)':^95}")
            print("-" * 95)
            for result in closed_results[:20]:
                print(
                    f"{result.ip:<15} | "
                    f"{result.port:<6} | "
                    f"{result.status.value:<12} | "
                    f"{result.rtt_ms:<12.3f} | "
                    f"{'':<40}"
                )
            if len(closed_results) > 20:
                print(f"... 还有 {len(closed_results) - 20} 个关闭端口")
        
        filtered_results_status = sorted(
            [r for r in results if r.status == PortStatus.FILTERED],
            key=lambda x: x.port
        )
        if filtered_results_status:
            print("\n" + "-" * 95)
            print(f"{'过滤端口 (无响应，可能被防火墙拦截)':^95}")
            print("-" * 95)
            for result in filtered_results_status[:10]:
                print(
                    f"{result.ip:<15} | "
                    f"{result.port:<6} | "
                    f"{result.status.value:<12} | "
                    f"{result.rtt_ms:<12.3f} | "
                    f"{'':<40}"
                )
            if len(filtered_results_status) > 10:
                print(f"... 还有 {len(filtered_results_status) - 10} 个过滤端口")
    
    print("=" * 95)
    
    open_count = sum(1 for r in results if r.status == PortStatus.OPEN)
    closed_count = sum(1 for r in results if r.status == PortStatus.CLOSED_RST)
    filtered_count = sum(1 for r in results if r.status == PortStatus.FILTERED)
    unknown_count = len(results) - open_count - closed_count - filtered_count
    
    print(f"\n统计信息:")
    print(f"  总计扫描: {len(results)} 个端口")
    print(f"  开放端口: {open_count} 个")
    print(f"  关闭端口(RST): {closed_count} 个")
    print(f"  过滤端口(无响应): {filtered_count} 个")
    if unknown_count > 0:
        print(f"  未知状态: {unknown_count} 个")


def export_to_csv(results: List[PortResult], filepath: str):
    """
    导出结果到CSV文件
    """
    if not results:
        print("没有数据可导出。")
        return
    
    try:
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['ip', 'port', 'status', 'rtt_ms', 'banner', 'error'])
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


async def scan_target_async(
    ip: str,
    port: int,
    scanner,
    grab_banner_flag: bool,
    semaphore: asyncio.Semaphore,
    loop,
    executor
) -> PortResult:
    """
    异步扫描单个目标
    """
    async with semaphore:
        result = await loop.run_in_executor(
            executor,
            scanner.scan_port,
            ip,
            port
        )
        
        if grab_banner_flag and result.status == PortStatus.OPEN:
            banner = await loop.run_in_executor(
                executor,
                grab_banner,
                ip,
                port,
                2.0
            )
            result.banner = banner
        
        return result


async def run_scan_async(
    ips: List[str],
    ports: List[int],
    scanner,
    max_concurrent: int,
    grab_banner_flag: bool
) -> List[PortResult]:
    """
    使用异步IO执行并发扫描
    """
    loop = asyncio.get_event_loop()
    executor = ThreadPoolExecutor(max_workers=min(max_concurrent, 50))
    semaphore = asyncio.Semaphore(max_concurrent)
    
    tasks = []
    for ip in ips:
        for port in ports:
            task = scan_target_async(
                ip, port, scanner, grab_banner_flag, semaphore, loop, executor
            )
            tasks.append(task)
    
    total = len(tasks)
    completed = 0
    results = []
    
    for coro in asyncio.as_completed(tasks):
        result = await coro
        results.append(result)
        completed += 1
        if completed % 50 == 0 or completed == total:
            print(f"\r进度: {completed}/{total}", end="", flush=True)
    
    print()
    executor.shutdown(wait=False)
    
    return results


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description="底层网络端口扫描工具 - SYN半开扫描实现",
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
    parser.add_argument("--concurrent", type=int, default=100, help="最大并发数 (默认: 100)")
    parser.add_argument("--timeout", type=float, default=2.0, help="超时时间(秒) (默认: 2.0)")
    parser.add_argument("--show-all", action="store_true", help="显示所有端口 (包括关闭和过滤的)")
    parser.add_argument("--no-banner", action="store_true", help="不抓取Banner")
    parser.add_argument("--export-csv", type=str, help="导出结果到CSV文件")
    parser.add_argument("--export-json", type=str, help="导出结果到JSON文件")
    parser.add_argument("--fallback", action="store_true", help="强制使用后备全连接扫描模式")
    
    args = parser.parse_args()
    
    try:
        ips = parse_ip_range(args.ip)
        ports = parse_port_range(args.ports)
    except ValueError as e:
        print(f"错误: {e}")
        return
    
    total_targets = len(ips) * len(ports)
    
    print(f"\n{'='*60}")
    print(f"{'底层网络端口扫描工具':^60}")
    print(f"{'='*60}")
    print(f"\n扫描配置:")
    print(f"  目标IP: {args.ip} ({len(ips)} 个IP)")
    print(f"  目标端口: {args.ports} ({len(ports)} 个端口)")
    print(f"  并发数: {args.concurrent}")
    print(f"  超时时间: {args.timeout} 秒")
    print(f"  抓取Banner: {'否' if args.no_banner else '是'}")
    print(f"  总计目标: {total_targets}")
    
    if args.fallback:
        print(f"  扫描模式: 后备全连接扫描")
        scanner = FallbackScanner(timeout=args.timeout)
    elif HAS_SCAPY:
        print(f"  扫描模式: SCAPY SYN半开扫描")
        scanner = ScapyScanner(timeout=args.timeout)
    else:
        print(f"  扫描模式: 原始套接字SYN半开扫描")
        scanner = RawSocketScanner(timeout=args.timeout)
    
    print(f"\n{'='*60}")
    print("开始扫描...\n")
    
    start_time = time.time()
    
    try:
        results = asyncio.run(
            run_scan_async(
                ips=ips,
                ports=ports,
                scanner=scanner,
                max_concurrent=args.concurrent,
                grab_banner_flag=not args.no_banner
            )
        )
    except Exception as e:
        print(f"\n扫描过程中出错: {str(e)}")
        import traceback
        traceback.print_exc()
        return
    
    scan_duration = time.time() - start_time
    
    print(f"\n扫描完成! 总耗时: {scan_duration:.2f} 秒")
    
    print_results_table(results, show_all=args.show_all)
    
    if args.export_csv:
        export_to_csv(results, args.export_csv)
    
    if args.export_json:
        export_to_json(results, args.export_json)


if __name__ == "__main__":
    main()
