"""
请求日志记录器
记录所有HTTP请求的详细信息
"""
import base64
import json
import threading
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Union


def is_binary_data(data: bytes) -> bool:
    """
    智能检测数据是否为二进制数据
    
    Args:
        data: 字节数据
    
    Returns:
        bool: True 如果是二进制数据，False 如果可能是文本
    """
    if not data or len(data) == 0:
        return False
    
    # 检查1: 是否包含空字节 (0x00) - 文本数据几乎从不包含
    if b'\x00' in data:
        return True
    
    # 检查2: 常见二进制文件签名
    binary_signatures = [
        b'\x89PNG\r\n\x1a\n',  # PNG
        b'\xff\xd8\xff',        # JPEG
        b'GIF87a',              # GIF
        b'GIF89a',              # GIF
        b'%PDF-',               # PDF
        b'PK\x03\x04',          # ZIP/JAR
        b'\x1f\x8b',            # GZIP
        b'BZh',                 # BZIP2
        b'\x7fELF',             # ELF executable
        b'MZ',                  # Windows PE
        b'\xca\xfe\xba\xbe',    # Java class
        b'\xd0\xcf\x11\xe0',    # OLE (Word/Excel)
        b'\x50\x4b\x03\x04',    # Office Open XML
    ]
    
    for sig in binary_signatures:
        if data.startswith(sig):
            return True
    
    # 检查3: 统计不可打印的控制字符
    # 允许的控制字符: \t(0x09), \n(0x0A), \r(0x0D)
    control_char_count = 0
    high_byte_count = 0
    total_bytes = len(data)
    
    for byte in data[:1000]:  # 只检查前1000字节
        if byte < 0x09 or (byte > 0x0D and byte < 0x20) or byte == 0x7F:
            control_char_count += 1
        if byte > 0x7F:
            high_byte_count += 1
    
    # 如果控制字符超过一定比例，可能是二进制
    if total_bytes > 0:
        control_ratio = control_char_count / min(total_bytes, 1000)
        high_byte_ratio = high_byte_count / min(total_bytes, 1000)
        
        # 控制字符比例 > 10% 或高字节比例 > 30%，认为是二进制
        if control_ratio > 0.1 or high_byte_ratio > 0.3:
            return True
    
    return False


def encode_body_safely(body: Union[str, bytes]) -> Dict[str, Any]:
    """
    安全地编码请求体，处理二进制数据
    
    Args:
        body: 可以是字符串或字节
    
    Returns:
        Dict: 包含编码后的数据和类型信息
    """
    if isinstance(body, bytes):
        if len(body) == 0:
            return {
                'type': 'empty',
                'encoding': 'none',
                'content': ''
            }
        
        # 首先检查是否是二进制数据
        if is_binary_data(body):
            return {
                'type': 'binary',
                'encoding': 'base64',
                'content': base64.b64encode(body).decode('ascii'),
                'hex': body.hex(),
                'size': len(body)
            }
        
        # 尝试 UTF-8 解码
        try:
            decoded = body.decode('utf-8')
            return {
                'type': 'text',
                'encoding': 'utf-8',
                'content': decoded
            }
        except UnicodeDecodeError:
            pass
        
        # 尝试 Latin-1 解码（作为最后的文本编码尝试）
        try:
            decoded = body.decode('latin-1')
            return {
                'type': 'text',
                'encoding': 'latin-1',
                'content': decoded
            }
        except:
            pass
        
        # 所有解码都失败，作为二进制处理
        return {
            'type': 'binary',
            'encoding': 'base64',
            'content': base64.b64encode(body).decode('ascii'),
            'hex': body.hex(),
            'size': len(body)
        }
            
    elif isinstance(body, str):
        return {
            'type': 'text',
            'encoding': 'utf-8',
            'content': body
        }
    else:
        return {
            'type': 'unknown',
            'encoding': 'none',
            'content': str(body)
        }


class RequestLogger:
    """
    请求日志记录器类
    线程安全地记录请求到日志文件
    """
    
    def __init__(self, log_path: str):
        """
        初始化日志记录器
        
        Args:
            log_path: 日志文件路径
        """
        self.log_path = Path(log_path)
        self._lock = threading.Lock()
        
        # 确保日志目录存在
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
    
    def log_request(self, request_data: Dict[str, Any]):
        """
        记录请求到日志文件
        
        Args:
            request_data: 包含请求信息的字典
        """
        try:
            with self._lock:
                # 准备日志条目
                log_entry = self._format_request_data(request_data)
                
                # 追加到日志文件
                with open(self.log_path, 'a', encoding='utf-8') as f:
                    json_line = json.dumps(log_entry, ensure_ascii=False)
                    f.write(json_line + '\n')
                
                # 同时打印到控制台（带颜色）
                self._print_to_console(log_entry)
                
        except Exception as e:
            print(f"[!] 记录请求日志失败: {e}")
    
    def _format_request_data(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        格式化请求数据
        注意：蜜罐需要完整记录攻击内容，不进行任何截断
        
        Args:
            request_data: 原始请求数据
        
        Returns:
            格式化后的请求数据
        """
        # 确保时间戳存在
        if 'timestamp' not in request_data:
            request_data['timestamp'] = datetime.now().isoformat()
        
        # 处理 body - 安全编码，不截断
        body = request_data.get('body')
        if body is not None and body != '':
            request_data['body_encoded'] = encode_body_safely(body)
            # 保留原始 body 的字符串表示用于攻击检测
            if isinstance(body, bytes):
                try:
                    request_data['body'] = body.decode('utf-8', errors='backslashreplace')
                except:
                    request_data['body'] = f'<binary data, {len(body)} bytes>'
            else:
                request_data['body'] = body
        else:
            request_data['body'] = ''
            request_data['body_encoded'] = {
                'type': 'empty',
                'encoding': 'none',
                'content': ''
            }
        
        # 检查是否有潜在的攻击特征
        attack_flags = self._detect_attack_signatures(request_data)
        if attack_flags:
            request_data['attack_flags'] = attack_flags
        
        return request_data
    
    def _detect_attack_signatures(self, request_data: Dict[str, Any]) -> list:
        """
        检测潜在的攻击特征
        
        Args:
            request_data: 请求数据
        
        Returns:
            检测到的攻击特征列表
        """
        attack_flags = []
        
        # 获取URL和body，并对URL进行解码（处理编码后的攻击payload）
        raw_url = request_data.get('url', '')
        # 使用 unquote_plus 解码 URL，处理 + 为空格
        decoded_url = urllib.parse.unquote_plus(raw_url).lower()
        body = request_data.get('body', '').lower()
        
        # SQL注入特征
        sql_injection_patterns = [
            "' or '1'='1",
            "' or 1=1--",
            "union select",
            "insert into",
            "delete from",
            "drop table",
            "exec(",
            "xp_cmdshell",
            "sp_executesql",
            "--",
            ";--",
            "';",
            "'';",
        ]
        
        for pattern in sql_injection_patterns:
            if pattern.lower() in decoded_url or pattern.lower() in body:
                attack_flags.append(f"SQL_INJECTION: {pattern[:30]}...")
                break
        
        # XSS特征
        xss_patterns = [
            "<script>",
            "</script>",
            "javascript:",
            "onerror=",
            "onload=",
            "onclick=",
            "eval(",
            "document.cookie",
        ]
        
        for pattern in xss_patterns:
            if pattern.lower() in decoded_url or pattern.lower() in body:
                attack_flags.append(f"XSS: {pattern[:30]}...")
                break
        
        # 路径遍历特征
        path_traversal_patterns = [
            "../",
            "..\\",
            "%2e%2e%2f",
            "%252e%252e%252f",
            "..%2f",
        ]
        
        # 同时检查原始URL（可能包含编码的路径遍历）和解码后的URL
        for pattern in path_traversal_patterns:
            if pattern.lower() in decoded_url or pattern.lower() in raw_url.lower():
                attack_flags.append(f"PATH_TRAVERSAL: {pattern[:30]}...")
                break
        
        # 命令注入特征
        command_injection_patterns = [
            "||",
            "&&",
            ";",
            "`",
            "$(",
            "|",
        ]
        
        # 检查URL参数中是否有命令注入特征
        url_params = decoded_url.split('?')[-1] if '?' in decoded_url else ''
        for pattern in command_injection_patterns:
            if pattern in url_params or pattern in body:
                # 进一步验证，避免误报
                if 'id' in url_params.lower() or 'cmd' in url_params.lower() or 'exec' in url_params.lower():
                    attack_flags.append(f"COMMAND_INJECTION: pattern '{pattern}' detected")
                    break
        
        return attack_flags
    
    def _print_to_console(self, log_entry: Dict[str, Any]):
        """
        打印日志到控制台（带颜色）
        
        Args:
            log_entry: 日志条目
        """
        try:
            timestamp = log_entry.get('timestamp', 'N/A')
            client_ip = log_entry.get('client_ip', 'N/A')
            method = log_entry.get('method', 'N/A')
            url = log_entry.get('url', 'N/A')
            user_agent = log_entry.get('user_agent', 'N/A')
            
            # 检查是否有攻击标记
            attack_flags = log_entry.get('attack_flags', [])
            is_attack = len(attack_flags) > 0
            
            # 构建控制台输出
            if is_attack:
                # 红色 - 检测到攻击
                flag_str = ', '.join(attack_flags)
                print(f"\033[91m[!] 攻击检测 [{timestamp}] {client_ip} -> {method} {url}\033[0m")
                print(f"\033[91m    攻击类型: {flag_str}\033[0m")
                if user_agent and user_agent != 'N/A':
                    print(f"\033[91m    User-Agent: {user_agent[:100]}...\033[0m" if len(user_agent) > 100 else f"\033[91m    User-Agent: {user_agent}\033[0m")
            else:
                # 绿色 - 正常请求
                print(f"\033[92m[+] 请求记录 [{timestamp}] {client_ip} -> {method} {url}\033[0m")
                if user_agent and user_agent != 'N/A':
                    print(f"    User-Agent: {user_agent[:80]}..." if len(user_agent) > 80 else f"    User-Agent: {user_agent}")
                
        except Exception as e:
            print(f"[!] 打印控制台日志失败: {e}")
    
    def get_logs(self, limit: int = 100) -> list:
        """
        获取最近的日志条目
        
        Args:
            limit: 返回的最大条目数
        
        Returns:
            日志条目列表
        """
        try:
            if not self.log_path.exists():
                return []
            
            with open(self.log_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            # 解析JSON条目
            logs = []
            for line in lines[-limit:]:
                try:
                    logs.append(json.loads(line.strip()))
                except json.JSONDecodeError:
                    continue
            
            return logs
        except Exception as e:
            print(f"[!] 读取日志失败: {e}")
            return []
    
    def clear_logs(self):
        """
        清空日志文件
        """
        try:
            if self.log_path.exists():
                with open(self.log_path, 'w', encoding='utf-8') as f:
                    f.write('')
                print(f"[+] 日志已清空: {self.log_path}")
        except Exception as e:
            print(f"[!] 清空日志失败: {e}")
