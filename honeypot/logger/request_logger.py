"""
请求日志记录器
记录所有HTTP请求的详细信息
"""
import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, Any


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
        
        Args:
            request_data: 原始请求数据
        
        Returns:
            格式化后的请求数据
        """
        # 确保时间戳存在
        if 'timestamp' not in request_data:
            request_data['timestamp'] = datetime.now().isoformat()
        
        # 处理可能的敏感信息（可选保留，因为这是蜜罐，需要真实记录）
        
        # 限制body大小，防止日志过大
        body = request_data.get('body', '')
        if isinstance(body, str) and len(body) > 10000:
            request_data['body'] = body[:10000] + '... (truncated)'
        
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
        
        # 获取URL和body
        url = request_data.get('url', '').lower()
        body = request_data.get('body', '').lower()
        
        # SQL注入特征
        sql_injection_patterns = [
            "' or '1'='1",
            "' OR '1'='1",
            "' or 1=1--",
            "' OR 1=1--",
            "union select",
            "UNION SELECT",
            "insert into",
            "INSERT INTO",
            "delete from",
            "DELETE FROM",
            "drop table",
            "DROP TABLE",
            "exec(",
            "EXEC(",
            "xp_cmdshell",
            "sp_executesql",
            "--",
            ";--",
            "';",
            "'';",
        ]
        
        for pattern in sql_injection_patterns:
            if pattern.lower() in url or pattern.lower() in body:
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
            if pattern.lower() in url or pattern.lower() in body:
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
        
        for pattern in path_traversal_patterns:
            if pattern.lower() in url:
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
        url_params = url.split('?')[-1] if '?' in url else ''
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
