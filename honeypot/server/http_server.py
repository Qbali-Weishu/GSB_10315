"""
HTTP服务器核心模块
处理HTTP请求并返回伪装响应
"""
import json
import socket
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from honeypot.cli import ensure_log_path
from honeypot.logger.request_logger import RequestLogger
from honeypot.spoofs import get_spoof_handler


class SilentHTTPServer(HTTPServer):
    """
    自定义HTTP服务器，静默处理连接异常
    """
    
    def handle_error(self, request, client_address):
        """
        覆盖错误处理方法，不打印堆栈信息
        """
        import traceback
        exc_type, exc_value = sys.exc_info()[:2]
        
        # 对于连接重置等常见网络异常，只打印简短信息
        silent_exceptions = (
            ConnectionResetError,
            BrokenPipeError,
            ConnectionAbortedError,
            socket.timeout,
        )
        
        if isinstance(exc_value, silent_exceptions):
            client_ip = client_address[0] if client_address else 'unknown'
            print(f"[-] 客户端连接异常: {client_ip} ({exc_type.__name__})")
        else:
            # 其他异常打印详细信息
            print(f"[!] 处理请求时发生错误: {exc_type.__name__}: {exc_value}")


class HoneypotRequestHandler(BaseHTTPRequestHandler):
    """
    蜜罐请求处理器
    处理所有HTTP请求并返回伪装响应
    """
    
    def __init__(self, *args, **kwargs):
        """
        初始化请求处理器
        需要从外部传入配置参数
        """
        self._mask_type = kwargs.pop('mask_type', 'nginx')
        self._logger = kwargs.pop('logger', None)
        self._spoof_handler = get_spoof_handler(self._mask_type)
        
        # 获取客户端真实IP
        self.client_ip = "unknown"
        self.client_port = 0
        
        try:
            super().__init__(*args, **kwargs)
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            # 静默处理连接异常
            client_ip = self.client_address[0] if self.client_address else 'unknown'
            print(f"[-] 客户端连接重置: {client_ip}")
        except Exception as e:
            print(f"[!] 请求处理器初始化错误: {type(e).__name__}: {e}")
    
    def log_message(self, format, *args):
        """
        覆盖默认的日志方法，使用自定义日志记录
        """
        pass  # 禁用默认日志，使用自定义logger
    
    def handle(self):
        """
        覆盖handle方法，捕获连接异常
        """
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            client_ip = self.client_address[0] if self.client_address else 'unknown'
            print(f"[-] 连接被客户端重置: {client_ip}")
        except socket.timeout:
            print(f"[-] 连接超时")
        except Exception as e:
            print(f"[!] 处理请求时出错: {type(e).__name__}: {e}")
    
    def _get_client_info(self):
        """
        获取客户端信息
        """
        try:
            client_address = self.client_address
            if client_address:
                self.client_ip = client_address[0]
                self.client_port = client_address[1]
        except Exception:
            pass
        
        # 尝试从X-Forwarded-For获取真实IP
        forwarded_for = self.headers.get('X-Forwarded-For', '')
        if forwarded_for:
            ips = forwarded_for.split(',')
            if ips:
                self.client_ip = ips[0].strip()
    
    def _get_request_body(self):
        """
        获取请求体数据
        返回原始字节，不进行解码，保留原始攻击内容
        """
        try:
            content_length = int(self.headers.get('Content-Length', 0))
            if content_length > 0:
                return self.rfile.read(content_length)
        except Exception:
            pass
        return b""
    
    def _log_request(self, request_body=b""):
        """
        记录请求到日志
        request_body 是字节类型，保持原始数据不丢失
        """
        if self._logger:
            try:
                request_data = {
                    "timestamp": datetime.now().isoformat(),
                    "client_ip": self.client_ip,
                    "client_port": self.client_port,
                    "method": self.command,
                    "url": self.path,
                    "headers": dict(self.headers),
                    "body": request_body,
                    "protocol": self.protocol_version,
                    "user_agent": self.headers.get('User-Agent', ''),
                    "referer": self.headers.get('Referer', '')
                }
                self._logger.log_request(request_data)
            except Exception as e:
                print(f"[!] 记录日志时出错: {e}")
    
    def do_GET(self):
        """处理GET请求"""
        self._get_client_info()
        self._log_request()
        
        try:
            response = self._spoof_handler.handle_request(self)
            self._send_response(response)
        except Exception as e:
            print(f"[!] 处理GET请求时出错: {e}")
            self._send_error_response()
    
    def do_POST(self):
        """处理POST请求"""
        self._get_client_info()
        request_body = self._get_request_body()
        self._log_request(request_body)
        
        try:
            response = self._spoof_handler.handle_request(self)
            self._send_response(response)
        except Exception as e:
            print(f"[!] 处理POST请求时出错: {e}")
            self._send_error_response()
    
    def do_HEAD(self):
        """处理HEAD请求"""
        self._get_client_info()
        self._log_request()
        
        try:
            response = self._spoof_handler.handle_request(self)
            self._send_response(response, send_body=False)
        except Exception as e:
            print(f"[!] 处理HEAD请求时出错: {e}")
            self._send_error_response(send_body=False)
    
    def do_PUT(self):
        """处理PUT请求"""
        self._get_client_info()
        request_body = self._get_request_body()
        self._log_request(request_body)
        
        try:
            response = self._spoof_handler.handle_request(self)
            self._send_response(response)
        except Exception as e:
            print(f"[!] 处理PUT请求时出错: {e}")
            self._send_error_response()
    
    def do_DELETE(self):
        """处理DELETE请求"""
        self._get_client_info()
        self._log_request()
        
        try:
            response = self._spoof_handler.handle_request(self)
            self._send_response(response)
        except Exception as e:
            print(f"[!] 处理DELETE请求时出错: {e}")
            self._send_error_response()
    
    def _send_response(self, response, send_body=True):
        """
        发送HTTP响应
        
        Args:
            response: 包含status_code, headers, body的字典
            send_body: 是否发送响应体
        """
        try:
            status_code = response.get('status_code', 200)
            headers = response.get('headers', {})
            body = response.get('body', '')
            
            # 发送状态码
            self.send_response(status_code)
            
            # 发送响应头
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            
            # 发送响应体
            if send_body and body:
                if isinstance(body, str):
                    self.wfile.write(body.encode('utf-8'))
                else:
                    self.wfile.write(body)
        except Exception as e:
            print(f"[!] 发送响应时出错: {e}")
    
    def _send_error_response(self, send_body=True):
        """
        发送错误响应
        """
        error_response = {
            'status_code': 500,
            'headers': {
                'Content-Type': 'text/html; charset=utf-8',
                'Server': 'Apache/2.4.41 (Ubuntu)'
            },
            'body': '<html><body><h1>500 Internal Server Error</h1></body></html>'
        }
        self._send_response(error_response, send_body=send_body)


def create_request_handler(mask_type, logger):
    """
    创建请求处理器的工厂函数
    
    Args:
        mask_type: 伪装类型
        logger: 日志记录器
    
    Returns:
        自定义的请求处理器类
    """
    class CustomHoneypotHandler(HoneypotRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, mask_type=mask_type, logger=logger, **kwargs)
    
    return CustomHoneypotHandler


def start_server(port, mask_type, log_path):
    """
    启动蜜罐HTTP服务器
    
    Args:
        port: 监听端口
        mask_type: 伪装类型
        log_path: 日志路径
    """
    # 确保日志目录存在
    log_path = ensure_log_path(log_path)
    
    # 创建日志记录器
    logger = RequestLogger(log_path)
    
    # 创建请求处理器
    handler_class = create_request_handler(mask_type, logger)
    
    # 创建HTTP服务器（使用静默异常处理的版本）
    server_address = ('', port)
    
    try:
        httpd = SilentHTTPServer(server_address, handler_class)
    except socket.error as e:
        raise RuntimeError(f"无法绑定到端口 {port}: {e}")
    
    print(f"[+] 蜜罐服务器已启动")
    print(f"[+] 监听地址: http://localhost:{port}")
    print(f"[+] 伪装类型: {mask_type}")
    print(f"[+] 日志路径: {log_path}")
    print("[+] 按 Ctrl+C 停止服务")
    print("-" * 50)
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] 收到中断信号，正在停止服务器...")
    finally:
        httpd.shutdown()
        httpd.server_close()
        print("[+] 服务器已停止")
