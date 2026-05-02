#!/usr/bin/env python3
"""
测试蜜罐服务器
用于功能测试的独立服务器模块
"""
import sys
import threading
import time
from pathlib import Path
from typing import Optional

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent))

from honeypot.server.http_server import start_server


class TestHoneypotServer:
    """
    测试用蜜罐服务器类
    支持在后台线程中启动和停止
    """
    
    def __init__(self, port: int = 9999, mask_type: str = "nginx", log_path: str = "test_logs/honeypot.log"):
        """
        初始化测试服务器
        
        Args:
            port: 监听端口
            mask_type: 伪装类型
            log_path: 日志路径
        """
        self.port = port
        self.mask_type = mask_type
        self.log_path = log_path
        self._server_thread: Optional[threading.Thread] = None
        self._running = False
    
    def start(self, daemon: bool = True):
        """
        在后台线程中启动服务器
        
        Args:
            daemon: 是否为守护线程
        """
        if self._running:
            print("[!] 服务器已经在运行中")
            return
        
        self._running = True
        
        def run_server():
            try:
                print(f"[+] 启动测试蜜罐服务器...")
                print(f"[+] 端口: {self.port}")
                print(f"[+] 伪装类型: {self.mask_type}")
                print(f"[+] 日志路径: {self.log_path}")
                print("[+] 按 Ctrl+C 或调用 stop() 方法停止服务")
                print("-" * 50)
                
                start_server(
                    port=self.port,
                    mask_type=self.mask_type,
                    log_path=self.log_path
                )
            except Exception as e:
                print(f"[!] 服务器错误: {e}")
                self._running = False
        
        self._server_thread = threading.Thread(target=run_server, daemon=daemon)
        self._server_thread.start()
        
        # 等待服务器启动
        time.sleep(1)
    
    def stop(self):
        """
        停止服务器
        """
        if not self._running:
            print("[!] 服务器未运行")
            return
        
        print("[!] 正在停止测试服务器...")
        self._running = False
        
        # 注意：由于HTTPServer的serve_forever()是阻塞的，
        # 我们无法优雅地从外部停止它
        # 在测试环境中，我们依赖守护线程特性
        
        if self._server_thread and self._server_thread.is_alive():
            print("[+] 服务器线程正在停止（守护线程将随主进程结束）")
    
    def is_running(self) -> bool:
        """
        检查服务器是否正在运行
        
        Returns:
            bool: 是否正在运行
        """
        return self._running


def run_test_server_interactive():
    """
    交互式运行测试服务器
    """
    import argparse
    
    parser = argparse.ArgumentParser(description="测试蜜罐服务器")
    parser.add_argument("--port", "-p", type=int, default=9999, help="监听端口 (默认: 9999)")
    parser.add_argument("--mask-type", "-m", type=str, default="nginx", 
                        choices=["nginx", "wordpress", "tomcat"],
                        help="伪装类型 (默认: nginx)")
    parser.add_argument("--log-path", "-l", type=str, default="test_logs/honeypot.log",
                        help="日志路径 (默认: test_logs/honeypot.log)")
    
    args = parser.parse_args()
    
    # 直接启动服务器（非线程模式）
    try:
        print("=" * 50)
        print("    测试蜜罐服务器")
        print("=" * 50)
        start_server(
            port=args.port,
            mask_type=args.mask_type,
            log_path=args.log_path
        )
    except KeyboardInterrupt:
        print("\n[!] 用户中断，测试服务器已停止")
    except Exception as e:
        print(f"[!] 测试服务器错误: {e}")


if __name__ == "__main__":
    run_test_server_interactive()
