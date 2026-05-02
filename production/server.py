#!/usr/bin/env python3
"""
正式生产蜜罐服务器
用于公网或内网部署的正式服务
支持后台运行、多端口、配置文件等高级功能
"""
import argparse
import configparser
import json
import logging
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent))

from honeypot.server.http_server import start_server


class ProductionHoneypotServer:
    """
    正式生产蜜罐服务器类
    支持多实例、配置文件、日志轮转等高级功能
    """
    
    def __init__(self, config_path: Optional[str] = None):
        """
        初始化生产服务器
        
        Args:
            config_path: 配置文件路径（可选）
        """
        self.config = self._load_default_config()
        self._servers: List[threading.Thread] = []
        self._running = False
        self._logger = self._setup_logger()
        
        # 加载配置文件（如果提供）
        if config_path:
            self._load_config_file(config_path)
    
    def _load_default_config(self) -> Dict:
        """
        加载默认配置
        
        Returns:
            Dict: 默认配置
        """
        return {
            'general': {
                'pid_file': 'run/honeypot.pid',
                'log_directory': 'logs',
                'daemon': False,
            },
            'instances': [
                {
                    'port': 8080,
                    'mask_type': 'nginx',
                    'log_file': 'logs/nginx.log',
                    'enabled': True,
                },
                {
                    'port': 8081,
                    'mask_type': 'wordpress',
                    'log_file': 'logs/wordpress.log',
                    'enabled': False,
                },
                {
                    'port': 8082,
                    'mask_type': 'tomcat',
                    'log_file': 'logs/tomcat.log',
                    'enabled': False,
                },
            ],
            'alerts': {
                'enabled': False,
                'email': '',
                'webhook': '',
            },
        }
    
    def _load_config_file(self, config_path: str):
        """
        从配置文件加载配置
        
        Args:
            config_path: 配置文件路径
        """
        try:
            config_file = Path(config_path)
            if not config_file.exists():
                self._logger.warning(f"配置文件不存在: {config_path}，使用默认配置")
                return
            
            parser = configparser.ConfigParser()
            parser.read(config_file)
            
            # 解析通用配置
            if 'General' in parser:
                general = parser['General']
                self.config['general']['pid_file'] = general.get('pid_file', 'run/honeypot.pid')
                self.config['general']['log_directory'] = general.get('log_directory', 'logs')
                self.config['general']['daemon'] = general.getboolean('daemon', False)
            
            # 解析实例配置
            instances = []
            for section in parser.sections():
                if section.startswith('Instance:'):
                    instance_name = section.split(':', 1)[1].strip()
                    instance_config = parser[section]
                    
                    instance = {
                        'port': instance_config.getint('port', 8080),
                        'mask_type': instance_config.get('mask_type', 'nginx'),
                        'log_file': instance_config.get('log_file', f'logs/{instance_name}.log'),
                        'enabled': instance_config.getboolean('enabled', True),
                        'name': instance_name,
                    }
                    instances.append(instance)
            
            if instances:
                self.config['instances'] = instances
            
            # 解析告警配置
            if 'Alerts' in parser:
                alerts = parser['Alerts']
                self.config['alerts']['enabled'] = alerts.getboolean('enabled', False)
                self.config['alerts']['email'] = alerts.get('email', '')
                self.config['alerts']['webhook'] = alerts.get('webhook', '')
            
            self._logger.info(f"已从配置文件加载配置: {config_path}")
            
        except Exception as e:
            self._logger.error(f"加载配置文件失败: {e}，使用默认配置")
    
    def _setup_logger(self) -> logging.Logger:
        """
        设置日志记录器
        
        Returns:
            logging.Logger: 配置好的日志记录器
        """
        logger = logging.getLogger('ProductionHoneypot')
        logger.setLevel(logging.INFO)
        
        # 避免重复添加处理器
        if not logger.handlers:
            # 控制台处理器
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setLevel(logging.INFO)
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            console_handler.setFormatter(formatter)
            logger.addHandler(console_handler)
        
        return logger
    
    def _ensure_directories(self):
        """
        确保必要的目录存在
        """
        # 确保日志目录存在
        log_dir = Path(self.config['general']['log_directory'])
        log_dir.mkdir(parents=True, exist_ok=True)
        
        # 确保PID文件目录存在
        pid_file = Path(self.config['general']['pid_file'])
        pid_file.parent.mkdir(parents=True, exist_ok=True)
    
    def _write_pid_file(self):
        """
        写入PID文件
        """
        import os
        
        pid_file = Path(self.config['general']['pid_file'])
        try:
            with open(pid_file, 'w') as f:
                f.write(str(os.getpid()))
            self._logger.info(f"PID文件已创建: {pid_file}")
        except Exception as e:
            self._logger.error(f"创建PID文件失败: {e}")
    
    def _remove_pid_file(self):
        """
        删除PID文件
        """
        pid_file = Path(self.config['general']['pid_file'])
        try:
            if pid_file.exists():
                pid_file.unlink()
                self._logger.info(f"PID文件已删除: {pid_file}")
        except Exception as e:
            self._logger.error(f"删除PID文件失败: {e}")
    
    def _start_instance(self, instance_config: Dict):
        """
        启动单个蜜罐实例
        
        Args:
            instance_config: 实例配置
        """
        port = instance_config['port']
        mask_type = instance_config['mask_type']
        log_file = instance_config['log_file']
        name = instance_config.get('name', f'instance_{port}')
        
        def run_instance():
            try:
                self._logger.info(f"启动实例 '{name}': 端口={port}, 伪装={mask_type}, 日志={log_file}")
                start_server(
                    port=port,
                    mask_type=mask_type,
                    log_path=log_file
                )
            except Exception as e:
                self._logger.error(f"实例 '{name}' 错误: {e}")
        
        server_thread = threading.Thread(target=run_instance, daemon=True, name=name)
        server_thread.start()
        self._servers.append(server_thread)
        
        # 等待实例启动
        time.sleep(0.5)
    
    def start(self):
        """
        启动所有启用的蜜罐实例
        """
        if self._running:
            self._logger.warning("服务器已经在运行中")
            return
        
        print("=" * 60)
        print("    正式生产蜜罐服务器")
        print(f"    启动时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 60)
        
        # 确保目录存在
        self._ensure_directories()
        
        # 写入PID文件
        self._write_pid_file()
        
        # 设置信号处理
        def signal_handler(signum, frame):
            self._logger.info(f"收到信号 {signum}，正在停止服务器...")
            self.stop()
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # 启动所有启用的实例
        enabled_instances = [i for i in self.config['instances'] if i.get('enabled', True)]
        
        if not enabled_instances:
            self._logger.error("没有启用的实例，请检查配置")
            return
        
        print(f"\n[*] 启用的实例数: {len(enabled_instances)}")
        for instance in enabled_instances:
            self._start_instance(instance)
        
        self._running = True
        
        print("\n" + "=" * 60)
        print("    所有实例已启动")
        print("=" * 60)
        print(f"[!] 按 Ctrl+C 停止服务")
        print(f"[!] PID文件: {self.config['general']['pid_file']}")
        
        # 主循环
        try:
            while self._running:
                time.sleep(1)
        except KeyboardInterrupt:
            self._logger.info("收到键盘中断")
        finally:
            self.stop()
    
    def stop(self):
        """
        停止所有蜜罐实例
        """
        if not self._running:
            return
        
        self._logger.info("正在停止所有蜜罐实例...")
        self._running = False
        
        # 删除PID文件
        self._remove_pid_file()
        
        self._logger.info("服务器已停止")
        print("\n[+] 生产蜜罐服务器已停止")
    
    def get_status(self) -> Dict:
        """
        获取服务器状态
        
        Returns:
            Dict: 状态信息
        """
        return {
            'running': self._running,
            'instances_count': len(self._servers),
            'config': self.config,
            'timestamp': datetime.now().isoformat(),
        }


def run_production_server():
    """
    运行正式生产服务器
    """
    parser = argparse.ArgumentParser(
        description="正式生产蜜罐服务器 - 支持多实例和配置文件",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  # 使用默认配置启动
  python server.py
  
  # 使用配置文件启动
  python server.py --config config/honeypot.ini
  
  # 单实例启动（覆盖配置文件）
  python server.py --port 8080 --mask-type nginx --log-path logs/nginx.log
        """
    )
    
    parser.add_argument("--config", "-c", type=str, default=None,
                        help="配置文件路径")
    
    parser.add_argument("--port", "-p", type=int, default=None,
                        help="监听端口（单实例模式）")
    
    parser.add_argument("--mask-type", "-m", type=str, default=None,
                        choices=["nginx", "wordpress", "tomcat"],
                        help="伪装类型（单实例模式）")
    
    parser.add_argument("--log-path", "-l", type=str, default=None,
                        help="日志路径（单实例模式）")
    
    parser.add_argument("--daemon", "-d", action="store_true",
                        help="后台运行（守护进程模式）")
    
    args = parser.parse_args()
    
    # 创建服务器实例
    server = ProductionHoneypotServer(config_path=args.config)
    
    # 如果提供了命令行参数，覆盖配置
    if args.port is not None:
        # 单实例模式
        server.config['instances'] = [
            {
                'port': args.port,
                'mask_type': args.mask_type or 'nginx',
                'log_file': args.log_path or f'logs/instance_{args.port}.log',
                'enabled': True,
                'name': 'command_line_instance',
            }
        ]
    
    # 守护进程模式
    if args.daemon:
        try:
            import os
            pid = os.fork()
            if pid > 0:
                # 父进程退出
                sys.exit(0)
            
            # 子进程继续
            os.setsid()
            pid = os.fork()
            if pid > 0:
                sys.exit(0)
            
            # 重定向标准输入输出
            sys.stdin.close()
            sys.stdout = open('/dev/null', 'w')
            sys.stderr = open('/dev/null', 'w')
            
        except Exception as e:
            print(f"[!] 守护进程模式失败: {e}")
            sys.exit(1)
    
    # 启动服务器
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n[!] 用户中断")
        server.stop()


if __name__ == "__main__":
    run_production_server()
