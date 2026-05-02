"""
命令行参数解析模块
"""
import argparse
from pathlib import Path


def parse_args(args=None):
    """
    解析命令行参数
    
    Args:
        args: 可选的参数列表（用于测试）
    
    Returns:
        argparse.Namespace: 解析后的参数对象
    """
    parser = argparse.ArgumentParser(
        description="蜜罐捕获器 - 伪装成常见Web应用的蜜罐服务器",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  # 伪装成Nginx默认页，监听8080端口
  python main.py --port 8080 --mask-type nginx --log-path logs/access.log
  
  # 伪装成WordPress，监听80端口
  python main.py --port 80 --mask-type wordpress --log-path logs/wp.log
  
  # 伪装成Tomcat，监听8080端口
  python main.py --port 8080 --mask-type tomcat --log-path logs/tomcat.log
        """
    )
    
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=8080,
        help="监听端口 (默认: 8080)"
    )
    
    parser.add_argument(
        "--mask-type", "-m",
        type=str,
        default="nginx",
        choices=["nginx", "wordpress", "tomcat"],
        help="伪装类型，可选: nginx, wordpress, tomcat (默认: nginx)"
    )
    
    parser.add_argument(
        "--log-path", "-l",
        type=str,
        default="logs/honeypot.log",
        help="日志输出路径 (默认: logs/honeypot.log)"
    )
    
    return parser.parse_args(args)


def validate_port(port):
    """
    验证端口号是否有效
    
    Args:
        port: 端口号
    
    Returns:
        bool: 是否有效
    """
    if not isinstance(port, int):
        return False
    return 1 <= port <= 65535


def ensure_log_path(log_path):
    """
    确保日志目录存在
    
    Args:
        log_path: 日志文件路径
    
    Returns:
        Path: 处理后的路径对象
    """
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path
