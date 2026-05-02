#!/usr/bin/env python3
"""
蜜罐捕获器主程序
通过命令行参数启动伪装成常见Web应用的蜜罐
"""
import argparse
import sys
from pathlib import Path

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent))

from honeypot.cli import parse_args
from honeypot.server.http_server import start_server


def main():
    """主入口函数"""
    args = parse_args()
    
    print("=" * 50)
    print("    蜜罐捕获器 - Honeypot Trap")
    print(f"    版本: {__import__('honeypot').__version__}")
    print("=" * 50)
    print(f"配置信息:")
    print(f"  监听端口: {args.port}")
    print(f"  伪装类型: {args.mask_type}")
    print(f"  日志路径: {args.log_path}")
    print("=" * 50)
    
    try:
        start_server(
            port=args.port,
            mask_type=args.mask_type,
            log_path=args.log_path
        )
    except KeyboardInterrupt:
        print("\n[!] 用户中断，正在停止服务...")
        sys.exit(0)
    except Exception as e:
        print(f"[!] 启动服务时发生错误: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
