#!/usr/bin/env python3
"""
运行测试请求脚本
"""
import urllib.request
import urllib.error
import time
import sys

sys.path.insert(0, str(__import__('pathlib').Path(__file__).parent.parent))


def send_request(base_url, path, method="GET", data=None, headers=None):
    """发送HTTP请求"""
    if headers is None:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Test Client)',
            'Accept': '*/*'
        }
    
    url = f"{base_url}{path}"
    print(f"\n=== 发送请求: {method} {path} ===")
    
    try:
        if method == "POST" and data:
            req = urllib.request.Request(url, data=data.encode(), headers=headers, method="POST")
        else:
            req = urllib.request.Request(url, headers=headers, method=method)
        
        with urllib.request.urlopen(req, timeout=5) as response:
            print(f"状态码: {response.status}")
            print(f"响应头: {dict(list(response.headers.items())[:3])}...")
            body = response.read().decode('utf-8', errors='replace')
            print(f"响应体长度: {len(body)} 字符")
            if "WordPress" in body or "Welcome" in body or "Tomcat" in body:
                print("✓ 响应包含预期内容")
            return True
    except Exception as e:
        print(f"请求失败: {e}")
        return False


def main():
    """主函数"""
    if len(sys.argv) < 2:
        print("用法: python run_tests.py <端口> [伪装类型]")
        print("示例: python run_tests.py 62090 wordpress")
        sys.exit(1)
    
    port = int(sys.argv[1])
    mask_type = sys.argv[2] if len(sys.argv) > 2 else "wordpress"
    
    base_url = f"http://localhost:{port}"
    
    print("=" * 50)
    print(f"  测试蜜罐服务器: {base_url}")
    print(f"  伪装类型: {mask_type}")
    print("=" * 50)
    
    # 测试1: 正常GET请求
    send_request(base_url, "/", "GET")
    time.sleep(0.3)
    
    # 测试2: SQL注入
    send_request(base_url, "/?id=1%27%20OR%20%271%27=%271", "GET")
    time.sleep(0.3)
    
    # 测试3: XSS攻击
    send_request(base_url, "/search?q=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E", "GET")
    time.sleep(0.3)
    
    # 测试4: POST登录请求
    send_request(base_url, "/wp-login.php", "POST", 
                 data="username=admin&password=test123", 
                 headers={
                     'User-Agent': 'Mozilla/5.0 (Test Client)',
                     'Content-Type': 'application/x-www-form-urlencoded'
                 })
    time.sleep(0.3)
    
    # 测试5: 路径遍历
    send_request(base_url, "/../../../etc/passwd", "GET")
    time.sleep(0.3)
    
    # 测试6: robots.txt
    send_request(base_url, "/robots.txt", "GET")
    time.sleep(0.3)
    
    # 测试7: wp-admin路径
    send_request(base_url, "/wp-admin/", "GET")
    time.sleep(0.3)
    
    print("\n" + "=" * 50)
    print("  所有测试请求发送完成")
    print("=" * 50)
    print("\n请检查日志文件以验证所有请求是否被正确记录。")


if __name__ == "__main__":
    main()
