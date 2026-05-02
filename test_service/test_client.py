#!/usr/bin/env python3
"""
测试客户端
用于模拟各种HTTP请求测试蜜罐服务器
"""
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

import urllib.request
import urllib.error


class TestClient:
    """
    测试客户端类
    用于发送各种测试请求到蜜罐服务器
    """
    
    def __init__(self, base_url: str = "http://localhost:9999"):
        """
        初始化测试客户端
        
        Args:
            base_url: 服务器基础URL
        """
        self.base_url = base_url.rstrip('/')
        self._test_results: List[Dict] = []
    
    def send_request(self, 
                    path: str = "/", 
                    method: str = "GET", 
                    headers: Optional[Dict] = None,
                    data: Optional[bytes] = None) -> Dict:
        """
        发送HTTP请求
        
        Args:
            path: 请求路径
            method: HTTP方法
            headers: 请求头
            data: 请求体数据
        
        Returns:
            Dict: 包含响应信息的字典
        """
        url = f"{self.base_url}{path}"
        
        if headers is None:
            headers = {}
        
        # 添加默认User-Agent
        if 'User-Agent' not in headers:
            headers['User-Agent'] = 'TestClient/1.0 (Honeypot Tester)'
        
        result = {
            'timestamp': time.time(),
            'method': method,
            'url': url,
            'success': False,
            'status_code': None,
            'headers': {},
            'body': '',
            'error': None
        }
        
        try:
            # 准备请求
            request = urllib.request.Request(url, data=data, headers=headers, method=method)
            
            # 发送请求
            with urllib.request.urlopen(request, timeout=10) as response:
                result['success'] = True
                result['status_code'] = response.status
                result['headers'] = dict(response.headers)
                
                # 读取响应体
                try:
                    result['body'] = response.read().decode('utf-8', errors='replace')
                except Exception:
                    result['body'] = '[Binary Data]'
                    
        except urllib.error.HTTPError as e:
            result['status_code'] = e.code
            result['error'] = f"HTTP Error: {e.reason}"
            try:
                result['body'] = e.read().decode('utf-8', errors='replace')
            except Exception:
                pass
                
        except urllib.error.URLError as e:
            result['error'] = f"URL Error: {e.reason}"
            
        except Exception as e:
            result['error'] = f"Unexpected Error: {str(e)}"
        
        self._test_results.append(result)
        return result
    
    def test_normal_request(self) -> Dict:
        """
        测试正常请求
        """
        print("[*] 测试正常GET请求...")
        result = self.send_request(
            path="/",
            method="GET",
            headers={
                'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5'
            }
        )
        
        if result['success']:
            print(f"    [+] 请求成功，状态码: {result['status_code']}")
            if 'Welcome to' in result['body'] or 'WordPress' in result['body'] or 'Tomcat' in result['body']:
                print(f"    [+] 响应包含预期内容")
            else:
                print(f"    [!] 响应内容较短，长度: {len(result['body'])} 字符")
        else:
            print(f"    [!] 请求失败: {result['error']}")
        
        return result
    
    def test_sql_injection(self) -> Dict:
        """
        测试SQL注入攻击
        """
        print("[*] 测试SQL注入攻击请求...")
        
        # SQL注入payload
        sql_payloads = [
            "/?id=1' OR '1'='1",
            "/login?username=admin'--&password=123",
            "/search?q=' UNION SELECT * FROM users--",
            "/api/users?id=1; DROP TABLE users--",
        ]
        
        # 选择第一个payload进行测试
        test_path = sql_payloads[0]
        
        result = self.send_request(
            path=test_path,
            method="GET",
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Accept': '*/*'
            }
        )
        
        if result['success']:
            print(f"    [+] SQL注入请求发送成功，状态码: {result['status_code']}")
            print(f"    [!] 这个请求应该被日志记录为潜在攻击")
        else:
            print(f"    [!] 请求失败: {result['error']}")
        
        return result
    
    def test_post_request(self) -> Dict:
        """
        测试POST请求
        """
        print("[*] 测试POST请求（模拟表单提交）...")
        
        # 模拟登录表单提交
        form_data = "username=admin&password=test123&submit=Login"
        data_bytes = form_data.encode('utf-8')
        
        result = self.send_request(
            path="/wp-login.php",
            method="POST",
            headers={
                'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
                'Content-Type': 'application/x-www-form-urlencoded',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Referer': 'http://localhost:9999/wp-login.php'
            },
            data=data_bytes
        )
        
        if result['success']:
            print(f"    [+] POST请求成功，状态码: {result['status_code']}")
        else:
            print(f"    [!] POST请求失败: {result['error']}")
        
        return result
    
    def test_path_traversal(self) -> Dict:
        """
        测试路径遍历攻击
        """
        print("[*] 测试路径遍历攻击请求...")
        
        test_path = "/../../../etc/passwd"
        
        result = self.send_request(
            path=test_path,
            method="GET",
            headers={
                'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)',
                'Accept': '*/*'
            }
        )
        
        if result['success']:
            print(f"    [+] 路径遍历请求发送成功，状态码: {result['status_code']}")
            print(f"    [!] 这个请求应该被日志记录为潜在攻击")
        else:
            print(f"    [!] 请求失败: {result['error']}")
        
        return result
    
    def test_xss_attack(self) -> Dict:
        """
        测试XSS攻击
        """
        print("[*] 测试XSS攻击请求...")
        
        xss_payload = "/search?q=<script>alert('XSS')</script>"
        
        result = self.send_request(
            path=xss_payload,
            method="GET",
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
            }
        )
        
        if result['success']:
            print(f"    [+] XSS攻击请求发送成功，状态码: {result['status_code']}")
            print(f"    [!] 这个请求应该被日志记录为潜在攻击")
        else:
            print(f"    [!] 请求失败: {result['error']}")
        
        return result
    
    def test_robots_txt(self) -> Dict:
        """
        测试robots.txt访问
        """
        print("[*] 测试robots.txt访问...")
        
        result = self.send_request(
            path="/robots.txt",
            method="GET",
            headers={
                'User-Agent': 'Googlebot/2.1 (+http://www.google.com/bot.html)',
                'Accept': 'text/plain,*/*'
            }
        )
        
        if result['success']:
            print(f"    [+] robots.txt请求成功，状态码: {result['status_code']}")
            print(f"    [+] 响应内容: {result['body'][:200]}..." if len(result['body']) > 200 else f"    [+] 响应内容: {result['body']}")
        else:
            print(f"    [!] 请求失败: {result['error']}")
        
        return result
    
    def run_all_tests(self) -> List[Dict]:
        """
        运行所有测试
        
        Returns:
            List[Dict]: 所有测试结果
        """
        print("=" * 50)
        print("    开始运行测试套件")
        print(f"    目标服务器: {self.base_url}")
        print("=" * 50)
        
        # 等待服务器准备就绪
        print("\n[*] 等待服务器就绪...")
        time.sleep(1)
        
        # 运行各项测试
        tests = [
            ("正常GET请求", self.test_normal_request),
            ("SQL注入攻击", self.test_sql_injection),
            ("POST表单请求", self.test_post_request),
            ("路径遍历攻击", self.test_path_traversal),
            ("XSS攻击", self.test_xss_attack),
            ("robots.txt访问", self.test_robots_txt),
        ]
        
        for test_name, test_func in tests:
            print(f"\n--- 测试: {test_name} ---")
            try:
                test_func()
                time.sleep(0.5)  # 短暂间隔
            except Exception as e:
                print(f"    [!] 测试异常: {e}")
        
        print("\n" + "=" * 50)
        print("    测试套件运行完成")
        print("=" * 50)
        
        # 打印测试统计
        success_count = sum(1 for r in self._test_results if r['success'])
        total_count = len(self._test_results)
        
        print(f"\n[*] 测试统计:")
        print(f"    总请求数: {total_count}")
        print(f"    成功请求数: {success_count}")
        print(f"    失败请求数: {total_count - success_count}")
        print(f"\n[!] 请检查日志文件以验证所有请求是否被正确记录")
        
        return self._test_results
    
    def get_results(self) -> List[Dict]:
        """
        获取所有测试结果
        
        Returns:
            List[Dict]: 测试结果列表
        """
        return self._test_results
    
    def save_results(self, filepath: str):
        """
        保存测试结果到文件
        
        Args:
            filepath: 输出文件路径
        """
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(self._test_results, f, indent=2, default=str)
            print(f"[+] 测试结果已保存到: {filepath}")
        except Exception as e:
            print(f"[!] 保存测试结果失败: {e}")


def run_interactive_test():
    """
    交互式运行测试
    """
    import argparse
    
    parser = argparse.ArgumentParser(description="蜜罐测试客户端")
    parser.add_argument("--url", "-u", type=str, default="http://localhost:9999", 
                        help="目标服务器URL (默认: http://localhost:9999)")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="测试结果输出文件路径 (可选)")
    
    args = parser.parse_args()
    
    # 创建测试客户端
    client = TestClient(base_url=args.url)
    
    # 运行所有测试
    client.run_all_tests()
    
    # 保存结果（如果指定了输出路径）
    if args.output:
        client.save_results(args.output)


if __name__ == "__main__":
    run_interactive_test()
