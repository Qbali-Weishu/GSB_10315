#!/usr/bin/env python3
"""
完整自动验证测试脚本
发送各种测试请求并自动验证日志记录是否完整
"""
import json
import socket
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import urllib.request
import urllib.error

sys.path.insert(0, str(Path(__file__).parent.parent))


class ValidationResult:
    """验证结果类"""
    
    def __init__(self, test_name: str):
        self.test_name = test_name
        self.passed = False
        self.error_message = ""
        self.log_entry = None
    
    def __str__(self):
        status = "✅ PASS" if self.passed else "❌ FAIL"
        result = f"{status} - {self.test_name}"
        if not self.passed and self.error_message:
            result += f"\n   原因: {self.error_message}"
        return result


class HoneypotValidator:
    """
    蜜罐日志验证器
    """
    
    def __init__(self, log_file_path: str):
        """
        初始化验证器
        
        Args:
            log_file_path: 日志文件路径
        """
        self.log_file = Path(log_file_path)
        self.validation_results: List[ValidationResult] = []
    
    def read_logs(self) -> List[Dict]:
        """
        读取日志文件
        
        Returns:
            日志条目列表
        """
        if not self.log_file.exists():
            return []
        
        logs = []
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            logs.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            print(f"[!] 读取日志文件失败: {e}")
        
        return logs
    
    def get_latest_log(self) -> Optional[Dict]:
        """
        获取最新的日志条目
        
        Returns:
            最新日志条目或None
        """
        logs = self.read_logs()
        return logs[-1] if logs else None
    
    def validate_field_exists(self, log_entry: Dict, field_name: str) -> ValidationResult:
        """
        验证字段是否存在
        
        Args:
            log_entry: 日志条目
            field_name: 字段名
        
        Returns:
            验证结果
        """
        result = ValidationResult(f"字段存在: {field_name}")
        
        if field_name in log_entry:
            value = log_entry[field_name]
            if value is not None and value != '':
                result.passed = True
                result.log_entry = log_entry
            else:
                result.error_message = f"{field_name}字段存在但值为空"
        else:
            result.error_message = f"缺少{field_name}字段"
        
        return result
    
    def validate_client_ip(self, log_entry: Dict) -> ValidationResult:
        """验证来源IP字段"""
        return self.validate_field_exists(log_entry, 'client_ip')
    
    def validate_timestamp(self, log_entry: Dict) -> ValidationResult:
        """验证时间戳字段"""
        return self.validate_field_exists(log_entry, 'timestamp')
    
    def validate_method(self, log_entry: Dict) -> ValidationResult:
        """验证HTTP方法字段"""
        return self.validate_field_exists(log_entry, 'method')
    
    def validate_url(self, log_entry: Dict) -> ValidationResult:
        """验证URL字段"""
        return self.validate_field_exists(log_entry, 'url')
    
    def validate_headers(self, log_entry: Dict) -> ValidationResult:
        """验证请求头字段"""
        return self.validate_field_exists(log_entry, 'headers')
    
    def validate_body(self, log_entry: Dict, expected_content: Optional[str] = None) -> ValidationResult:
        """
        验证请求体字段
        
        Args:
            log_entry: 日志条目
            expected_content: 期望在body中找到的内容（可选）
        
        Returns:
            验证结果
        """
        result = ValidationResult("POST数据(body)字段")
        
        if 'body' not in log_entry:
            result.error_message = "缺少body字段"
            return result
        
        body = log_entry['body']
        body_encoding = log_entry.get('body_encoding', 'unknown')
        
        # 检查body是否为空
        if not body:
            result.error_message = "body字段为空"
            return result
        
        # 如果指定了期望内容，检查body中是否包含
        if expected_content:
            # 如果是十六进制编码，需要解码后比较
            if body_encoding == 'hex':
                try:
                    decoded_body = bytes.fromhex(body).decode('utf-8', errors='replace')
                    if expected_content not in decoded_body:
                        result.error_message = f"body中未找到期望内容 '{expected_content}'"
                        return result
                except Exception as e:
                    result.error_message = f"无法解码十六进制body: {e}"
                    return result
            else:
                if expected_content not in str(body):
                    result.error_message = f"body中未找到期望内容 '{expected_content}'"
                    return result
        
        result.passed = True
        result.log_entry = log_entry
        return result
    
    def validate_body_not_truncated(self, log_entry: Dict, original_length: int) -> ValidationResult:
        """
        验证body未被截断
        
        Args:
            log_entry: 日志条目
            original_length: 原始数据长度
        
        Returns:
            验证结果
        """
        result = ValidationResult(f"body未被截断 (原始长度: {original_length})")
        
        body = log_entry.get('body', '')
        body_encoding = log_entry.get('body_encoding', 'unknown')
        
        # 计算body实际长度
        if body_encoding == 'hex':
            actual_length = len(body) // 2  # 十六进制每2个字符代表一个字节
        else:
            actual_length = len(body)
        
        # 如果是hex编码，且长度匹配hex字符串长度（说明没有被截断）
        # 允许一定的误差，因为可能有编码差异
        if body_encoding == 'hex':
            if len(body) >= original_length * 2:  # 十六进制字符串长度应该是字节数的2倍
                result.passed = True
            else:
                result.error_message = f"body可能被截断了 (实际hex长度: {len(body)}, 期望: {original_length * 2})"
        elif actual_length >= original_length:
            result.passed = True
        else:
            result.error_message = f"body被截断了 (实际: {actual_length}, 期望: {original_length})"
        
        return result
    
    def validate_complete(self, log_entry: Dict, expected_body_content: Optional[str] = None, original_body_length: Optional[int] = None, require_body: bool = False) -> List[ValidationResult]:
        """
        完整验证：检查所有必需字段
        
        Args:
            log_entry: 日志条目
            expected_body_content: 期望在body中找到的内容
            original_body_length: 原始body长度
            require_body: 是否必须验证body字段
        
        Returns:
            验证结果列表
        """
        results = []
        
        # 验证必需字段
        results.append(self.validate_client_ip(log_entry))
        results.append(self.validate_timestamp(log_entry))
        results.append(self.validate_method(log_entry))
        results.append(self.validate_url(log_entry))
        results.append(self.validate_headers(log_entry))
        
        # 只有在 require_body=True 时才验证body
        if require_body:
            results.append(self.validate_body(log_entry, expected_body_content))
            
            # 验证body未被截断
            if original_body_length is not None:
                results.append(self.validate_body_not_truncated(log_entry, original_body_length))
        
        return results


class AutoTestClient:
    """
    自动测试客户端
    """
    
    def __init__(self, base_url: str, log_path: str):
        """
        初始化测试客户端
        
        Args:
            base_url: 服务器基础URL
            log_path: 日志文件路径
        """
        self.base_url = base_url.rstrip('/')
        self.validator = HoneypotValidator(log_path)
        self.test_results: List[ValidationResult] = []
        self.sent_requests: List[Dict] = []
    
    def send_request(self,
                    path: str,
                    method: str = "GET",
                    data: Optional[bytes] = None,
                    headers: Optional[Dict] = None,
                    test_name: str = "") -> Optional[Dict]:
        """
        发送HTTP请求并验证日志记录
        
        Args:
            path: 请求路径
            method: HTTP方法
            data: 请求体数据
            headers: 请求头
            test_name: 测试名称
        
        Returns:
            日志条目
        """
        if headers is None:
            headers = {
                'User-Agent': 'AutoTestClient/1.0',
                'Accept': '*/*'
            }
        
        url = f"{self.base_url}{path}"
        test_name = test_name or f"{method} {path}"
        
        print(f"\n{'='*60}")
        print(f"  测试: {test_name}")
        print(f"  目标: {method} {url}")
        if data:
            print(f"  数据长度: {len(data)} 字节")
            if len(data) <= 200:
                print(f"  数据内容: {data[:100]}...")
        print('='*60)
        
        try:
            if method == "POST" and data:
                req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            else:
                req = urllib.request.Request(url, headers=headers, method=method)
            
            with urllib.request.urlopen(req, timeout=10) as response:
                print(f"✅ 请求成功 - 状态码: {response.status}")
        
        except urllib.error.HTTPError as e:
            print(f"⚠️ HTTP错误 - 状态码: {e.code}")
        except Exception as e:
            print(f"❌ 请求失败: {e}")
            return None
        
        # 等待日志写入
        time.sleep(0.5)
        
        # 获取最新日志条目
        log_entry = self.validator.get_latest_log()
        
        if log_entry:
            # 验证日志完整性
            has_body = data is not None and len(data) > 0
            expected_body = None
            if has_body:
                try:
                    expected_body = data.decode('utf-8', errors='replace')
                except Exception:
                    pass
            
            results = self.validator.validate_complete(
                log_entry,
                expected_body_content=expected_body,
                original_body_length=len(data) if data else None,
                require_body=has_body  # 只有POST请求（有body数据的）才验证body
            )
            
            self.test_results.extend(results)
            
            # 打印验证结果
            for result in results:
                print(str(result))
            
            # 保存发送的请求
            self.sent_requests.append({
                'test_name': test_name,
                'method': method,
                'url': url,
                'data_length': len(data) if data else 0,
                'log_entry': log_entry,
                'validation_passed': all(r.passed for r in results)
            })
        
        return log_entry
    
    def run_all_tests(self) -> bool:
        """
        运行所有测试
        
        Returns:
            所有测试是否通过
        """
        print("\n" + "="*60)
        print("  开始自动验证测试套件")
        print(f"  目标服务器: {self.base_url}")
        print(f"  日志文件: {self.validator.log_file}")
        print("="*60)
        
        # 清空之前的结果
        self.test_results.clear()
        self.sent_requests.clear()
        
        # 等待服务器就绪
        print("\n[*] 等待服务器就绪...")
        time.sleep(1)
        
        # 测试1: 正常GET请求
        self.send_request(
            path="/",
            method="GET",
            test_name="正常GET请求"
        )
        
        # 测试2: SQL注入攻击
        self.send_request(
            path="/?id=1%27%20OR%20%271%27=%271",
            method="GET",
            test_name="SQL注入攻击"
        )
        
        # 测试3: XSS攻击
        self.send_request(
            path="/search?q=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E",
            method="GET",
            test_name="XSS攻击"
        )
        
        # 测试4: POST表单提交
        form_data = b"username=admin&password=test123&submit=Login"
        self.send_request(
            path="/wp-login.php",
            method="POST",
            data=form_data,
            headers={
                'User-Agent': 'AutoTestClient/1.0',
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            test_name="POST登录表单"
        )
        
        # 测试5: 路径遍历攻击
        self.send_request(
            path="/../../../etc/passwd",
            method="GET",
            test_name="路径遍历攻击"
        )
        
        # 测试6: POST JSON数据
        json_data = b'{"username": "admin", "password": "test123", "sql": "SELECT * FROM users WHERE id=1 OR 1=1--"}'
        self.send_request(
            path="/api/login",
            method="POST",
            data=json_data,
            headers={
                'User-Agent': 'AutoTestClient/1.0',
                'Content-Type': 'application/json'
            },
            test_name="POST JSON数据(含SQL注入)"
        )
        
        # 测试7: robots.txt
        self.send_request(
            path="/robots.txt",
            method="GET",
            test_name="robots.txt访问"
        )
        
        # 测试8: 二进制POST数据（模拟文件上传）
        binary_data = bytes(range(256))  # 0x00 到 0xFF 的所有字节
        self.send_request(
            path="/upload",
            method="POST",
            data=binary_data,
            headers={
                'User-Agent': 'AutoTestClient/1.0',
                'Content-Type': 'application/octet-stream'
            },
            test_name="二进制数据上传(256字节)"
        )
        
        return self.print_summary()
    
    def print_summary(self) -> bool:
        """
        打印测试总结
        
        Returns:
            所有测试是否通过
        """
        print("\n" + "="*60)
        print("  测试总结")
        print("="*60)
        
        total_tests = len(self.test_results)
        passed_tests = sum(1 for r in self.test_results if r.passed)
        failed_tests = total_tests - passed_tests
        
        print(f"\n总测试数: {total_tests}")
        print(f"通过: {passed_tests} ✅")
        print(f"失败: {failed_tests} ❌")
        
        print("\n详细结果:")
        print("-"*60)
        for result in self.test_results:
            print(str(result))
        
        print("\n请求记录汇总:")
        print("-"*60)
        for req in self.sent_requests:
            status = "✅ PASS" if req['validation_passed'] else "❌ FAIL"
            print(f"{status} - {req['test_name']} ({req['method']} {req['url']})")
            if req['data_length'] > 0:
                print(f"       数据长度: {req['data_length']} 字节")
        
        # 最终结论
        print("\n" + "="*60)
        if failed_tests == 0:
            print("🎉 所有测试通过！日志记录功能正常。")
            print("="*60)
            return True
        else:
            print(f"⚠️  有 {failed_tests} 项测试失败，请检查日志记录功能。")
            print("="*60)
            return False


def find_free_port(start=49152, end=65535):
    """查找可用端口"""
    import random
    for _ in range(100):
        port = random.randint(start, end)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('', port))
                return port
        except OSError:
            continue
    return None


def main():
    """主函数"""
    print("="*60)
    print("  蜜罐日志完整性自动验证测试套件")
    print("="*60)
    
    # 查找可用端口
    port = find_free_port()
    if port is None:
        print("[!] 无法找到可用端口")
        sys.exit(1)
    
    print(f"[*] 分配的测试端口: {port}")
    
    # 启动测试服务器
    print("[*] 正在启动测试服务器...")
    from honeypot.server.http_server import start_server
    
    import threading
    
    log_path = f"test_logs/auto_validation_{port}.log"
    
    def run_server():
        start_server(
            port=port,
            mask_type='nginx',
            log_path=log_path
        )
    
    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    
    # 等待服务器启动
    time.sleep(2)
    
    # 运行测试
    client = AutoTestClient(
        base_url=f"http://localhost:{port}",
        log_path=log_path
    )
    
    all_passed = client.run_all_tests()
    
    print("\n[*] 测试完成，服务器将在主程序退出时自动停止。")
    
    # 返回退出码
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
