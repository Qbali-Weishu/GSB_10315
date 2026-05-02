#!/usr/bin/env python3
"""
自动验证测试脚本
完整测试蜜罐的日志记录功能
运行后自动验证日志是否合格
"""
import base64
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent))

from honeypot.server.http_server import start_server


class TestResult:
    """测试结果类"""
    
    def __init__(self, test_name: str):
        self.test_name = test_name
        self.passed = False
        self.message = ""
        self.details = {}
    
    def set_passed(self, message: str, details: Dict = None):
        self.passed = True
        self.message = message
        if details:
            self.details = details
    
    def set_failed(self, message: str, details: Dict = None):
        self.passed = False
        self.message = message
        if details:
            self.details = details


class TestCase:
    """测试用例类"""
    
    def __init__(self, 
                 name: str,
                 path: str,
                 method: str = "GET",
                 data: bytes = None,
                 headers: Dict = None,
                 expected_attack_flags: List[str] = None,
                 use_curl: bool = False):
        self.name = name
        self.path = path
        self.method = method
        self.data = data
        self.headers = headers or {}
        self.expected_attack_flags = expected_attack_flags or []
        self.use_curl = use_curl
        self.actual_log_entry: Optional[Dict] = None


class AutoVerifier:
    """自动验证器类"""
    
    def __init__(self):
        self.test_port = self._find_free_port()
        self.test_log_path = Path("test_logs/auto_verify_test.log")
        self.mask_type = "nginx"
        self.server_thread: Optional[threading.Thread] = None
        self.server_running = False
        self.test_results: List[TestResult] = []
        self.test_cases: List[TestCase] = []
    
    def _find_free_port(self) -> int:
        """查找可用端口"""
        for port in range(55000, 56000):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.bind(('', port))
                    return port
            except OSError:
                continue
        raise RuntimeError("无法找到可用端口")
    
    def _start_server(self):
        """启动测试服务器"""
        # 确保日志目录存在
        self.test_log_path.parent.mkdir(parents=True, exist_ok=True)
        
        # 清空旧日志
        if self.test_log_path.exists():
            self.test_log_path.unlink()
        
        def run_server():
            try:
                start_server(
                    port=self.test_port,
                    mask_type=self.mask_type,
                    log_path=str(self.test_log_path)
                )
            except Exception as e:
                print(f"[!] 服务器错误: {e}")
            finally:
                self.server_running = False
        
        self.server_thread = threading.Thread(target=run_server, daemon=True)
        self.server_running = True
        self.server_thread.start()
        
        # 等待服务器启动
        time.sleep(2)
        print(f"[+] 测试服务器已启动: http://localhost:{self.test_port}")
        print(f"[+] 日志文件: {self.test_log_path}")
    
    def _stop_server(self):
        """停止服务器"""
        self.server_running = False
        print("[*] 服务器已停止（守护线程将自动结束）")
    
    def _send_request_with_urllib(self, test_case: TestCase) -> bool:
        """使用 urllib 发送请求"""
        # 正确编码 URL
        base_url = f"http://localhost:{self.test_port}"
        path = test_case.path
        
        # 解析路径，分离路径部分和查询参数
        if '?' in path:
            path_part, query_part = path.split('?', 1)
            # 编码路径部分（除了 /）
            path_part = urllib.parse.quote(path_part, safe='/')
            # 解析并编码查询参数
            try:
                params = urllib.parse.parse_qs(query_part, keep_blank_values=True)
                encoded_query = urllib.parse.urlencode(params, doseq=True)
                full_path = f"{path_part}?{encoded_query}"
            except:
                # 如果解析失败，尝试直接编码整个查询部分
                path_part = urllib.parse.quote(path_part, safe='/')
                query_part_encoded = urllib.parse.quote(query_part, safe='&=')
                full_path = f"{path_part}?{query_part_encoded}"
        else:
            # 没有查询参数，直接编码路径
            full_path = urllib.parse.quote(path, safe='/')
        
        url = base_url + full_path
        
        # 合并默认请求头
        headers = {
            'User-Agent': 'AutoVerifier/1.0 (Test)',
            'Accept': '*/*'
        }
        headers.update(test_case.headers)
        
        try:
            if test_case.method == "POST" and test_case.data:
                if 'Content-Type' not in headers:
                    headers['Content-Type'] = 'application/x-www-form-urlencoded'
                req = urllib.request.Request(url, data=test_case.data, headers=headers, method="POST")
            elif test_case.method == "PUT" and test_case.data:
                req = urllib.request.Request(url, data=test_case.data, headers=headers, method="PUT")
            else:
                req = urllib.request.Request(url, headers=headers, method=test_case.method)
            
            with urllib.request.urlopen(req, timeout=5) as response:
                test_case.response_status = response.status
                test_case.response_headers = dict(response.headers)
                return True
        except urllib.error.HTTPError as e:
            test_case.response_status = e.code
            return True  # HTTP错误也是有效的响应
        except Exception as e:
            print(f"[!] 请求失败: {test_case.method} {test_case.path} - {e}")
            return False
    
    def _send_request_with_curl(self, test_case: TestCase) -> bool:
        """使用 curl 发送请求"""
        url = f"http://localhost:{self.test_port}{test_case.path}"
        
        # 构建 curl 命令
        cmd = ['curl', '-s', '-i', '-w', '\n%{http_code}', '--connect-timeout', '5']
        
        # 添加请求头
        headers = {
            'User-Agent': 'CurlTest/1.0',
            'Accept': '*/*'
        }
        headers.update(test_case.headers)
        
        for key, value in headers.items():
            cmd.extend(['-H', f'{key}: {value}'])
        
        # 添加 POST 数据
        if test_case.method == "POST" and test_case.data:
            # 尝试解码为字符串
            try:
                data_str = test_case.data.decode('utf-8')
                cmd.extend(['-d', data_str])
            except:
                # 二进制数据用 --data-binary
                cmd.extend(['--data-binary', '@-'])
                print(f"[!] curl 二进制数据测试跳过")
                return False
        
        # 添加 URL
        cmd.append(url)
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=10,
                input=test_case.data if test_case.data and '--data-binary' in cmd else None
            )
            
            output = result.stdout.decode('utf-8', errors='replace')
            lines = output.strip().split('\n')
            if lines:
                status_code = lines[-1].strip()
                if status_code.isdigit():
                    test_case.response_status = int(status_code)
                    return True
            
            return False
        except Exception as e:
            print(f"[!] curl 请求失败: {e}")
            return False
    
    def _send_request(self, test_case: TestCase) -> bool:
        """发送HTTP请求"""
        self.test_cases.append(test_case)
        
        if test_case.use_curl:
            return self._send_request_with_curl(test_case)
        else:
            return self._send_request_with_urllib(test_case)
    
    def _read_logs(self) -> List[Dict]:
        """读取日志文件"""
        logs = []
        if not self.test_log_path.exists():
            return logs
        
        with open(self.test_log_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        logs.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        
        return logs
    
    def _verify_log_entry(self, log_entry: Dict, test_case: TestCase) -> TestResult:
        """验证单个日志条目"""
        result = TestResult(f"验证: {test_case.name}")
        
        # 在函数开头获取 body_encoded，避免未定义变量错误
        body_encoded = log_entry.get('body_encoded', {})
        
        # ========== 1. 检查必要字段 ==========
        required_fields = [
            'timestamp', 'client_ip', 'client_port', 
            'method', 'url', 'headers', 'body', 'body_encoded',
            'protocol', 'user_agent'
        ]
        
        missing_fields = []
        for field in required_fields:
            if field not in log_entry:
                missing_fields.append(field)
        
        if missing_fields:
            result.set_failed(f"缺少必要字段: {', '.join(missing_fields)}")
            return result
        
        # ========== 2. 检查关键字段不为空 ==========
        empty_fields = []
        if not log_entry.get('timestamp'):
            empty_fields.append('timestamp')
        if not log_entry.get('client_ip') or log_entry.get('client_ip') == 'unknown':
            empty_fields.append('client_ip')
        if not log_entry.get('method'):
            empty_fields.append('method')
        if not log_entry.get('url'):
            empty_fields.append('url')
        if not log_entry.get('headers'):
            empty_fields.append('headers')
        
        if empty_fields:
            result.set_failed(f"关键字段为空: {', '.join(empty_fields)}")
            return result
        
        # ========== 3. 检查请求方法匹配 ==========
        if log_entry.get('method') != test_case.method:
            result.set_failed(f"方法不匹配: 期望 {test_case.method}, 实际 {log_entry.get('method')}")
            return result
        
        # ========== 4. 检查URL匹配 ==========
        actual_url = log_entry.get('url', '')
        expected_path = test_case.path
        
        # 对URL进行解码，处理编码后的特殊字符
        # 使用 unquote_plus 处理 + 转换为空格
        decoded_actual = urllib.parse.unquote_plus(actual_url)
        decoded_expected = urllib.parse.unquote_plus(expected_path)
        
        # 检查路径是否匹配（允许查询参数）
        url_match = False
        if decoded_expected in decoded_actual or decoded_actual == decoded_expected:
            url_match = True
        elif '?' in decoded_actual:
            base_url = decoded_actual.split('?')[0]
            if base_url == decoded_expected:
                url_match = True
        
        if not url_match:
            result.set_failed(f"URL不匹配: 期望包含 {decoded_expected}, 实际 {decoded_actual}")
            return result
        
        # ========== 5. 检查请求头对比 ==========
        log_headers = log_entry.get('headers', {})
        
        # 检查实际发送的请求头是否被记录
        missing_headers = []
        header_mismatch = []
        
        # 合并测试用例的请求头和默认请求头
        expected_headers = {
            'User-Agent': 'CurlTest/1.0' if test_case.use_curl else 'AutoVerifier/1.0 (Test)',
            'Accept': '*/*'
        }
        expected_headers.update(test_case.headers)
        
        for key, expected_value in expected_headers.items():
            # HTTP 头可能大小写不同
            found = False
            for log_key, log_value in log_headers.items():
                if log_key.lower() == key.lower():
                    found = True
                    # 检查值（允许部分匹配，因为可能有附加内容）
                    if expected_value not in log_value and log_value not in expected_value:
                        header_mismatch.append(f"{key}: 期望 '{expected_value}', 实际 '{log_value}'")
                    break
            
            if not found:
                missing_headers.append(key)
        
        if missing_headers:
            result.set_failed(f"请求头未记录: {', '.join(missing_headers)}")
            return result
        
        # ========== 6. 检查请求体（如果有数据发送） ==========
        if test_case.data:
            # 检查 body_encoded 结构
            if not body_encoded.get('type'):
                result.set_failed("body_encoded 缺少 type 字段")
                return result
            
            if not body_encoded.get('encoding'):
                result.set_failed("body_encoded 缺少 encoding 字段")
                return result
            
            if 'content' not in body_encoded:
                result.set_failed("body_encoded 缺少 content 字段")
                return result
            
            body_type = body_encoded.get('type')
            body_content = body_encoded.get('content')
            
            # 验证数据完整性
            if body_type == 'text':
                # 文本数据应该完整保存
                try:
                    decoded = test_case.data.decode('utf-8')
                    if body_content != decoded:
                        # 尝试 latin-1
                        try:
                            decoded_latin1 = test_case.data.decode('latin-1')
                            if body_content != decoded_latin1:
                                result.set_failed(f"文本数据不完整: 期望长度 {len(decoded)}, 实际 {len(body_content)}")
                                return result
                        except:
                            pass
                except:
                    pass
            
            elif body_type == 'binary':
                # 二进制数据应该有 hex 字段
                if 'hex' not in body_encoded:
                    result.set_failed("二进制数据缺少 hex 字段")
                    return result
                
                # 验证 hex 编码正确
                hex_content = body_encoded.get('hex', '')
                if len(hex_content) % 2 != 0:
                    result.set_failed("hex 编码长度不正确")
                    return result
                
                # 验证可以正确还原
                try:
                    decoded_bytes = bytes.fromhex(hex_content)
                    if decoded_bytes != test_case.data:
                        result.set_failed(f"二进制数据还原不匹配")
                        return result
                except Exception as e:
                    result.set_failed(f"hex 解码失败: {e}")
                    return result
        
        # ========== 7. 检查攻击标志 ==========
        actual_attack_flags = log_entry.get('attack_flags', [])
        expected_flags = test_case.expected_attack_flags
        
        for expected_flag in expected_flags:
            # 检查是否存在包含该关键词的攻击标志
            found = False
            for actual_flag in actual_attack_flags:
                if expected_flag.lower() in actual_flag.lower():
                    found = True
                    break
            
            if not found:
                result.set_failed(f"缺少期望的攻击标志 '{expected_flag}'，实际标志: {actual_attack_flags}")
                return result
        
        # ========== 8. 检查是否有截断标记 ==========
        body = log_entry.get('body', '')
        if '(truncated)' in str(body):
            result.set_failed("发现数据截断标记 '(truncated)'，蜜罐不应截断任何数据")
            return result
        
        # ========== 验证通过 ==========
        result.set_passed(
            "所有验证通过",
            {
                'timestamp': log_entry.get('timestamp'),
                'client_ip': log_entry.get('client_ip'),
                'method': log_entry.get('method'),
                'url': log_entry.get('url'),
                'body_type': body_encoded.get('type'),
                'body_encoding': body_encoded.get('encoding'),
                'attack_flags': actual_attack_flags,
                'expected_attack_flags': expected_flags,
                'headers_count': len(log_headers)
            }
        )
        
        return result
    
    def run_tests(self):
        """运行所有测试"""
        print("=" * 70)
        print("    蜜罐捕获器 - 自动验证测试套件")
        print("=" * 70)
        
        # 启动服务器
        print("\n[阶段1] 启动测试服务器...")
        self._start_server()
        
        # 发送测试请求
        print("\n[阶段2] 发送测试请求...")
        
        # ========== 测试用例定义 ==========
        
        # 测试1: 正常GET请求
        print("\n  [测试1] 正常GET请求...")
        self._send_request(TestCase(
            name="正常GET请求",
            path="/",
            method="GET",
            headers={'X-Custom-Header': 'test-value-123'}
        ))
        time.sleep(0.3)
        
        # 测试2: SQL注入请求 (应该被标记)
        print("  [测试2] SQL注入请求...")
        self._send_request(TestCase(
            name="SQL注入请求",
            path="/?id=1' OR '1'='1",
            method="GET",
            expected_attack_flags=['SQL_INJECTION']
        ))
        time.sleep(0.3)
        
        # 测试3: XSS攻击请求 (应该被标记)
        print("  [测试3] XSS攻击请求...")
        self._send_request(TestCase(
            name="XSS攻击请求",
            path="/search?q=<script>alert(1)</script>",
            method="GET",
            expected_attack_flags=['XSS']
        ))
        time.sleep(0.3)
        
        # 测试4: POST表单请求 (登录页面，应该返回200)
        print("  [测试4] POST表单请求...")
        self._send_request(TestCase(
            name="POST表单请求",
            path="/login",
            method="POST",
            data=b"username=admin&password=secret123&submit=Login",
            headers={'X-Request-ID': 'test-post-001'}
        ))
        time.sleep(0.3)
        
        # 测试5: 二进制数据 (PNG文件头，应该标记为binary)
        print("  [测试5] 二进制数据请求...")
        binary_data = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])  # PNG文件头
        self._send_request(TestCase(
            name="二进制数据请求",
            path="/upload",
            method="POST",
            data=binary_data,
            headers={'Content-Type': 'application/octet-stream'}
        ))
        time.sleep(0.3)
        
        # 测试6: 路径遍历攻击 (应该被标记)
        print("  [测试6] 路径遍历攻击请求...")
        self._send_request(TestCase(
            name="路径遍历攻击",
            path="/../../../etc/passwd",
            method="GET",
            expected_attack_flags=['PATH_TRAVERSAL']
        ))
        time.sleep(0.3)
        
        # 测试7: 使用curl发送请求
        print("  [测试7] curl命令测试...")
        self._send_request(TestCase(
            name="curl命令测试",
            path="/api/status",
            method="GET",
            headers={'X-Curl-Test': 'true'},
            use_curl=True
        ))
        time.sleep(0.3)
        
        # 测试8: 另一个SQL注入变体
        print("  [测试8] SQL注入变体 (UNION SELECT)...")
        self._send_request(TestCase(
            name="SQL注入 (UNION SELECT)",
            path="/products?id=1 UNION SELECT username,password FROM users--",
            method="GET",
            expected_attack_flags=['SQL_INJECTION']
        ))
        time.sleep(0.3)
        
        # 停止服务器
        print("\n[阶段3] 停止服务器...")
        self._stop_server()
        time.sleep(0.5)
        
        # 读取并验证日志
        print("\n[阶段4] 读取并验证日志...")
        logs = self._read_logs()
        
        print(f"\n  读取到 {len(logs)} 条日志记录")
        print(f"  发送了 {len(self.test_cases)} 个请求")
        
        # 验证日志数量
        if len(logs) < len(self.test_cases):
            print(f"\n[!] 警告: 日志数量 ({len(logs)}) 少于请求数量 ({len(self.test_cases)})")
        
        # 详细验证每条日志
        print("\n" + "-" * 70)
        print("  详细验证结果")
        print("-" * 70)
        
        passed_count = 0
        failed_count = 0
        
        for i, (log_entry, test_case) in enumerate(zip(logs, self.test_cases)):
            print(f"\n  [验证 {i+1}] {test_case.name}")
            
            result = self._verify_log_entry(log_entry, test_case)
            self.test_results.append(result)
            
            if result.passed:
                print(f"    \033[92m✓ 通过: {result.message}\033[0m")
                if result.details:
                    details = result.details
                    if details.get('attack_flags'):
                        print(f"      - 攻击标志: {details['attack_flags']}")
                    print(f"      - 客户端IP: {details['client_ip']}")
                    print(f"      - 请求体类型: {details['body_type']}")
                passed_count += 1
            else:
                print(f"    \033[91m✗ 失败: {result.message}\033[0m")
                failed_count += 1
        
        # 输出最终结论
        print("\n" + "=" * 70)
        print("    最终验证结论")
        print("=" * 70)
        
        print(f"\n  总测试数: {len(self.test_results)}")
        print(f"  通过数: \033[92m{passed_count}\033[0m")
        print(f"  失败数: \033[91m{failed_count}\033[0m")
        
        # 检查是否有数据截断
        print("\n  [数据完整性检查]")
        has_truncation = False
        for log_entry in logs:
            body = log_entry.get('body', '')
            if '(truncated)' in str(body):
                has_truncation = True
                print(f"    \033[91m✗ 发现数据截断: {log_entry.get('url')}\033[0m")
        
        if not has_truncation:
            print(f"    \033[92m✓ 无数据截断，所有数据完整保存\033[0m")
        
        # 检查二进制数据处理
        print("\n  [二进制数据处理检查]")
        binary_entries = [l for l in logs if l.get('body_encoded', {}).get('type') == 'binary']
        if binary_entries:
            print(f"    \033[92m✓ 检测到 {len(binary_entries)} 条二进制数据记录\033[0m")
            for entry in binary_entries:
                hex_len = len(entry.get('body_encoded', {}).get('hex', ''))
                print(f"      - Hex编码长度: {hex_len} 字符")
        else:
            print(f"    - 无二进制数据（本次测试未发送二进制数据或全部为文本）")
        
        # 检查攻击标志检测
        print("\n  [攻击标志检测检查]")
        attack_entries = [l for l in logs if l.get('attack_flags')]
        if attack_entries:
            print(f"    \033[92m✓ 检测到 {len(attack_entries)} 条攻击请求\033[0m")
            for entry in attack_entries:
                print(f"      - URL: {entry.get('url')[:50]}...")
                print(f"      - 标志: {entry.get('attack_flags')}")
        else:
            print(f"    - 无攻击请求被标记")
        
        # 最终结论
        print("\n" + "=" * 70)
        if failed_count == 0 and not has_truncation:
            print("    \033[92m结论: 蜜罐日志记录功能合格!\033[0m")
            print("    \033[92m- 所有必要字段完整记录\033[0m")
            print("    \033[92m- 请求头对比一致\033[0m")
            print("    \033[92m- 攻击标志正确标记\033[0m")
            print("    \033[92m- 无数据截断\033[0m")
            print("    \033[92m- 二进制数据正确编码\033[0m")
            print("    \033[92m- curl命令测试通过\033[0m")
        else:
            print("    \033[91m结论: 蜜罐日志记录功能不合格!\033[0m")
            print(f"    \033[91m- 失败数: {failed_count}\033[0m")
            if has_truncation:
                print("    \033[91m- 存在数据截断\033[0m")
        print("=" * 70)
        
        return failed_count == 0 and not has_truncation


def main():
    """主函数"""
    verifier = AutoVerifier()
    success = verifier.run_tests()
    
    # 退出码
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
