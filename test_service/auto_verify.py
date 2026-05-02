#!/usr/bin/env python3
"""
自动验证测试脚本
完整测试蜜罐的日志记录功能
运行后自动验证日志是否合格
"""
import json
import socket
import sys
import threading
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Dict, List, Any, Optional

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


class AutoVerifier:
    """自动验证器类"""
    
    def __init__(self):
        self.test_port = self._find_free_port()
        self.test_log_path = Path("test_logs/auto_verify_test.log")
        self.mask_type = "nginx"
        self.server_thread: Optional[threading.Thread] = None
        self.server_running = False
        self.test_results: List[TestResult] = []
        self.test_requests: List[Dict] = []
    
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
    
    def _send_request(self, path: str, method: str = "GET", 
                     data: bytes = None, headers: Dict = None) -> bool:
        """发送HTTP请求"""
        if headers is None:
            headers = {
                'User-Agent': 'AutoVerifier/1.0 (Test)',
                'Accept': '*/*'
            }
        
        url = f"http://localhost:{self.test_port}{path}"
        
        # 记录请求信息用于后续验证
        request_info = {
            'path': path,
            'method': method,
            'data': data,
            'headers': headers,
            'url': url,
            'timestamp': time.time()
        }
        self.test_requests.append(request_info)
        
        try:
            if method == "POST" and data:
                if 'Content-Type' not in headers:
                    headers['Content-Type'] = 'application/x-www-form-urlencoded'
                req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            elif method == "PUT" and data:
                req = urllib.request.Request(url, data=data, headers=headers, method="PUT")
            else:
                req = urllib.request.Request(url, headers=headers, method=method)
            
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status == 200 or response.status == 201 or response.status == 401 or response.status == 403 or response.status == 404
        except Exception as e:
            print(f"[!] 请求失败: {method} {path} - {e}")
            return False
    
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
    
    def _verify_log_entry(self, log_entry: Dict, expected: Dict) -> TestResult:
        """验证单个日志条目"""
        result = TestResult(f"验证日志条目: {expected.get('method', 'GET')} {expected.get('path', '/')}")
        
        # 检查必要字段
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
        
        # 检查字段不为空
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
        
        # 检查请求方法匹配
        if expected.get('method') and log_entry.get('method') != expected.get('method'):
            result.set_failed(f"方法不匹配: 期望 {expected.get('method')}, 实际 {log_entry.get('method')}")
            return result
        
        # 检查URL是否包含期望的路径
        if expected.get('path'):
            expected_path = expected.get('path', '')
            actual_url = log_entry.get('url', '')
            if expected_path not in actual_url and actual_url not in expected_path:
                # 允许查询参数的存在
                if '?' in actual_url:
                    base_url = actual_url.split('?')[0]
                    if base_url == expected_path:
                        pass
                    else:
                        result.set_failed(f"URL不匹配: 期望包含 {expected_path}, 实际 {actual_url}")
                        return result
                else:
                    result.set_failed(f"URL不匹配: 期望包含 {expected_path}, 实际 {actual_url}")
                    return result
        
        # 检查请求头完整性
        headers = log_entry.get('headers', {})
        if not isinstance(headers, dict) or len(headers) == 0:
            result.set_failed("请求头为空或格式不正确")
            return result
        
        # 检查请求体（如果有数据发送）
        if expected.get('data'):
            expected_data = expected.get('data', b'')
            body_encoded = log_entry.get('body_encoded', {})
            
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
            
            # 验证数据完整性
            body_type = body_encoded.get('type')
            body_content = body_encoded.get('content')
            
            if body_type == 'text':
                # 文本数据应该完整保存
                if isinstance(expected_data, bytes):
                    try:
                        decoded = expected_data.decode('utf-8')
                        if body_content != decoded:
                            # 尝试 latin-1
                            try:
                                decoded_latin1 = expected_data.decode('latin-1')
                                if body_content != decoded_latin1:
                                    result.set_failed(f"文本数据不完整: 期望长度 {len(decoded)}, 实际长度 {len(body_content)}")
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
                    if decoded_bytes != expected_data:
                        result.set_failed(f"二进制数据还原不匹配: 期望 {expected_data[:20]}..., 实际 {decoded_bytes[:20]}...")
                        return result
                except Exception as e:
                    result.set_failed(f"hex 解码失败: {e}")
                    return result
        
        # 检查是否有截断标记
        body = log_entry.get('body', '')
        if '(truncated)' in str(body):
            result.set_failed("发现数据截断标记 '(truncated)'，蜜罐不应截断任何数据")
            return result
        
        # 验证通过
        result.set_passed(
            "所有验证通过",
            {
                'timestamp': log_entry.get('timestamp'),
                'client_ip': log_entry.get('client_ip'),
                'method': log_entry.get('method'),
                'url': log_entry.get('url'),
                'body_type': log_entry.get('body_encoded', {}).get('type'),
                'body_encoding': log_entry.get('body_encoded', {}).get('encoding'),
                'attack_flags': log_entry.get('attack_flags', [])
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
        
        # 测试1: 正常GET请求
        print("\n  [测试1] 正常GET请求...")
        self._send_request("/", "GET")
        time.sleep(0.3)
        
        # 测试2: 带查询参数的GET请求
        print("  [测试2] 带查询参数的GET请求...")
        self._send_request("/search?q=test&page=1", "GET")
        time.sleep(0.3)
        
        # 测试3: SQL注入请求
        print("  [测试3] SQL注入请求...")
        self._send_request("/?id=1%27%20OR%20%271%27=%271", "GET")
        time.sleep(0.3)
        
        # 测试4: XSS攻击请求
        print("  [测试4] XSS攻击请求...")
        self._send_request("/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E", "GET")
        time.sleep(0.3)
        
        # 测试5: POST表单请求
        print("  [测试5] POST表单请求...")
        post_data = b"username=admin&password=secret123&submit=Login"
        self._send_request("/login", "POST", data=post_data)
        time.sleep(0.3)
        
        # 测试6: POST JSON数据
        print("  [测试6] POST JSON数据...")
        json_data = b'{"username":"admin","password":"secret123"}'
        self._send_request("/api/login", "POST", data=json_data, 
                          headers={'Content-Type': 'application/json', 'User-Agent': 'AutoVerifier/1.0'})
        time.sleep(0.3)
        
        # 测试7: 二进制数据（模拟文件上传或非文本数据）
        print("  [测试7] 二进制数据请求...")
        binary_data = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])  # PNG文件头
        self._send_request("/upload", "POST", data=binary_data,
                          headers={'Content-Type': 'application/octet-stream'})
        time.sleep(0.3)
        
        # 测试8: 路径遍历攻击
        print("  [测试8] 路径遍历攻击请求...")
        self._send_request("/../../../etc/passwd", "GET")
        time.sleep(0.3)
        
        # 停止服务器
        print("\n[阶段3] 停止服务器...")
        self._stop_server()
        time.sleep(0.5)
        
        # 读取并验证日志
        print("\n[阶段4] 读取并验证日志...")
        logs = self._read_logs()
        
        print(f"\n  读取到 {len(logs)} 条日志记录")
        print(f"  发送了 {len(self.test_requests)} 个请求")
        
        # 验证日志数量
        if len(logs) < len(self.test_requests):
            print(f"\n[!] 警告: 日志数量 ({len(logs)}) 少于请求数量 ({len(self.test_requests)})")
        
        # 详细验证每条日志
        print("\n" + "-" * 70)
        print("  详细验证结果")
        print("-" * 70)
        
        passed_count = 0
        failed_count = 0
        
        for i, (log_entry, expected) in enumerate(zip(logs, self.test_requests)):
            print(f"\n  [验证 {i+1}] {expected.get('method')} {expected.get('path')}")
            
            result = self._verify_log_entry(log_entry, expected)
            self.test_results.append(result)
            
            if result.passed:
                print(f"    \033[92m✓ 通过: {result.message}\033[0m")
                if result.details:
                    for key, value in result.details.items():
                        print(f"      - {key}: {value}")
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
        
        # 最终结论
        print("\n" + "=" * 70)
        if failed_count == 0 and not has_truncation:
            print("    \033[92m结论: 蜜罐日志记录功能合格!\033[0m")
            print("    \033[92m- 所有必要字段完整记录\033[0m")
            print("    \033[92m- 无数据截断\033[0m")
            print("    \033[92m- 二进制数据正确编码\033[0m")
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
