"""
Nginx伪装页面处理器
"""
from typing import Dict, Any

from honeypot.spoofs.base import BaseSpoofHandler


class NginxSpoofHandler(BaseSpoofHandler):
    """
    Nginx默认页面伪装处理器
    """
    
    @property
    def server_header(self) -> str:
        return "nginx/1.18.0 (Ubuntu)"
    
    @property
    def default_page(self) -> str:
        return """
<!DOCTYPE html>
<html>
<head>
    <title>Welcome to nginx!</title>
    <style>
        body {
            width: 35em;
            margin: 0 auto;
            font-family: Tahoma, Verdana, Arial, sans-serif;
        }
    </style>
</head>
<body>
    <h1>Welcome to nginx!</h1>
    <p>If you see this page, the nginx web server is successfully installed and
    working. Further configuration is required.</p>
    
    <p>For online documentation and support please refer to
    <a href="http://nginx.org/">nginx.org</a>.<br/>
    Commercial support is available at
    <a href="http://nginx.com/">nginx.com</a>.</p>
    
    <p><em>Thank you for using nginx.</em></p>
</body>
</html>
"""
    
    def get_route_response(self, path: str, method: str, request_handler) -> Dict[str, Any]:
        """
        Nginx特定的路由响应
        """
        # 处理常见的Nginx路径
        path_lower = path.lower()
        
        # 常见的管理路径 - 可能被扫描器访问
        admin_paths = [
            '/admin',
            '/admin/',
            '/login',
            '/login/',
            '/wp-admin',
            '/wp-admin/',
            '/phpmyadmin',
            '/phpmyadmin/',
            '/pma',
            '/mysql',
            '/adminer',
        ]
        
        if any(path_lower.startswith(p) for p in admin_paths):
            # 返回403或404，模拟真实服务器
            return self._get_403_response()
        
        # 处理robots.txt
        if path_lower == '/robots.txt':
            return self._get_robots_response()
        
        # 处理favicon.ico
        if path_lower == '/favicon.ico':
            return self._get_favicon_response()
        
        # 默认返回None，使用默认页面
        return None
    
    def _get_403_response(self) -> Dict[str, Any]:
        """
        Nginx风格的403响应
        """
        return {
            'status_code': 403,
            'headers': {
                'Content-Type': 'text/html; charset=utf-8',
                'Server': self.server_header,
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': """
<html>
<head><title>403 Forbidden</title></head>
<body>
<center><h1>403 Forbidden</h1></center>
<hr><center>nginx/1.18.0 (Ubuntu)</center>
</body>
</html>
"""
        }
    
    def _get_robots_response(self) -> Dict[str, Any]:
        """
        robots.txt响应
        """
        return {
            'status_code': 200,
            'headers': {
                'Content-Type': 'text/plain; charset=utf-8',
                'Server': self.server_header,
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': """User-agent: *
Disallow: /admin
Disallow: /private
"""
        }
    
    def _get_favicon_response(self) -> Dict[str, Any]:
        """
        favicon.ico响应（空）
        """
        return {
            'status_code': 200,
            'headers': {
                'Content-Type': 'image/x-icon',
                'Server': self.server_header,
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': b''
        }
