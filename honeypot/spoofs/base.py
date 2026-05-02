"""
伪装处理器基类
"""
from abc import ABC, abstractmethod
from typing import Dict, Any


class BaseSpoofHandler(ABC):
    """
    伪装处理器抽象基类
    所有伪装页面处理器都需要继承此类
    """
    
    @property
    @abstractmethod
    def server_header(self) -> str:
        """
        返回服务器响应头的Server字段值
        """
        pass
    
    @property
    @abstractmethod
    def default_page(self) -> str:
        """
        返回默认页面的HTML内容
        """
        pass
    
    @abstractmethod
    def get_route_response(self, path: str, method: str, request_handler) -> Dict[str, Any]:
        """
        根据请求路径和方法返回特定的响应
        
        Args:
            path: 请求路径
            method: HTTP方法
            request_handler: 请求处理器实例
        
        Returns:
            包含status_code, headers, body的字典
        """
        pass
    
    def handle_request(self, request_handler) -> Dict[str, Any]:
        """
        处理HTTP请求的主入口
        
        Args:
            request_handler: 请求处理器实例
        
        Returns:
            响应字典
        """
        path = request_handler.path
        method = request_handler.command
        
        # 首先尝试获取路由特定的响应
        route_response = self.get_route_response(path, method, request_handler)
        if route_response:
            return route_response
        
        # 默认返回默认页面
        return self._get_default_response()
    
    def _get_default_response(self) -> Dict[str, Any]:
        """
        获取默认响应
        """
        return {
            'status_code': 200,
            'headers': {
                'Content-Type': 'text/html; charset=utf-8',
                'Server': self.server_header,
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
                'Accept-Ranges': 'bytes',
            },
            'body': self.default_page
        }
    
    def _get_rfc7231_date(self) -> str:
        """
        获取RFC 7231格式的日期
        """
        from datetime import datetime
        return datetime.utcnow().strftime('%a, %d %b %Y %H:%M:%S GMT')
    
    def _get_404_response(self) -> Dict[str, Any]:
        """
        获取404响应
        """
        return {
            'status_code': 404,
            'headers': {
                'Content-Type': 'text/html; charset=utf-8',
                'Server': self.server_header,
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': self._get_404_page()
        }
    
    def _get_404_page(self) -> str:
        """
        获取404页面HTML
        """
        return f"""
<!DOCTYPE html>
<html>
<head>
    <title>404 Not Found</title>
    <style>
        body {{ font-family: Arial, sans-serif; text-align: center; padding: 50px; }}
        h1 {{ color: #444; }}
        p {{ color: #666; }}
    </style>
</head>
<body>
    <h1>404 Not Found</h1>
    <p>The requested URL was not found on this server.</p>
    <hr>
    <address>{self.server_header} Server</address>
</body>
</html>
"""
