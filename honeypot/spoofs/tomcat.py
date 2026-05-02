"""
Tomcat伪装页面处理器
"""
from typing import Dict, Any

from honeypot.spoofs.base import BaseSpoofHandler


class TomcatSpoofHandler(BaseSpoofHandler):
    """
    Tomcat默认页面伪装处理器
    """
    
    @property
    def server_header(self) -> str:
        return "Apache-Coyote/1.1"
    
    @property
    def default_page(self) -> str:
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <title>Apache Tomcat/9.0.70</title>
    <link href="tomcat.css" rel="stylesheet" type="text/css" />
    <style>
        body {
            margin: 0;
            padding: 0;
            background-color: #ffffff;
            color: #000000;
            font-family: Arial, sans-serif;
        }
        #wrapper {
            margin: 0 10px;
        }
        #header {
            background: #ffffff url("tomcat.png") no-repeat left top;
            height: 85px;
            border-bottom: 1px solid #000000;
        }
        #header h1, #header h2 {
            margin: 0;
            padding: 0;
            font-family: Arial, sans-serif;
            font-weight: normal;
            font-size: x-large;
        }
        #header h1 {
            padding-top: 5px;
            margin-left: 135px;
        }
        #header h2 {
            padding-top: 2px;
            margin-left: 135px;
        }
        #asf-box {
            position: absolute;
            top: 5px;
            right: 10px;
            width: 250px;
            text-align: right;
        }
        #asf-logo {
            width: 250px;
            height: 80px;
        }
        #main {
            margin: 0 30px 10px 30px;
            padding: 0 10px 0 10px;
            background-color: #ffffff;
            border: 1px solid #000000;
        }
        #main h3 {
            font-family: Arial, sans-serif;
            font-size: x-large;
            font-weight: bold;
            margin: 10px 0 5px 0;
        }
        #main p {
            margin-top: 5px;
            margin-bottom: 5px;
        }
        #main a {
            color: #0000ff;
            text-decoration: underline;
        }
        #main a:hover {
            color: #ff0000;
        }
        .row-left-col {
            float: left;
            margin-right: 20px;
        }
        .row-right-col {
            display: inline-block;
            vertical-align: top;
        }
        .row-text {
            margin-top: 10px;
            margin-bottom: 5px;
        }
        #footer {
            clear: both;
            padding-top: 10px;
        }
        #footer img {
            width: 125px;
            height: 35px;
        }
        #footer p {
            margin: 5px 0 0 0;
            text-align: center;
            font-size: small;
        }
        .notice {
            background-color: #ffffee;
            color: #000000;
            border: 1px solid #000000;
            padding: 10px;
            margin: 10px 0;
        }
        .list-unstyled {
            padding-left: 0;
            list-style: none;
        }
        .list-unstyled li {
            margin-bottom: 5px;
        }
        .version {
            color: #666666;
            font-size: small;
        }
    </style>
</head>
<body>
    <div id="wrapper">
        <div id="header">
            <h1>Apache Tomcat/9.0.70</h1>
            <h2 class="version">If you're seeing this, you've successfully installed Tomcat. Congratulations!</h2>
        </div>
        
        <div id="asf-box">
            <a href="https://www.apache.org/" target="_blank">
                <img id="asf-logo" alt="The Apache Software Foundation" style="width: 250px; height: 80px;" 
                     src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNTAiIGhlaWdodD0iODAiPjx0ZXh0IHg9IjEyNSIgeT0iNTAiIGZvbnQtZmFtaWx5PSJBcmlhbCIgZm9udC1zaXplPSIxOCIgZmlsbD0iIzAwMDAwMCIgdGV4dC1hbmNob3I9Im1pZGRsZSI+QXBhY2hlIFNvZnR3YXJlIEZvdW5kYXRpb248L3RleHQ+PC9zdmc+" />
            </a>
        </div>
        
        <div id="main">
            <h3>Manager App</h3>
            <p><a href="/manager/html">Manager App</a></p>
            <p>
                With Tomcat 7 (and later) access to the manager application is restricted by default.
                The default username is "admin" and password is "password".
            </p>
            <p>You can find the manager configuration in:</p>
            <p style="font-family: monospace;">$CATALINA_HOME/conf/tomcat-users.xml</p>
            
            <h3>Host Manager</h3>
            <p><a href="/host-manager/html">Host Manager</a></p>
            
            <h3>Server Status</h3>
            <p><a href="/manager/status">Server Status</a></p>
            
            <h3>Documentation</h3>
            <p><a href="/docs">Tomcat Documentation</a></p>
            <p><a href="/docs/appdev/">Tomcat Developer Documentation</a></p>
            <p><a href="https://tomcat.apache.org/">Apache Tomcat Homepage</a></p>
            
            <h3>Examples</h3>
            <p><a href="/examples">Examples</a></p>
            <p class="list-unstyled">
                <ul>
                    <li><a href="/examples/servlets/">Servlets examples</a></li>
                    <li><a href="/examples/jsp/">JSP examples</a></li>
                </ul>
            </p>
            
            <div class="notice">
                <h3>Security Considerations</h3>
                <p>
                    Security manager documentation is available at the
                    <a href="/docs/security-manager-howto.html">Security Manager How-To</a> page.
                </p>
                <p>
                    It is recommended to disable directory listing in production environments.
                </p>
            </div>
        </div>
        
        <div id="footer">
            <p class="version">Apache Tomcat/9.0.70</p>
            <p class="version">
                <a href="https://tomcat.apache.org/">Apache Tomcat</a>
                is developed by an open community of volunteers and is supported by the 
                <a href="https://www.apache.org/">Apache Software Foundation</a>.
            </p>
        </div>
    </div>
</body>
</html>
"""
    
    def get_route_response(self, path: str, method: str, request_handler) -> Dict[str, Any]:
        """
        Tomcat特定的路由响应
        """
        path_lower = path.lower()
        
        # 处理Manager App路径 - 常见攻击目标
        if path_lower.startswith('/manager'):
            return self._get_manager_response()
        
        # 处理Host Manager路径
        if path_lower.startswith('/host-manager'):
            return self._get_manager_response()
        
        # 处理examples路径
        if path_lower.startswith('/examples'):
            return self._get_examples_response(path_lower)
        
        # 处理docs路径
        if path_lower.startswith('/docs'):
            return self._get_404_response()
        
        # 处理常见的敏感路径
        sensitive_paths = [
            '/web-inf/',
            '/meta-inf/',
            '/config/',
            '/conf/',
            '/private/',
        ]
        
        if any(path_lower.startswith(p) for p in sensitive_paths):
            return self._get_403_response()
        
        # 处理robots.txt
        if path_lower == '/robots.txt':
            return self._get_robots_response()
        
        # 处理favicon.ico
        if path_lower == '/favicon.ico':
            return self._get_favicon_response()
        
        # 处理status路径
        if path_lower == '/manager/status':
            return self._get_status_response()
        
        # 默认返回None，使用默认页面
        return None
    
    def _get_manager_response(self) -> Dict[str, Any]:
        """
        Tomcat Manager登录页面响应
        """
        # 返回401 Unauthorized，模拟需要认证
        return {
            'status_code': 401,
            'headers': {
                'Content-Type': 'text/html; charset=utf-8',
                'Server': self.server_header,
                'WWW-Authenticate': 'Basic realm="Tomcat Manager Application"',
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <title>401 Unauthorized</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 30px;
            background-color: #ffffff;
        }
        h1 {
            color: #333333;
            border-bottom: 1px solid #cccccc;
            padding-bottom: 10px;
        }
        p {
            color: #666666;
        }
    </style>
</head>
<body>
    <h1>HTTP Status 401 – Unauthorized</h1>
    <hr class="line" />
    <p><b>Type</b> Status Report</p>
    <p><b>Message</b> Requested resource requires authentication.</p>
    <p><b>Description</b> The request has not been applied because it lacks valid authentication credentials for the target resource.</p>
    <hr class="line" />
    <h3>Apache Tomcat/9.0.70</h3>
</body>
</html>
"""
        }
    
    def _get_examples_response(self, path_lower: str) -> Dict[str, Any]:
        """
        Tomcat examples路径响应
        """
        if path_lower == '/examples' or path_lower == '/examples/':
            examples_page = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <title>Apache Tomcat Examples</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 30px;
            background-color: #ffffff;
        }
        h1 {
            color: #333333;
            border-bottom: 1px solid #cccccc;
            padding-bottom: 10px;
        }
        ul {
            list-style-type: none;
            padding-left: 20px;
        }
        li {
            margin-bottom: 10px;
        }
        a {
            color: #0066cc;
            text-decoration: none;
        }
        a:hover {
            text-decoration: underline;
        }
        .description {
            color: #666666;
            font-size: 14px;
        }
    </style>
</head>
<body>
    <h1>Apache Tomcat Examples</h1>
    <p>Welcome to the Tomcat Examples web application.</p>
    <p>This web application contains various examples demonstrating features of the Java Servlet, JSP, and WebSocket technologies.</p>
    
    <h2>Examples</h2>
    <ul>
        <li>
            <a href="/examples/servlets/">Servlets Examples</a>
            <p class="description">Examples demonstrating Java Servlet technology.</p>
        </li>
        <li>
            <a href="/examples/jsp/">JSP Examples</a>
            <p class="description">Examples demonstrating JavaServer Pages technology.</p>
        </li>
        <li>
            <a href="/examples/websocket/">WebSocket Examples</a>
            <p class="description">Examples demonstrating WebSocket technology.</p>
        </li>
    </ul>
</body>
</html>
"""
            return {
                'status_code': 200,
                'headers': {
                    'Content-Type': 'text/html; charset=utf-8',
                    'Server': self.server_header,
                    'Date': self._get_rfc7231_date(),
                    'Connection': 'keep-alive',
                },
                'body': examples_page
            }
        else:
            return self._get_404_response()
    
    def _get_403_response(self) -> Dict[str, Any]:
        """
        Tomcat风格的403响应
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
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <title>403 Forbidden</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 30px;
            background-color: #ffffff;
        }
        h1 {
            color: #333333;
            border-bottom: 1px solid #cccccc;
            padding-bottom: 10px;
        }
        p {
            color: #666666;
        }
    </style>
</head>
<body>
    <h1>HTTP Status 403 – Forbidden</h1>
    <hr class="line" />
    <p><b>Type</b> Status Report</p>
    <p><b>Message</b> Access to the requested resource has been denied.</p>
    <p><b>Description</b> The server understood the request but refuses to authorize it.</p>
    <hr class="line" />
    <h3>Apache Tomcat/9.0.70</h3>
</body>
</html>
"""
        }
    
    def _get_status_response(self) -> Dict[str, Any]:
        """
        Tomcat状态页面响应
        """
        # 返回401，模拟需要认证
        return self._get_manager_response()
    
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
Disallow: /manager/
Disallow: /host-manager/
Disallow: /admin/
"""
        }
    
    def _get_favicon_response(self) -> Dict[str, Any]:
        """
        favicon.ico响应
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
