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
        
        # /login 路径 - 返回假的登录页面（200），吸引攻击者
        if path_lower.startswith('/login'):
            return self._get_login_page_response()
        
        # /wp-admin 路径 - 返回假的WordPress登录页面（200）
        if path_lower.startswith('/wp-admin'):
            return self._get_wp_login_response()
        
        # 其他管理路径 - 可能返回404更真实
        admin_paths_404 = [
            '/phpmyadmin',
            '/phpmyadmin/',
            '/pma',
            '/mysql',
            '/adminer',
        ]
        
        if any(path_lower.startswith(p) for p in admin_paths_404):
            return self._get_404_response()
        
        # /admin 路径 - 返回403，模拟真实服务器
        if path_lower.startswith('/admin'):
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
    
    def _get_login_page_response(self) -> Dict[str, Any]:
        """
        登录页面响应（200 OK）
        吸引攻击者提交凭据
        """
        login_page = """
<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #f0f0f0;
            margin: 0;
            padding: 0;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
        }
        .login-box {
            background: white;
            padding: 40px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            width: 300px;
        }
        .login-box h2 {
            margin: 0 0 20px 0;
            text-align: center;
            color: #333;
        }
        .form-group {
            margin-bottom: 20px;
        }
        .form-group label {
            display: block;
            margin-bottom: 5px;
            color: #666;
            font-size: 14px;
        }
        .form-group input {
            width: 100%;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            font-size: 14px;
            box-sizing: border-box;
        }
        .form-group input:focus {
            outline: none;
            border-color: #007bff;
        }
        .btn-login {
            width: 100%;
            padding: 12px;
            background: #007bff;
            color: white;
            border: none;
            border-radius: 4px;
            font-size: 16px;
            cursor: pointer;
        }
        .btn-login:hover {
            background: #0056b3;
        }
        .error {
            color: #dc3545;
            font-size: 14px;
            margin-bottom: 15px;
            text-align: center;
        }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>Login</h2>
        <form action="/login" method="POST">
            <div class="error">Invalid username or password</div>
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" placeholder="Enter username" />
            </div>
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" placeholder="Enter password" />
            </div>
            <button type="submit" class="btn-login">Login</button>
        </form>
    </div>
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
            'body': login_page
        }
    
    def _get_wp_login_response(self) -> Dict[str, Any]:
        """
        WordPress登录页面响应（200 OK）
        """
        wp_login_page = """
<!DOCTYPE html>
<html lang="en-US">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width" />
    <title>Log In &rsaquo; WordPress</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
            background: #f1f1f1;
            margin: 0;
            padding: 0;
        }
        #login {
            width: 320px;
            padding: 8% 0 0;
            margin: auto;
        }
        .login h1 {
            text-align: center;
        }
        .login h1 a {
            background-image: url(https://s.w.org/images/core/5.3/WP-logo-original.svg?2);
            background-size: 84px;
            background-position: center top;
            background-repeat: no-repeat;
            color: #3c434a;
            height: 84px;
            font-size: 20px;
            font-weight: 400;
            line-height: 1.3;
            margin: 0 auto 25px;
            padding: 0;
            text-decoration: none;
            width: 84px;
            text-indent: -9999px;
            overflow: hidden;
            display: block;
        }
        .login form {
            margin-top: 20px;
            margin-left: 0;
            padding: 26px 24px 34px;
            font-weight: 400;
            overflow: hidden;
            background: #fff;
            border: 1px solid #c3c4c7;
            box-shadow: 0 1px 3px rgba(0,0,0,.04);
        }
        .login label {
            font-size: 14px;
            line-height: 1.5;
            display: inline-block;
            margin-bottom: 3px;
            color: #3c434a;
        }
        .login .input {
            font-size: 24px;
            line-height: 1.33333333;
            width: 100%;
            border-width: .0625rem;
            padding: .1875rem .3125rem;
            margin: 0 6px 16px 0;
            min-height: 40px;
            max-height: none;
        }
        .login .button-primary {
            background: #2271b1;
            border-color: #2271b1;
            color: #fff;
            text-decoration: none;
            text-shadow: none;
            padding: 0 40px;
            line-height: 2.71428571;
            font-size: 13px;
            font-weight: 600;
            border-radius: 3px;
            cursor: pointer;
            border-width: 1px;
            border-style: solid;
        }
        .login .forgetmenot {
            font-size: 14px;
            line-height: 1.5;
            margin-bottom: 16px;
        }
        .login #backtoblog, .login #nav {
            font-size: 13px;
            padding: 0 24px;
        }
        .login #backtoblog a, .login #nav a {
            text-decoration: none;
            color: #3c434a;
        }
        .login #backtoblog {
            margin: 16px 0 0 0;
        }
    </style>
</head>
<body class="login login-action-login wp-core-ui">
    <div id="login">
        <h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>
        
        <form name="loginform" id="loginform" action="/wp-login.php" method="post">
            <p>
                <label for="user_login">Username or Email Address</label>
                <input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username" />
            </p>
            
            <div class="user-pass-wrap">
                <label for="user_pass">Password</label>
                <div class="wp-pwd">
                    <input type="password" name="pwd" id="user_pass" class="input password-input" value="" size="20" autocomplete="current-password" />
                </div>
            </div>
            
            <p class="forgetmenot">
                <input name="rememberme" type="checkbox" id="rememberme" value="forever" />
                <label for="rememberme">Remember Me</label>
            </p>
            
            <p class="submit">
                <input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In" />
                <input type="hidden" name="redirect_to" value="/wp-admin/" />
                <input type="hidden" name="testcookie" value="1" />
            </p>
        </form>
        
        <p id="nav">
            <a href="/wp-login.php?action=lostpassword">Lost your password?</a>
        </p>
        
        <p id="backtoblog">
            <a href="/">&larr; Go to My WordPress Site</a>
        </p>
    </div>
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
            'body': wp_login_page
        }
