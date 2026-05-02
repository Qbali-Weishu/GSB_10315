"""
WordPress伪装页面处理器
"""
from typing import Dict, Any
from urllib.parse import parse_qs, urlparse

from honeypot.spoofs.base import BaseSpoofHandler


class WordPressSpoofHandler(BaseSpoofHandler):
    """
    WordPress默认页面伪装处理器
    """
    
    @property
    def server_header(self) -> str:
        return "Apache/2.4.41 (Ubuntu)"
    
    @property
    def default_page(self) -> str:
        return """
<!DOCTYPE html>
<html lang="en-US">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>My WordPress Site &#8211; Just another WordPress site</title>
    <link rel='stylesheet' id='wp-block-library-css' href='https://example.com/wp-includes/css/dist/block-library/style.min.css?ver=6.4' type='text/css' media='all' />
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
            margin: 0;
            padding: 0;
            color: #333;
            background: #f7f7f7;
        }
        .site-header {
            background: #fff;
            padding: 20px 0;
            border-bottom: 1px solid #ddd;
        }
        .site-title {
            font-size: 32px;
            font-weight: 600;
            margin: 0 0 10px 0;
        }
        .site-title a {
            color: #333;
            text-decoration: none;
        }
        .site-description {
            color: #767676;
            font-size: 16px;
            margin: 0;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 0 20px;
        }
        .main-content {
            padding: 40px 0;
        }
        .post {
            background: #fff;
            padding: 40px;
            margin-bottom: 40px;
            box-shadow: 0 2px 15px rgba(0,0,0,0.05);
        }
        .post-title {
            font-size: 28px;
            margin: 0 0 20px 0;
        }
        .post-title a {
            color: #333;
            text-decoration: none;
        }
        .post-title a:hover {
            color: #0073aa;
        }
        .post-meta {
            color: #767676;
            font-size: 14px;
            margin-bottom: 20px;
        }
        .post-meta a {
            color: #767676;
            text-decoration: none;
        }
        .post-content p {
            line-height: 1.8;
            margin-bottom: 20px;
        }
        .site-footer {
            background: #fff;
            padding: 40px 0;
            border-top: 1px solid #ddd;
            text-align: center;
            color: #767676;
        }
        .site-footer a {
            color: #0073aa;
            text-decoration: none;
        }
        .menu {
            list-style: none;
            padding: 0;
            margin: 20px 0 0 0;
        }
        .menu li {
            display: inline-block;
            margin-right: 20px;
        }
        .menu li a {
            color: #767676;
            text-decoration: none;
        }
        .menu li a:hover {
            color: #0073aa;
        }
    </style>
</head>
<body>
    <header class="site-header">
        <div class="container">
            <h1 class="site-title"><a href="/" rel="home">My WordPress Site</a></h1>
            <p class="site-description">Just another WordPress site</p>
            <nav>
                <ul class="menu">
                    <li><a href="/">Home</a></li>
                    <li><a href="/sample-page/">Sample Page</a></li>
                    <li><a href="/hello-world/">Hello World</a></li>
                </ul>
            </nav>
        </div>
    </header>
    
    <main class="main-content">
        <div class="container">
            <article class="post">
                <h2 class="post-title"><a href="/hello-world/" rel="bookmark">Hello World!</a></h2>
                <div class="post-meta">
                    <span class="posted-on">Posted on <a href="/2024/01/01/hello-world/" rel="bookmark"><time class="entry-date">January 1, 2024</time></a></span>
                    <span class="byline"> by <span class="author vcard"><a class="url fn n" href="/author/admin/" rel="author">admin</a></span></span>
                </div>
                <div class="post-content">
                    <p>Welcome to WordPress. This is your first post. Edit or delete it, then start writing!</p>
                    <p>This is an example of a WordPress post, you could edit this to put information about yourself or your site so readers know where you are coming from. You can create as many posts as you like in order to share with your readers what is on your mind.</p>
                </div>
            </article>
        </div>
    </main>
    
    <footer class="site-footer">
        <div class="container">
            <p>Proudly powered by <a href="https://wordpress.org/">WordPress</a></p>
        </div>
    </footer>
</body>
</html>
"""
    
    def get_route_response(self, path: str, method: str, request_handler) -> Dict[str, Any]:
        """
        WordPress特定的路由响应
        """
        path_lower = path.lower()
        
        # 处理wp-admin路径 - 登录页面
        if path_lower.startswith('/wp-admin') or path_lower.startswith('/wp-login.php'):
            return self._get_wp_login_response()
        
        # 处理xmlrpc.php - WordPress常见攻击目标
        if path_lower == '/xmlrpc.php':
            return self._get_xmlrpc_response(method)
        
        # 处理wp-content路径
        if path_lower.startswith('/wp-content'):
            return self._get_404_response()
        
        # 处理wp-includes路径
        if path_lower.startswith('/wp-includes'):
            return self._get_403_response()
        
        # 处理robots.txt
        if path_lower == '/robots.txt':
            return self._get_robots_response()
        
        # 处理favicon.ico
        if path_lower == '/favicon.ico':
            return self._get_favicon_response()
        
        # 处理搜索
        if 's=' in path_lower or 'search=' in path_lower:
            return self._get_search_response(path)
        
        # 默认返回None，使用默认页面
        return None
    
    def _get_wp_login_response(self) -> Dict[str, Any]:
        """
        WordPress登录页面响应
        """
        login_page = """
<!DOCTYPE html>
<html lang="en-US">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width" />
    <title>Log In ‹ My WordPress Site — WordPress</title>
    <link rel='stylesheet' id='login-css' href='https://example.com/wp-admin/css/login.min.css?ver=6.4' type='text/css' media='all' />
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
        .interim-login #login {
            padding: 0;
        }
        .interim-login.login h1 {
            margin: 0 auto;
        }
        .interim-login.login form {
            margin: 0;
            box-shadow: none;
            padding: 26px 24px 34px;
            overflow: hidden;
            background: #fff;
            border: 1px solid #c3c4c7;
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
                'X-Powered-By': 'PHP/8.2',
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
                'Link': '<https://example.com/wp-json/>; rel="https://api.w.org/"',
            },
            'body': login_page
        }
    
    def _get_xmlrpc_response(self, method: str) -> Dict[str, Any]:
        """
        XML-RPC响应
        """
        if method == 'POST':
            # 模拟真实的XML-RPC响应
            xml_response = """<?xml version="1.0" encoding="UTF-8"?>
<methodResponse>
  <fault>
    <value>
      <struct>
        <member>
          <name>faultCode</name>
          <value><int>-32700</int></value>
        </member>
        <member>
          <name>faultString</name>
          <value><string>parse error. not well formed</string></value>
        </member>
      </struct>
    </value>
  </fault>
</methodResponse>
"""
            return {
                'status_code': 200,
                'headers': {
                    'Content-Type': 'text/xml; charset=utf-8',
                    'Server': self.server_header,
                    'X-Powered-By': 'PHP/8.2',
                    'Date': self._get_rfc7231_date(),
                    'Connection': 'keep-alive',
                },
                'body': xml_response
            }
        else:
            # GET请求返回错误
            return self._get_403_response()
    
    def _get_403_response(self) -> Dict[str, Any]:
        """
        WordPress风格的403响应
        """
        return {
            'status_code': 403,
            'headers': {
                'Content-Type': 'text/html; charset=utf-8',
                'Server': self.server_header,
                'X-Powered-By': 'PHP/8.2',
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': """
<!DOCTYPE html>
<html>
<head>
    <title>403 Forbidden</title>
    <style>
        body { font-family: Arial, sans-serif; text-align: center; padding: 50px; }
    </style>
</head>
<body>
    <h1>403 Forbidden</h1>
    <p>You don't have permission to access this resource.</p>
    <hr>
    <address>Apache/2.4.41 (Ubuntu) Server</address>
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
                'X-Powered-By': 'PHP/8.2',
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': """User-agent: *
Disallow: /wp-admin/
Allow: /wp-admin/admin-ajax.php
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
                'X-Powered-By': 'PHP/8.2',
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': b''
        }
    
    def _get_search_response(self, path: str) -> Dict[str, Any]:
        """
        搜索结果页面响应
        """
        # 解析搜索参数
        search_query = ""
        try:
            parsed = urlparse(path)
            params = parse_qs(parsed.query)
            if 's' in params:
                search_query = params['s'][0]
            elif 'search' in params:
                search_query = params['search'][0]
        except Exception:
            pass
        
        search_page = f"""
<!DOCTYPE html>
<html lang="en-US">
<head>
    <meta charset="UTF-8" />
    <title>Search Results for "{search_query}" &#8211; My WordPress Site</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 0; color: #333; background: #f7f7f7; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 40px 20px; }}
        .search-results {{ background: #fff; padding: 40px; box-shadow: 0 2px 15px rgba(0,0,0,0.05); }}
        h1 {{ font-size: 28px; margin: 0 0 20px 0; }}
        .no-results {{ color: #666; font-style: italic; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="search-results">
            <h1>Search Results for: {search_query}</h1>
            <p class="no-results">Nothing found</p>
            <p>Sorry, but nothing matched your search terms. Please try again with some different keywords.</p>
        </div>
    </div>
</body>
</html>
"""
        return {
            'status_code': 200,
            'headers': {
                'Content-Type': 'text/html; charset=utf-8',
                'Server': self.server_header,
                'X-Powered-By': 'PHP/8.2',
                'Date': self._get_rfc7231_date(),
                'Connection': 'keep-alive',
            },
            'body': search_page
        }
