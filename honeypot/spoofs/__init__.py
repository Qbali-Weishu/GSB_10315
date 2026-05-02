"""
伪装页面模块
提供不同Web应用的仿真页面
"""
from honeypot.spoofs.base import BaseSpoofHandler
from honeypot.spoofs.nginx import NginxSpoofHandler
from honeypot.spoofs.wordpress import WordPressSpoofHandler
from honeypot.spoofs.tomcat import TomcatSpoofHandler


# 注册所有伪装处理器
SPOOF_HANDLERS = {
    'nginx': NginxSpoofHandler,
    'wordpress': WordPressSpoofHandler,
    'tomcat': TomcatSpoofHandler,
}


def get_spoof_handler(mask_type: str):
    """
    根据伪装类型获取对应的处理器
    
    Args:
        mask_type: 伪装类型 (nginx, wordpress, tomcat)
    
    Returns:
        BaseSpoofHandler的实例
    """
    handler_class = SPOOF_HANDLERS.get(mask_type.lower())
    
    if handler_class is None:
        # 默认使用Nginx
        handler_class = NginxSpoofHandler
    
    return handler_class()
